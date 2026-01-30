/**
 * Lambda@Edge - Viewer Request 触发器
 * 验证 CloudFront 签名 Cookie，将验证结果通过 ETag 请求头传递给后端
 * 
 * Validates: Requirements 3.1-3.9
 */

const crypto = require('crypto');

// 配置 (部署时替换)
const PUBLIC_KEY = process.env.PUBLIC_KEY || `-----BEGIN PUBLIC KEY-----
REPLACE_WITH_YOUR_PUBLIC_KEY
-----END PUBLIC KEY-----`;

const KEY_PAIR_ID = process.env.KEY_PAIR_ID || 'KXXXXXXXXXX';

/**
 * Lambda@Edge handler for viewer-request events
 * Validates: Requirements 3.1, 3.6, 3.7, 3.9
 * 
 * @param {Object} event - CloudFront event object
 * @returns {Object} - Modified request or error response
 */
exports.handler = async (event) => {
    const request = event.Records[0].cf.request;
    const headers = request.headers;
    
    // 解析 Cookie (Requirement 3.1, 3.2)
    const cookies = parseCookies(headers);
    
    // 获取客户端 IP
    const clientIp = getClientIp(headers);
    
    // 获取当前时间戳
    const now = Math.floor(Date.now() / 1000);

    // 执行 Cookie 验证
    const verifyResult = verifyCookies(cookies, request, headers, clientIp, now);
    
    // 如果验证失败，返回错误响应 (Requirement 3.7, 3.8, 3.9)
    if (!verifyResult.valid) {
        return errorResponse(verifyResult.reason, verifyResult.message);
    }

    // 验证通过，构建验证结果 JSON (Requirement 3.3, 3.4)
    const validationResult = buildValidationResult(verifyResult, clientIp, now);

    // 将验证结果 Base64 编码后放入 ETag 请求头 (Requirement 3.5, 3.6)
    const etagValue = Buffer.from(JSON.stringify(validationResult)).toString('base64');
    request.headers['etag'] = [{ key: 'ETag', value: etagValue }];

    return request;
};

/**
 * 解析 Cookie 请求头
 * 支持多个 Cookie 头和多个 Cookie 值的分隔解析
 * Validates: Requirements 3.1, 3.2
 * 
 * @param {Object} headers - CloudFront request headers
 * @returns {Object} - Parsed cookies as key-value pairs
 */
function parseCookies(headers) {
    const cookies = {};
    
    // CloudFront 可能发送多个 cookie 头
    if (!headers.cookie) {
        return cookies;
    }
    
    // 处理所有 cookie 头 (CloudFront 可能有多个 cookie 头条目)
    const cookieHeaders = headers.cookie;
    
    for (const cookieHeader of cookieHeaders) {
        const cookieString = cookieHeader.value;
        
        // 按分号分隔多个 Cookie
        const cookiePairs = cookieString.split(';');
        
        for (const pair of cookiePairs) {
            const trimmedPair = pair.trim();
            if (!trimmedPair) continue;
            
            // 找到第一个等号的位置，处理值中可能包含等号的情况
            const equalIndex = trimmedPair.indexOf('=');
            if (equalIndex === -1) continue;
            
            const name = trimmedPair.substring(0, equalIndex).trim();
            const value = trimmedPair.substring(equalIndex + 1).trim();
            
            if (name) {
                cookies[name] = value;
            }
        }
    }
    
    return cookies;
}

/**
 * 获取客户端 IP 地址
 * @param {Object} headers - CloudFront request headers
 * @returns {string} - Client IP address
 */
function getClientIp(headers) {
    if (headers['x-forwarded-for']) {
        // X-Forwarded-For 可能包含多个 IP，取第一个（原始客户端 IP）
        return headers['x-forwarded-for'][0].value.split(',')[0].trim();
    }
    return '0.0.0.0';
}

/**
 * 验证签名 Cookie
 * Validates: Requirements 2.1-2.14
 * 
 * @param {Object} cookies - Parsed cookies
 * @param {Object} request - CloudFront request
 * @param {Object} headers - Request headers
 * @param {string} clientIp - Client IP address
 * @param {number} now - Current Unix timestamp
 * @returns {Object} - Verification result with valid, reason, message, policy
 */
function verifyCookies(cookies, request, headers, clientIp, now) {
    const policy = cookies['CloudFront-Policy'];
    const signature = cookies['CloudFront-Signature'];
    const keyPairId = cookies['CloudFront-Key-Pair-Id'];

    // 检查必需 Cookie (Requirement 2.1, 2.2)
    if (!policy || !signature || !keyPairId) {
        return {
            valid: false,
            reason: 'MissingKey',
            message: 'Missing Key-Pair-Id query parameter or cookie value'
        };
    }

    // 验证 Key-Pair-Id (Requirement 2.3, 2.4)
    if (keyPairId !== KEY_PAIR_ID) {
        return {
            valid: false,
            reason: 'InvalidKey',
            message: 'Invalid Key-Pair-Id'
        };
    }

    // 解码并验证 Policy
    let policyJson, policyObj;
    try {
        policyJson = decodePolicy(policy);
        policyObj = JSON.parse(policyJson);
    } catch (e) {
        return {
            valid: false,
            reason: 'PolicyNotValid',
            message: 'Cannot parse policy'
        };
    }

    // 验证签名 (Requirement 2.5, 2.6)
    if (!verifySignature(policyJson, signature)) {
        return {
            valid: false,
            reason: 'AccessDenied',
            message: 'Access Denied'
        };
    }

    const statement = policyObj.Statement[0];
    const condition = statement.Condition;

    // 检查过期时间 (Requirement 2.7, 2.8)
    const expireTime = condition.DateLessThan['AWS:EpochTime'];
    if (now > expireTime) {
        return {
            valid: false,
            reason: 'AccessDenied',
            message: 'Access Denied'
        };
    }

    // 检查生效时间 (Requirement 2.9, 2.10)
    if (condition.DateGreaterThan) {
        const startTime = condition.DateGreaterThan['AWS:EpochTime'];
        if (now < startTime) {
            return {
                valid: false,
                reason: 'AccessDenied',
                message: 'Access Denied'
            };
        }
    }

    // 检查 IP 限制 (Requirement 2.11, 2.12)
    if (condition.IpAddress) {
        const allowedCidr = condition.IpAddress['AWS:SourceIp'];
        if (!isIpInCidr(clientIp, allowedCidr)) {
            return {
                valid: false,
                reason: 'AccessDenied',
                message: 'Access Denied'
            };
        }
    }

    // 检查资源路径 (Requirement 2.13, 2.14)
    const requestUri = `https://${headers.host[0].value}${request.uri}`;
    if (!matchResource(requestUri, statement.Resource)) {
        return {
            valid: false,
            reason: 'AccessDenied',
            message: 'Access Denied'
        };
    }

    // 验证通过
    return {
        valid: true,
        policy: policyObj
    };
}

/**
 * 构建验证结果 JSON 对象
 * Validates: Requirements 3.3, 3.4
 * 
 * @param {Object} verifyResult - Verification result from verifyCookies
 * @param {string} clientIp - Client IP address
 * @param {number} timestamp - Current Unix timestamp
 * @returns {Object} - Validation result JSON
 */
function buildValidationResult(verifyResult, clientIp, timestamp) {
    const policyObj = verifyResult.policy;
    const statement = policyObj.Statement[0];
    const condition = statement.Condition;
    
    return {
        valid: true,
        reason: null,
        message: null,
        policy: {
            resource: statement.Resource,
            expireTime: condition.DateLessThan['AWS:EpochTime'],
            startTime: condition.DateGreaterThan?.['AWS:EpochTime'] || null,
            ipRestriction: condition.IpAddress?.['AWS:SourceIp'] || null
        },
        clientIp: clientIp,
        timestamp: timestamp
    };
}

/**
 * 解码 URL 安全 Base64 编码的 Policy
 * Validates: Requirements 11.4
 * 
 * @param {string} policy - URL-safe Base64 encoded policy
 * @returns {string} - Decoded policy JSON string
 */
function decodePolicy(policy) {
    // 将 URL 安全 Base64 转换为标准 Base64
    const normalized = policy.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
    return Buffer.from(normalized, 'base64').toString('utf8');
}

/**
 * 验证签名
 * Validates: Requirements 2.5, 11.1
 * 
 * @param {string} policyJson - Policy JSON string
 * @param {string} signature - URL-safe Base64 encoded signature
 * @returns {boolean} - True if signature is valid
 */
function verifySignature(policyJson, signature) {
    try {
        const normalizedSig = signature.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
        const verify = crypto.createVerify('RSA-SHA1');
        verify.update(policyJson);
        return verify.verify(PUBLIC_KEY, normalizedSig, 'base64');
    } catch (e) {
        return false;
    }
}

/**
 * 检查 IP 是否在 CIDR 范围内
 * Validates: Requirements 2.11
 * 
 * @param {string} ip - IP address to check
 * @param {string} cidr - CIDR range (e.g., "192.168.1.0/24")
 * @returns {boolean} - True if IP is in CIDR range
 */
function isIpInCidr(ip, cidr) {
    const [range, bits] = cidr.split('/');
    const mask = ~(2 ** (32 - parseInt(bits)) - 1);
    const ipNum = ipToNumber(ip);
    const rangeNum = ipToNumber(range);
    return (ipNum & mask) === (rangeNum & mask);
}

/**
 * 将 IP 地址转换为数字
 * @param {string} ip - IP address string
 * @returns {number} - IP as unsigned 32-bit integer
 */
function ipToNumber(ip) {
    return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
}

/**
 * 检查请求 URI 是否匹配资源模式
 * Validates: Requirements 2.13
 * 
 * @param {string} requestUri - Full request URI
 * @param {string} pattern - Resource pattern (supports * wildcard)
 * @returns {boolean} - True if URI matches pattern
 */
function matchResource(requestUri, pattern) {
    // 转义正则特殊字符，但保留 * 作为通配符
    const escapedPattern = pattern
        .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*');
    const regex = new RegExp('^' + escapedPattern + '$');
    return regex.test(requestUri);
}

/**
 * 生成错误响应
 * Validates: Requirements 3.7, 3.8, 3.9
 * 
 * @param {string} code - Error code (MissingKey, InvalidKey, PolicyNotValid, AccessDenied)
 * @param {string} message - Error message
 * @returns {Object} - CloudFront error response
 */
function errorResponse(code, message) {
    return {
        status: '403',
        statusDescription: 'Forbidden',
        headers: {
            'content-type': [{ key: 'Content-Type', value: 'application/xml' }],
            'x-cache': [{ key: 'X-Cache', value: 'Error from cloudfront' }]
        },
        body: `<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>${code}</Code>
  <Message>${message}</Message>
</Error>`
    };
}

// 导出内部函数供测试使用
module.exports = {
    handler: exports.handler,
    parseCookies,
    getClientIp,
    verifyCookies,
    buildValidationResult,
    decodePolicy,
    verifySignature,
    isIpInCidr,
    ipToNumber,
    matchResource,
    errorResponse
};
