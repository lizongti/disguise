/**
 * CloudFront 签名 Cookie 验证器
 * 
 * Validates: Requirements 2.1-2.14, 7.2, 7.4
 */

const crypto = require('crypto');
const fs = require('fs');

/**
 * 配置错误类 - 用于公钥文件不存在或格式错误等配置问题
 * Validates: Requirements 7.2, 7.4
 */
class ConfigurationError extends Error {
    constructor(message, errorType, details = {}) {
        super(message);
        this.name = 'ConfigurationError';
        this.errorType = errorType;
        this.details = details;
    }
}

/**
 * 验证错误类 - 用于验证过程中的错误
 * Validates: Requirements 7.2
 */
class VerificationError extends Error {
    constructor(message, errorType, details = {}) {
        super(message);
        this.name = 'VerificationError';
        this.errorType = errorType;
        this.details = details;
    }
}

/**
 * CloudFront Cookie 验证器
 * 
 * @example
 * const verifier = new CloudFrontCookieVerifier({
 *     keyPairId: 'KXXXXXXXXXX',
 *     publicKeyPath: '../../shared/keys/public_key.pem'
 * });
 * 
 * const result = verifier.verify(cookies, '/private/file.pdf', '192.168.1.100');
 * if (result.valid) {
 *     console.log('验证通过', result.policy);
 * } else {
 *     console.log('验证失败', result.reason, result.message);
 * }
 */
class CloudFrontCookieVerifier {
    /**
     * 创建 CloudFront Cookie 验证器实例
     * @param {Object} options - 配置选项
     * @param {string} options.keyPairId - CloudFront 公钥 ID
     * @param {string} options.publicKeyPath - 公钥文件路径
     */
    constructor(options = {}) {
        if (!options.keyPairId) {
            throw new ConfigurationError(
                '缺少必需的配置: keyPairId',
                'MISSING_KEY_PAIR_ID',
                { suggestion: '请提供 CloudFront 公钥 ID' }
            );
        }
        if (!options.publicKeyPath) {
            throw new ConfigurationError(
                '缺少必需的配置: publicKeyPath',
                'MISSING_PUBLIC_KEY_PATH',
                { suggestion: '请提供公钥文件路径' }
            );
        }

        this.keyPairId = options.keyPairId;
        
        // 加载公钥
        this.publicKey = this._loadPublicKey(options.publicKeyPath);
    }

    /**
     * 加载并验证公钥文件
     * Validates: Requirements 5.5, 7.2, 7.4
     * @param {string} keyPath - 公钥文件路径
     * @returns {string} - 公钥内容
     * @throws {ConfigurationError} - 公钥文件不存在或格式错误时抛出
     */
    _loadPublicKey(keyPath) {
        // 检查公钥文件是否存在
        if (!fs.existsSync(keyPath)) {
            throw new ConfigurationError(
                `公钥文件不存在: ${keyPath}`,
                'PUBLIC_KEY_NOT_FOUND',
                {
                    path: keyPath,
                    suggestion: '请先运行密钥生成脚本生成密钥对，或检查公钥文件路径配置'
                }
            );
        }

        // 读取公钥文件
        let publicKey;
        try {
            publicKey = fs.readFileSync(keyPath, 'utf8');
        } catch (err) {
            throw new ConfigurationError(
                `无法读取公钥文件: ${keyPath}`,
                'PUBLIC_KEY_READ_ERROR',
                {
                    path: keyPath,
                    originalError: err.message,
                    suggestion: '请检查文件权限或文件是否损坏'
                }
            );
        }

        // 验证公钥 PEM 格式
        if (!publicKey || publicKey.trim() === '') {
            throw new ConfigurationError(
                `公钥文件为空: ${keyPath}`,
                'PUBLIC_KEY_EMPTY',
                {
                    path: keyPath,
                    suggestion: '请重新生成密钥对'
                }
            );
        }

        // 检查 PEM 格式标记
        const hasBeginMarker = publicKey.includes('-----BEGIN') && publicKey.includes('PUBLIC KEY-----');
        const hasEndMarker = publicKey.includes('-----END') && publicKey.includes('PUBLIC KEY-----');

        if (!hasBeginMarker || !hasEndMarker) {
            throw new ConfigurationError(
                `公钥格式错误: ${keyPath}`,
                'PUBLIC_KEY_INVALID_FORMAT',
                {
                    path: keyPath,
                    expectedFormat: 'PEM 格式的公钥 (-----BEGIN PUBLIC KEY-----)',
                    suggestion: '请确保公钥文件是有效的 PEM 格式'
                }
            );
        }

        // 尝试验证公钥是否可用于验证签名
        try {
            const verify = crypto.createVerify('RSA-SHA1');
            verify.update('test');
            // 尝试使用公钥进行验证（会返回 false，但不会抛出异常如果公钥有效）
            verify.verify(publicKey, 'dGVzdA==', 'base64');
        } catch (err) {
            throw new ConfigurationError(
                `公钥无法用于验证签名: ${keyPath}`,
                'PUBLIC_KEY_UNUSABLE',
                {
                    path: keyPath,
                    originalError: err.message,
                    suggestion: '公钥可能已损坏或不是有效的 RSA 公钥，请重新生成'
                }
            );
        }

        return publicKey;
    }

    /**
     * 验证签名 Cookie
     * Validates: Requirements 2.1-2.14
     * 
     * @param {Object} cookies - Cookie 对象，包含 CloudFront-Policy、CloudFront-Signature、CloudFront-Key-Pair-Id
     * @param {string|null} [requestPath=null] - 请求路径，用于验证资源访问权限
     * @param {string|null} [clientIp=null] - 客户端 IP，用于验证 IP 限制
     * @returns {Object} - 验证结果 { valid: boolean, reason?: string, message?: string, policy?: Object }
     */
    verify(cookies, requestPath = null, clientIp = null) {
        const policy = cookies['CloudFront-Policy'];
        const signature = cookies['CloudFront-Signature'];
        const keyPairId = cookies['CloudFront-Key-Pair-Id'];

        // 检查必需 Cookie (Requirement 2.1, 2.2)
        if (!policy || !signature || !keyPairId) {
            return { valid: false, reason: 'MissingKey', message: 'Missing required cookies' };
        }

        // 验证 Key-Pair-Id (Requirement 2.3, 2.4)
        if (keyPairId !== this.keyPairId) {
            return { valid: false, reason: 'InvalidKey', message: 'Invalid Key-Pair-Id' };
        }

        // 解码 Policy
        let policyObj, policyJson;
        try {
            policyJson = this._decodePolicy(policy);
            policyObj = JSON.parse(policyJson);
        } catch (e) {
            return { valid: false, reason: 'PolicyNotValid', message: 'Cannot parse policy' };
        }

        // 验证签名 (Requirement 2.5, 2.6)
        if (!this._verifySignature(policyJson, signature)) {
            return { valid: false, reason: 'AccessDenied', message: 'Invalid signature' };
        }

        const statement = policyObj.Statement[0];
        const condition = statement.Condition;
        const now = Math.floor(Date.now() / 1000);

        // 检查过期时间 (Requirement 2.7, 2.8)
        const expireTime = condition.DateLessThan['AWS:EpochTime'];
        if (now > expireTime) {
            return { valid: false, reason: 'AccessDenied', message: 'Policy expired' };
        }

        // 检查生效时间 (Requirement 2.9, 2.10)
        if (condition.DateGreaterThan) {
            const startTime = condition.DateGreaterThan['AWS:EpochTime'];
            if (now < startTime) {
                return { valid: false, reason: 'AccessDenied', message: 'Policy not yet valid' };
            }
        }

        // 检查 IP 限制 (Requirement 2.11, 2.12)
        if (condition.IpAddress && clientIp) {
            const allowedCidr = condition.IpAddress['AWS:SourceIp'];
            if (!this._isIpInCidr(clientIp, allowedCidr)) {
                return { valid: false, reason: 'AccessDenied', message: 'IP not allowed' };
            }
        }

        // 检查资源路径 (Requirement 2.13, 2.14)
        if (requestPath) {
            const resourcePattern = statement.Resource;
            if (!this._matchResource(requestPath, resourcePattern)) {
                return { valid: false, reason: 'AccessDenied', message: 'Resource not allowed' };
            }
        }

        return { valid: true, policy: policyObj };
    }

    /**
     * 解码 URL 安全 Base64 编码的 Policy
     * Validates: Requirements 11.4
     * @param {string} policy - URL 安全 Base64 编码的 Policy
     * @returns {string} - 解码后的 Policy JSON 字符串
     */
    _decodePolicy(policy) {
        const normalized = policy.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
        return Buffer.from(normalized, 'base64').toString('utf8');
    }

    /**
     * 验证签名
     * Validates: Requirements 2.5, 11.1
     * @param {string} policyJson - Policy JSON 字符串
     * @param {string} signature - URL 安全 Base64 编码的签名
     * @returns {boolean} - 签名是否有效
     */
    _verifySignature(policyJson, signature) {
        try {
            const normalizedSig = signature.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
            const verify = crypto.createVerify('RSA-SHA1');
            verify.update(policyJson);
            return verify.verify(this.publicKey, normalizedSig, 'base64');
        } catch (e) {
            return false;
        }
    }

    /**
     * 检查 IP 是否在 CIDR 范围内
     * Validates: Requirements 2.11
     * @param {string} ip - IP 地址
     * @param {string} cidr - CIDR 范围（如 '192.168.1.0/24'）
     * @returns {boolean} - IP 是否在 CIDR 范围内
     */
    _isIpInCidr(ip, cidr) {
        const [range, bits] = cidr.split('/');
        const mask = ~(2 ** (32 - parseInt(bits)) - 1);
        const ipNum = this._ipToNumber(ip);
        const rangeNum = this._ipToNumber(range);
        return (ipNum & mask) === (rangeNum & mask);
    }

    /**
     * 将 IP 地址转换为数字
     * @param {string} ip - IP 地址字符串
     * @returns {number} - IP 地址的数字表示
     */
    _ipToNumber(ip) {
        return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
    }

    /**
     * 检查请求路径是否匹配资源模式
     * Validates: Requirements 2.13
     * @param {string} requestPath - 请求路径
     * @param {string} resourcePattern - 资源模式（支持 * 通配符）
     * @returns {boolean} - 路径是否匹配
     */
    _matchResource(requestPath, resourcePattern) {
        // 从资源模式中提取路径部分
        const patternPath = resourcePattern.replace(/^https?:\/\/[^/]+/, '');
        // 将通配符 * 转换为正则表达式 .*
        const regex = new RegExp('^' + patternPath.replace(/\*/g, '.*') + '$');
        return regex.test(requestPath);
    }
}

module.exports = CloudFrontCookieVerifier;
module.exports.CloudFrontCookieVerifier = CloudFrontCookieVerifier;
module.exports.ConfigurationError = ConfigurationError;
module.exports.VerificationError = VerificationError;
