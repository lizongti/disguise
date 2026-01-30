/**
 * CloudFront 签名 Cookie 验证器
 */

const crypto = require('crypto');
const fs = require('fs');
const config = require('../config');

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

class CloudFrontCookieVerifier {
    constructor(options = {}) {
        this.keyPairId = options.keyPairId || config.KEY_PAIR_ID;
        
        // 加载公钥
        const keyPath = options.publicKeyPath || config.PUBLIC_KEY_PATH;
        this.publicKey = this._loadPublicKey(keyPath);
    }

    /**
     * 加载并验证公钥文件
     * Validates: Requirements 7.2, 7.4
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
                    suggestion: '请先运行 npm run generate-keys 生成密钥对，或检查 PUBLIC_KEY_PATH 环境变量配置'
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
                    suggestion: '请重新生成密钥对: npm run generate-keys'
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
                    suggestion: '请确保公钥文件是有效的 PEM 格式，可运行 npm run generate-keys 重新生成'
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
                    suggestion: '公钥可能已损坏或不是有效的 RSA 公钥，请重新生成: npm run generate-keys'
                }
            );
        }

        return publicKey;
    }

    /**
     * 验证签名 Cookie
     */
    verify(cookies, requestPath = null, clientIp = null) {
        const policy = cookies['CloudFront-Policy'];
        const signature = cookies['CloudFront-Signature'];
        const keyPairId = cookies['CloudFront-Key-Pair-Id'];

        // 检查必需 Cookie
        if (!policy || !signature || !keyPairId) {
            return { valid: false, reason: 'MissingKey', message: 'Missing required cookies' };
        }

        // 验证 Key-Pair-Id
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

        // 验证签名
        if (!this._verifySignature(policyJson, signature)) {
            return { valid: false, reason: 'AccessDenied', message: 'Invalid signature' };
        }

        const statement = policyObj.Statement[0];
        const condition = statement.Condition;
        const now = Math.floor(Date.now() / 1000);

        // 检查过期时间
        const expireTime = condition.DateLessThan['AWS:EpochTime'];
        if (now > expireTime) {
            return { valid: false, reason: 'AccessDenied', message: 'Policy expired' };
        }

        // 检查生效时间
        if (condition.DateGreaterThan) {
            const startTime = condition.DateGreaterThan['AWS:EpochTime'];
            if (now < startTime) {
                return { valid: false, reason: 'AccessDenied', message: 'Policy not yet valid' };
            }
        }

        // 检查 IP 限制
        if (condition.IpAddress && clientIp) {
            const allowedCidr = condition.IpAddress['AWS:SourceIp'];
            if (!this._isIpInCidr(clientIp, allowedCidr)) {
                return { valid: false, reason: 'AccessDenied', message: 'IP not allowed' };
            }
        }

        // 检查资源路径
        if (requestPath) {
            const resourcePattern = statement.Resource;
            if (!this._matchResource(requestPath, resourcePattern)) {
                return { valid: false, reason: 'AccessDenied', message: 'Resource not allowed' };
            }
        }

        return { valid: true, policy: policyObj };
    }

    _decodePolicy(policy) {
        const normalized = policy.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
        return Buffer.from(normalized, 'base64').toString('utf8');
    }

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

    _isIpInCidr(ip, cidr) {
        const [range, bits] = cidr.split('/');
        const mask = ~(2 ** (32 - parseInt(bits)) - 1);
        const ipNum = this._ipToNumber(ip);
        const rangeNum = this._ipToNumber(range);
        return (ipNum & mask) === (rangeNum & mask);
    }

    _ipToNumber(ip) {
        return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
    }

    _matchResource(requestPath, resourcePattern) {
        const patternPath = resourcePattern.replace(/^https?:\/\/[^/]+/, '');
        const regex = new RegExp('^' + patternPath.replace(/\*/g, '.*') + '$');
        return regex.test(requestPath);
    }
}

module.exports = CloudFrontCookieVerifier;
module.exports.CloudFrontCookieVerifier = CloudFrontCookieVerifier;
module.exports.ConfigurationError = ConfigurationError;
module.exports.VerificationError = VerificationError;
