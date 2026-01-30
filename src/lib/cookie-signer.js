/**
 * CloudFront 签名 Cookie 生成器
 */

const crypto = require('crypto');
const fs = require('fs');
const config = require('../config');

/**
 * 配置错误类 - 用于私钥文件不存在或格式错误等配置问题
 * Validates: Requirements 7.1, 7.3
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
 * 签名错误类 - 用于签名过程中的错误
 * Validates: Requirements 7.1
 */
class SigningError extends Error {
    constructor(message, errorType, details = {}) {
        super(message);
        this.name = 'SigningError';
        this.errorType = errorType;
        this.details = details;
    }
}

class CloudFrontCookieSigner {
    constructor(options = {}) {
        this.domain = options.domain || config.CLOUDFRONT_DOMAIN;
        this.keyPairId = options.keyPairId || config.KEY_PAIR_ID;
        
        // 加载私钥
        const keyPath = options.privateKeyPath || config.PRIVATE_KEY_PATH;
        this.privateKey = this._loadPrivateKey(keyPath);
    }

    /**
     * 加载并验证私钥文件
     * Validates: Requirements 7.1, 7.3
     * @param {string} keyPath - 私钥文件路径
     * @returns {string} - 私钥内容
     * @throws {ConfigurationError} - 私钥文件不存在或格式错误时抛出
     */
    _loadPrivateKey(keyPath) {
        // 检查私钥文件是否存在
        if (!fs.existsSync(keyPath)) {
            throw new ConfigurationError(
                `私钥文件不存在: ${keyPath}`,
                'PRIVATE_KEY_NOT_FOUND',
                {
                    path: keyPath,
                    suggestion: '请先运行 npm run generate-keys 生成密钥对，或检查 PRIVATE_KEY_PATH 环境变量配置'
                }
            );
        }

        // 读取私钥文件
        let privateKey;
        try {
            privateKey = fs.readFileSync(keyPath, 'utf8');
        } catch (err) {
            throw new ConfigurationError(
                `无法读取私钥文件: ${keyPath}`,
                'PRIVATE_KEY_READ_ERROR',
                {
                    path: keyPath,
                    originalError: err.message,
                    suggestion: '请检查文件权限或文件是否损坏'
                }
            );
        }

        // 验证私钥 PEM 格式
        if (!privateKey || privateKey.trim() === '') {
            throw new ConfigurationError(
                `私钥文件为空: ${keyPath}`,
                'PRIVATE_KEY_EMPTY',
                {
                    path: keyPath,
                    suggestion: '请重新生成密钥对: npm run generate-keys'
                }
            );
        }

        // 检查 PEM 格式标记
        const hasBeginMarker = privateKey.includes('-----BEGIN') && 
                               (privateKey.includes('RSA PRIVATE KEY-----') || 
                                privateKey.includes('PRIVATE KEY-----'));
        const hasEndMarker = privateKey.includes('-----END') && 
                             (privateKey.includes('RSA PRIVATE KEY-----') || 
                              privateKey.includes('PRIVATE KEY-----'));

        if (!hasBeginMarker || !hasEndMarker) {
            throw new ConfigurationError(
                `私钥格式错误: ${keyPath}`,
                'PRIVATE_KEY_INVALID_FORMAT',
                {
                    path: keyPath,
                    expectedFormat: 'PEM 格式的 RSA 私钥 (-----BEGIN RSA PRIVATE KEY----- 或 -----BEGIN PRIVATE KEY-----)',
                    suggestion: '请确保私钥文件是有效的 PEM 格式，可运行 npm run generate-keys 重新生成'
                }
            );
        }

        // 尝试验证私钥是否可用于签名
        try {
            crypto.createSign('RSA-SHA1').sign(privateKey, 'base64');
        } catch (err) {
            throw new ConfigurationError(
                `私钥无法用于签名: ${keyPath}`,
                'PRIVATE_KEY_UNUSABLE',
                {
                    path: keyPath,
                    originalError: err.message,
                    suggestion: '私钥可能已损坏或不是有效的 RSA 私钥，请重新生成: npm run generate-keys'
                }
            );
        }

        return privateKey;
    }

    /**
     * 生成签名 Cookie
     */
    generateSignedCookies(resourcePath, options = {}) {
        const {
            expireSeconds = config.DEFAULT_EXPIRE_SECONDS,
            ipAddress = null,
            startTime = null
        } = options;

        const expireTime = Math.floor(Date.now() / 1000) + expireSeconds;
        const policy = this._buildPolicy(resourcePath, expireTime, ipAddress, startTime);
        const policyString = JSON.stringify(policy);
        const policyBase64 = this._toUrlSafeBase64(Buffer.from(policyString).toString('base64'));
        const signature = this._sign(policyString);

        return {
            'CloudFront-Policy': policyBase64,
            'CloudFront-Signature': signature,
            'CloudFront-Key-Pair-Id': this.keyPairId
        };
    }

    /**
     * 生成 Set-Cookie 响应头
     */
    generateSetCookieHeaders(resourcePath, options = {}) {
        const cookies = this.generateSignedCookies(resourcePath, options);
        const domain = this._extractDomain();
        const cookieOptions = `Path=/; Domain=.${domain}; Secure; HttpOnly; SameSite=None`;

        return [
            `CloudFront-Policy=${cookies['CloudFront-Policy']}; ${cookieOptions}`,
            `CloudFront-Signature=${cookies['CloudFront-Signature']}; ${cookieOptions}`,
            `CloudFront-Key-Pair-Id=${cookies['CloudFront-Key-Pair-Id']}; ${cookieOptions}`
        ];
    }

    _buildPolicy(resourcePath, expireTime, ipAddress, startTime) {
        const resource = `https://${this.domain}${resourcePath}`;
        const condition = { DateLessThan: { 'AWS:EpochTime': expireTime } };
        
        if (startTime) {
            condition.DateGreaterThan = { 'AWS:EpochTime': startTime };
        }
        if (ipAddress) {
            condition.IpAddress = { 'AWS:SourceIp': ipAddress };
        }

        return { Statement: [{ Resource: resource, Condition: condition }] };
    }

    _sign(data) {
        const sign = crypto.createSign('RSA-SHA1');
        sign.update(data);
        return this._toUrlSafeBase64(sign.sign(this.privateKey, 'base64'));
    }

    _toUrlSafeBase64(base64) {
        return base64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
    }

    _extractDomain() {
        const parts = this.domain.split('.');
        return parts.slice(-2).join('.');
    }
}

module.exports = CloudFrontCookieSigner;
module.exports.CloudFrontCookieSigner = CloudFrontCookieSigner;
module.exports.ConfigurationError = ConfigurationError;
module.exports.SigningError = SigningError;
