/**
 * CloudFront 签名 Cookie 生成器
 * 
 * Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8
 */

const crypto = require('crypto');
const fs = require('fs');
const { toUrlSafeBase64 } = require('./base64');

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

/**
 * CloudFront Cookie 签名生成器
 * 
 * @example
 * const signer = new CloudFrontCookieSigner({
 *     domain: 'd111111abcdef8.cloudfront.net',
 *     keyPairId: 'KXXXXXXXXXX',
 *     privateKeyPath: '../shared/keys/private_key.pem'
 * });
 * 
 * const cookies = signer.generateSignedCookies('/private/*', {
 *     expireSeconds: 3600,
 *     ipAddress: '192.168.1.0/24'
 * });
 */
class CloudFrontCookieSigner {
    /**
     * 创建 CloudFront Cookie 签名生成器实例
     * @param {Object} options - 配置选项
     * @param {string} options.domain - CloudFront 分发域名
     * @param {string} options.keyPairId - CloudFront 公钥 ID
     * @param {string} options.privateKeyPath - 私钥文件路径
     * @param {number} [options.defaultExpireSeconds=3600] - 默认过期时间（秒）
     */
    constructor(options = {}) {
        if (!options.domain) {
            throw new ConfigurationError(
                '缺少必需的配置: domain',
                'MISSING_DOMAIN',
                { suggestion: '请提供 CloudFront 分发域名' }
            );
        }
        if (!options.keyPairId) {
            throw new ConfigurationError(
                '缺少必需的配置: keyPairId',
                'MISSING_KEY_PAIR_ID',
                { suggestion: '请提供 CloudFront 公钥 ID' }
            );
        }
        if (!options.privateKeyPath) {
            throw new ConfigurationError(
                '缺少必需的配置: privateKeyPath',
                'MISSING_PRIVATE_KEY_PATH',
                { suggestion: '请提供私钥文件路径' }
            );
        }

        this.domain = options.domain;
        this.keyPairId = options.keyPairId;
        this.defaultExpireSeconds = options.defaultExpireSeconds || 3600;
        
        // 加载私钥
        this.privateKey = this._loadPrivateKey(options.privateKeyPath);
    }

    /**
     * 加载并验证私钥文件
     * Validates: Requirements 5.4, 7.1, 7.3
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
                    suggestion: '请先运行密钥生成脚本生成密钥对，或检查私钥文件路径配置'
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
                    suggestion: '请重新生成密钥对'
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
                    suggestion: '请确保私钥文件是有效的 PEM 格式'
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
                    suggestion: '私钥可能已损坏或不是有效的 RSA 私钥，请重新生成'
                }
            );
        }

        return privateKey;
    }

    /**
     * 生成签名 Cookie
     * Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7
     * 
     * @param {string} resourcePath - 资源路径（支持通配符 *）
     * @param {Object} [options={}] - 签名选项
     * @param {number} [options.expireSeconds] - 过期时间（秒），默认使用构造函数中的 defaultExpireSeconds
     * @param {string} [options.ipAddress] - IP 限制（CIDR 格式，如 '192.168.1.0/24'）
     * @param {number} [options.startTime] - 生效时间（Unix 时间戳）
     * @returns {Object} - 包含 CloudFront-Policy、CloudFront-Signature、CloudFront-Key-Pair-Id 的对象
     */
    generateSignedCookies(resourcePath, options = {}) {
        const {
            expireSeconds = this.defaultExpireSeconds,
            ipAddress = null,
            startTime = null
        } = options;

        const expireTime = Math.floor(Date.now() / 1000) + expireSeconds;
        const policy = this._buildPolicy(resourcePath, expireTime, ipAddress, startTime);
        const policyString = JSON.stringify(policy);
        const policyBase64 = toUrlSafeBase64(Buffer.from(policyString).toString('base64'));
        const signature = this._sign(policyString);

        return {
            'CloudFront-Policy': policyBase64,
            'CloudFront-Signature': signature,
            'CloudFront-Key-Pair-Id': this.keyPairId
        };
    }

    /**
     * 生成 Set-Cookie 响应头
     * Validates: Requirements 1.8
     * 
     * @param {string} resourcePath - 资源路径（支持通配符 *）
     * @param {Object} [options={}] - 签名选项（同 generateSignedCookies）
     * @returns {string[]} - Set-Cookie 响应头数组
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

    /**
     * 构建 Policy JSON 对象
     * Validates: Requirements 1.2, 1.3, 1.4, 1.5
     * 
     * @param {string} resourcePath - 资源路径
     * @param {number} expireTime - 过期时间（Unix 时间戳）
     * @param {string|null} ipAddress - IP 限制
     * @param {number|null} startTime - 生效时间
     * @returns {Object} - Policy JSON 对象
     */
    _buildPolicy(resourcePath, expireTime, ipAddress, startTime) {
        const resource = `https://${this.domain}${resourcePath}`;
        const condition = { DateLessThan: { 'AWS:EpochTime': expireTime } };
        
        // 按照 CloudFront 规范的字段顺序添加条件
        if (startTime) {
            condition.DateGreaterThan = { 'AWS:EpochTime': startTime };
        }
        if (ipAddress) {
            condition.IpAddress = { 'AWS:SourceIp': ipAddress };
        }

        return { Statement: [{ Resource: resource, Condition: condition }] };
    }

    /**
     * 使用 RSA-SHA1 算法签名数据
     * Validates: Requirements 1.7, 11.1
     * 
     * @param {string} data - 要签名的数据
     * @returns {string} - URL 安全 Base64 编码的签名
     */
    _sign(data) {
        const sign = crypto.createSign('RSA-SHA1');
        sign.update(data);
        return toUrlSafeBase64(sign.sign(this.privateKey, 'base64'));
    }

    /**
     * 从完整域名中提取顶级域名
     * @returns {string} - 顶级域名
     */
    _extractDomain() {
        const parts = this.domain.split('.');
        return parts.slice(-2).join('.');
    }
}

module.exports = CloudFrontCookieSigner;
module.exports.CloudFrontCookieSigner = CloudFrontCookieSigner;
module.exports.ConfigurationError = ConfigurationError;
module.exports.SigningError = SigningError;
