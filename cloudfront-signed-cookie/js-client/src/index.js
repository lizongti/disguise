/**
 * CloudFront 签名 Cookie 客户端库
 * 
 * 提供 Cookie 签名生成功能，用于授权用户访问 CloudFront 私有资源。
 * 
 * @example
 * const { CloudFrontCookieSigner } = require('cloudfront-signed-cookie-client');
 * 
 * const signer = new CloudFrontCookieSigner({
 *     domain: 'd111111abcdef8.cloudfront.net',
 *     keyPairId: 'KXXXXXXXXXX',
 *     privateKeyPath: '../shared/keys/private_key.pem'
 * });
 * 
 * // 生成签名 Cookie
 * const cookies = signer.generateSignedCookies('/private/*', {
 *     expireSeconds: 3600
 * });
 * 
 * // 生成 Set-Cookie 响应头
 * const headers = signer.generateSetCookieHeaders('/private/*', {
 *     expireSeconds: 3600,
 *     ipAddress: '192.168.1.0/24'
 * });
 */

const CloudFrontCookieSigner = require('./cookie-signer');
const { ConfigurationError, SigningError } = require('./cookie-signer');
const {
    toUrlSafeBase64,
    fromUrlSafeBase64,
    encodeUrlSafeBase64,
    decodeUrlSafeBase64
} = require('./base64');

module.exports = {
    // 主要类
    CloudFrontCookieSigner,
    
    // 错误类
    ConfigurationError,
    SigningError,
    
    // Base64 工具函数
    toUrlSafeBase64,
    fromUrlSafeBase64,
    encodeUrlSafeBase64,
    decodeUrlSafeBase64
};
