/**
 * URL 安全 Base64 编码/解码工具
 * 
 * CloudFront 使用特殊的 URL 安全 Base64 编码规则：
 * - 标准 Base64 的 '+' 替换为 '-'
 * - 标准 Base64 的 '=' 替换为 '_'
 * - 标准 Base64 的 '/' 替换为 '~'
 * 
 * Validates: Requirements 1.6, 11.3, 11.4
 */

/**
 * 将标准 Base64 字符串转换为 URL 安全 Base64
 * @param {string} base64 - 标准 Base64 编码字符串
 * @returns {string} - URL 安全 Base64 编码字符串
 */
function toUrlSafeBase64(base64) {
    return base64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
}

/**
 * 将 URL 安全 Base64 字符串转换为标准 Base64
 * @param {string} urlSafe - URL 安全 Base64 编码字符串
 * @returns {string} - 标准 Base64 编码字符串
 */
function fromUrlSafeBase64(urlSafe) {
    return urlSafe.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
}

/**
 * 将字符串编码为 URL 安全 Base64
 * @param {string} str - 要编码的字符串
 * @returns {string} - URL 安全 Base64 编码字符串
 */
function encodeUrlSafeBase64(str) {
    const base64 = Buffer.from(str).toString('base64');
    return toUrlSafeBase64(base64);
}

/**
 * 将 URL 安全 Base64 解码为字符串
 * @param {string} urlSafe - URL 安全 Base64 编码字符串
 * @returns {string} - 解码后的字符串
 */
function decodeUrlSafeBase64(urlSafe) {
    const base64 = fromUrlSafeBase64(urlSafe);
    return Buffer.from(base64, 'base64').toString('utf8');
}

module.exports = {
    toUrlSafeBase64,
    fromUrlSafeBase64,
    encodeUrlSafeBase64,
    decodeUrlSafeBase64
};
