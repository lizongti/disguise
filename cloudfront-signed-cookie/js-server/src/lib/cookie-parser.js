/**
 * Cookie 解析工具
 * 
 * 提供 Cookie 字符串解析功能，支持多种格式的 Cookie 头。
 */

/**
 * 解析 Cookie 字符串为键值对对象
 * @param {string} cookieString - Cookie 字符串（如 "name1=value1; name2=value2"）
 * @returns {Object} - Cookie 键值对对象
 */
function parseCookieString(cookieString) {
    const cookies = {};
    
    if (!cookieString || typeof cookieString !== 'string') {
        return cookies;
    }
    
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
    
    return cookies;
}

/**
 * 解析 CloudFront 请求头中的 Cookie
 * CloudFront 可能发送多个 cookie 头条目
 * 
 * @param {Object} headers - CloudFront 请求头对象
 * @returns {Object} - Cookie 键值对对象
 */
function parseCloudfrontCookies(headers) {
    const cookies = {};
    
    if (!headers || !headers.cookie) {
        return cookies;
    }
    
    // 处理所有 cookie 头
    const cookieHeaders = headers.cookie;
    
    for (const cookieHeader of cookieHeaders) {
        const parsed = parseCookieString(cookieHeader.value);
        Object.assign(cookies, parsed);
    }
    
    return cookies;
}

/**
 * 从 Cookie 对象中提取 CloudFront 签名 Cookie
 * @param {Object} cookies - Cookie 键值对对象
 * @returns {Object} - 包含 CloudFront-Policy、CloudFront-Signature、CloudFront-Key-Pair-Id 的对象
 */
function extractSignedCookies(cookies) {
    return {
        'CloudFront-Policy': cookies['CloudFront-Policy'] || null,
        'CloudFront-Signature': cookies['CloudFront-Signature'] || null,
        'CloudFront-Key-Pair-Id': cookies['CloudFront-Key-Pair-Id'] || null
    };
}

/**
 * 检查是否包含所有必需的 CloudFront 签名 Cookie
 * @param {Object} cookies - Cookie 键值对对象
 * @returns {boolean} - 是否包含所有必需 Cookie
 */
function hasRequiredSignedCookies(cookies) {
    return !!(
        cookies['CloudFront-Policy'] &&
        cookies['CloudFront-Signature'] &&
        cookies['CloudFront-Key-Pair-Id']
    );
}

module.exports = {
    parseCookieString,
    parseCloudfrontCookies,
    extractSignedCookies,
    hasRequiredSignedCookies
};
