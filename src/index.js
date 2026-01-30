/**
 * CloudFront 签名 Cookie 系统 - 主入口
 */

const CloudFrontCookieSigner = require('./lib/cookie-signer');
const CloudFrontCookieVerifier = require('./lib/cookie-verifier');
const config = require('./config');

module.exports = {
    CloudFrontCookieSigner,
    CloudFrontCookieVerifier,
    config
};
