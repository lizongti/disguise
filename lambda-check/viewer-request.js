/**
 * Lambda@Edge - Viewer Request 触发器
 * 验证 CloudFront 签名 Cookie
 */

const crypto = require('crypto');

const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8L3dWCPpA2GG+DMgFv2o
c4oiUew4TZclJd6dckL+uJ5KVhHe7SZd69O2XxMhfqKoE9n3MrU/P2KgX/Y4Eulq
Zn/YoWZlxzm3lGH71hIoA5L1Cj5m9sOvxQIsQTsMSWKRBnJBYdIWiDzsY9a0DrTd
UPzMsJpM56FjOpPCsJVaDJ2K/J0wX9KT0G2qsAX8LIbB4WcFM/dbMikW4Kd0Fg9t
bw6w4MYaZXJ56cYGYjPyqKtjiN+GNcnyxnInToej9jZatYwRn1XCG0uVS0Udmn2U
JZOyrLCT6ds0ORzJp+0s/Jcl9QFgZBZF0PQvB/xYwRJAXW9zBH7+6l8pt0nMRQYa
4QIDAQAB
-----END PUBLIC KEY-----`;

const KEY_PAIR_ID = 'K35XJGBGIFVCBU';

exports.handler = async (event) => {
    const request = event.Records[0].cf.request;
    const headers = request.headers;
    const cookies = parseCookies(headers);
    const clientIp = getClientIp(headers);
    const now = Math.floor(Date.now() / 1000);
    const verifyResult = verifyCookies(cookies, request, headers, clientIp, now);
    if (!verifyResult.valid) {
        return errorResponse(verifyResult.reason, verifyResult.message);
    }
    return request;
};

function parseCookies(headers) {
    const cookies = {};
    if (!headers.cookie) return cookies;
    for (const cookieHeader of headers.cookie) {
        const pairs = cookieHeader.value.split(';');
        for (const pair of pairs) {
            const trimmed = pair.trim();
            if (!trimmed) continue;
            const eqIdx = trimmed.indexOf('=');
            if (eqIdx === -1) continue;
            const name = trimmed.substring(0, eqIdx).trim();
            const value = trimmed.substring(eqIdx + 1).trim();
            if (name) cookies[name] = value;
        }
    }
    return cookies;
}

function getClientIp(headers) {
    if (headers['x-forwarded-for']) {
        return headers['x-forwarded-for'][0].value.split(',')[0].trim();
    }
    return '0.0.0.0';
}

function verifyCookies(cookies, request, headers, clientIp, now) {
    const policy = cookies['CloudFront-Policy'];
    const signature = cookies['CloudFront-Signature'];
    const keyPairId = cookies['CloudFront-Key-Pair-Id'];
    if (!policy || !signature || !keyPairId) {
        return { valid: false, reason: 'MissingKey', message: 'Missing Key-Pair-Id query parameter or cookie value' };
    }
    if (keyPairId !== KEY_PAIR_ID) {
        return { valid: false, reason: 'InvalidKey', message: 'Invalid Key-Pair-Id' };
    }
    let policyJson, policyObj;
    try {
        policyJson = decodePolicy(policy);
        policyObj = JSON.parse(policyJson);
    } catch (e) {
        return { valid: false, reason: 'PolicyNotValid', message: 'Cannot parse policy' };
    }
    if (!verifySignature(policyJson, signature)) {
        return { valid: false, reason: 'AccessDenied', message: 'Access Denied' };
    }
    const statement = policyObj.Statement[0];
    const condition = statement.Condition;
    const expireTime = condition.DateLessThan['AWS:EpochTime'];
    if (now > expireTime) {
        return { valid: false, reason: 'AccessDenied', message: 'Access Denied' };
    }
    if (condition.DateGreaterThan) {
        const startTime = condition.DateGreaterThan['AWS:EpochTime'];
        if (now < startTime) {
            return { valid: false, reason: 'AccessDenied', message: 'Access Denied' };
        }
    }
    if (condition.IpAddress) {
        const allowedCidr = condition.IpAddress['AWS:SourceIp'];
        if (!isIpInCidr(clientIp, allowedCidr)) {
            return { valid: false, reason: 'AccessDenied', message: 'Access Denied' };
        }
    }
    const requestUri = `https://${headers.host[0].value}${request.uri}`;
    if (!matchResource(requestUri, statement.Resource)) {
        return { valid: false, reason: 'AccessDenied', message: 'Access Denied' };
    }
    return { valid: true, policy: policyObj };
}

function decodePolicy(policy) {
    const normalized = policy.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
    return Buffer.from(normalized, 'base64').toString('utf8');
}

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

function isIpInCidr(ip, cidr) {
    const [range, bits] = cidr.split('/');
    const mask = ~(2 ** (32 - parseInt(bits)) - 1);
    const ipNum = ipToNumber(ip);
    const rangeNum = ipToNumber(range);
    return (ipNum & mask) === (rangeNum & mask);
}

function ipToNumber(ip) {
    return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
}

function matchResource(requestUri, pattern) {
    const escapedPattern = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    const regex = new RegExp('^' + escapedPattern + '$');
    return regex.test(requestUri);
}

function errorResponse(code, message) {
    return {
        status: '403',
        statusDescription: 'Forbidden',
        headers: { 'content-type': [{ key: 'Content-Type', value: 'application/xml' }] },
        body: `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${code}</Code><Message>${message}</Message></Error>`
    };
}

module.exports = { handler: exports.handler, parseCookies, getClientIp, verifyCookies, decodePolicy, verifySignature, isIpInCidr, ipToNumber, matchResource, errorResponse };