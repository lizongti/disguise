/**
 * 本地测试 - 验证签名生成和验证功能
 */

const CloudFrontCookieSigner = require('../src/lib/cookie-signer');
const CloudFrontCookieVerifier = require('../src/lib/cookie-verifier');
const config = require('../src/config');

console.log('=== CloudFront 签名 Cookie 本地测试 ===\n');
console.log(`CloudFront 域名: ${config.CLOUDFRONT_DOMAIN}`);
console.log(`Key-Pair-Id: ${config.KEY_PAIR_ID}\n`);

const signer = new CloudFrontCookieSigner();
const verifier = new CloudFrontCookieVerifier();

// 测试 1: 生成签名 Cookie
console.log('📌 测试 1: 生成签名 Cookie');
const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
console.log('   CloudFront-Policy:', cookies['CloudFront-Policy'].substring(0, 50) + '...');
console.log('   CloudFront-Signature:', cookies['CloudFront-Signature'].substring(0, 50) + '...');
console.log('   CloudFront-Key-Pair-Id:', cookies['CloudFront-Key-Pair-Id']);
console.log('   ✅ 生成成功\n');

// 测试 2: 验证有效签名
console.log('📌 测试 2: 验证有效签名');
const result1 = verifier.verify(cookies, '/private/secret.json');
console.log('   结果:', result1.valid ? '✅ 通过' : '❌ 失败');
console.log('   详情:', JSON.stringify(result1, null, 2).substring(0, 200) + '...\n');

// 测试 3: 验证过期签名
console.log('📌 测试 3: 验证过期签名');
const expiredCookies = signer.generateSignedCookies('/private/*', { expireSeconds: -10 });
const result2 = verifier.verify(expiredCookies);
console.log('   结果:', result2.valid ? '❌ 应该失败' : '✅ 正确拒绝');
console.log('   原因:', result2.reason, '-', result2.message, '\n');

// 测试 4: 验证路径不匹配
console.log('📌 测试 4: 验证路径不匹配');
const limitedCookies = signer.generateSignedCookies('/video/*');
const result3 = verifier.verify(limitedCookies, '/private/secret.json');
console.log('   结果:', result3.valid ? '❌ 应该失败' : '✅ 正确拒绝');
console.log('   原因:', result3.reason, '-', result3.message, '\n');

// 测试 5: 缺少 Cookie
console.log('📌 测试 5: 缺少 Cookie');
const result4 = verifier.verify({ 'CloudFront-Policy': cookies['CloudFront-Policy'] });
console.log('   结果:', result4.valid ? '❌ 应该失败' : '✅ 正确拒绝');
console.log('   原因:', result4.reason, '-', result4.message, '\n');

// 测试 6: 错误的 Key-Pair-Id
console.log('📌 测试 6: 错误的 Key-Pair-Id');
const result5 = verifier.verify({ ...cookies, 'CloudFront-Key-Pair-Id': 'WRONG_KEY' });
console.log('   结果:', result5.valid ? '❌ 应该失败' : '✅ 正确拒绝');
console.log('   原因:', result5.reason, '-', result5.message, '\n');

// 测试 7: 生成 Set-Cookie 响应头
console.log('📌 测试 7: 生成 Set-Cookie 响应头');
const setCookieHeaders = signer.generateSetCookieHeaders('/private/*');
console.log('   Set-Cookie 数量:', setCookieHeaders.length);
setCookieHeaders.forEach((h, i) => {
    console.log(`   [${i + 1}] ${h.substring(0, 80)}...`);
});
console.log('   ✅ 生成成功\n');

// 测试 8: IP 限制
console.log('📌 测试 8: IP 限制');
const ipCookies = signer.generateSignedCookies('/secure/*', { ipAddress: '192.168.1.0/24' });
const result6a = verifier.verify(ipCookies, '/secure/data.json', '192.168.1.100');
const result6b = verifier.verify(ipCookies, '/secure/data.json', '10.0.0.1');
console.log('   IP 192.168.1.100:', result6a.valid ? '✅ 通过' : '❌ 失败');
console.log('   IP 10.0.0.1:', result6b.valid ? '❌ 应该失败' : '✅ 正确拒绝');
console.log('');

console.log('=== 所有测试完成 ===');
