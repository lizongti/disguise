/**
 * viewer-request Lambda 函数单元测试
 * 
 * 测试 Requirements:
 * - 3.1: 从请求头中解析 Cookie
 * - 3.2: 正确处理多个 Cookie 值的分隔和解析
 * - 3.3: 将验证结果构建为 JSON 对象
 * - 3.4: 包含 valid 状态、reason 错误码、policy 内容和 clientIp 信息
 */

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert');

const {
    parseCookies,
    getClientIp,
    buildValidationResult,
    decodePolicy,
    isIpInCidr,
    ipToNumber,
    matchResource,
    errorResponse
} = require('../src/lambda/viewer-request');

describe('viewer-request Lambda 函数', () => {
    
    describe('parseCookies - Cookie 解析 (Requirement 3.1, 3.2)', () => {
        
        it('应该正确解析单个 Cookie', () => {
            const headers = {
                cookie: [{ value: 'name=value' }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['name'], 'value');
        });
        
        it('应该正确解析多个 Cookie（分号分隔）', () => {
            const headers = {
                cookie: [{ value: 'cookie1=value1; cookie2=value2; cookie3=value3' }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['cookie1'], 'value1');
            assert.strictEqual(cookies['cookie2'], 'value2');
            assert.strictEqual(cookies['cookie3'], 'value3');
        });
        
        it('应该正确处理 Cookie 值中包含等号的情况', () => {
            const headers = {
                cookie: [{ value: 'CloudFront-Policy=eyJTdGF0ZW1lbnQ9PSI7' }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['CloudFront-Policy'], 'eyJTdGF0ZW1lbnQ9PSI7');
        });
        
        it('应该正确处理多个 Cookie 头（CloudFront 可能发送多个）', () => {
            const headers = {
                cookie: [
                    { value: 'cookie1=value1; cookie2=value2' },
                    { value: 'cookie3=value3' }
                ]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['cookie1'], 'value1');
            assert.strictEqual(cookies['cookie2'], 'value2');
            assert.strictEqual(cookies['cookie3'], 'value3');
        });
        
        it('应该正确处理带空格的 Cookie', () => {
            const headers = {
                cookie: [{ value: '  cookie1 = value1 ;  cookie2=value2  ' }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['cookie1'], 'value1');
            assert.strictEqual(cookies['cookie2'], 'value2');
        });
        
        it('应该返回空对象当没有 Cookie 头时', () => {
            const headers = {};
            const cookies = parseCookies(headers);
            assert.deepStrictEqual(cookies, {});
        });
        
        it('应该正确解析 CloudFront 签名 Cookie', () => {
            const headers = {
                cookie: [{
                    value: 'CloudFront-Policy=abc123; CloudFront-Signature=xyz789; CloudFront-Key-Pair-Id=KTEST123'
                }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['CloudFront-Policy'], 'abc123');
            assert.strictEqual(cookies['CloudFront-Signature'], 'xyz789');
            assert.strictEqual(cookies['CloudFront-Key-Pair-Id'], 'KTEST123');
        });
        
        it('应该忽略空的 Cookie 对', () => {
            const headers = {
                cookie: [{ value: 'cookie1=value1;;; cookie2=value2' }]
            };
            const cookies = parseCookies(headers);
            assert.strictEqual(cookies['cookie1'], 'value1');
            assert.strictEqual(cookies['cookie2'], 'value2');
            assert.strictEqual(Object.keys(cookies).length, 2);
        });
    });
    
    describe('getClientIp - 客户端 IP 获取', () => {
        
        it('应该从 X-Forwarded-For 头获取客户端 IP', () => {
            const headers = {
                'x-forwarded-for': [{ value: '192.168.1.100' }]
            };
            const ip = getClientIp(headers);
            assert.strictEqual(ip, '192.168.1.100');
        });
        
        it('应该从多个 IP 中取第一个', () => {
            const headers = {
                'x-forwarded-for': [{ value: '192.168.1.100, 10.0.0.1, 172.16.0.1' }]
            };
            const ip = getClientIp(headers);
            assert.strictEqual(ip, '192.168.1.100');
        });
        
        it('应该返回默认 IP 当没有 X-Forwarded-For 头时', () => {
            const headers = {};
            const ip = getClientIp(headers);
            assert.strictEqual(ip, '0.0.0.0');
        });
    });
    
    describe('buildValidationResult - 验证结果构建 (Requirement 3.3, 3.4)', () => {
        
        it('应该构建包含所有必需字段的验证结果', () => {
            const verifyResult = {
                valid: true,
                policy: {
                    Statement: [{
                        Resource: 'https://example.cloudfront.net/private/*',
                        Condition: {
                            DateLessThan: { 'AWS:EpochTime': 1738310400 }
                        }
                    }]
                }
            };
            const clientIp = '192.168.1.100';
            const timestamp = 1738267200;
            
            const result = buildValidationResult(verifyResult, clientIp, timestamp);
            
            // Requirement 3.4: 包含 valid 状态
            assert.strictEqual(result.valid, true);
            // Requirement 3.4: 包含 reason 错误码（成功时为 null）
            assert.strictEqual(result.reason, null);
            // Requirement 3.4: 包含 message
            assert.strictEqual(result.message, null);
            // Requirement 3.4: 包含 policy 内容
            assert.ok(result.policy);
            assert.strictEqual(result.policy.resource, 'https://example.cloudfront.net/private/*');
            assert.strictEqual(result.policy.expireTime, 1738310400);
            // Requirement 3.4: 包含 clientIp 信息
            assert.strictEqual(result.clientIp, '192.168.1.100');
            // 包含 timestamp
            assert.strictEqual(result.timestamp, 1738267200);
        });
        
        it('应该正确处理包含所有条件的 Policy', () => {
            const verifyResult = {
                valid: true,
                policy: {
                    Statement: [{
                        Resource: 'https://example.cloudfront.net/secure/*',
                        Condition: {
                            DateLessThan: { 'AWS:EpochTime': 1738310400 },
                            DateGreaterThan: { 'AWS:EpochTime': 1738224000 },
                            IpAddress: { 'AWS:SourceIp': '192.168.1.0/24' }
                        }
                    }]
                }
            };
            const clientIp = '192.168.1.50';
            const timestamp = 1738267200;
            
            const result = buildValidationResult(verifyResult, clientIp, timestamp);
            
            assert.strictEqual(result.policy.resource, 'https://example.cloudfront.net/secure/*');
            assert.strictEqual(result.policy.expireTime, 1738310400);
            assert.strictEqual(result.policy.startTime, 1738224000);
            assert.strictEqual(result.policy.ipRestriction, '192.168.1.0/24');
        });
        
        it('应该处理没有可选条件的 Policy', () => {
            const verifyResult = {
                valid: true,
                policy: {
                    Statement: [{
                        Resource: 'https://example.cloudfront.net/*',
                        Condition: {
                            DateLessThan: { 'AWS:EpochTime': 1738310400 }
                        }
                    }]
                }
            };
            
            const result = buildValidationResult(verifyResult, '10.0.0.1', 1738267200);
            
            assert.strictEqual(result.policy.startTime, null);
            assert.strictEqual(result.policy.ipRestriction, null);
        });
    });
    
    describe('decodePolicy - Policy 解码', () => {
        
        it('应该正确解码 URL 安全 Base64', () => {
            // 标准 Base64: eyJ0ZXN0IjoidmFsdWUifQ==
            // URL 安全: eyJ0ZXN0IjoidmFsdWUifQ__
            const urlSafeBase64 = 'eyJ0ZXN0IjoidmFsdWUifQ__';
            const decoded = decodePolicy(urlSafeBase64);
            assert.strictEqual(decoded, '{"test":"value"}');
        });
        
        it('应该处理包含 - 和 ~ 的 URL 安全 Base64', () => {
            // 测试 URL 安全字符替换
            const testJson = '{"key":"value+/="}';
            const standardBase64 = Buffer.from(testJson).toString('base64');
            const urlSafe = standardBase64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
            
            const decoded = decodePolicy(urlSafe);
            assert.strictEqual(decoded, testJson);
        });
    });
    
    describe('isIpInCidr - IP CIDR 匹配', () => {
        
        it('应该正确匹配 /24 网段', () => {
            assert.strictEqual(isIpInCidr('192.168.1.100', '192.168.1.0/24'), true);
            assert.strictEqual(isIpInCidr('192.168.1.1', '192.168.1.0/24'), true);
            assert.strictEqual(isIpInCidr('192.168.1.255', '192.168.1.0/24'), true);
            assert.strictEqual(isIpInCidr('192.168.2.1', '192.168.1.0/24'), false);
        });
        
        it('应该正确匹配 /32 单个 IP', () => {
            assert.strictEqual(isIpInCidr('10.0.0.1', '10.0.0.1/32'), true);
            assert.strictEqual(isIpInCidr('10.0.0.2', '10.0.0.1/32'), false);
        });
        
        it('应该正确匹配 /0 所有 IP', () => {
            assert.strictEqual(isIpInCidr('1.2.3.4', '0.0.0.0/0'), true);
            assert.strictEqual(isIpInCidr('255.255.255.255', '0.0.0.0/0'), true);
        });
        
        it('应该正确匹配 /16 网段', () => {
            assert.strictEqual(isIpInCidr('172.16.5.100', '172.16.0.0/16'), true);
            assert.strictEqual(isIpInCidr('172.17.0.1', '172.16.0.0/16'), false);
        });
    });
    
    describe('matchResource - 资源路径匹配', () => {
        
        it('应该匹配精确路径', () => {
            assert.strictEqual(
                matchResource('https://example.com/file.txt', 'https://example.com/file.txt'),
                true
            );
        });
        
        it('应该匹配通配符路径', () => {
            assert.strictEqual(
                matchResource('https://example.com/private/secret.json', 'https://example.com/private/*'),
                true
            );
        });
        
        it('应该拒绝不匹配的路径', () => {
            assert.strictEqual(
                matchResource('https://example.com/public/file.txt', 'https://example.com/private/*'),
                false
            );
        });
        
        it('应该匹配多级通配符', () => {
            assert.strictEqual(
                matchResource('https://example.com/a/b/c/d.txt', 'https://example.com/a/*/c/*'),
                true
            );
        });
    });
    
    describe('errorResponse - 错误响应生成 (Requirement 3.7, 3.8, 3.9)', () => {
        
        it('应该生成正确的 403 错误响应 (Requirement 3.7)', () => {
            const response = errorResponse('MissingKey', 'Missing Key-Pair-Id');
            
            assert.strictEqual(response.status, '403');
            assert.strictEqual(response.statusDescription, 'Forbidden');
            assert.strictEqual(response.headers['content-type'][0].value, 'application/xml');
            assert.ok(response.body.includes('<Code>MissingKey</Code>'));
            assert.ok(response.body.includes('<Message>Missing Key-Pair-Id</Message>'));
        });
        
        it('应该生成 XML 格式的错误响应 (Requirement 3.9)', () => {
            const response = errorResponse('AccessDenied', 'Access Denied');
            
            assert.ok(response.body.startsWith('<?xml version="1.0"'));
            assert.ok(response.body.includes('<Error>'));
            assert.ok(response.body.includes('</Error>'));
        });
        
        it('应该支持 MissingKey 错误码 (Requirement 3.8)', () => {
            const response = errorResponse('MissingKey', 'Missing Key-Pair-Id query parameter or cookie value');
            
            assert.strictEqual(response.status, '403');
            assert.ok(response.body.includes('<Code>MissingKey</Code>'));
            assert.ok(response.body.includes('<Message>Missing Key-Pair-Id query parameter or cookie value</Message>'));
        });
        
        it('应该支持 InvalidKey 错误码 (Requirement 3.8)', () => {
            const response = errorResponse('InvalidKey', 'Invalid Key-Pair-Id');
            
            assert.strictEqual(response.status, '403');
            assert.ok(response.body.includes('<Code>InvalidKey</Code>'));
            assert.ok(response.body.includes('<Message>Invalid Key-Pair-Id</Message>'));
        });
        
        it('应该支持 PolicyNotValid 错误码 (Requirement 3.8)', () => {
            const response = errorResponse('PolicyNotValid', 'Cannot parse policy');
            
            assert.strictEqual(response.status, '403');
            assert.ok(response.body.includes('<Code>PolicyNotValid</Code>'));
            assert.ok(response.body.includes('<Message>Cannot parse policy</Message>'));
        });
        
        it('应该支持 AccessDenied 错误码 (Requirement 3.8)', () => {
            const response = errorResponse('AccessDenied', 'Access Denied');
            
            assert.strictEqual(response.status, '403');
            assert.ok(response.body.includes('<Code>AccessDenied</Code>'));
            assert.ok(response.body.includes('<Message>Access Denied</Message>'));
        });
        
        it('应该包含 X-Cache 头模仿 CloudFront 行为 (Requirement 3.9)', () => {
            const response = errorResponse('AccessDenied', 'Access Denied');
            
            assert.ok(response.headers['x-cache']);
            assert.strictEqual(response.headers['x-cache'][0].value, 'Error from cloudfront');
        });
        
        it('应该生成符合 CloudFront 标准的 XML 结构 (Requirement 3.9)', () => {
            const response = errorResponse('AccessDenied', 'Access Denied');
            
            // 验证 XML 声明
            assert.ok(response.body.includes('<?xml version="1.0" encoding="UTF-8"?>'));
            
            // 验证 XML 结构顺序: Error > Code > Message
            const codeIndex = response.body.indexOf('<Code>');
            const messageIndex = response.body.indexOf('<Message>');
            const errorStartIndex = response.body.indexOf('<Error>');
            const errorEndIndex = response.body.indexOf('</Error>');
            
            assert.ok(errorStartIndex < codeIndex, 'Code should be inside Error element');
            assert.ok(codeIndex < messageIndex, 'Code should come before Message');
            assert.ok(messageIndex < errorEndIndex, 'Message should be inside Error element');
        });
    });
});
