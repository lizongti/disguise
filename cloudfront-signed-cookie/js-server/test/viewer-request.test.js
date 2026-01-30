/**
 * Lambda@Edge Viewer Request 函数测试
 * 
 * Tests for Requirements 3.1-3.9:
 * - 3.1: Parse cookies from request headers
 * - 3.2: Handle multiple cookie values correctly
 * - 3.3: Build validation result JSON object
 * - 3.4: Include valid, reason, policy, clientIp in result
 * - 3.5: Base64 encode result and put in ETag header
 * - 3.6: Set valid=true and continue request on success
 * - 3.7: Return 403 status with XML error on failure
 * - 3.8: Include error code (MissingKey, InvalidKey, PolicyNotValid, AccessDenied) and message
 * - 3.9: Mimic AWS CloudFront built-in validation behavior
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert');
const path = require('path');

// Import the Lambda@Edge handler and helper functions
const {
    handler,
    parseCookies,
    getClientIp,
    buildValidationResult,
    decodePolicy,
    isIpInCidr,
    matchResource,
    errorResponse
} = require('../src/lambda/viewer-request.js');

// Import the signer from js-client for generating valid cookies
const CloudFrontCookieSigner = require('../../js-client/src/cookie-signer.js');

// Paths to shared keys
const PRIVATE_KEY_PATH = path.join(__dirname, '../../shared/keys/private_key.pem');
const KEY_PAIR_ID = 'TESTKEYPAIRID';
const DOMAIN = 'test.cloudfront.net';

describe('Lambda@Edge Viewer Request - Requirement 3.1: Cookie Parsing', () => {
    
    it('should parse cookies from request headers', () => {
        const headers = {
            cookie: [{ value: 'CloudFront-Policy=abc; CloudFront-Signature=xyz; CloudFront-Key-Pair-Id=KEY123' }]
        };
        const cookies = parseCookies(headers);
        
        assert.strictEqual(cookies['CloudFront-Policy'], 'abc');
        assert.strictEqual(cookies['CloudFront-Signature'], 'xyz');
        assert.strictEqual(cookies['CloudFront-Key-Pair-Id'], 'KEY123');
    });
    
    it('should return empty object when no cookies present', () => {
        const headers = {};
        const cookies = parseCookies(headers);
        
        assert.deepStrictEqual(cookies, {});
    });
});

describe('Lambda@Edge Viewer Request - Requirement 3.2: Multiple Cookie Handling', () => {
    
    it('should handle multiple cookies separated by semicolons', () => {
        const headers = {
            cookie: [{ value: 'a=1; b=2; c=3' }]
        };
        const cookies = parseCookies(headers);
        
        assert.strictEqual(cookies['a'], '1');
        assert.strictEqual(cookies['b'], '2');
        assert.strictEqual(cookies['c'], '3');
    });
    
    it('should handle multiple cookie headers (CloudFront behavior)', () => {
        const headers = {
            cookie: [
                { value: 'cookie1=value1' },
                { value: 'cookie2=value2' }
            ]
        };
        const cookies = parseCookies(headers);
        
        assert.strictEqual(cookies['cookie1'], 'value1');
        assert.strictEqual(cookies['cookie2'], 'value2');
    });
    
    it('should handle cookies with equals signs in values', () => {
        const headers = {
            cookie: [{ value: 'CloudFront-Policy=eyJTdGF0ZW1lbnQ9PSI7' }]
        };
        const cookies = parseCookies(headers);
        
        assert.strictEqual(cookies['CloudFront-Policy'], 'eyJTdGF0ZW1lbnQ9PSI7');
    });
    
    it('should trim whitespace from cookie names and values', () => {
        const headers = {
            cookie: [{ value: '  name  =  value  ;  other = data  ' }]
        };
        const cookies = parseCookies(headers);
        
        assert.strictEqual(cookies['name'], 'value');
        assert.strictEqual(cookies['other'], 'data');
    });
});

describe('Lambda@Edge Viewer Request - Requirement 3.3, 3.4: Validation Result JSON', () => {
    
    it('should build validation result with all required fields', () => {
        const verifyResult = {
            valid: true,
            policy: {
                Statement: [{
                    Resource: 'https://test.cloudfront.net/private/*',
                    Condition: {
                        DateLessThan: { 'AWS:EpochTime': 1738310400 }
                    }
                }]
            }
        };
        const clientIp = '192.168.1.100';
        const timestamp = 1738267200;
        
        const result = buildValidationResult(verifyResult, clientIp, timestamp);
        
        // Requirement 3.4: valid status
        assert.strictEqual(result.valid, true);
        // Requirement 3.4: reason (null on success)
        assert.strictEqual(result.reason, null);
        // Requirement 3.4: policy content
        assert.ok(result.policy);
        assert.strictEqual(result.policy.resource, 'https://test.cloudfront.net/private/*');
        assert.strictEqual(result.policy.expireTime, 1738310400);
        // Requirement 3.4: clientIp
        assert.strictEqual(result.clientIp, '192.168.1.100');
        // timestamp
        assert.strictEqual(result.timestamp, 1738267200);
    });
    
    it('should include optional policy fields when present', () => {
        const verifyResult = {
            valid: true,
            policy: {
                Statement: [{
                    Resource: 'https://test.cloudfront.net/secure/*',
                    Condition: {
                        DateLessThan: { 'AWS:EpochTime': 1738310400 },
                        DateGreaterThan: { 'AWS:EpochTime': 1738224000 },
                        IpAddress: { 'AWS:SourceIp': '192.168.1.0/24' }
                    }
                }]
            }
        };
        
        const result = buildValidationResult(verifyResult, '192.168.1.50', 1738267200);
        
        assert.strictEqual(result.policy.startTime, 1738224000);
        assert.strictEqual(result.policy.ipRestriction, '192.168.1.0/24');
    });
    
    it('should set optional fields to null when not present', () => {
        const verifyResult = {
            valid: true,
            policy: {
                Statement: [{
                    Resource: 'https://test.cloudfront.net/*',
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

describe('Lambda@Edge Viewer Request - Requirement 3.5: ETag Header', () => {
    
    it('should decode URL-safe Base64 policy correctly', () => {
        // Standard Base64: eyJ0ZXN0IjoidmFsdWUifQ==
        // URL-safe: eyJ0ZXN0IjoidmFsdWUifQ__
        const urlSafeBase64 = 'eyJ0ZXN0IjoidmFsdWUifQ__';
        const decoded = decodePolicy(urlSafeBase64);
        
        assert.strictEqual(decoded, '{"test":"value"}');
    });
    
    it('should handle all URL-safe character replacements', () => {
        // Test - → +, _ → =, ~ → /
        const testJson = '{"key":"value+/="}';
        const standardBase64 = Buffer.from(testJson).toString('base64');
        const urlSafe = standardBase64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
        
        const decoded = decodePolicy(urlSafe);
        
        assert.strictEqual(decoded, testJson);
    });
});

describe('Lambda@Edge Viewer Request - Requirement 3.7, 3.8: Error Response', () => {
    
    it('should return 403 status code on error (Req 3.7)', () => {
        const response = errorResponse('AccessDenied', 'Access Denied');
        
        assert.strictEqual(response.status, '403');
        assert.strictEqual(response.statusDescription, 'Forbidden');
    });
    
    it('should return XML format error response (Req 3.7)', () => {
        const response = errorResponse('AccessDenied', 'Access Denied');
        
        assert.strictEqual(response.headers['content-type'][0].value, 'application/xml');
        assert.ok(response.body.startsWith('<?xml version="1.0"'));
        assert.ok(response.body.includes('<Error>'));
        assert.ok(response.body.includes('</Error>'));
    });
    
    it('should include MissingKey error code (Req 3.8)', () => {
        const response = errorResponse('MissingKey', 'Missing Key-Pair-Id query parameter or cookie value');
        
        assert.ok(response.body.includes('<Code>MissingKey</Code>'));
        assert.ok(response.body.includes('<Message>Missing Key-Pair-Id query parameter or cookie value</Message>'));
    });
    
    it('should include InvalidKey error code (Req 3.8)', () => {
        const response = errorResponse('InvalidKey', 'Invalid Key-Pair-Id');
        
        assert.ok(response.body.includes('<Code>InvalidKey</Code>'));
        assert.ok(response.body.includes('<Message>Invalid Key-Pair-Id</Message>'));
    });
    
    it('should include PolicyNotValid error code (Req 3.8)', () => {
        const response = errorResponse('PolicyNotValid', 'Cannot parse policy');
        
        assert.ok(response.body.includes('<Code>PolicyNotValid</Code>'));
        assert.ok(response.body.includes('<Message>Cannot parse policy</Message>'));
    });
    
    it('should include AccessDenied error code (Req 3.8)', () => {
        const response = errorResponse('AccessDenied', 'Access Denied');
        
        assert.ok(response.body.includes('<Code>AccessDenied</Code>'));
        assert.ok(response.body.includes('<Message>Access Denied</Message>'));
    });
});

describe('Lambda@Edge Viewer Request - Requirement 3.9: CloudFront Behavior Mimicry', () => {
    
    it('should include X-Cache header mimicking CloudFront', () => {
        const response = errorResponse('AccessDenied', 'Access Denied');
        
        assert.ok(response.headers['x-cache']);
        assert.strictEqual(response.headers['x-cache'][0].value, 'Error from cloudfront');
    });
    
    it('should generate XML structure matching CloudFront format', () => {
        const response = errorResponse('AccessDenied', 'Access Denied');
        
        // Verify XML declaration
        assert.ok(response.body.includes('<?xml version="1.0" encoding="UTF-8"?>'));
        
        // Verify structure order: Error > Code > Message
        const codeIndex = response.body.indexOf('<Code>');
        const messageIndex = response.body.indexOf('<Message>');
        const errorStartIndex = response.body.indexOf('<Error>');
        const errorEndIndex = response.body.indexOf('</Error>');
        
        assert.ok(errorStartIndex < codeIndex, 'Code should be inside Error element');
        assert.ok(codeIndex < messageIndex, 'Code should come before Message');
        assert.ok(messageIndex < errorEndIndex, 'Message should be inside Error element');
    });
});

describe('Lambda@Edge Viewer Request - IP CIDR Matching', () => {
    
    it('should match IP in /24 CIDR range', () => {
        assert.strictEqual(isIpInCidr('192.168.1.100', '192.168.1.0/24'), true);
        assert.strictEqual(isIpInCidr('192.168.2.1', '192.168.1.0/24'), false);
    });
    
    it('should match exact IP with /32 CIDR', () => {
        assert.strictEqual(isIpInCidr('10.0.0.1', '10.0.0.1/32'), true);
        assert.strictEqual(isIpInCidr('10.0.0.2', '10.0.0.1/32'), false);
    });
    
    it('should match any IP with /0 CIDR', () => {
        assert.strictEqual(isIpInCidr('1.2.3.4', '0.0.0.0/0'), true);
        assert.strictEqual(isIpInCidr('255.255.255.255', '0.0.0.0/0'), true);
    });
});

describe('Lambda@Edge Viewer Request - Resource Path Matching', () => {
    
    it('should match exact path', () => {
        assert.strictEqual(
            matchResource('https://example.com/file.txt', 'https://example.com/file.txt'),
            true
        );
    });
    
    it('should match wildcard path', () => {
        assert.strictEqual(
            matchResource('https://example.com/private/secret.json', 'https://example.com/private/*'),
            true
        );
    });
    
    it('should reject non-matching path', () => {
        assert.strictEqual(
            matchResource('https://example.com/public/file.txt', 'https://example.com/private/*'),
            false
        );
    });
    
    it('should match nested paths with wildcard', () => {
        assert.strictEqual(
            matchResource('https://example.com/private/a/b/c.txt', 'https://example.com/private/*'),
            true
        );
    });
});

describe('Lambda@Edge Viewer Request - Client IP Extraction', () => {
    
    it('should extract IP from X-Forwarded-For header', () => {
        const headers = {
            'x-forwarded-for': [{ value: '192.168.1.100' }]
        };
        
        assert.strictEqual(getClientIp(headers), '192.168.1.100');
    });
    
    it('should extract first IP from multiple IPs in X-Forwarded-For', () => {
        const headers = {
            'x-forwarded-for': [{ value: '192.168.1.100, 10.0.0.1, 172.16.0.1' }]
        };
        
        assert.strictEqual(getClientIp(headers), '192.168.1.100');
    });
    
    it('should return default IP when X-Forwarded-For is missing', () => {
        const headers = {};
        
        assert.strictEqual(getClientIp(headers), '0.0.0.0');
    });
});


describe('Lambda@Edge Viewer Request - Handler Integration Tests (Req 8.7)', () => {
    // Note: The handler uses environment variables for KEY_PAIR_ID and PUBLIC_KEY
    // These tests verify the handler's error response behavior with the default configuration
    let signer;
    
    before(() => {
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });
    
    it('should return error response when cookies are missing', async () => {
        const event = {
            Records: [{
                cf: {
                    request: {
                        uri: '/private/file.pdf',
                        headers: {
                            host: [{ value: DOMAIN }]
                        }
                    }
                }
            }]
        };
        
        const response = await handler(event);
        
        assert.strictEqual(response.status, '403');
        assert.ok(response.body.includes('<Code>MissingKey</Code>'));
    });

    it('should return error response when Key-Pair-Id is invalid', async () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        const cookieString = `CloudFront-Policy=${cookies['CloudFront-Policy']}; CloudFront-Signature=${cookies['CloudFront-Signature']}; CloudFront-Key-Pair-Id=WRONGKEY`;
        
        const event = {
            Records: [{
                cf: {
                    request: {
                        uri: '/private/file.pdf',
                        headers: {
                            host: [{ value: DOMAIN }],
                            cookie: [{ value: cookieString }]
                        }
                    }
                }
            }]
        };
        
        const response = await handler(event);
        
        assert.strictEqual(response.status, '403');
        assert.ok(response.body.includes('<Code>InvalidKey</Code>'));
    });

    it('should return error response when policy is invalid JSON', async () => {
        // Use the handler's default KEY_PAIR_ID for this test
        const handlerKeyPairId = 'KXXXXXXXXXX';
        const invalidPolicy = Buffer.from('not-valid-json').toString('base64')
            .replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
        const cookieString = `CloudFront-Policy=${invalidPolicy}; CloudFront-Signature=test; CloudFront-Key-Pair-Id=${handlerKeyPairId}`;
        
        const event = {
            Records: [{
                cf: {
                    request: {
                        uri: '/private/file.pdf',
                        headers: {
                            host: [{ value: DOMAIN }],
                            cookie: [{ value: cookieString }]
                        }
                    }
                }
            }]
        };
        
        const response = await handler(event);
        
        assert.strictEqual(response.status, '403');
        // Handler returns PolicyNotValid when policy JSON cannot be parsed
        assert.ok(response.body.includes('<Code>PolicyNotValid</Code>'));
    });
});
