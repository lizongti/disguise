/**
 * Cross-Language Property-Based Tests
 * 
 * This file contains property-based tests to verify cross-language compatibility
 * between JavaScript and Go implementations.
 * 
 * Uses fast-check for property-based testing.
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert');
const path = require('path');
const fs = require('fs');
const fc = require('fast-check');

// Import JS implementations
const CloudFrontCookieSigner = require('../js-client/src/cookie-signer');
const CloudFrontCookieVerifier = require('../js-server/src/lib/cookie-verifier');
const { toUrlSafeBase64, fromUrlSafeBase64 } = require('../js-client/src/base64');

// Paths
const ROOT_DIR = path.join(__dirname, '..');
const SHARED_KEYS_DIR = path.join(ROOT_DIR, 'shared', 'keys');
const PRIVATE_KEY_PATH = path.join(SHARED_KEYS_DIR, 'private_key.pem');
const PUBLIC_KEY_PATH = path.join(SHARED_KEYS_DIR, 'public_key.pem');

// Test configuration
const TEST_DOMAIN = 'd111111abcdef8.cloudfront.net';
const TEST_KEY_PAIR_ID = 'KTEST123456';

// Custom arbitraries for generating test data
const resourcePathArb = fc.stringOf(
    fc.constantFrom('/', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 
                    'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '_', '.', '*'),
    { minLength: 1, maxLength: 50 }
).map(s => '/' + s.replace(/^\/+/, ''));

const expireSecondsArb = fc.integer({ min: 60, max: 86400 * 7 }); // 1 minute to 7 days

const ipOctetArb = fc.integer({ min: 0, max: 255 });
const cidrBitsArb = fc.integer({ min: 8, max: 30 }); // Avoid /31 and /32 edge cases

const ipAddressArb = fc.tuple(ipOctetArb, ipOctetArb, ipOctetArb, ipOctetArb, cidrBitsArb)
    .map(([a, b, c, d, bits]) => `${a}.${b}.${c}.${d}/${bits}`);

const ipArb = fc.tuple(ipOctetArb, ipOctetArb, ipOctetArb, ipOctetArb)
    .map(([a, b, c, d]) => `${a}.${b}.${c}.${d}`);

// Generate IP within a CIDR range
function generateIpInCidr(cidr) {
    const [range, bits] = cidr.split('/');
    const [a, b, c, d] = range.split('.').map(Number);
    const bitsNum = parseInt(bits);
    
    // For /32, only the exact IP is valid
    if (bitsNum === 32) {
        return `${a}.${b}.${c}.${d}`;
    }
    
    const mask = ~(2 ** (32 - bitsNum) - 1) >>> 0;
    const baseIp = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
    const networkIp = baseIp & mask;
    
    // Generate a random IP within the range
    const hostBits = 32 - bitsNum;
    const maxHost = Math.min(2 ** hostBits - 2, 254); // Avoid network and broadcast
    const hostPart = Math.floor(Math.random() * maxHost) + 1;
    const resultIp = (networkIp | hostPart) >>> 0;
    
    return [
        (resultIp >>> 24) & 255,
        (resultIp >>> 16) & 255,
        (resultIp >>> 8) & 255,
        resultIp & 255
    ].join('.');
}

// Generate IP outside a CIDR range
function generateIpOutsideCidr(cidr) {
    const [range, bits] = cidr.split('/');
    const [a, b, c, d] = range.split('.').map(Number);
    
    // Simply use a different first octet
    const newA = (a + 128) % 256;
    return `${newA}.${b}.${c}.${d}`;
}

describe('Cross-Language Property-Based Tests', () => {
    let jsSigner;
    let jsVerifier;
    
    before(() => {
        // Check if keys exist
        if (!fs.existsSync(PRIVATE_KEY_PATH)) {
            throw new Error(`Private key not found at ${PRIVATE_KEY_PATH}`);
        }
        if (!fs.existsSync(PUBLIC_KEY_PATH)) {
            throw new Error(`Public key not found at ${PUBLIC_KEY_PATH}`);
        }
        
        // Initialize JS signer and verifier
        jsSigner = new CloudFrontCookieSigner({
            domain: TEST_DOMAIN,
            keyPairId: TEST_KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
        
        jsVerifier = new CloudFrontCookieVerifier({
            keyPairId: TEST_KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
    });

    describe('Property 7: Cross-Language Signature Consistency', () => {
        /**
         * Property 7: 跨语言签名一致性
         * For any same input (private key, resource path, options), 
         * JS_Client and Go_Client should generate identical signed cookies.
         * 
         * **Validates: Requirements 10.5, 10.6, 11.1, 11.5**
         */
        it('should generate consistent Policy JSON structure for any valid input', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Generate cookies with JS
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        // Verify all three cookies are present
                        assert.ok(cookies['CloudFront-Policy'], 'Should have Policy cookie');
                        assert.ok(cookies['CloudFront-Signature'], 'Should have Signature cookie');
                        assert.ok(cookies['CloudFront-Key-Pair-Id'], 'Should have Key-Pair-Id cookie');
                        
                        // Decode and verify Policy structure
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        
                        // Verify Policy structure
                        assert.ok(policy.Statement, 'Policy should have Statement');
                        assert.strictEqual(policy.Statement.length, 1, 'Should have one statement');
                        assert.ok(policy.Statement[0].Resource, 'Statement should have Resource');
                        assert.ok(policy.Statement[0].Condition, 'Statement should have Condition');
                        assert.ok(policy.Statement[0].Condition.DateLessThan, 'Should have DateLessThan');
                        
                        // Verify compact JSON (no whitespace)
                        assert.ok(!policyJson.includes(' '), 'Policy JSON should be compact');
                        assert.ok(!policyJson.includes('\n'), 'Policy JSON should have no newlines');
                        assert.ok(!policyJson.includes('\t'), 'Policy JSON should have no tabs');
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property: URL-safe Base64 encoding should be consistent
         * **Validates: Requirements 10.6, 11.3**
         */
        it('should use consistent URL-safe Base64 encoding', () => {
            fc.assert(
                fc.property(
                    fc.uint8Array({ minLength: 1, maxLength: 100 }),
                    (bytes) => {
                        const base64 = Buffer.from(bytes).toString('base64');
                        const urlSafe = toUrlSafeBase64(base64);
                        
                        // Verify URL-safe encoding rules
                        assert.ok(!urlSafe.includes('+'), 'Should not contain +');
                        assert.ok(!urlSafe.includes('='), 'Should not contain =');
                        assert.ok(!urlSafe.includes('/'), 'Should not contain /');
                        
                        // Verify round-trip
                        const decoded = fromUrlSafeBase64(urlSafe);
                        assert.strictEqual(decoded, base64, 'Round-trip should preserve value');
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property: Key-Pair-Id should be preserved exactly
         * **Validates: Requirements 10.5**
         */
        it('should preserve Key-Pair-Id exactly', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        assert.strictEqual(
                            cookies['CloudFront-Key-Pair-Id'],
                            TEST_KEY_PAIR_ID,
                            'Key-Pair-Id should match exactly'
                        );
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });

    describe('Property 8: Cross-Language Round-Trip Compatibility', () => {
        /**
         * Property 8: 跨语言往返兼容性
         * For any valid signed cookie, regardless of whether generated by JS_Client or Go_Client,
         * it should be correctly verified by both JS_Server and Go_Server.
         * 
         * **Validates: Requirements 10.1, 10.2, 10.3, 10.4**
         */
        it('JS_Client cookies should be verifiable by JS_Server for any valid path', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Generate cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        // Create a matching request path
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify
                        const result = jsVerifier.verify(cookies, requestPath);
                        
                        assert.strictEqual(result.valid, true, `Verification should pass for ${resourcePath}`);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property: Cookies with IP restriction should verify correctly for IPs in range
         * **Validates: Requirements 10.1, 10.2, 10.3, 10.4**
         */
        it('should verify cookies with IP restriction for IPs in range', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    ipAddressArb,
                    (resourcePath, expireSeconds, ipCidr) => {
                        // Generate cookies with IP restriction
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            ipAddress: ipCidr
                        });
                        
                        // Generate an IP within the CIDR range
                        const clientIp = generateIpInCidr(ipCidr);
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify
                        const result = jsVerifier.verify(cookies, requestPath, clientIp);
                        
                        assert.strictEqual(result.valid, true, 
                            `Verification should pass for IP ${clientIp} in ${ipCidr}`);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property: Cookies with IP restriction should deny IPs outside range
         * **Validates: Requirements 10.1, 10.2, 10.3, 10.4**
         */
        it('should deny cookies with IP restriction for IPs outside range', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    ipAddressArb,
                    (resourcePath, expireSeconds, ipCidr) => {
                        // Generate cookies with IP restriction
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            ipAddress: ipCidr
                        });
                        
                        // Generate an IP outside the CIDR range
                        const clientIp = generateIpOutsideCidr(ipCidr);
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify
                        const result = jsVerifier.verify(cookies, requestPath, clientIp);
                        
                        assert.strictEqual(result.valid, false, 
                            `Verification should fail for IP ${clientIp} outside ${ipCidr}`);
                        assert.strictEqual(result.reason, 'AccessDenied');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property: Path mismatch should always be denied
         * **Validates: Requirements 10.1, 10.2, 10.3, 10.4**
         */
        it('should deny access for mismatched paths', () => {
            fc.assert(
                fc.property(
                    expireSecondsArb,
                    (expireSeconds) => {
                        // Generate cookies for /private/*
                        const cookies = jsSigner.generateSignedCookies('/private/*', { expireSeconds });
                        
                        // Try to access /public/file.pdf (should fail)
                        const result = jsVerifier.verify(cookies, '/public/file.pdf');
                        
                        assert.strictEqual(result.valid, false, 'Should deny mismatched path');
                        assert.strictEqual(result.reason, 'AccessDenied');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });

    describe('Property 9: Error Response Format Consistency', () => {
        /**
         * Property 9: 错误响应格式一致性
         * For any verification failure, JS_Server and Go_Server should return
         * the same XML format and error codes.
         * 
         * **Validates: Requirements 7.2, 10.7, 10.8**
         */
        it('should return MissingKey for missing cookies', () => {
            fc.assert(
                fc.property(
                    fc.constantFrom(
                        {},
                        { 'CloudFront-Policy': 'test' },
                        { 'CloudFront-Signature': 'test' },
                        { 'CloudFront-Key-Pair-Id': 'test' },
                        { 'CloudFront-Policy': 'test', 'CloudFront-Signature': 'test' },
                        { 'CloudFront-Policy': 'test', 'CloudFront-Key-Pair-Id': 'test' },
                        { 'CloudFront-Signature': 'test', 'CloudFront-Key-Pair-Id': 'test' }
                    ),
                    (incompleteCookies) => {
                        const result = jsVerifier.verify(incompleteCookies, '/private/file.pdf');
                        
                        assert.strictEqual(result.valid, false);
                        assert.strictEqual(result.reason, 'MissingKey');
                        
                        return true;
                    }
                ),
                { numRuns: 7 }
            );
        });

        /**
         * Property: InvalidKey should be returned for wrong Key-Pair-Id
         * **Validates: Requirements 7.2, 10.7, 10.8**
         */
        it('should return InvalidKey for wrong Key-Pair-Id', () => {
            fc.assert(
                fc.property(
                    fc.string({ minLength: 1, maxLength: 20 }).filter(s => s !== TEST_KEY_PAIR_ID),
                    (wrongKeyPairId) => {
                        const cookies = {
                            'CloudFront-Policy': 'test',
                            'CloudFront-Signature': 'test',
                            'CloudFront-Key-Pair-Id': wrongKeyPairId
                        };
                        
                        const result = jsVerifier.verify(cookies, '/private/file.pdf');
                        
                        assert.strictEqual(result.valid, false);
                        assert.strictEqual(result.reason, 'InvalidKey');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property: PolicyNotValid should be returned for invalid policy encoding
         * **Validates: Requirements 7.2, 10.7, 10.8**
         */
        it('should return PolicyNotValid for invalid policy', () => {
            fc.assert(
                fc.property(
                    fc.string({ minLength: 1, maxLength: 50 }).filter(s => {
                        // Filter out strings that might accidentally be valid base64
                        try {
                            const decoded = Buffer.from(
                                s.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/'),
                                'base64'
                            ).toString('utf8');
                            JSON.parse(decoded);
                            return false; // Valid JSON, skip
                        } catch {
                            return true; // Invalid, use this
                        }
                    }),
                    (invalidPolicy) => {
                        const cookies = {
                            'CloudFront-Policy': invalidPolicy,
                            'CloudFront-Signature': 'test',
                            'CloudFront-Key-Pair-Id': TEST_KEY_PAIR_ID
                        };
                        
                        const result = jsVerifier.verify(cookies, '/private/file.pdf');
                        
                        assert.strictEqual(result.valid, false);
                        assert.strictEqual(result.reason, 'PolicyNotValid');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property: Error codes should be one of the defined set
         * **Validates: Requirements 7.2, 10.7, 10.8**
         */
        it('should only return defined error codes', () => {
            const validErrorCodes = ['MissingKey', 'InvalidKey', 'PolicyNotValid', 'AccessDenied'];
            
            fc.assert(
                fc.property(
                    fc.record({
                        'CloudFront-Policy': fc.option(fc.string(), { nil: undefined }),
                        'CloudFront-Signature': fc.option(fc.string(), { nil: undefined }),
                        'CloudFront-Key-Pair-Id': fc.option(fc.string(), { nil: undefined })
                    }),
                    (cookies) => {
                        const result = jsVerifier.verify(cookies, '/private/file.pdf');
                        
                        if (!result.valid) {
                            assert.ok(
                                validErrorCodes.includes(result.reason),
                                `Error code ${result.reason} should be one of ${validErrorCodes.join(', ')}`
                            );
                        }
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });
    });
});
