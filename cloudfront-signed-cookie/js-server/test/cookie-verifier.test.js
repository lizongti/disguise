/**
 * CloudFront Cookie 验证器测试
 * 
 * Tests for Requirements 2.1-2.14:
 * - 2.1: Check all three cookies exist
 * - 2.2: Return MissingKey error if any cookie is missing
 * - 2.3: Verify Key-Pair-Id matches configured value
 * - 2.4: Return InvalidKey error if Key-Pair-Id doesn't match
 * - 2.5: Verify signature using RSA-SHA1 and public key
 * - 2.6: Return AccessDenied error if signature is invalid
 * - 2.7: Check current time against DateLessThan
 * - 2.8: Return AccessDenied error if policy expired
 * - 2.9: Check DateGreaterThan condition if present
 * - 2.10: Return AccessDenied error if policy not yet valid
 * - 2.11: Check IP against CIDR range if IpAddress condition present
 * - 2.12: Return AccessDenied error if IP not in range
 * - 2.13: Check request path against Resource pattern (wildcard support)
 * - 2.14: Return AccessDenied error if path doesn't match
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');

// Import the verifier from js-server
const CloudFrontCookieVerifier = require('../src/lib/cookie-verifier.js');
const { ConfigurationError } = require('../src/lib/cookie-verifier.js');

// Import the signer from js-client for generating valid cookies
const CloudFrontCookieSigner = require('../../js-client/src/cookie-signer.js');

// Paths to shared keys
const PRIVATE_KEY_PATH = path.join(__dirname, '../../shared/keys/private_key.pem');
const PUBLIC_KEY_PATH = path.join(__dirname, '../../shared/keys/public_key.pem');
const KEY_PAIR_ID = 'TESTKEYPAIRID';
const DOMAIN = 'test.cloudfront.net';

// Temp directory for test keys
const tempDir = path.join(os.tmpdir(), 'cookie-verifier-test-' + Date.now());

describe('Cookie Verifier - Requirements 2.1, 2.2: Required Cookie Check', () => {
    let verifier;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
    });

    it('should return MissingKey when all cookies are missing (Req 2.1, 2.2)', () => {
        const result = verifier.verify({});
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
        assert.ok(result.message);
    });

    it('should return MissingKey when CloudFront-Policy is missing (Req 2.1, 2.2)', () => {
        const result = verifier.verify({
            'CloudFront-Signature': 'test-signature',
            'CloudFront-Key-Pair-Id': KEY_PAIR_ID
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return MissingKey when CloudFront-Signature is missing (Req 2.1, 2.2)', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'test-policy',
            'CloudFront-Key-Pair-Id': KEY_PAIR_ID
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return MissingKey when CloudFront-Key-Pair-Id is missing (Req 2.1, 2.2)', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'test-policy',
            'CloudFront-Signature': 'test-signature'
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return MissingKey when cookies are empty strings (Req 2.1, 2.2)', () => {
        const result = verifier.verify({
            'CloudFront-Policy': '',
            'CloudFront-Signature': '',
            'CloudFront-Key-Pair-Id': ''
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });
});

describe('Cookie Verifier - Requirements 2.3, 2.4: Key-Pair-Id Validation', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return InvalidKey when Key-Pair-Id does not match (Req 2.3, 2.4)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        // Replace with wrong Key-Pair-Id
        cookies['CloudFront-Key-Pair-Id'] = 'WRONGKEYPAIRID';
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'InvalidKey');
        assert.ok(result.message.includes('Invalid'));
    });

    it('should accept correct Key-Pair-Id (Req 2.3)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies);
        
        // Should not fail on Key-Pair-Id check
        assert.notStrictEqual(result.reason, 'InvalidKey');
    });
});

describe('Cookie Verifier - Requirements 2.5, 2.6: Signature Verification', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return AccessDenied when signature is invalid (Req 2.5, 2.6)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        // Tamper with the signature
        cookies['CloudFront-Signature'] = 'invalid-signature-data';
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
        assert.ok(result.message.toLowerCase().includes('signature') || result.message.toLowerCase().includes('invalid'));
    });

    it('should return AccessDenied when policy is tampered (Req 2.5, 2.6)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        // Create a different policy but keep the original signature
        const tamperedPolicy = { Statement: [{ Resource: 'https://test.cloudfront.net/hacked/*', Condition: { DateLessThan: { 'AWS:EpochTime': Math.floor(Date.now() / 1000) + 3600 } } }] };
        const tamperedPolicyBase64 = Buffer.from(JSON.stringify(tamperedPolicy)).toString('base64')
            .replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
        cookies['CloudFront-Policy'] = tamperedPolicyBase64;
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
    });

    it('should verify valid signature successfully (Req 2.5)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, true);
        assert.ok(result.policy);
    });
});

describe('Cookie Verifier - Requirements 2.7, 2.8: Expiration Time Check', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return AccessDenied when policy is expired (Req 2.7, 2.8)', () => {
        // Generate a cookie that expires in -1 second (already expired)
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: -1 });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
        assert.ok(result.message.toLowerCase().includes('expired') || result.message.toLowerCase().includes('policy'));
    });

    it('should accept policy that has not expired (Req 2.7)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, true);
    });
});

describe('Cookie Verifier - Requirements 2.9, 2.10: Start Time Check', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return AccessDenied when policy is not yet valid (Req 2.9, 2.10)', () => {
        // Generate a cookie that starts in the future
        const futureStartTime = Math.floor(Date.now() / 1000) + 3600; // 1 hour from now
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 7200,
            startTime: futureStartTime
        });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
        assert.ok(result.message.toLowerCase().includes('not yet valid') || result.message.toLowerCase().includes('policy'));
    });

    it('should accept policy that has started (Req 2.9)', () => {
        // Generate a cookie that started in the past
        const pastStartTime = Math.floor(Date.now() / 1000) - 60; // 1 minute ago
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            startTime: pastStartTime
        });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, true);
    });

    it('should accept policy without DateGreaterThan condition (Req 2.9)', () => {
        // Generate a cookie without start time
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, true);
    });
});

describe('Cookie Verifier - Requirements 2.11, 2.12: IP CIDR Check', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return AccessDenied when IP is not in allowed CIDR range (Req 2.11, 2.12)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            ipAddress: '192.168.1.0/24'
        });
        
        // Client IP is outside the allowed range
        const result = verifier.verify(cookies, null, '10.0.0.1');
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
        assert.ok(result.message.toLowerCase().includes('ip') || result.message.toLowerCase().includes('not allowed'));
    });

    it('should accept IP within allowed CIDR range (Req 2.11)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            ipAddress: '192.168.1.0/24'
        });
        
        // Client IP is within the allowed range
        const result = verifier.verify(cookies, null, '192.168.1.100');
        
        assert.strictEqual(result.valid, true);
    });

    it('should accept any IP when no IpAddress condition is present (Req 2.11)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, null, '10.0.0.1');
        
        assert.strictEqual(result.valid, true);
    });

    it('should skip IP check when clientIp is not provided (Req 2.11)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            ipAddress: '192.168.1.0/24'
        });
        
        // No client IP provided
        const result = verifier.verify(cookies, null, null);
        
        assert.strictEqual(result.valid, true);
    });

    it('should handle /32 CIDR (single IP) correctly (Req 2.11)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            ipAddress: '192.168.1.100/32'
        });
        
        // Exact match
        const result1 = verifier.verify(cookies, null, '192.168.1.100');
        assert.strictEqual(result1.valid, true);
        
        // Different IP
        const result2 = verifier.verify(cookies, null, '192.168.1.101');
        assert.strictEqual(result2.valid, false);
        assert.strictEqual(result2.reason, 'AccessDenied');
    });

    it('should handle /0 CIDR (all IPs) correctly (Req 2.11)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            ipAddress: '0.0.0.0/0'
        });
        
        // Any IP should be allowed
        const result = verifier.verify(cookies, null, '123.45.67.89');
        assert.strictEqual(result.valid, true);
    });
});

describe('Cookie Verifier - Requirements 2.13, 2.14: Path Wildcard Matching', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should return AccessDenied when path does not match pattern (Req 2.13, 2.14)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        // Request path doesn't match the pattern
        const result = verifier.verify(cookies, '/public/file.pdf');
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
        assert.ok(result.message.toLowerCase().includes('resource') || result.message.toLowerCase().includes('not allowed'));
    });

    it('should accept path matching wildcard pattern (Req 2.13)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, '/private/file.pdf');
        
        assert.strictEqual(result.valid, true);
    });

    it('should accept path matching nested wildcard pattern (Req 2.13)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, '/private/subdir/file.pdf');
        
        assert.strictEqual(result.valid, true);
    });

    it('should accept exact path match (Req 2.13)', () => {
        const cookies = signer.generateSignedCookies('/private/file.pdf', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, '/private/file.pdf');
        
        assert.strictEqual(result.valid, true);
    });

    it('should reject path that does not match exact pattern (Req 2.13, 2.14)', () => {
        const cookies = signer.generateSignedCookies('/private/file.pdf', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, '/private/other.pdf');
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'AccessDenied');
    });

    it('should skip path check when requestPath is not provided (Req 2.13)', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies, null);
        
        assert.strictEqual(result.valid, true);
    });

    it('should handle wildcard at different positions (Req 2.13)', () => {
        // Wildcard at end
        const cookies1 = signer.generateSignedCookies('/api/v1/*', { expireSeconds: 3600 });
        assert.strictEqual(verifier.verify(cookies1, '/api/v1/users').valid, true);
        assert.strictEqual(verifier.verify(cookies1, '/api/v2/users').valid, false);
    });
});

describe('Cookie Verifier - Round-trip Test (Signer + Verifier)', () => {
    let verifier;
    let signer;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
        
        signer = new CloudFrontCookieSigner({
            domain: DOMAIN,
            keyPairId: KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    it('should verify cookies generated by signer with all options', () => {
        const pastStartTime = Math.floor(Date.now() / 1000) - 60;
        const cookies = signer.generateSignedCookies('/private/*', { 
            expireSeconds: 3600,
            startTime: pastStartTime,
            ipAddress: '192.168.1.0/24'
        });
        
        const result = verifier.verify(cookies, '/private/file.pdf', '192.168.1.50');
        
        assert.strictEqual(result.valid, true);
        assert.ok(result.policy);
        assert.ok(result.policy.Statement);
        assert.ok(result.policy.Statement[0].Resource);
        assert.ok(result.policy.Statement[0].Condition);
    });

    it('should return policy object on successful verification', () => {
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        const result = verifier.verify(cookies);
        
        assert.strictEqual(result.valid, true);
        assert.ok(result.policy);
        assert.strictEqual(result.policy.Statement[0].Resource, `https://${DOMAIN}/private/*`);
    });
});

describe('Cookie Verifier - PolicyNotValid Error', () => {
    let verifier;
    
    before(() => {
        verifier = new CloudFrontCookieVerifier({
            keyPairId: KEY_PAIR_ID,
            publicKeyPath: PUBLIC_KEY_PATH
        });
    });

    it('should return PolicyNotValid when policy is not valid base64', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'not-valid-base64!!!',
            'CloudFront-Signature': 'test',
            'CloudFront-Key-Pair-Id': KEY_PAIR_ID
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'PolicyNotValid');
    });

    it('should return PolicyNotValid when policy is not valid JSON', () => {
        const invalidJson = Buffer.from('not json').toString('base64')
            .replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
        
        const result = verifier.verify({
            'CloudFront-Policy': invalidJson,
            'CloudFront-Signature': 'test',
            'CloudFront-Key-Pair-Id': KEY_PAIR_ID
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'PolicyNotValid');
    });
});
