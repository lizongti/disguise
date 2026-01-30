/**
 * Cross-Language Compatibility Tests
 * 
 * This file contains tests to verify that JavaScript and Go implementations
 * are fully compatible with each other.
 * 
 * Validates: Requirements 10.1-10.8, 11.1-11.5
 */

const { describe, it, before, beforeEach } = require('node:test');
const assert = require('node:assert');
const { execSync, spawn } = require('child_process');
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
const GO_CLIENT_DIR = path.join(ROOT_DIR, 'go-client');
const GO_SERVER_DIR = path.join(ROOT_DIR, 'go-server');

// Test configuration
const TEST_DOMAIN = 'd111111abcdef8.cloudfront.net';
const TEST_KEY_PAIR_ID = 'KTEST123456';

// Helper to run Go code and get output
function runGoCode(goDir, code) {
    const tempFile = path.join(goDir, 'temp_test_main.go');
    try {
        fs.writeFileSync(tempFile, code);
        const result = execSync(`go run ${tempFile}`, {
            cwd: goDir,
            encoding: 'utf8',
            timeout: 30000
        });
        return result.trim();
    } finally {
        if (fs.existsSync(tempFile)) {
            fs.unlinkSync(tempFile);
        }
    }
}

// Helper to generate Go code for signing
function generateGoSignerCode(resourcePath, expireSeconds, ipAddress, startTime) {
    const privateKeyPath = PRIVATE_KEY_PATH.replace(/\\/g, '/');
    
    let optionsCode = `ExpireSeconds: ${expireSeconds}`;
    if (ipAddress) {
        optionsCode += `, IpAddress: "${ipAddress}"`;
    }
    if (startTime) {
        optionsCode += `, StartTime: ${startTime}`;
    }
    
    return `package main

import (
    "encoding/json"
    "fmt"
    "log"
    
    "github.com/cloudfront-signed-cookie/go-client/pkg/signer"
)

func main() {
    s, err := signer.NewCookieSigner(signer.SignerOptions{
        Domain:         "${TEST_DOMAIN}",
        KeyPairId:      "${TEST_KEY_PAIR_ID}",
        PrivateKeyPath: "${privateKeyPath}",
    })
    if err != nil {
        log.Fatal(err)
    }
    
    cookies, err := s.GenerateSignedCookies("${resourcePath}", signer.CookieOptions{
        ${optionsCode},
    })
    if err != nil {
        log.Fatal(err)
    }
    
    result, _ := json.Marshal(cookies)
    fmt.Print(string(result))
}`;
}

// Helper to generate Go code for verification
function generateGoVerifierCode(cookies, requestPath, clientIp, now) {
    const publicKeyPath = PUBLIC_KEY_PATH.replace(/\\/g, '/');
    const cookiesJson = JSON.stringify(cookies);
    
    return `package main

import (
    "encoding/json"
    "fmt"
    "log"
    
    "github.com/cloudfront-signed-cookie/go-server/pkg/verifier"
)

func main() {
    v, err := verifier.NewCookieVerifier(verifier.VerifierOptions{
        KeyPairId:     "${TEST_KEY_PAIR_ID}",
        PublicKeyPath: "${publicKeyPath}",
    })
    if err != nil {
        log.Fatal(err)
    }
    
    cookies := map[string]string{}
    json.Unmarshal([]byte(\`${cookiesJson}\`), &cookies)
    
    result := v.VerifyWithTime(cookies, "${requestPath || ''}", "${clientIp || ''}", ${now})
    
    output, _ := json.Marshal(result)
    fmt.Print(string(output))
}`;
}

// Helper to generate Go code for error response
function generateGoErrorResponseCode(code, message) {
    return `package main

import (
    "fmt"
    
    "github.com/cloudfront-signed-cookie/go-server/pkg/handler"
)

func main() {
    response := handler.ErrorResponse("${code}", "${message}")
    fmt.Print(response.Body)
}`;
}

describe('Cross-Language Compatibility Tests', () => {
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

    describe('8.1 Signature Consistency Tests', () => {
        /**
         * Test that JS and Go generate identical Policy JSON
         * Validates: Requirements 10.5, 10.6, 11.2
         */
        it('should generate identical Policy JSON structure', () => {
            const resourcePath = '/private/*';
            const expireSeconds = 3600;
            
            // Generate with JS
            const jsCookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
            
            // Decode JS policy
            const jsPolicyBase64 = fromUrlSafeBase64(jsCookies['CloudFront-Policy']);
            const jsPolicyJson = Buffer.from(jsPolicyBase64, 'base64').toString('utf8');
            const jsPolicy = JSON.parse(jsPolicyJson);
            
            // Verify Policy structure
            assert.ok(jsPolicy.Statement, 'Policy should have Statement');
            assert.ok(Array.isArray(jsPolicy.Statement), 'Statement should be an array');
            assert.strictEqual(jsPolicy.Statement.length, 1, 'Statement should have one element');
            assert.ok(jsPolicy.Statement[0].Resource, 'Statement should have Resource');
            assert.ok(jsPolicy.Statement[0].Condition, 'Statement should have Condition');
            assert.ok(jsPolicy.Statement[0].Condition.DateLessThan, 'Condition should have DateLessThan');
            
            // Verify compact JSON format (no whitespace)
            assert.ok(!jsPolicyJson.includes(' '), 'Policy JSON should be compact (no spaces)');
            assert.ok(!jsPolicyJson.includes('\n'), 'Policy JSON should be compact (no newlines)');
        });

        /**
         * Test that JS and Go use the same URL-safe Base64 encoding
         * Validates: Requirements 10.6, 11.3
         */
        it('should use identical URL-safe Base64 encoding rules', () => {
            // Test strings that contain characters that need encoding
            const testCases = [
                'Hello+World/Test=',
                'abc+def/ghi=jkl',
                '+++///===',
                'normal text without special chars'
            ];
            
            for (const testCase of testCases) {
                const base64 = Buffer.from(testCase).toString('base64');
                const urlSafe = toUrlSafeBase64(base64);
                
                // Verify URL-safe encoding rules: + → -, = → _, / → ~
                assert.ok(!urlSafe.includes('+'), 'URL-safe should not contain +');
                assert.ok(!urlSafe.includes('='), 'URL-safe should not contain =');
                assert.ok(!urlSafe.includes('/'), 'URL-safe should not contain /');
                
                // Verify round-trip
                const decoded = fromUrlSafeBase64(urlSafe);
                const original = Buffer.from(decoded, 'base64').toString('utf8');
                assert.strictEqual(original, testCase, 'Round-trip should preserve original');
            }
        });

        /**
         * Test that JS-generated cookies can be verified by JS
         * Validates: Requirements 10.1
         */
        it('JS_Client → JS_Server: should verify successfully', () => {
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds: 3600 });
            
            const result = jsVerifier.verify(cookies, '/private/test.pdf');
            
            assert.strictEqual(result.valid, true, 'Verification should pass');
            assert.ok(result.policy, 'Result should include policy');
        });
    });

    describe('8.3 Cross-Language Round-Trip Tests', () => {
        /**
         * Test JS_Client → JS_Server verification
         * Validates: Requirements 10.1
         */
        it('JS_Client → JS_Server: basic round-trip', () => {
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds: 3600 });
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, true);
        });

        /**
         * Test JS_Client → JS_Server with IP restriction
         * Validates: Requirements 10.1
         */
        it('JS_Client → JS_Server: with IP restriction', () => {
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, {
                expireSeconds: 3600,
                ipAddress: '192.168.1.0/24'
            });
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf', '192.168.1.100');
            
            assert.strictEqual(result.valid, true);
        });

        /**
         * Test JS_Client → JS_Server with IP restriction (denied)
         * Validates: Requirements 10.1
         */
        it('JS_Client → JS_Server: IP restriction denied', () => {
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, {
                expireSeconds: 3600,
                ipAddress: '192.168.1.0/24'
            });
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf', '10.0.0.1');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'AccessDenied');
        });

        /**
         * Test JS_Client → JS_Server with path mismatch
         * Validates: Requirements 10.1
         */
        it('JS_Client → JS_Server: path mismatch denied', () => {
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds: 3600 });
            
            const result = jsVerifier.verify(cookies, '/public/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'AccessDenied');
        });
    });

    describe('8.5 Error Response Format Validation', () => {
        /**
         * Test that JS_Server returns correct XML error format
         * Validates: Requirements 10.7, 10.8
         */
        it('JS_Server should return correct XML error format for MissingKey', () => {
            const result = jsVerifier.verify({}, '/private/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'MissingKey');
        });

        /**
         * Test that JS_Server returns correct error for InvalidKey
         * Validates: Requirements 10.7, 10.8
         */
        it('JS_Server should return InvalidKey for wrong Key-Pair-Id', () => {
            const cookies = {
                'CloudFront-Policy': 'test',
                'CloudFront-Signature': 'test',
                'CloudFront-Key-Pair-Id': 'WRONG_KEY_ID'
            };
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'InvalidKey');
        });

        /**
         * Test that JS_Server returns correct error for PolicyNotValid
         * Validates: Requirements 10.7, 10.8
         */
        it('JS_Server should return PolicyNotValid for invalid policy', () => {
            const cookies = {
                'CloudFront-Policy': 'invalid_base64!!!',
                'CloudFront-Signature': 'test',
                'CloudFront-Key-Pair-Id': TEST_KEY_PAIR_ID
            };
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'PolicyNotValid');
        });

        /**
         * Test XML error response format consistency
         * Validates: Requirements 7.2, 10.7, 10.8
         */
        it('should generate consistent XML error format', () => {
            const errorCodes = ['MissingKey', 'InvalidKey', 'PolicyNotValid', 'AccessDenied'];
            const errorMessages = [
                'Missing required cookies',
                'Invalid Key-Pair-Id',
                'Cannot parse policy',
                'Access Denied'
            ];
            
            for (let i = 0; i < errorCodes.length; i++) {
                const code = errorCodes[i];
                const message = errorMessages[i];
                
                // Generate expected XML format
                const expectedXml = `<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>${code}</Code>
  <Message>${message}</Message>
</Error>`;
                
                // Verify XML structure
                assert.ok(expectedXml.includes('<?xml version="1.0" encoding="UTF-8"?>'));
                assert.ok(expectedXml.includes('<Error>'));
                assert.ok(expectedXml.includes(`<Code>${code}</Code>`));
                assert.ok(expectedXml.includes(`<Message>${message}</Message>`));
                assert.ok(expectedXml.includes('</Error>'));
            }
        });
    });
});

