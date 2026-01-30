/**
 * Cross-Language Integration Tests
 * 
 * This file tests actual cross-language compatibility by:
 * 1. Generating cookies with JS and verifying with Go
 * 2. Generating cookies with Go and verifying with JS
 * 
 * Validates: Requirements 10.1-10.4, 10.5-10.8
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert');
const { execSync } = require('child_process');
const path = require('path');
const fs = require('fs');

// Import JS implementations
const CloudFrontCookieSigner = require('../js-client/src/cookie-signer');
const CloudFrontCookieVerifier = require('../js-server/src/lib/cookie-verifier');

// Paths
const ROOT_DIR = path.join(__dirname, '..');
const SHARED_KEYS_DIR = path.join(ROOT_DIR, 'shared', 'keys');
const PRIVATE_KEY_PATH = path.join(SHARED_KEYS_DIR, 'private_key.pem');
const PUBLIC_KEY_PATH = path.join(SHARED_KEYS_DIR, 'public_key.pem');
const GO_CLIENT_DIR = path.join(ROOT_DIR, 'go-client');
const GO_SERVER_DIR = path.join(ROOT_DIR, 'go-server');
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

// Test configuration
const TEST_DOMAIN = 'd111111abcdef8.cloudfront.net';
const TEST_KEY_PAIR_ID = 'KTEST123456';

/**
 * Generate cookies using Go client
 */
function generateCookiesWithGo(resourcePath, expireSeconds, ipAddress = '') {
    const privateKeyPath = PRIVATE_KEY_PATH.replace(/\\/g, '/');
    
    let optionsCode = `ExpireSeconds: ${expireSeconds}`;
    if (ipAddress) {
        optionsCode += `, IpAddress: "${ipAddress}"`;
    }
    
    const goCode = `package main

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
    
    result := map[string]string{
        "CloudFront-Policy": cookies.Policy,
        "CloudFront-Signature": cookies.Signature,
        "CloudFront-Key-Pair-Id": cookies.KeyPairId,
    }
    output, _ := json.Marshal(result)
    fmt.Print(string(output))
}`;

    const tempFile = path.join(GO_CLIENT_DIR, 'temp_gen_cookies.go');
    try {
        fs.writeFileSync(tempFile, goCode);
        const result = execSync(`go run ${tempFile}`, {
            cwd: GO_CLIENT_DIR,
            encoding: 'utf8',
            timeout: 30000
        });
        return JSON.parse(result.trim());
    } finally {
        if (fs.existsSync(tempFile)) {
            fs.unlinkSync(tempFile);
        }
    }
}

/**
 * Verify cookies using Go server
 */
function verifyCookiesWithGo(cookies, requestPath, clientIp = '') {
    const publicKeyPath = PUBLIC_KEY_PATH.replace(/\\/g, '/');
    const cookiesJson = JSON.stringify(cookies).replace(/"/g, '\\"');
    
    const goCode = `package main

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
    
    var cookies map[string]string
    json.Unmarshal([]byte("${cookiesJson}"), &cookies)
    
    result := v.Verify(cookies, "${requestPath}", "${clientIp}")
    
    output, _ := json.Marshal(map[string]interface{}{
        "valid": result.Valid,
        "reason": result.Reason,
        "message": result.Message,
    })
    fmt.Print(string(output))
}`;

    const tempFile = path.join(GO_SERVER_DIR, 'temp_verify_cookies.go');
    try {
        fs.writeFileSync(tempFile, goCode);
        const result = execSync(`go run ${tempFile}`, {
            cwd: GO_SERVER_DIR,
            encoding: 'utf8',
            timeout: 30000
        });
        return JSON.parse(result.trim());
    } finally {
        if (fs.existsSync(tempFile)) {
            fs.unlinkSync(tempFile);
        }
    }
}

describe('Cross-Language Integration Tests', () => {
    let jsSigner;
    let jsVerifier;
    let goAvailable = false;
    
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
        
        // Check if Go is available
        try {
            execSync('go version', { encoding: 'utf8', timeout: 5000 });
            goAvailable = true;
        } catch (e) {
            console.log('Go not available, skipping Go integration tests');
        }
    });

    describe('8.3 JS_Client → Go_Server Round-Trip', () => {
        /**
         * Test JS_Client → Go_Server verification
         * Validates: Requirements 10.2
         */
        it('should verify JS-generated cookies with Go server', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds: 3600 });
            
            const result = verifyCookiesWithGo(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, true, `Go verification should pass: ${result.message}`);
        });

        /**
         * Test JS_Client → Go_Server with IP restriction
         * Validates: Requirements 10.2
         */
        it('should verify JS-generated cookies with IP restriction using Go server', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const resourcePath = '/private/*';
            const cookies = jsSigner.generateSignedCookies(resourcePath, {
                expireSeconds: 3600,
                ipAddress: '192.168.1.0/24'
            });
            
            // Should pass for IP in range
            const resultPass = verifyCookiesWithGo(cookies, '/private/file.pdf', '192.168.1.100');
            assert.strictEqual(resultPass.valid, true, 'Should pass for IP in range');
            
            // Should fail for IP outside range
            const resultFail = verifyCookiesWithGo(cookies, '/private/file.pdf', '10.0.0.1');
            assert.strictEqual(resultFail.valid, false, 'Should fail for IP outside range');
        });
    });

    describe('8.3 Go_Client → JS_Server Round-Trip', () => {
        /**
         * Test Go_Client → JS_Server verification
         * Validates: Requirements 10.3
         */
        it('should verify Go-generated cookies with JS server', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const resourcePath = '/private/*';
            const cookies = generateCookiesWithGo(resourcePath, 3600);
            
            const result = jsVerifier.verify(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, true, `JS verification should pass: ${result.message}`);
        });

        /**
         * Test Go_Client → JS_Server with IP restriction
         * Validates: Requirements 10.3
         */
        it('should verify Go-generated cookies with IP restriction using JS server', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const resourcePath = '/private/*';
            const cookies = generateCookiesWithGo(resourcePath, 3600, '192.168.1.0/24');
            
            // Should pass for IP in range
            const resultPass = jsVerifier.verify(cookies, '/private/file.pdf', '192.168.1.100');
            assert.strictEqual(resultPass.valid, true, 'Should pass for IP in range');
            
            // Should fail for IP outside range
            const resultFail = jsVerifier.verify(cookies, '/private/file.pdf', '10.0.0.1');
            assert.strictEqual(resultFail.valid, false, 'Should fail for IP outside range');
        });
    });

    describe('8.3 Go_Client → Go_Server Round-Trip', () => {
        /**
         * Test Go_Client → Go_Server verification
         * Validates: Requirements 10.4
         */
        it('should verify Go-generated cookies with Go server', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const resourcePath = '/private/*';
            const cookies = generateCookiesWithGo(resourcePath, 3600);
            
            const result = verifyCookiesWithGo(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, true, `Go verification should pass: ${result.message}`);
        });
    });

    describe('8.5 Error Response Consistency', () => {
        /**
         * Test that Go server returns same error codes as JS server
         * Validates: Requirements 10.7, 10.8
         */
        it('should return MissingKey from Go server for missing cookies', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const result = verifyCookiesWithGo({}, '/private/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'MissingKey');
        });

        /**
         * Test that Go server returns InvalidKey for wrong Key-Pair-Id
         * Validates: Requirements 10.7, 10.8
         */
        it('should return InvalidKey from Go server for wrong Key-Pair-Id', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const cookies = {
                'CloudFront-Policy': 'test',
                'CloudFront-Signature': 'test',
                'CloudFront-Key-Pair-Id': 'WRONG_KEY_ID'
            };
            
            const result = verifyCookiesWithGo(cookies, '/private/file.pdf');
            
            assert.strictEqual(result.valid, false);
            assert.strictEqual(result.reason, 'InvalidKey');
        });

        /**
         * Test error code consistency between JS and Go
         * Validates: Requirements 10.7, 10.8
         */
        it('should return consistent error codes from JS and Go servers', function() {
            if (!goAvailable) {
                this.skip();
                return;
            }
            
            const testCases = [
                {
                    name: 'missing cookies',
                    cookies: {},
                    expectedReason: 'MissingKey'
                },
                {
                    name: 'wrong key pair id',
                    cookies: {
                        'CloudFront-Policy': 'test',
                        'CloudFront-Signature': 'test',
                        'CloudFront-Key-Pair-Id': 'WRONG'
                    },
                    expectedReason: 'InvalidKey'
                }
            ];
            
            for (const tc of testCases) {
                const jsResult = jsVerifier.verify(tc.cookies, '/private/file.pdf');
                const goResult = verifyCookiesWithGo(tc.cookies, '/private/file.pdf');
                
                assert.strictEqual(jsResult.reason, tc.expectedReason, 
                    `JS should return ${tc.expectedReason} for ${tc.name}`);
                assert.strictEqual(goResult.reason, tc.expectedReason, 
                    `Go should return ${tc.expectedReason} for ${tc.name}`);
                assert.strictEqual(jsResult.reason, goResult.reason, 
                    `JS and Go should return same error code for ${tc.name}`);
            }
        });
    });
});
