/**
 * Cookie 签名生成器测试
 * 
 * Tests for Requirements:
 * - 7.1: 发生错误时，THE Cookie_Signer SHALL 抛出包含错误类型和详细消息的异常
 * - 7.3: 私钥文件不存在或格式错误，THE Cookie_Signer SHALL 抛出明确的配置错误
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');

const CloudFrontCookieSigner = require('../src/lib/cookie-signer.js');
const { ConfigurationError, SigningError } = require('../src/lib/cookie-signer.js');

// 创建临时目录用于测试
const tempDir = path.join(os.tmpdir(), 'cookie-signer-test-' + Date.now());

describe('Cookie_Signer Error Handling - ConfigurationError Class', () => {
    it('should have ConfigurationError exported', () => {
        assert.ok(ConfigurationError, 'ConfigurationError should be exported');
        assert.strictEqual(typeof ConfigurationError, 'function');
    });

    it('should have SigningError exported', () => {
        assert.ok(SigningError, 'SigningError should be exported');
        assert.strictEqual(typeof SigningError, 'function');
    });

    it('ConfigurationError should have correct properties', () => {
        const error = new ConfigurationError('Test message', 'TEST_ERROR', { key: 'value' });
        
        assert.strictEqual(error.name, 'ConfigurationError');
        assert.strictEqual(error.message, 'Test message');
        assert.strictEqual(error.errorType, 'TEST_ERROR');
        assert.deepStrictEqual(error.details, { key: 'value' });
        assert.ok(error instanceof Error);
    });
});

describe('Cookie_Signer Error Handling - Private Key Not Found (Req 7.1, 7.3)', () => {
    it('should throw ConfigurationError when private key file does not exist', () => {
        const nonExistentPath = '/path/to/nonexistent/private_key.pem';
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: nonExistentPath }),
            (err) => {
                // Verify error type (Req 7.1)
                assert.strictEqual(err.name, 'ConfigurationError', 'Should be ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_NOT_FOUND', 'Should have correct error type');
                
                // Verify detailed message (Req 7.1, 7.3)
                assert.ok(err.message.includes('私钥文件不存在'), 'Message should indicate file not found');
                assert.ok(err.message.includes(nonExistentPath), 'Message should include the path');
                
                // Verify details object
                assert.ok(err.details, 'Should have details object');
                assert.strictEqual(err.details.path, nonExistentPath, 'Details should include path');
                assert.ok(err.details.suggestion, 'Details should include suggestion');
                
                return true;
            }
        );
    });

    it('should include helpful suggestion in error details', () => {
        const nonExistentPath = '/nonexistent/key.pem';
        
        try {
            new CloudFrontCookieSigner({ privateKeyPath: nonExistentPath });
            assert.fail('Should have thrown an error');
        } catch (err) {
            assert.ok(err.details.suggestion.includes('npm run generate-keys'), 
                'Suggestion should mention how to generate keys');
        }
    });
});

describe('Cookie_Signer Error Handling - Private Key Format Error (Req 7.1, 7.3)', () => {
    before(() => {
        // Create temp directory for test files
        if (!fs.existsSync(tempDir)) {
            fs.mkdirSync(tempDir, { recursive: true });
        }
    });

    after(() => {
        // Clean up temp directory
        if (fs.existsSync(tempDir)) {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    it('should throw ConfigurationError when private key file is empty', () => {
        const emptyKeyPath = path.join(tempDir, 'empty_key.pem');
        fs.writeFileSync(emptyKeyPath, '');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: emptyKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_EMPTY');
                assert.ok(err.message.includes('私钥文件为空'));
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key file contains only whitespace', () => {
        const whitespaceKeyPath = path.join(tempDir, 'whitespace_key.pem');
        fs.writeFileSync(whitespaceKeyPath, '   \n\t  \n  ');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: whitespaceKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_EMPTY');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key has invalid PEM format - no markers', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_no_markers.pem');
        fs.writeFileSync(invalidKeyPath, 'This is not a valid PEM file\nJust some random text');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_INVALID_FORMAT');
                assert.ok(err.message.includes('私钥格式错误'));
                assert.ok(err.details.expectedFormat, 'Should include expected format');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key has only BEGIN marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_begin_only.pem');
        fs.writeFileSync(invalidKeyPath, '-----BEGIN RSA PRIVATE KEY-----\nSomeBase64Data');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key has only END marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_end_only.pem');
        fs.writeFileSync(invalidKeyPath, 'SomeBase64Data\n-----END RSA PRIVATE KEY-----');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key has wrong key type marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_wrong_type.pem');
        fs.writeFileSync(invalidKeyPath, '-----BEGIN PUBLIC KEY-----\nSomeBase64Data\n-----END PUBLIC KEY-----');
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when private key has valid markers but invalid content', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_content.pem');
        fs.writeFileSync(invalidKeyPath, 
            '-----BEGIN RSA PRIVATE KEY-----\n' +
            'InvalidBase64Content!!!\n' +
            '-----END RSA PRIVATE KEY-----'
        );
        
        assert.throws(
            () => new CloudFrontCookieSigner({ privateKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PRIVATE_KEY_UNUSABLE');
                assert.ok(err.message.includes('私钥无法用于签名'));
                assert.ok(err.details.originalError, 'Should include original error');
                return true;
            }
        );
    });
});

describe('Cookie_Signer Error Handling - Error Structure Validation (Req 7.1)', () => {
    it('all ConfigurationError instances should have errorType property', () => {
        const testCases = [
            { path: '/nonexistent/path.pem', expectedType: 'PRIVATE_KEY_NOT_FOUND' }
        ];
        
        testCases.forEach(({ path: keyPath, expectedType }) => {
            try {
                new CloudFrontCookieSigner({ privateKeyPath: keyPath });
                assert.fail(`Should have thrown for path: ${keyPath}`);
            } catch (err) {
                assert.ok(err.errorType, `Error should have errorType for path: ${keyPath}`);
                assert.strictEqual(typeof err.errorType, 'string', 'errorType should be a string');
                assert.strictEqual(err.errorType, expectedType, `errorType should be ${expectedType}`);
            }
        });
    });

    it('all ConfigurationError instances should have details object', () => {
        try {
            new CloudFrontCookieSigner({ privateKeyPath: '/nonexistent/path.pem' });
            assert.fail('Should have thrown');
        } catch (err) {
            assert.ok(err.details, 'Error should have details object');
            assert.strictEqual(typeof err.details, 'object', 'details should be an object');
        }
    });
});

describe('Cookie_Signer - Successful Initialization with Valid Key', () => {
    const validKeyPath = path.join(tempDir, 'valid_key.pem');
    
    before(() => {
        // Create temp directory
        if (!fs.existsSync(tempDir)) {
            fs.mkdirSync(tempDir, { recursive: true });
        }
        
        // Generate a valid RSA private key for testing
        const crypto = require('crypto');
        const { privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            privateKeyEncoding: {
                type: 'pkcs1',
                format: 'pem'
            },
            publicKeyEncoding: {
                type: 'spki',
                format: 'pem'
            }
        });
        fs.writeFileSync(validKeyPath, privateKey);
    });

    after(() => {
        // Clean up
        if (fs.existsSync(tempDir)) {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    it('should successfully initialize with valid private key', () => {
        const signer = new CloudFrontCookieSigner({ 
            privateKeyPath: validKeyPath,
            domain: 'test.cloudfront.net',
            keyPairId: 'TESTKEY123'
        });
        
        assert.ok(signer, 'Signer should be created');
        assert.strictEqual(signer.domain, 'test.cloudfront.net');
        assert.strictEqual(signer.keyPairId, 'TESTKEY123');
    });

    it('should generate signed cookies with valid private key', () => {
        const signer = new CloudFrontCookieSigner({ 
            privateKeyPath: validKeyPath,
            domain: 'test.cloudfront.net',
            keyPairId: 'TESTKEY123'
        });
        
        const cookies = signer.generateSignedCookies('/private/*', { expireSeconds: 3600 });
        
        assert.ok(cookies['CloudFront-Policy'], 'Should have Policy cookie');
        assert.ok(cookies['CloudFront-Signature'], 'Should have Signature cookie');
        assert.ok(cookies['CloudFront-Key-Pair-Id'], 'Should have Key-Pair-Id cookie');
        assert.strictEqual(cookies['CloudFront-Key-Pair-Id'], 'TESTKEY123');
    });

    it('should accept PKCS8 format private key', () => {
        const pkcs8KeyPath = path.join(tempDir, 'pkcs8_key.pem');
        const crypto = require('crypto');
        const { privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            privateKeyEncoding: {
                type: 'pkcs8',
                format: 'pem'
            },
            publicKeyEncoding: {
                type: 'spki',
                format: 'pem'
            }
        });
        fs.writeFileSync(pkcs8KeyPath, privateKey);
        
        const signer = new CloudFrontCookieSigner({ 
            privateKeyPath: pkcs8KeyPath,
            domain: 'test.cloudfront.net',
            keyPairId: 'TESTKEY123'
        });
        
        assert.ok(signer, 'Signer should be created with PKCS8 key');
    });
});
