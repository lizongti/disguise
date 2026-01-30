/**
 * Cookie 验证器测试
 * 
 * Tests for Requirements:
 * - 7.2: 发生错误时，THE Cookie_Verifier SHALL 返回结构化的错误对象，包含 valid、reason 和 message 字段
 * - 7.4: 公钥文件不存在或格式错误，THE Cookie_Verifier SHALL 抛出明确的配置错误
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const CloudFrontCookieVerifier = require('../src/lib/cookie-verifier.js');
const { ConfigurationError, VerificationError } = require('../src/lib/cookie-verifier.js');

// 创建临时目录用于测试
const tempDir = path.join(os.tmpdir(), 'cookie-verifier-test-' + Date.now());

describe('Cookie_Verifier Error Handling - ConfigurationError Class', () => {
    it('should have ConfigurationError exported', () => {
        assert.ok(ConfigurationError, 'ConfigurationError should be exported');
        assert.strictEqual(typeof ConfigurationError, 'function');
    });

    it('should have VerificationError exported', () => {
        assert.ok(VerificationError, 'VerificationError should be exported');
        assert.strictEqual(typeof VerificationError, 'function');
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

describe('Cookie_Verifier Error Handling - Public Key Not Found (Req 7.2, 7.4)', () => {
    it('should throw ConfigurationError when public key file does not exist', () => {
        const nonExistentPath = '/path/to/nonexistent/public_key.pem';
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: nonExistentPath }),
            (err) => {
                // Verify error type (Req 7.4)
                assert.strictEqual(err.name, 'ConfigurationError', 'Should be ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_NOT_FOUND', 'Should have correct error type');
                
                // Verify detailed message (Req 7.2, 7.4)
                assert.ok(err.message.includes('公钥文件不存在'), 'Message should indicate file not found');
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
            new CloudFrontCookieVerifier({ publicKeyPath: nonExistentPath });
            assert.fail('Should have thrown an error');
        } catch (err) {
            assert.ok(err.details.suggestion.includes('npm run generate-keys'), 
                'Suggestion should mention how to generate keys');
        }
    });
});

describe('Cookie_Verifier Error Handling - Public Key Format Error (Req 7.2, 7.4)', () => {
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

    it('should throw ConfigurationError when public key file is empty', () => {
        const emptyKeyPath = path.join(tempDir, 'empty_key.pem');
        fs.writeFileSync(emptyKeyPath, '');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: emptyKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_EMPTY');
                assert.ok(err.message.includes('公钥文件为空'));
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key file contains only whitespace', () => {
        const whitespaceKeyPath = path.join(tempDir, 'whitespace_key.pem');
        fs.writeFileSync(whitespaceKeyPath, '   \n\t  \n  ');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: whitespaceKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_EMPTY');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key has invalid PEM format - no markers', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_no_markers.pem');
        fs.writeFileSync(invalidKeyPath, 'This is not a valid PEM file\nJust some random text');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_INVALID_FORMAT');
                assert.ok(err.message.includes('公钥格式错误'));
                assert.ok(err.details.expectedFormat, 'Should include expected format');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key has only BEGIN marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_begin_only.pem');
        fs.writeFileSync(invalidKeyPath, '-----BEGIN PUBLIC KEY-----\nSomeBase64Data');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key has only END marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_end_only.pem');
        fs.writeFileSync(invalidKeyPath, 'SomeBase64Data\n-----END PUBLIC KEY-----');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key has wrong key type marker', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_wrong_type.pem');
        fs.writeFileSync(invalidKeyPath, '-----BEGIN RSA PRIVATE KEY-----\nSomeBase64Data\n-----END RSA PRIVATE KEY-----');
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_INVALID_FORMAT');
                return true;
            }
        );
    });

    it('should throw ConfigurationError when public key has valid markers but invalid content', () => {
        const invalidKeyPath = path.join(tempDir, 'invalid_content.pem');
        fs.writeFileSync(invalidKeyPath, 
            '-----BEGIN PUBLIC KEY-----\n' +
            'InvalidBase64Content!!!\n' +
            '-----END PUBLIC KEY-----'
        );
        
        assert.throws(
            () => new CloudFrontCookieVerifier({ publicKeyPath: invalidKeyPath }),
            (err) => {
                assert.strictEqual(err.name, 'ConfigurationError');
                assert.strictEqual(err.errorType, 'PUBLIC_KEY_UNUSABLE');
                assert.ok(err.message.includes('公钥无法用于验证签名'));
                assert.ok(err.details.originalError, 'Should include original error');
                return true;
            }
        );
    });
});

describe('Cookie_Verifier Error Handling - Error Structure Validation (Req 7.2)', () => {
    it('all ConfigurationError instances should have errorType property', () => {
        const testCases = [
            { path: '/nonexistent/path.pem', expectedType: 'PUBLIC_KEY_NOT_FOUND' }
        ];
        
        testCases.forEach(({ path: keyPath, expectedType }) => {
            try {
                new CloudFrontCookieVerifier({ publicKeyPath: keyPath });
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
            new CloudFrontCookieVerifier({ publicKeyPath: '/nonexistent/path.pem' });
            assert.fail('Should have thrown');
        } catch (err) {
            assert.ok(err.details, 'Error should have details object');
            assert.strictEqual(typeof err.details, 'object', 'details should be an object');
        }
    });
});

describe('Cookie_Verifier - Structured Error Objects from verify() (Req 7.2)', () => {
    let verifier;
    const validKeyPath = path.join(tempDir, 'valid_public_key.pem');
    
    before(() => {
        // Create temp directory
        if (!fs.existsSync(tempDir)) {
            fs.mkdirSync(tempDir, { recursive: true });
        }
        
        // Generate a valid RSA key pair for testing
        const { publicKey } = crypto.generateKeyPairSync('rsa', {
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
        fs.writeFileSync(validKeyPath, publicKey);
        
        verifier = new CloudFrontCookieVerifier({ 
            publicKeyPath: validKeyPath,
            keyPairId: 'TESTKEY123'
        });
    });

    after(() => {
        // Clean up
        if (fs.existsSync(tempDir)) {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    it('should return structured error object with valid, reason, message for MissingKey', () => {
        const result = verifier.verify({});
        
        assert.strictEqual(result.valid, false, 'valid should be false');
        assert.strictEqual(result.reason, 'MissingKey', 'reason should be MissingKey');
        assert.ok(result.message, 'message should be present');
        assert.strictEqual(typeof result.message, 'string', 'message should be a string');
    });

    it('should return MissingKey when CloudFront-Policy is missing', () => {
        const result = verifier.verify({
            'CloudFront-Signature': 'test',
            'CloudFront-Key-Pair-Id': 'TESTKEY123'
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return MissingKey when CloudFront-Signature is missing', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'test',
            'CloudFront-Key-Pair-Id': 'TESTKEY123'
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return MissingKey when CloudFront-Key-Pair-Id is missing', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'test',
            'CloudFront-Signature': 'test'
        });
        
        assert.strictEqual(result.valid, false);
        assert.strictEqual(result.reason, 'MissingKey');
    });

    it('should return structured error object with valid, reason, message for InvalidKey', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'test',
            'CloudFront-Signature': 'test',
            'CloudFront-Key-Pair-Id': 'WRONGKEY'
        });
        
        assert.strictEqual(result.valid, false, 'valid should be false');
        assert.strictEqual(result.reason, 'InvalidKey', 'reason should be InvalidKey');
        assert.ok(result.message, 'message should be present');
        assert.strictEqual(typeof result.message, 'string', 'message should be a string');
    });

    it('should return structured error object with valid, reason, message for PolicyNotValid', () => {
        const result = verifier.verify({
            'CloudFront-Policy': 'invalid-base64!!!',
            'CloudFront-Signature': 'test',
            'CloudFront-Key-Pair-Id': 'TESTKEY123'
        });
        
        assert.strictEqual(result.valid, false, 'valid should be false');
        assert.strictEqual(result.reason, 'PolicyNotValid', 'reason should be PolicyNotValid');
        assert.ok(result.message, 'message should be present');
        assert.strictEqual(typeof result.message, 'string', 'message should be a string');
    });

    it('should return structured error object with valid, reason, message for AccessDenied (invalid signature)', () => {
        // Create a valid-looking but incorrectly signed policy
        const policy = { Statement: [{ Resource: 'https://test.cloudfront.net/*', Condition: { DateLessThan: { 'AWS:EpochTime': Math.floor(Date.now() / 1000) + 3600 } } }] };
        const policyBase64 = Buffer.from(JSON.stringify(policy)).toString('base64')
            .replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
        
        const result = verifier.verify({
            'CloudFront-Policy': policyBase64,
            'CloudFront-Signature': 'invalid-signature',
            'CloudFront-Key-Pair-Id': 'TESTKEY123'
        });
        
        assert.strictEqual(result.valid, false, 'valid should be false');
        assert.strictEqual(result.reason, 'AccessDenied', 'reason should be AccessDenied');
        assert.ok(result.message, 'message should be present');
        assert.strictEqual(typeof result.message, 'string', 'message should be a string');
    });
});

describe('Cookie_Verifier - Successful Initialization with Valid Key', () => {
    const validKeyPath = path.join(tempDir, 'valid_key.pem');
    
    before(() => {
        // Create temp directory
        if (!fs.existsSync(tempDir)) {
            fs.mkdirSync(tempDir, { recursive: true });
        }
        
        // Generate a valid RSA public key for testing
        const { publicKey } = crypto.generateKeyPairSync('rsa', {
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
        fs.writeFileSync(validKeyPath, publicKey);
    });

    after(() => {
        // Clean up
        if (fs.existsSync(tempDir)) {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    it('should successfully initialize with valid public key', () => {
        const verifier = new CloudFrontCookieVerifier({ 
            publicKeyPath: validKeyPath,
            keyPairId: 'TESTKEY123'
        });
        
        assert.ok(verifier, 'Verifier should be created');
        assert.strictEqual(verifier.keyPairId, 'TESTKEY123');
    });
});
