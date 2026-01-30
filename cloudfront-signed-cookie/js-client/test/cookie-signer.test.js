/**
 * CloudFront Cookie Signer Unit Tests
 * 
 * Validates: Requirements 8.1
 * Tests for cookie signing generation, Policy construction, and URL-safe Base64 encoding.
 */

const path = require('path');
const {
    CloudFrontCookieSigner,
    ConfigurationError,
    toUrlSafeBase64,
    fromUrlSafeBase64,
    encodeUrlSafeBase64,
    decodeUrlSafeBase64
} = require('../src/index');

// Test configuration
const TEST_DOMAIN = 'd111111abcdef8.cloudfront.net';
const TEST_KEY_PAIR_ID = 'KXXXXXXXXXX';
const PRIVATE_KEY_PATH = path.join(__dirname, '../../shared/keys/private_key.pem');

describe('CloudFrontCookieSigner', () => {
    let signer;

    beforeEach(() => {
        signer = new CloudFrontCookieSigner({
            domain: TEST_DOMAIN,
            keyPairId: TEST_KEY_PAIR_ID,
            privateKeyPath: PRIVATE_KEY_PATH
        });
    });

    describe('Cookie Signing Generation', () => {
        /**
         * Test 1: Verify all three cookies are returned
         * Validates: Requirements 1.1
         */
        test('should return all three required cookies', () => {
            const cookies = signer.generateSignedCookies('/private/*');

            expect(cookies).toHaveProperty('CloudFront-Policy');
            expect(cookies).toHaveProperty('CloudFront-Signature');
            expect(cookies).toHaveProperty('CloudFront-Key-Pair-Id');
        });

        test('should return non-empty values for all cookies', () => {
            const cookies = signer.generateSignedCookies('/private/*');

            expect(cookies['CloudFront-Policy']).toBeTruthy();
            expect(cookies['CloudFront-Signature']).toBeTruthy();
            expect(cookies['CloudFront-Key-Pair-Id']).toBeTruthy();
        });

        test('should return correct Key-Pair-Id', () => {
            const cookies = signer.generateSignedCookies('/private/*');

            expect(cookies['CloudFront-Key-Pair-Id']).toBe(TEST_KEY_PAIR_ID);
        });

        test('should generate different signatures for different resource paths', () => {
            const cookies1 = signer.generateSignedCookies('/private/path1/*');
            const cookies2 = signer.generateSignedCookies('/private/path2/*');

            expect(cookies1['CloudFront-Signature']).not.toBe(cookies2['CloudFront-Signature']);
        });
    });

    describe('Policy Structure', () => {
        /**
         * Test 2: Verify Statement, Resource, Condition fields
         * Validates: Requirements 1.2
         */
        test('should build Policy with Statement array', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson).toHaveProperty('Statement');
            expect(Array.isArray(policyJson.Statement)).toBe(true);
            expect(policyJson.Statement.length).toBe(1);
        });

        test('should include Resource field in Statement', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0]).toHaveProperty('Resource');
            expect(policyJson.Statement[0].Resource).toBe(`https://${TEST_DOMAIN}/private/*`);
        });

        test('should include Condition field in Statement', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0]).toHaveProperty('Condition');
            expect(typeof policyJson.Statement[0].Condition).toBe('object');
        });

        test('should generate compact JSON without whitespace', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyString = Buffer.from(policyBase64, 'base64').toString('utf8');

            // Compact JSON should not have newlines or extra spaces
            expect(policyString).not.toMatch(/\n/);
            expect(policyString).not.toMatch(/\s{2,}/);
        });
    });

    describe('DateLessThan Condition', () => {
        /**
         * Test 3: Verify expiration time is set correctly
         * Validates: Requirements 1.3
         */
        test('should set DateLessThan with correct expiration time', () => {
            const expireSeconds = 3600;
            const beforeTime = Math.floor(Date.now() / 1000);
            
            const cookies = signer.generateSignedCookies('/private/*', { expireSeconds });
            
            const afterTime = Math.floor(Date.now() / 1000);
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));
            const epochTime = policyJson.Statement[0].Condition.DateLessThan['AWS:EpochTime'];

            // Expiration should be within the expected range
            expect(epochTime).toBeGreaterThanOrEqual(beforeTime + expireSeconds);
            expect(epochTime).toBeLessThanOrEqual(afterTime + expireSeconds);
        });

        test('should use default expiration time when not specified', () => {
            const defaultExpireSeconds = 3600;
            const beforeTime = Math.floor(Date.now() / 1000);
            
            const cookies = signer.generateSignedCookies('/private/*');
            
            const afterTime = Math.floor(Date.now() / 1000);
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));
            const epochTime = policyJson.Statement[0].Condition.DateLessThan['AWS:EpochTime'];

            expect(epochTime).toBeGreaterThanOrEqual(beforeTime + defaultExpireSeconds);
            expect(epochTime).toBeLessThanOrEqual(afterTime + defaultExpireSeconds);
        });

        test('should always include DateLessThan in Condition', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0].Condition).toHaveProperty('DateLessThan');
            expect(policyJson.Statement[0].Condition.DateLessThan).toHaveProperty('AWS:EpochTime');
        });
    });

    describe('DateGreaterThan Condition', () => {
        /**
         * Test 4: Verify start time is set correctly
         * Validates: Requirements 1.5
         */
        test('should set DateGreaterThan when startTime is provided', () => {
            const startTime = Math.floor(Date.now() / 1000) + 600; // 10 minutes from now
            
            const cookies = signer.generateSignedCookies('/private/*', { startTime });
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0].Condition).toHaveProperty('DateGreaterThan');
            expect(policyJson.Statement[0].Condition.DateGreaterThan['AWS:EpochTime']).toBe(startTime);
        });

        test('should not include DateGreaterThan when startTime is not provided', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0].Condition).not.toHaveProperty('DateGreaterThan');
        });
    });

    describe('IpAddress Condition', () => {
        /**
         * Test 5: Verify CIDR format is set correctly
         * Validates: Requirements 1.4
         */
        test('should set IpAddress with CIDR format when ipAddress is provided', () => {
            const ipAddress = '192.168.1.0/24';
            
            const cookies = signer.generateSignedCookies('/private/*', { ipAddress });
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0].Condition).toHaveProperty('IpAddress');
            expect(policyJson.Statement[0].Condition.IpAddress['AWS:SourceIp']).toBe(ipAddress);
        });

        test('should not include IpAddress when ipAddress is not provided', () => {
            const cookies = signer.generateSignedCookies('/private/*');
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

            expect(policyJson.Statement[0].Condition).not.toHaveProperty('IpAddress');
        });

        test('should accept various CIDR formats', () => {
            const cidrFormats = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.1/32'];
            
            cidrFormats.forEach(ipAddress => {
                const cookies = signer.generateSignedCookies('/private/*', { ipAddress });
                const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));

                expect(policyJson.Statement[0].Condition.IpAddress['AWS:SourceIp']).toBe(ipAddress);
            });
        });
    });

    describe('Combined Conditions', () => {
        test('should include all conditions when all options are provided', () => {
            const startTime = Math.floor(Date.now() / 1000) + 600;
            const ipAddress = '192.168.1.0/24';
            const expireSeconds = 7200;
            
            const cookies = signer.generateSignedCookies('/private/*', {
                expireSeconds,
                startTime,
                ipAddress
            });
            const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
            const policyJson = JSON.parse(Buffer.from(policyBase64, 'base64').toString('utf8'));
            const condition = policyJson.Statement[0].Condition;

            expect(condition).toHaveProperty('DateLessThan');
            expect(condition).toHaveProperty('DateGreaterThan');
            expect(condition).toHaveProperty('IpAddress');
        });
    });

    describe('Set-Cookie Headers', () => {
        /**
         * Validates: Requirements 1.8
         */
        test('should generate Set-Cookie headers with correct attributes', () => {
            const headers = signer.generateSetCookieHeaders('/private/*');

            expect(headers).toHaveLength(3);
            headers.forEach(header => {
                expect(header).toContain('Secure');
                expect(header).toContain('HttpOnly');
                expect(header).toContain('SameSite=None');
                expect(header).toContain('Path=/');
            });
        });

        test('should include domain in Set-Cookie headers', () => {
            const headers = signer.generateSetCookieHeaders('/private/*');

            headers.forEach(header => {
                expect(header).toContain('Domain=');
            });
        });

        test('should include all three cookie names in headers', () => {
            const headers = signer.generateSetCookieHeaders('/private/*');
            const headerString = headers.join('\n');

            expect(headerString).toContain('CloudFront-Policy=');
            expect(headerString).toContain('CloudFront-Signature=');
            expect(headerString).toContain('CloudFront-Key-Pair-Id=');
        });
    });
});

describe('URL-safe Base64 Encoding', () => {
    /**
     * Test 6: Verify + → -, = → _, / → ~ transformations
     * Validates: Requirements 1.6, 11.3
     */
    describe('toUrlSafeBase64', () => {
        test('should replace + with -', () => {
            const input = 'abc+def+ghi';
            const result = toUrlSafeBase64(input);
            
            expect(result).toBe('abc-def-ghi');
            expect(result).not.toContain('+');
        });

        test('should replace = with _', () => {
            const input = 'abc==';
            const result = toUrlSafeBase64(input);
            
            expect(result).toBe('abc__');
            expect(result).not.toContain('=');
        });

        test('should replace / with ~', () => {
            const input = 'abc/def/ghi';
            const result = toUrlSafeBase64(input);
            
            expect(result).toBe('abc~def~ghi');
            expect(result).not.toContain('/');
        });

        test('should handle all transformations together', () => {
            const input = 'a+b/c=';
            const result = toUrlSafeBase64(input);
            
            expect(result).toBe('a-b~c_');
        });

        test('should not modify characters that do not need transformation', () => {
            const input = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
            const result = toUrlSafeBase64(input);
            
            expect(result).toBe(input);
        });
    });

    describe('fromUrlSafeBase64', () => {
        /**
         * Validates: Requirements 11.4
         */
        test('should replace - with +', () => {
            const input = 'abc-def-ghi';
            const result = fromUrlSafeBase64(input);
            
            expect(result).toBe('abc+def+ghi');
        });

        test('should replace _ with =', () => {
            const input = 'abc__';
            const result = fromUrlSafeBase64(input);
            
            expect(result).toBe('abc==');
        });

        test('should replace ~ with /', () => {
            const input = 'abc~def~ghi';
            const result = fromUrlSafeBase64(input);
            
            expect(result).toBe('abc/def/ghi');
        });

        test('should handle all transformations together', () => {
            const input = 'a-b~c_';
            const result = fromUrlSafeBase64(input);
            
            expect(result).toBe('a+b/c=');
        });
    });

    describe('Round-trip encoding/decoding', () => {
        test('should correctly round-trip standard Base64', () => {
            const original = 'SGVsbG8gV29ybGQh'; // "Hello World!" in Base64
            const urlSafe = toUrlSafeBase64(original);
            const restored = fromUrlSafeBase64(urlSafe);
            
            expect(restored).toBe(original);
        });

        test('should correctly round-trip Base64 with special characters', () => {
            const original = 'a+b/c==';
            const urlSafe = toUrlSafeBase64(original);
            const restored = fromUrlSafeBase64(urlSafe);
            
            expect(restored).toBe(original);
        });
    });

    describe('encodeUrlSafeBase64 and decodeUrlSafeBase64', () => {
        test('should encode string to URL-safe Base64', () => {
            const input = 'Hello World!';
            const encoded = encodeUrlSafeBase64(input);
            
            // Should not contain standard Base64 special characters
            expect(encoded).not.toContain('+');
            expect(encoded).not.toContain('/');
        });

        test('should decode URL-safe Base64 to original string', () => {
            const original = 'Hello World!';
            const encoded = encodeUrlSafeBase64(original);
            const decoded = decodeUrlSafeBase64(encoded);
            
            expect(decoded).toBe(original);
        });

        test('should handle strings with special characters', () => {
            const testStrings = [
                'Test with spaces',
                '{"key": "value"}',
                'Special chars: !@#$%^&*()',
                '日本語テスト',
                'Emoji: 🎉🚀'
            ];

            testStrings.forEach(original => {
                const encoded = encodeUrlSafeBase64(original);
                const decoded = decodeUrlSafeBase64(encoded);
                expect(decoded).toBe(original);
            });
        });
    });
});

describe('Error Handling', () => {
    /**
     * Test 7: Verify ConfigurationError is thrown for missing config
     * Validates: Requirements 7.1, 7.3
     */
    describe('Missing Configuration', () => {
        test('should throw ConfigurationError when domain is missing', () => {
            expect(() => {
                new CloudFrontCookieSigner({
                    keyPairId: TEST_KEY_PAIR_ID,
                    privateKeyPath: PRIVATE_KEY_PATH
                });
            }).toThrow(ConfigurationError);
        });

        test('should throw ConfigurationError when keyPairId is missing', () => {
            expect(() => {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    privateKeyPath: PRIVATE_KEY_PATH
                });
            }).toThrow(ConfigurationError);
        });

        test('should throw ConfigurationError when privateKeyPath is missing', () => {
            expect(() => {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    keyPairId: TEST_KEY_PAIR_ID
                });
            }).toThrow(ConfigurationError);
        });

        test('should throw ConfigurationError with correct error type for missing domain', () => {
            try {
                new CloudFrontCookieSigner({
                    keyPairId: TEST_KEY_PAIR_ID,
                    privateKeyPath: PRIVATE_KEY_PATH
                });
            } catch (error) {
                expect(error).toBeInstanceOf(ConfigurationError);
                expect(error.errorType).toBe('MISSING_DOMAIN');
            }
        });

        test('should throw ConfigurationError with correct error type for missing keyPairId', () => {
            try {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    privateKeyPath: PRIVATE_KEY_PATH
                });
            } catch (error) {
                expect(error).toBeInstanceOf(ConfigurationError);
                expect(error.errorType).toBe('MISSING_KEY_PAIR_ID');
            }
        });

        test('should throw ConfigurationError with correct error type for missing privateKeyPath', () => {
            try {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    keyPairId: TEST_KEY_PAIR_ID
                });
            } catch (error) {
                expect(error).toBeInstanceOf(ConfigurationError);
                expect(error.errorType).toBe('MISSING_PRIVATE_KEY_PATH');
            }
        });
    });

    describe('Invalid Private Key', () => {
        test('should throw ConfigurationError when private key file does not exist', () => {
            expect(() => {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    keyPairId: TEST_KEY_PAIR_ID,
                    privateKeyPath: '/nonexistent/path/private_key.pem'
                });
            }).toThrow(ConfigurationError);
        });

        test('should throw ConfigurationError with PRIVATE_KEY_NOT_FOUND error type', () => {
            try {
                new CloudFrontCookieSigner({
                    domain: TEST_DOMAIN,
                    keyPairId: TEST_KEY_PAIR_ID,
                    privateKeyPath: '/nonexistent/path/private_key.pem'
                });
            } catch (error) {
                expect(error).toBeInstanceOf(ConfigurationError);
                expect(error.errorType).toBe('PRIVATE_KEY_NOT_FOUND');
            }
        });
    });

    describe('Empty Configuration', () => {
        test('should throw ConfigurationError when no options provided', () => {
            expect(() => {
                new CloudFrontCookieSigner();
            }).toThrow(ConfigurationError);
        });

        test('should throw ConfigurationError when empty options provided', () => {
            expect(() => {
                new CloudFrontCookieSigner({});
            }).toThrow(ConfigurationError);
        });
    });
});
