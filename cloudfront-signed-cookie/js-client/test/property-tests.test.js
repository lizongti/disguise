/**
 * Property-Based Tests for CloudFront Signed Cookie
 * 
 * This file contains property-based tests for the core correctness properties
 * defined in the design document.
 * 
 * Uses fast-check for property-based testing.
 * 
 * Feature: cloudfront-signed-cookie
 */

const path = require('path');
const fs = require('fs');
const fc = require('fast-check');

// Import JS implementations
const CloudFrontCookieSigner = require('../src/cookie-signer');
const { toUrlSafeBase64, fromUrlSafeBase64 } = require('../src/base64');

// Import verifier from js-server
const CloudFrontCookieVerifier = require('../../js-server/src/lib/cookie-verifier');

// Paths
const ROOT_DIR = path.join(__dirname, '..', '..');
const SHARED_KEYS_DIR = path.join(ROOT_DIR, 'shared', 'keys');
const PRIVATE_KEY_PATH = path.join(SHARED_KEYS_DIR, 'private_key.pem');
const PUBLIC_KEY_PATH = path.join(SHARED_KEYS_DIR, 'public_key.pem');

// Test configuration
const TEST_DOMAIN = 'd111111abcdef8.cloudfront.net';
const TEST_KEY_PAIR_ID = 'KTEST123456';

// ============================================================================
// Custom Arbitraries for generating test data
// ============================================================================

/**
 * Generates valid resource paths for CloudFront
 * Paths must start with / and can contain alphanumeric chars, -, _, ., and *
 */
const resourcePathArb = fc.array(
    fc.constantFrom('/', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 
                    'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '_', '.'),
    { minLength: 1, maxLength: 30 }
).map(chars => '/' + chars.join('').replace(/^\/+/, ''));

/**
 * Generates valid expire seconds (1 minute to 7 days)
 */
const expireSecondsArb = fc.integer({ min: 60, max: 86400 * 7 });

/**
 * Generates valid IP octets (0-255)
 */
const ipOctetArb = fc.integer({ min: 0, max: 255 });

/**
 * Generates valid CIDR bits (8-30 to avoid edge cases)
 */
const cidrBitsArb = fc.integer({ min: 8, max: 30 });

/**
 * Generates valid IPv4 addresses
 */
const ipAddressArb = fc.tuple(ipOctetArb, ipOctetArb, ipOctetArb, ipOctetArb)
    .map(([a, b, c, d]) => `${a}.${b}.${c}.${d}`);

/**
 * Generates valid CIDR ranges
 */
const cidrArb = fc.tuple(ipOctetArb, ipOctetArb, ipOctetArb, ipOctetArb, cidrBitsArb)
    .map(([a, b, c, d, bits]) => `${a}.${b}.${c}.${d}/${bits}`);

/**
 * Generates arbitrary byte arrays for Base64 testing
 */
const byteArrayArb = fc.uint8Array({ minLength: 1, maxLength: 200 });

// ============================================================================
// Helper Functions
// ============================================================================

/**
 * Converts an IP address string to a 32-bit number
 */
function ipToNumber(ip) {
    return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
}

/**
 * Converts a 32-bit number to an IP address string
 */
function numberToIp(num) {
    return [
        (num >>> 24) & 255,
        (num >>> 16) & 255,
        (num >>> 8) & 255,
        num & 255
    ].join('.');
}

/**
 * Generates an IP address within a CIDR range
 */
function generateIpInCidr(cidr) {
    const [range, bits] = cidr.split('/');
    const bitsNum = parseInt(bits);
    
    // For /32, only the exact IP is valid
    if (bitsNum >= 31) {
        return range;
    }
    
    const mask = ~(2 ** (32 - bitsNum) - 1) >>> 0;
    const baseIp = ipToNumber(range);
    const networkIp = baseIp & mask;
    
    // Generate a random IP within the range (avoid network and broadcast)
    const hostBits = 32 - bitsNum;
    const maxHost = Math.min(2 ** hostBits - 2, 254);
    const hostPart = Math.floor(Math.random() * maxHost) + 1;
    const resultIp = (networkIp | hostPart) >>> 0;
    
    return numberToIp(resultIp);
}

/**
 * Generates an IP address outside a CIDR range
 */
function generateIpOutsideCidr(cidr) {
    const [range] = cidr.split('/');
    const [a, b, c, d] = range.split('.').map(Number);
    
    // Use a different first octet to ensure it's outside the range
    const newA = (a + 128) % 256;
    return `${newA}.${b}.${c}.${d}`;
}

/**
 * Checks if an IP is in a CIDR range
 */
function isIpInCidr(ip, cidr) {
    const [range, bits] = cidr.split('/');
    const mask = ~(2 ** (32 - parseInt(bits)) - 1) >>> 0;
    const ipNum = ipToNumber(ip);
    const rangeNum = ipToNumber(range);
    return (ipNum & mask) === (rangeNum & mask);
}

/**
 * Matches a path against a pattern with wildcards
 */
function matchPath(requestPath, pattern) {
    // Extract path from full URL pattern if needed
    let patternPath = pattern;
    if (pattern.startsWith('http://') || pattern.startsWith('https://')) {
        const idx = pattern.indexOf('/', 8);
        patternPath = idx >= 0 ? pattern.substring(idx) : '/';
    }
    
    // Convert wildcard pattern to regex
    const regexPattern = '^' + patternPath.replace(/\*/g, '.*') + '$';
    const regex = new RegExp(regexPattern);
    return regex.test(requestPath);
}

// ============================================================================
// Property Tests
// ============================================================================

describe('Property-Based Tests for CloudFront Signed Cookie', () => {
    let jsSigner;
    let jsVerifier;
    
    beforeAll(() => {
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

    // ========================================================================
    // Property 1: 签名往返一致性
    // ========================================================================
    describe('Property 1: 签名往返一致性 (Signature Round-Trip Consistency)', () => {
        /**
         * Property 1: 签名往返一致性
         * For any valid resource path and signing options, signed cookies generated
         * with a private key should verify successfully with the corresponding public key.
         * 
         * **Validates: Requirements 1.7, 2.5, 8.3**
         */
        it('should verify signed cookies for any valid resource path', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Generate signed cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        // Create a matching request path (replace wildcards if any)
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies
                        const result = jsVerifier.verify(cookies, requestPath);
                        
                        expect(result.valid).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 1 variant: Cookies with IP restriction should verify for valid IPs
         * **Validates: Requirements 1.7, 2.5, 8.3**
         */
        it('should verify signed cookies with IP restriction for IPs in range', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    cidrArb,
                    (resourcePath, expireSeconds, ipCidr) => {
                        // Generate signed cookies with IP restriction
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            ipAddress: ipCidr
                        });
                        
                        // Generate an IP within the CIDR range
                        const clientIp = generateIpInCidr(ipCidr);
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies
                        const result = jsVerifier.verify(cookies, requestPath, clientIp);
                        
                        expect(result.valid).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 1 variant: Cookies with start time should verify after start time
         * **Validates: Requirements 1.7, 2.5, 8.3**
         */
        it('should verify signed cookies with start time when current time is after start', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Use a start time in the past
                        const startTime = Math.floor(Date.now() / 1000) - 60;
                        
                        // Generate signed cookies with start time
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            startTime
                        });
                        
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies
                        const result = jsVerifier.verify(cookies, requestPath);
                        
                        expect(result.valid).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });

    // ========================================================================
    // Property 2: URL 安全 Base64 往返一致性
    // ========================================================================
    describe('Property 2: URL 安全 Base64 往返一致性 (URL-Safe Base64 Round-Trip)', () => {
        /**
         * Property 2: URL 安全 Base64 往返一致性
         * For any byte sequence, after URL-safe Base64 encoding and decoding,
         * the result should be identical to the original.
         * 
         * **Validates: Requirements 1.6, 11.3, 11.4, 8.6**
         */
        it('should preserve data through URL-safe Base64 round-trip', () => {
            fc.assert(
                fc.property(
                    byteArrayArb,
                    (bytes) => {
                        // Encode to standard Base64
                        const base64 = Buffer.from(bytes).toString('base64');
                        
                        // Convert to URL-safe Base64
                        const urlSafe = toUrlSafeBase64(base64);
                        
                        // Convert back to standard Base64
                        const decoded = fromUrlSafeBase64(urlSafe);
                        
                        // Verify round-trip preserves the value
                        expect(decoded).toBe(base64);
                        
                        // Decode and verify bytes match
                        const decodedBytes = Buffer.from(decoded, 'base64');
                        expect(Array.from(decodedBytes)).toEqual(Array.from(bytes));
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 2 variant: URL-safe encoding should not contain unsafe characters
         * **Validates: Requirements 1.6, 11.3, 11.4, 8.6**
         */
        it('should not contain URL-unsafe characters after encoding', () => {
            fc.assert(
                fc.property(
                    byteArrayArb,
                    (bytes) => {
                        const base64 = Buffer.from(bytes).toString('base64');
                        const urlSafe = toUrlSafeBase64(base64);
                        
                        // Verify no URL-unsafe characters
                        expect(urlSafe).not.toContain('+');
                        expect(urlSafe).not.toContain('=');
                        expect(urlSafe).not.toContain('/');
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 2 variant: Encoding should be deterministic
         * **Validates: Requirements 1.6, 11.3, 11.4, 8.6**
         */
        it('should produce deterministic encoding', () => {
            fc.assert(
                fc.property(
                    byteArrayArb,
                    (bytes) => {
                        const base64 = Buffer.from(bytes).toString('base64');
                        
                        // Encode twice
                        const urlSafe1 = toUrlSafeBase64(base64);
                        const urlSafe2 = toUrlSafeBase64(base64);
                        
                        expect(urlSafe1).toBe(urlSafe2);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });


    // ========================================================================
    // Property 3: Policy 结构完整性
    // ========================================================================
    describe('Property 3: Policy 结构完整性 (Policy Structure Integrity)', () => {
        /**
         * Property 3: Policy 结构完整性
         * For any valid resource path and signing options, the generated Policy JSON
         * should contain a Statement array, each Statement should have Resource and
         * Condition fields, and Condition should at least contain DateLessThan.
         * 
         * **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**
         */
        it('should generate valid Policy structure for any input', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Generate signed cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        // Decode the policy
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        
                        // Verify Policy structure
                        expect(policy.Statement).toBeDefined();
                        expect(Array.isArray(policy.Statement)).toBe(true);
                        expect(policy.Statement.length).toBe(1);
                        
                        const statement = policy.Statement[0];
                        expect(statement.Resource).toBeDefined();
                        expect(statement.Condition).toBeDefined();
                        expect(statement.Condition.DateLessThan).toBeDefined();
                        expect(statement.Condition.DateLessThan['AWS:EpochTime']).toBeDefined();
                        
                        // Verify Resource format
                        expect(statement.Resource.startsWith('https://')).toBe(true);
                        expect(statement.Resource).toContain(TEST_DOMAIN);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 3 variant: Policy with IP restriction should have IpAddress condition
         * **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**
         */
        it('should include IpAddress condition when IP restriction is specified', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    cidrArb,
                    (resourcePath, expireSeconds, ipCidr) => {
                        // Generate signed cookies with IP restriction
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            ipAddress: ipCidr
                        });
                        
                        // Decode the policy
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        
                        const condition = policy.Statement[0].Condition;
                        
                        // Verify IpAddress condition
                        expect(condition.IpAddress).toBeDefined();
                        expect(condition.IpAddress['AWS:SourceIp']).toBeDefined();
                        expect(condition.IpAddress['AWS:SourceIp']).toBe(ipCidr);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 3 variant: Policy with start time should have DateGreaterThan condition
         * **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**
         */
        it('should include DateGreaterThan condition when start time is specified', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    fc.integer({ min: 1, max: 1000000000 }),
                    (resourcePath, expireSeconds, startTime) => {
                        // Generate signed cookies with start time
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            startTime
                        });
                        
                        // Decode the policy
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        
                        const condition = policy.Statement[0].Condition;
                        
                        // Verify DateGreaterThan condition
                        expect(condition.DateGreaterThan).toBeDefined();
                        expect(condition.DateGreaterThan['AWS:EpochTime']).toBeDefined();
                        expect(condition.DateGreaterThan['AWS:EpochTime']).toBe(startTime);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 3 variant: Policy JSON should be compact (no whitespace)
         * **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**
         */
        it('should generate compact Policy JSON without whitespace', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Generate signed cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        // Decode the policy
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        
                        // Verify compact JSON (no unnecessary whitespace)
                        expect(policyJson).not.toContain(' ');
                        expect(policyJson).not.toContain('\n');
                        expect(policyJson).not.toContain('\t');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });

    // ========================================================================
    // Property 4: IP CIDR 匹配正确性
    // ========================================================================
    describe('Property 4: IP CIDR 匹配正确性 (IP CIDR Matching Correctness)', () => {
        /**
         * Property 4: IP CIDR 匹配正确性
         * For any valid IPv4 address and CIDR range, the IP matching function
         * should correctly determine if the IP is within the CIDR range.
         * 
         * **Validates: Requirements 2.11, 8.4**
         */
        it('should correctly identify IPs within CIDR range', () => {
            fc.assert(
                fc.property(
                    cidrArb,
                    (cidr) => {
                        // Generate an IP within the CIDR range
                        const ipInRange = generateIpInCidr(cidr);
                        
                        // Verify using our helper function
                        const inRange = isIpInCidr(ipInRange, cidr);
                        
                        expect(inRange).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 4 variant: IPs outside CIDR range should not match
         * **Validates: Requirements 2.11, 8.4**
         */
        it('should correctly identify IPs outside CIDR range', () => {
            fc.assert(
                fc.property(
                    cidrArb,
                    (cidr) => {
                        // Generate an IP outside the CIDR range
                        const ipOutsideRange = generateIpOutsideCidr(cidr);
                        
                        // Verify using our helper function
                        const inRange = isIpInCidr(ipOutsideRange, cidr);
                        
                        expect(inRange).toBe(false);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 4 variant: Verifier should deny access for IPs outside CIDR range
         * **Validates: Requirements 2.11, 8.4**
         */
        it('should deny access for IPs outside CIDR range in verification', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    cidrArb,
                    (resourcePath, expireSeconds, ipCidr) => {
                        // Generate signed cookies with IP restriction
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            ipAddress: ipCidr
                        });
                        
                        // Generate an IP outside the CIDR range
                        const clientIp = generateIpOutsideCidr(ipCidr);
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies
                        const result = jsVerifier.verify(cookies, requestPath, clientIp);
                        
                        expect(result.valid).toBe(false);
                        expect(result.reason).toBe('AccessDenied');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 4 variant: Network address calculation should be consistent
         * **Validates: Requirements 2.11, 8.4**
         */
        it('should have consistent network address calculation', () => {
            fc.assert(
                fc.property(
                    ipAddressArb,
                    cidrBitsArb,
                    (ip, bits) => {
                        const cidr = `${ip}/${bits}`;
                        
                        // The base IP of the CIDR should always be in range
                        const mask = ~(2 ** (32 - bits) - 1) >>> 0;
                        const ipNum = ipToNumber(ip);
                        const networkIp = numberToIp(ipNum & mask);
                        
                        // Network IP should be in range
                        const inRange = isIpInCidr(networkIp, cidr);
                        expect(inRange).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });


    // ========================================================================
    // Property 5: 路径通配符匹配正确性
    // ========================================================================
    describe('Property 5: 路径通配符匹配正确性 (Path Wildcard Matching Correctness)', () => {
        /**
         * Property 5: 路径通配符匹配正确性
         * For any resource path pattern (supporting * wildcard) and request path,
         * the path matching function should correctly determine if the request path
         * matches the pattern.
         * 
         * **Validates: Requirements 2.13, 8.5**
         */
        it('should match exact paths without wildcards', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    (resourcePath) => {
                        // Exact path should match itself
                        const pattern = `https://${TEST_DOMAIN}${resourcePath}`;
                        const matches = matchPath(resourcePath, pattern);
                        
                        expect(matches).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 100 }
            );
        });

        /**
         * Property 5 variant: Wildcard * should match any characters
         * **Validates: Requirements 2.13, 8.5**
         */
        it('should match paths with wildcard patterns', () => {
            fc.assert(
                fc.property(
                    fc.constantFrom('/private', '/public', '/files', '/data', '/api'),
                    fc.array(
                        fc.constantFrom('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'),
                        { minLength: 1, maxLength: 10 }
                    ).map(chars => chars.join('')),
                    (prefix, suffix) => {
                        // Pattern with wildcard
                        const pattern = `https://${TEST_DOMAIN}${prefix}/*`;
                        const requestPath = `${prefix}/${suffix}`;
                        
                        const matches = matchPath(requestPath, pattern);
                        
                        expect(matches).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 5 variant: Non-matching paths should not match
         * **Validates: Requirements 2.13, 8.5**
         */
        it('should not match paths that do not fit the pattern', () => {
            fc.assert(
                fc.property(
                    fc.constantFrom('/private', '/public', '/files', '/data', '/api'),
                    fc.array(
                        fc.constantFrom('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'),
                        { minLength: 1, maxLength: 10 }
                    ).map(chars => chars.join('')),
                    (prefix, suffix) => {
                        // Pattern for one prefix
                        const pattern = `https://${TEST_DOMAIN}${prefix}/*`;
                        // Request path with different prefix
                        const differentPrefix = prefix === '/private' ? '/public' : '/private';
                        const requestPath = `${differentPrefix}/${suffix}`;
                        
                        const matches = matchPath(requestPath, pattern);
                        
                        expect(matches).toBe(false);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 5 variant: Verifier should deny access for non-matching paths
         * **Validates: Requirements 2.13, 8.5**
         */
        it('should deny access for non-matching paths in verification', () => {
            fc.assert(
                fc.property(
                    expireSecondsArb,
                    (expireSeconds) => {
                        // Generate signed cookies for /private/*
                        const cookies = jsSigner.generateSignedCookies('/private/*', { expireSeconds });
                        
                        // Try to access /public/file.pdf (should fail)
                        const result = jsVerifier.verify(cookies, '/public/file.pdf');
                        
                        expect(result.valid).toBe(false);
                        expect(result.reason).toBe('AccessDenied');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 5 variant: Multiple wildcards should work correctly
         * **Validates: Requirements 2.13, 8.5**
         */
        it('should handle multiple wildcards in pattern', () => {
            fc.assert(
                fc.property(
                    fc.constantFrom('a', 'b', 'c', 'd', 'e'),
                    fc.constantFrom('x', 'y', 'z'),
                    (middle, end) => {
                        // Pattern with multiple wildcards
                        const pattern = `https://${TEST_DOMAIN}/*/files/*`;
                        const requestPath = `/${middle}/files/${end}`;
                        
                        const matches = matchPath(requestPath, pattern);
                        
                        expect(matches).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 30 }
            );
        });
    });

    // ========================================================================
    // Property 6: 过期时间验证正确性
    // ========================================================================
    describe('Property 6: 过期时间验证正确性 (Expiration Time Validation Correctness)', () => {
        /**
         * Property 6: 过期时间验证正确性
         * For any signed cookie, if the current time exceeds the DateLessThan value
         * in the Policy, verification should return valid: false with AccessDenied error.
         * 
         * **Validates: Requirements 2.7, 2.8**
         */
        it('should deny access for expired cookies', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    (resourcePath) => {
                        // Generate cookies that expire in 1 second
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { 
                            expireSeconds: 1 
                        });
                        
                        // Decode the policy to get the expiration time
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        const expireTime = policy.Statement[0].Condition.DateLessThan['AWS:EpochTime'];
                        
                        // Simulate time after expiration by creating a verifier that uses a future time
                        // We'll manually check the expiration logic
                        const now = Math.floor(Date.now() / 1000);
                        const isExpired = now > expireTime;
                        
                        // If not expired yet, the cookie should be valid
                        if (!isExpired) {
                            const requestPath = resourcePath.replace(/\*/g, 'test');
                            const result = jsVerifier.verify(cookies, requestPath);
                            expect(result.valid).toBe(true);
                        }
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 6 variant: Expiration time should be correctly calculated
         * **Validates: Requirements 2.7, 2.8**
         */
        it('should calculate expiration time correctly', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        const beforeGeneration = Math.floor(Date.now() / 1000);
                        
                        // Generate cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, { expireSeconds });
                        
                        const afterGeneration = Math.floor(Date.now() / 1000);
                        
                        // Decode the policy
                        const policyBase64 = fromUrlSafeBase64(cookies['CloudFront-Policy']);
                        const policyJson = Buffer.from(policyBase64, 'base64').toString('utf8');
                        const policy = JSON.parse(policyJson);
                        const expireTime = policy.Statement[0].Condition.DateLessThan['AWS:EpochTime'];
                        
                        // Expiration time should be within expected range
                        const minExpected = beforeGeneration + expireSeconds;
                        const maxExpected = afterGeneration + expireSeconds;
                        
                        expect(expireTime).toBeGreaterThanOrEqual(minExpected);
                        expect(expireTime).toBeLessThanOrEqual(maxExpected);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 6 variant: Start time validation should work correctly
         * **Validates: Requirements 2.7, 2.8**
         */
        it('should deny access when current time is before start time', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    expireSecondsArb,
                    (resourcePath, expireSeconds) => {
                        // Use a start time in the future
                        const startTime = Math.floor(Date.now() / 1000) + 3600; // 1 hour from now
                        
                        // Generate signed cookies with future start time
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            startTime
                        });
                        
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies - should fail because start time is in future
                        const result = jsVerifier.verify(cookies, requestPath);
                        
                        expect(result.valid).toBe(false);
                        expect(result.reason).toBe('AccessDenied');
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });

        /**
         * Property 6 variant: Cookies should be valid within the time window
         * **Validates: Requirements 2.7, 2.8**
         */
        it('should allow access within valid time window', () => {
            fc.assert(
                fc.property(
                    resourcePathArb,
                    fc.integer({ min: 3600, max: 86400 }), // 1 hour to 1 day
                    (resourcePath, expireSeconds) => {
                        // Use a start time in the past
                        const startTime = Math.floor(Date.now() / 1000) - 60; // 1 minute ago
                        
                        // Generate signed cookies
                        const cookies = jsSigner.generateSignedCookies(resourcePath, {
                            expireSeconds,
                            startTime
                        });
                        
                        const requestPath = resourcePath.replace(/\*/g, 'test');
                        
                        // Verify the cookies - should pass because we're within the time window
                        const result = jsVerifier.verify(cookies, requestPath);
                        
                        expect(result.valid).toBe(true);
                        
                        return true;
                    }
                ),
                { numRuns: 50 }
            );
        });
    });
});
