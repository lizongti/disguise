/**
 * End-to-End Error Scenario Tests
 * 
 * This test file comprehensively tests all error scenarios against BOTH JS and Go servers.
 * It validates the error response format (XML with correct error codes) as specified in the design.
 * 
 * **Validates: Requirements 2.2, 2.4, 2.6, 2.8, 2.14, 3.7, 3.8, 7.2, 10.7, 10.8**
 * 
 * Error Scenarios Tested:
 * - No Cookie access (MissingKey error)
 * - Expired Cookie (AccessDenied error)
 * - Invalid/tampered signature (AccessDenied error)
 * - Path not matching (AccessDenied error)
 * - Invalid Key-Pair-Id (InvalidKey error)
 * 
 * Deployment Info:
 * - JS Server CloudFront Domain: d1stdog8dbxn47.cloudfront.net
 * - JS Server Key-Pair-Id: K35XJGBGIFVCBU
 * - Go Server CloudFront Domain: d1e89dm4cy6kt7.cloudfront.net
 * - Go Server Key-Pair-Id: K2WIHM6YKSW3LR
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert');
const path = require('path');

// Import the JS client
const { CloudFrontCookieSigner } = require('../js-client/src');

// Server configurations
const SERVERS = {
    js: {
        name: 'JS Server',
        domain: 'd1stdog8dbxn47.cloudfront.net',
        keyPairId: 'K35XJGBGIFVCBU'
    },
    go: {
        name: 'Go Server',
        domain: 'd1e89dm4cy6kt7.cloudfront.net',
        keyPairId: 'K2WIHM6YKSW3LR'
    }
};

const PRIVATE_KEY_PATH = path.join(__dirname, '../shared/keys/private_key.pem');
const TEST_FILE_PATH = '/private/secret.json';
const TEST_WILDCARD_PATH = '/private/*';

/**
 * Parse XML error response and extract error code and message
 * @param {string} xmlContent - The XML response body
 * @returns {Object} - { code, message } or null if parsing fails
 */
function parseXmlError(xmlContent) {
    // Expected format:
    // <?xml version="1.0" encoding="UTF-8"?>
    // <Error>
    //   <Code>{错误码}</Code>
    //   <Message>{错误消息}</Message>
    // </Error>
    
    const codeMatch = xmlContent.match(/<Code>([^<]+)<\/Code>/);
    const messageMatch = xmlContent.match(/<Message>([^<]+)<\/Message>/);
    
    if (codeMatch) {
        return {
            code: codeMatch[1],
            message: messageMatch ? messageMatch[1] : null
        };
    }
    return null;
}

/**
 * Validate that the response is a valid XML error response
 * @param {string} content - Response body
 * @param {string} expectedCode - Expected error code
 * @param {string} serverName - Server name for logging
 */
function validateXmlErrorResponse(content, expectedCode, serverName) {
    // Check XML declaration
    assert.ok(
        content.includes('<?xml') || content.includes('<Error>'),
        `${serverName}: Response should be XML format. Got: ${content.substring(0, 200)}`
    );
    
    // Check Error element
    assert.ok(
        content.includes('<Error>') && content.includes('</Error>'),
        `${serverName}: Response should contain <Error> element`
    );
    
    // Check Code element
    assert.ok(
        content.includes('<Code>') && content.includes('</Code>'),
        `${serverName}: Response should contain <Code> element`
    );
    
    // Parse and validate error code
    const error = parseXmlError(content);
    assert.ok(error, `${serverName}: Failed to parse XML error response`);
    assert.strictEqual(
        error.code,
        expectedCode,
        `${serverName}: Expected error code '${expectedCode}' but got '${error.code}'`
    );
    
    return error;
}

/**
 * Make HTTP request to CloudFront
 * @param {string} url - Request URL
 * @param {string} cookieHeader - Cookie header value (optional)
 * @returns {Promise<{status: number, content: string}>}
 */
async function makeRequest(url, cookieHeader = null) {
    const options = {
        method: 'GET',
        headers: {}
    };
    
    if (cookieHeader) {
        options.headers['Cookie'] = cookieHeader;
    }
    
    const response = await fetch(url, options);
    const content = await response.text();
    
    return {
        status: response.status,
        content
    };
}

/**
 * Build cookie header string from cookies object
 * @param {Object} cookies - Cookies object
 * @returns {string}
 */
function buildCookieHeader(cookies) {
    return Object.entries(cookies)
        .map(([name, value]) => `${name}=${value}`)
        .join('; ');
}

describe('E2E Error Scenarios', () => {
    const signers = {};
    
    before(() => {
        // Initialize signers for both servers
        for (const [key, config] of Object.entries(SERVERS)) {
            signers[key] = new CloudFrontCookieSigner({
                domain: config.domain,
                keyPairId: config.keyPairId,
                privateKeyPath: PRIVATE_KEY_PATH
            });
        }
    });

    // =========================================================================
    // 1. No Cookie Access (MissingKey Error)
    // =========================================================================
    describe('1. No Cookie Access (MissingKey)', () => {
        for (const [serverKey, serverConfig] of Object.entries(SERVERS)) {
            it(`should return MissingKey error on ${serverConfig.name} when no cookies provided`, async () => {
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                console.log(`Testing no cookie access on ${serverConfig.name}: ${url}`);
                
                const { status, content } = await makeRequest(url);
                
                // Should get 403 Forbidden
                assert.strictEqual(
                    status,
                    403,
                    `${serverConfig.name}: Expected 403 Forbidden but got ${status}`
                );
                
                // Validate XML error response with MissingKey code
                const error = validateXmlErrorResponse(content, 'MissingKey', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned MissingKey error`);
                console.log(`  Error Code: ${error.code}`);
                console.log(`  Error Message: ${error.message}`);
            });
            
            it(`should return MissingKey error on ${serverConfig.name} when only Policy cookie provided`, async () => {
                const signer = signers[serverKey];
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Only send Policy cookie
                const partialCookieHeader = `CloudFront-Policy=${cookies['CloudFront-Policy']}`;
                
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                const { status, content } = await makeRequest(url, partialCookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'MissingKey', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned MissingKey for partial cookies`);
            });
            
            it(`should return MissingKey or MissingSignature error on ${serverConfig.name} when Signature cookie missing`, async () => {
                const signer = signers[serverKey];
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Send Policy and Key-Pair-Id but not Signature
                const partialCookieHeader = `CloudFront-Policy=${cookies['CloudFront-Policy']}; CloudFront-Key-Pair-Id=${cookies['CloudFront-Key-Pair-Id']}`;
                
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                const { status, content } = await makeRequest(url, partialCookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                // Server may return MissingKey or more specific MissingSignature
                const error = parseXmlError(content);
                assert.ok(
                    error && (error.code === 'MissingKey' || error.code === 'MissingSignature'),
                    `${serverConfig.name}: Expected MissingKey or MissingSignature error when Signature missing, got ${error?.code}`
                );
                
                console.log(`✓ ${serverConfig.name}: Correctly returned ${error.code} when Signature missing`);
            });
        }
    });

    // =========================================================================
    // 2. Expired Cookie (AccessDenied Error)
    // =========================================================================
    describe('2. Expired Cookie (AccessDenied)', () => {
        for (const [serverKey, serverConfig] of Object.entries(SERVERS)) {
            it(`should return AccessDenied error on ${serverConfig.name} when cookie is expired`, async () => {
                const signer = signers[serverKey];
                
                // Generate cookies that expired 60 seconds ago
                const expiredCookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: -60
                });
                
                const cookieHeader = buildCookieHeader(expiredCookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                console.log(`Testing expired cookie on ${serverConfig.name}: ${url}`);
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                // Should get 403 Forbidden
                assert.strictEqual(
                    status,
                    403,
                    `${serverConfig.name}: Expected 403 Forbidden but got ${status}`
                );
                
                // Validate XML error response with AccessDenied code
                const error = validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for expired cookie`);
                console.log(`  Error Code: ${error.code}`);
                console.log(`  Error Message: ${error.message}`);
            });
            
            it(`should return AccessDenied error on ${serverConfig.name} when cookie expired 1 hour ago`, async () => {
                const signer = signers[serverKey];
                
                // Generate cookies that expired 1 hour ago
                const expiredCookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: -3600
                });
                
                const cookieHeader = buildCookieHeader(expiredCookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for cookie expired 1 hour ago`);
            });
        }
    });

    // =========================================================================
    // 3. Invalid/Tampered Signature (AccessDenied Error)
    // =========================================================================
    describe('3. Invalid/Tampered Signature (AccessDenied)', () => {
        for (const [serverKey, serverConfig] of Object.entries(SERVERS)) {
            it(`should return AccessDenied error on ${serverConfig.name} when signature is tampered`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Tamper with the signature
                const originalSig = cookies['CloudFront-Signature'];
                cookies['CloudFront-Signature'] = 'TAMPERED' + originalSig.substring(8);
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                console.log(`Testing tampered signature on ${serverConfig.name}: ${url}`);
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                // Should get 403 Forbidden
                assert.strictEqual(
                    status,
                    403,
                    `${serverConfig.name}: Expected 403 Forbidden but got ${status}`
                );
                
                // Validate XML error response with AccessDenied code
                const error = validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for tampered signature`);
                console.log(`  Error Code: ${error.code}`);
                console.log(`  Error Message: ${error.message}`);
            });
            
            it(`should return AccessDenied or MalformedSignature error on ${serverConfig.name} when signature is completely invalid`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Replace signature with completely invalid value (not valid base64)
                cookies['CloudFront-Signature'] = 'COMPLETELY_INVALID_SIGNATURE_VALUE';
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                // Server may return AccessDenied or more specific MalformedSignature for invalid base64
                const error = parseXmlError(content);
                assert.ok(
                    error && (error.code === 'AccessDenied' || error.code === 'MalformedSignature'),
                    `${serverConfig.name}: Expected AccessDenied or MalformedSignature for completely invalid signature, got ${error?.code}`
                );
                
                console.log(`✓ ${serverConfig.name}: Correctly returned ${error.code} for completely invalid signature`);
            });
            
            it(`should return AccessDenied error on ${serverConfig.name} when signature has single character changed`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Change a single character in the middle of the signature
                const sig = cookies['CloudFront-Signature'];
                const midPoint = Math.floor(sig.length / 2);
                const changedChar = sig[midPoint] === 'A' ? 'B' : 'A';
                cookies['CloudFront-Signature'] = sig.substring(0, midPoint) + changedChar + sig.substring(midPoint + 1);
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for single character change in signature`);
            });
        }
    });

    // =========================================================================
    // 4. Path Not Matching (AccessDenied Error)
    // =========================================================================
    describe('4. Path Not Matching (AccessDenied)', () => {
        for (const [serverKey, serverConfig] of Object.entries(SERVERS)) {
            it(`should return AccessDenied error on ${serverConfig.name} when path does not match policy`, async () => {
                const signer = signers[serverKey];
                
                // Generate cookies for a specific path that doesn't match the request
                const cookies = signer.generateSignedCookies('/other-path/*', {
                    expireSeconds: 3600
                });
                
                const cookieHeader = buildCookieHeader(cookies);
                // Request a different path than what's in the policy
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                console.log(`Testing path mismatch on ${serverConfig.name}: ${url}`);
                console.log(`  Policy path: /other-path/*`);
                console.log(`  Request path: ${TEST_FILE_PATH}`);
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                // Should get 403 Forbidden
                assert.strictEqual(
                    status,
                    403,
                    `${serverConfig.name}: Expected 403 Forbidden but got ${status}`
                );
                
                // Validate XML error response with AccessDenied code
                const error = validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for path mismatch`);
                console.log(`  Error Code: ${error.code}`);
                console.log(`  Error Message: ${error.message}`);
            });
            
            it(`should return AccessDenied error on ${serverConfig.name} when accessing parent directory`, async () => {
                const signer = signers[serverKey];
                
                // Generate cookies for a subdirectory
                const cookies = signer.generateSignedCookies('/private/subdir/*', {
                    expireSeconds: 3600
                });
                
                const cookieHeader = buildCookieHeader(cookies);
                // Request a file in parent directory
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied when accessing parent directory`);
            });
            
            it(`should return AccessDenied error on ${serverConfig.name} when path is completely different`, async () => {
                const signer = signers[serverKey];
                
                // Generate cookies for a completely different path
                const cookies = signer.generateSignedCookies('/public/files/*', {
                    expireSeconds: 3600
                });
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'AccessDenied', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned AccessDenied for completely different path`);
            });
        }
    });

    // =========================================================================
    // 5. Invalid Key-Pair-Id (InvalidKey Error)
    // =========================================================================
    describe('5. Invalid Key-Pair-Id (InvalidKey)', () => {
        for (const [serverKey, serverConfig] of Object.entries(SERVERS)) {
            it(`should return InvalidKey error on ${serverConfig.name} when Key-Pair-Id is invalid`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Replace Key-Pair-Id with invalid value
                cookies['CloudFront-Key-Pair-Id'] = 'KINVALIDKEYID';
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                console.log(`Testing invalid Key-Pair-Id on ${serverConfig.name}: ${url}`);
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                // Should get 403 Forbidden
                assert.strictEqual(
                    status,
                    403,
                    `${serverConfig.name}: Expected 403 Forbidden but got ${status}`
                );
                
                // Validate XML error response with InvalidKey code
                const error = validateXmlErrorResponse(content, 'InvalidKey', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned InvalidKey for invalid Key-Pair-Id`);
                console.log(`  Error Code: ${error.code}`);
                console.log(`  Error Message: ${error.message}`);
            });
            
            it(`should return InvalidKey error on ${serverConfig.name} when Key-Pair-Id is empty`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Set Key-Pair-Id to empty string
                cookies['CloudFront-Key-Pair-Id'] = '';
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                // Empty Key-Pair-Id might be treated as MissingKey or InvalidKey
                const error = parseXmlError(content);
                assert.ok(
                    error && (error.code === 'InvalidKey' || error.code === 'MissingKey'),
                    `${serverConfig.name}: Expected InvalidKey or MissingKey error for empty Key-Pair-Id`
                );
                
                console.log(`✓ ${serverConfig.name}: Correctly returned ${error.code} for empty Key-Pair-Id`);
            });
            
            it(`should return InvalidKey error on ${serverConfig.name} when using wrong server's Key-Pair-Id`, async () => {
                const signer = signers[serverKey];
                
                // Generate valid cookies
                const cookies = signer.generateSignedCookies(TEST_WILDCARD_PATH, {
                    expireSeconds: 3600
                });
                
                // Use the other server's Key-Pair-Id
                const otherServerKey = serverKey === 'js' ? 'go' : 'js';
                cookies['CloudFront-Key-Pair-Id'] = SERVERS[otherServerKey].keyPairId;
                
                const cookieHeader = buildCookieHeader(cookies);
                const url = `https://${serverConfig.domain}${TEST_FILE_PATH}`;
                
                const { status, content } = await makeRequest(url, cookieHeader);
                
                assert.strictEqual(status, 403, `${serverConfig.name}: Expected 403 Forbidden`);
                validateXmlErrorResponse(content, 'InvalidKey', serverConfig.name);
                
                console.log(`✓ ${serverConfig.name}: Correctly returned InvalidKey when using other server's Key-Pair-Id`);
            });
        }
    });

    // =========================================================================
    // 6. Cross-Server Error Response Consistency
    // =========================================================================
    describe('6. Cross-Server Error Response Consistency', () => {
        it('should return consistent MissingKey error format from both servers', async () => {
            const jsUrl = `https://${SERVERS.js.domain}${TEST_FILE_PATH}`;
            const goUrl = `https://${SERVERS.go.domain}${TEST_FILE_PATH}`;
            
            const [jsResponse, goResponse] = await Promise.all([
                makeRequest(jsUrl),
                makeRequest(goUrl)
            ]);
            
            // Both should return 403
            assert.strictEqual(jsResponse.status, 403, 'JS Server should return 403');
            assert.strictEqual(goResponse.status, 403, 'Go Server should return 403');
            
            // Parse both error responses
            const jsError = parseXmlError(jsResponse.content);
            const goError = parseXmlError(goResponse.content);
            
            // Both should have MissingKey error code
            assert.strictEqual(jsError.code, 'MissingKey', 'JS Server should return MissingKey');
            assert.strictEqual(goError.code, 'MissingKey', 'Go Server should return MissingKey');
            
            console.log('✓ Both servers return consistent MissingKey error format');
            console.log(`  JS Server: Code=${jsError.code}, Message=${jsError.message}`);
            console.log(`  Go Server: Code=${goError.code}, Message=${goError.message}`);
        });
        
        it('should return consistent AccessDenied error format from both servers for expired cookies', async () => {
            // Generate expired cookies for both servers
            const jsExpiredCookies = signers.js.generateSignedCookies(TEST_WILDCARD_PATH, {
                expireSeconds: -60
            });
            const goExpiredCookies = signers.go.generateSignedCookies(TEST_WILDCARD_PATH, {
                expireSeconds: -60
            });
            
            const jsUrl = `https://${SERVERS.js.domain}${TEST_FILE_PATH}`;
            const goUrl = `https://${SERVERS.go.domain}${TEST_FILE_PATH}`;
            
            const [jsResponse, goResponse] = await Promise.all([
                makeRequest(jsUrl, buildCookieHeader(jsExpiredCookies)),
                makeRequest(goUrl, buildCookieHeader(goExpiredCookies))
            ]);
            
            // Both should return 403
            assert.strictEqual(jsResponse.status, 403, 'JS Server should return 403');
            assert.strictEqual(goResponse.status, 403, 'Go Server should return 403');
            
            // Parse both error responses
            const jsError = parseXmlError(jsResponse.content);
            const goError = parseXmlError(goResponse.content);
            
            // Both should have AccessDenied error code
            assert.strictEqual(jsError.code, 'AccessDenied', 'JS Server should return AccessDenied');
            assert.strictEqual(goError.code, 'AccessDenied', 'Go Server should return AccessDenied');
            
            console.log('✓ Both servers return consistent AccessDenied error format for expired cookies');
            console.log(`  JS Server: Code=${jsError.code}, Message=${jsError.message}`);
            console.log(`  Go Server: Code=${goError.code}, Message=${goError.message}`);
        });
        
        it('should return consistent InvalidKey error format from both servers', async () => {
            // Generate cookies with invalid Key-Pair-Id for both servers
            const jsCookies = signers.js.generateSignedCookies(TEST_WILDCARD_PATH, {
                expireSeconds: 3600
            });
            const goCookies = signers.go.generateSignedCookies(TEST_WILDCARD_PATH, {
                expireSeconds: 3600
            });
            
            jsCookies['CloudFront-Key-Pair-Id'] = 'KINVALIDKEYID';
            goCookies['CloudFront-Key-Pair-Id'] = 'KINVALIDKEYID';
            
            const jsUrl = `https://${SERVERS.js.domain}${TEST_FILE_PATH}`;
            const goUrl = `https://${SERVERS.go.domain}${TEST_FILE_PATH}`;
            
            const [jsResponse, goResponse] = await Promise.all([
                makeRequest(jsUrl, buildCookieHeader(jsCookies)),
                makeRequest(goUrl, buildCookieHeader(goCookies))
            ]);
            
            // Both should return 403
            assert.strictEqual(jsResponse.status, 403, 'JS Server should return 403');
            assert.strictEqual(goResponse.status, 403, 'Go Server should return 403');
            
            // Parse both error responses
            const jsError = parseXmlError(jsResponse.content);
            const goError = parseXmlError(goResponse.content);
            
            // Both should have InvalidKey error code
            assert.strictEqual(jsError.code, 'InvalidKey', 'JS Server should return InvalidKey');
            assert.strictEqual(goError.code, 'InvalidKey', 'Go Server should return InvalidKey');
            
            console.log('✓ Both servers return consistent InvalidKey error format');
            console.log(`  JS Server: Code=${jsError.code}, Message=${jsError.message}`);
            console.log(`  Go Server: Code=${goError.code}, Message=${goError.message}`);
        });
    });
});


// Run tests if executed directly
if (require.main === module) {
    console.log('Running E2E Error Scenario Tests');
    console.log('=================================');
    console.log('');
    console.log('Server Configurations:');
    console.log(`  JS Server: ${SERVERS.js.domain} (Key-Pair-Id: ${SERVERS.js.keyPairId})`);
    console.log(`  Go Server: ${SERVERS.go.domain} (Key-Pair-Id: ${SERVERS.go.keyPairId})`);
    console.log('');
    console.log('Error Scenarios:');
    console.log('  1. No Cookie Access (MissingKey)');
    console.log('  2. Expired Cookie (AccessDenied)');
    console.log('  3. Invalid/Tampered Signature (AccessDenied)');
    console.log('  4. Path Not Matching (AccessDenied)');
    console.log('  5. Invalid Key-Pair-Id (InvalidKey)');
    console.log('  6. Cross-Server Error Response Consistency');
    console.log('');
}
