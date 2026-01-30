/**
 * 认证服务器测试
 * 
 * Tests for Requirements:
 * - 4.1: 验证用户凭据
 * - 4.2: 成功时生成签名 Cookie 并通过 Set-Cookie 响应头返回
 * - 4.3: 失败时返回 401 状态码和错误消息
 * - 4.4: 根据用户权限设置适当的资源路径和过期时间
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { createServer, validateCredentials, TEST_USERS, handleHealth } = require('../src/server/index.js');

/**
 * 发送 HTTP 请求的辅助函数
 */
function makeRequest(server, method, path, body = null) {
    return new Promise((resolve, reject) => {
        const address = server.address();
        const options = {
            hostname: 'localhost',
            port: address.port,
            path,
            method,
            headers: {
                'Content-Type': 'application/json'
            }
        };
        
        const req = http.request(options, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                try {
                    resolve({
                        statusCode: res.statusCode,
                        headers: res.headers,
                        body: data ? JSON.parse(data) : {}
                    });
                } catch (e) {
                    resolve({
                        statusCode: res.statusCode,
                        headers: res.headers,
                        body: data
                    });
                }
            });
        });
        
        req.on('error', reject);
        
        if (body) {
            req.write(JSON.stringify(body));
        }
        req.end();
    });
}

describe('Auth Server - validateCredentials', () => {
    it('should return user info for valid credentials', () => {
        const result = validateCredentials('admin', 'admin123');
        assert.ok(result);
        assert.strictEqual(result.username, 'admin');
        assert.strictEqual(result.resourcePath, '/private/*');
        assert.strictEqual(result.expireSeconds, 7200);
    });
    
    it('should return null for invalid username', () => {
        const result = validateCredentials('nonexistent', 'password');
        assert.strictEqual(result, null);
    });
    
    it('should return null for invalid password', () => {
        const result = validateCredentials('admin', 'wrongpassword');
        assert.strictEqual(result, null);
    });
    
    it('should return null for empty credentials', () => {
        assert.strictEqual(validateCredentials('', ''), null);
        assert.strictEqual(validateCredentials(null, null), null);
        assert.strictEqual(validateCredentials(undefined, undefined), null);
    });
});

describe('Auth Server - POST /login', () => {
    let server;
    
    before((done) => {
        server = createServer();
        server.listen(0, done); // Use random available port
    });
    
    after((done) => {
        server.close(done);
    });
    
    it('should return 200 and Set-Cookie headers for valid credentials (Req 4.1, 4.2)', async () => {
        const response = await makeRequest(server, 'POST', '/login', {
            username: 'admin',
            password: 'admin123'
        });
        
        assert.strictEqual(response.statusCode, 200);
        assert.strictEqual(response.body.success, true);
        assert.ok(response.body.message.includes('admin'));
        assert.ok(response.body.expiresAt);
        assert.strictEqual(response.body.resourcePath, '/private/*');
        
        // Verify Set-Cookie headers are present (Req 4.2)
        const setCookieHeaders = response.headers['set-cookie'];
        assert.ok(setCookieHeaders, 'Set-Cookie headers should be present');
        assert.ok(Array.isArray(setCookieHeaders), 'Set-Cookie should be an array');
        assert.strictEqual(setCookieHeaders.length, 3, 'Should have 3 Set-Cookie headers');
        
        // Verify cookie names
        const cookieNames = setCookieHeaders.map(c => c.split('=')[0]);
        assert.ok(cookieNames.includes('CloudFront-Policy'));
        assert.ok(cookieNames.includes('CloudFront-Signature'));
        assert.ok(cookieNames.includes('CloudFront-Key-Pair-Id'));
        
        // Verify cookie attributes
        setCookieHeaders.forEach(cookie => {
            assert.ok(cookie.includes('Secure'), 'Cookie should have Secure attribute');
            assert.ok(cookie.includes('HttpOnly'), 'Cookie should have HttpOnly attribute');
            assert.ok(cookie.includes('SameSite=None'), 'Cookie should have SameSite=None attribute');
        });
    });
    
    it('should return 401 for invalid credentials (Req 4.3)', async () => {
        const response = await makeRequest(server, 'POST', '/login', {
            username: 'admin',
            password: 'wrongpassword'
        });
        
        assert.strictEqual(response.statusCode, 401);
        assert.strictEqual(response.body.success, false);
        assert.strictEqual(response.body.message, 'Invalid credentials');
    });
    
    it('should return 401 for non-existent user (Req 4.3)', async () => {
        const response = await makeRequest(server, 'POST', '/login', {
            username: 'nonexistent',
            password: 'password'
        });
        
        assert.strictEqual(response.statusCode, 401);
        assert.strictEqual(response.body.success, false);
    });
    
    it('should return 400 for missing username', async () => {
        const response = await makeRequest(server, 'POST', '/login', {
            password: 'password'
        });
        
        assert.strictEqual(response.statusCode, 400);
        assert.strictEqual(response.body.success, false);
        assert.ok(response.body.message.includes('Missing'));
    });
    
    it('should return 400 for missing password', async () => {
        const response = await makeRequest(server, 'POST', '/login', {
            username: 'admin'
        });
        
        assert.strictEqual(response.statusCode, 400);
        assert.strictEqual(response.body.success, false);
    });
    
    it('should set different resource paths based on user permissions (Req 4.4)', async () => {
        // Test admin user
        const adminResponse = await makeRequest(server, 'POST', '/login', {
            username: 'admin',
            password: 'admin123'
        });
        assert.strictEqual(adminResponse.body.resourcePath, '/private/*');
        
        // Test regular user
        const userResponse = await makeRequest(server, 'POST', '/login', {
            username: 'user',
            password: 'user123'
        });
        assert.strictEqual(userResponse.body.resourcePath, '/private/public/*');
        
        // Test guest user
        const guestResponse = await makeRequest(server, 'POST', '/login', {
            username: 'guest',
            password: 'guest123'
        });
        assert.strictEqual(guestResponse.body.resourcePath, '/private/guest/*');
    });
    
    it('should set different expire times based on user permissions (Req 4.4)', async () => {
        const now = Math.floor(Date.now() / 1000);
        
        // Admin gets 2 hours
        const adminResponse = await makeRequest(server, 'POST', '/login', {
            username: 'admin',
            password: 'admin123'
        });
        const adminExpiry = adminResponse.body.expiresAt - now;
        assert.ok(adminExpiry >= 7190 && adminExpiry <= 7210, `Admin expiry should be ~7200s, got ${adminExpiry}`);
        
        // Guest gets 30 minutes
        const guestResponse = await makeRequest(server, 'POST', '/login', {
            username: 'guest',
            password: 'guest123'
        });
        const guestExpiry = guestResponse.body.expiresAt - now;
        assert.ok(guestExpiry >= 1790 && guestExpiry <= 1810, `Guest expiry should be ~1800s, got ${guestExpiry}`);
    });
    
    it('should return 404 for unknown endpoints', async () => {
        const response = await makeRequest(server, 'GET', '/unknown');
        assert.strictEqual(response.statusCode, 404);
    });
    
    it('should handle OPTIONS request for CORS', async () => {
        const response = await makeRequest(server, 'OPTIONS', '/login');
        assert.strictEqual(response.statusCode, 204);
        assert.ok(response.headers['access-control-allow-origin']);
        assert.ok(response.headers['access-control-allow-methods']);
    });
});


describe('Auth Server - GET /health (Req 4.5)', () => {
    let server;
    
    before((done) => {
        server = createServer();
        server.listen(0, done); // Use random available port
    });
    
    after((done) => {
        server.close(done);
    });
    
    it('should return 200 with healthy status (Req 4.5)', async () => {
        const response = await makeRequest(server, 'GET', '/health');
        
        assert.strictEqual(response.statusCode, 200);
        assert.strictEqual(response.body.status, 'healthy');
        assert.ok(response.body.timestamp, 'Response should include timestamp');
        assert.strictEqual(typeof response.body.timestamp, 'number', 'Timestamp should be a number');
    });
    
    it('should return timestamp close to current time', async () => {
        const beforeRequest = Date.now();
        const response = await makeRequest(server, 'GET', '/health');
        const afterRequest = Date.now();
        
        assert.ok(
            response.body.timestamp >= beforeRequest && response.body.timestamp <= afterRequest,
            'Timestamp should be within request time window'
        );
    });
    
    it('should include CORS headers in health response (Req 4.6)', async () => {
        const response = await makeRequest(server, 'GET', '/health');
        
        assert.strictEqual(response.statusCode, 200);
        assert.ok(response.headers['access-control-allow-origin'], 'Should have Access-Control-Allow-Origin header');
        assert.ok(response.headers['access-control-allow-methods'], 'Should have Access-Control-Allow-Methods header');
        assert.ok(response.headers['access-control-allow-headers'], 'Should have Access-Control-Allow-Headers header');
        assert.ok(response.headers['access-control-allow-credentials'], 'Should have Access-Control-Allow-Credentials header');
    });
});

describe('Auth Server - CORS Headers (Req 4.6)', () => {
    let server;
    
    before((done) => {
        server = createServer();
        server.listen(0, done);
    });
    
    after((done) => {
        server.close(done);
    });
    
    it('should set CORS headers on all responses', async () => {
        // Test on health endpoint
        const healthResponse = await makeRequest(server, 'GET', '/health');
        assert.strictEqual(healthResponse.headers['access-control-allow-origin'], '*');
        assert.ok(healthResponse.headers['access-control-allow-methods'].includes('POST'));
        assert.ok(healthResponse.headers['access-control-allow-methods'].includes('GET'));
        assert.ok(healthResponse.headers['access-control-allow-headers'].includes('Content-Type'));
        assert.strictEqual(healthResponse.headers['access-control-allow-credentials'], 'true');
        
        // Test on login endpoint (error response)
        const loginResponse = await makeRequest(server, 'POST', '/login', {
            username: 'invalid',
            password: 'invalid'
        });
        assert.strictEqual(loginResponse.headers['access-control-allow-origin'], '*');
        assert.ok(loginResponse.headers['access-control-allow-methods'].includes('POST'));
        
        // Test on 404 response
        const notFoundResponse = await makeRequest(server, 'GET', '/nonexistent');
        assert.strictEqual(notFoundResponse.headers['access-control-allow-origin'], '*');
    });
    
    it('should handle OPTIONS preflight request correctly (Req 4.6)', async () => {
        const response = await makeRequest(server, 'OPTIONS', '/health');
        
        assert.strictEqual(response.statusCode, 204);
        assert.strictEqual(response.headers['access-control-allow-origin'], '*');
        assert.ok(response.headers['access-control-allow-methods'].includes('POST'));
        assert.ok(response.headers['access-control-allow-methods'].includes('GET'));
        assert.ok(response.headers['access-control-allow-methods'].includes('OPTIONS'));
        assert.ok(response.headers['access-control-allow-headers'].includes('Content-Type'));
        assert.strictEqual(response.headers['access-control-allow-credentials'], 'true');
    });
});
