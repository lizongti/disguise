/**
 * 认证服务器 - 处理用户登录并颁发签名 Cookie
 * 
 * Validates: Requirements 4.1-4.6
 */

const http = require('http');
const path = require('path');

// 动态导入 cookie-signer，支持不同的部署场景
let CloudFrontCookieSigner;
try {
    // 尝试从 js-client 包导入
    CloudFrontCookieSigner = require('cloudfront-signed-cookie-client').CloudFrontCookieSigner;
} catch (e) {
    // 回退到相对路径导入（开发环境）
    CloudFrontCookieSigner = require('../../../js-client/src/cookie-signer');
}

// 默认配置
const DEFAULT_CONFIG = {
    domain: process.env.CLOUDFRONT_DOMAIN || 'd111111abcdef8.cloudfront.net',
    keyPairId: process.env.KEY_PAIR_ID || 'KXXXXXXXXXX',
    privateKeyPath: process.env.PRIVATE_KEY_PATH || path.join(__dirname, '../../../../shared/keys/private_key.pem')
};

// 测试用户数据 (生产环境应使用数据库)
const TEST_USERS = {
    'admin': {
        password: 'admin123',
        resourcePath: '/private/*',
        expireSeconds: 7200  // 2 hours
    },
    'user': {
        password: 'user123',
        resourcePath: '/private/public/*',
        expireSeconds: 3600  // 1 hour
    },
    'guest': {
        password: 'guest123',
        resourcePath: '/private/guest/*',
        expireSeconds: 1800  // 30 minutes
    }
};

/**
 * 验证用户凭据
 * Validates: Requirements 4.1
 * 
 * @param {string} username - 用户名
 * @param {string} password - 密码
 * @returns {object|null} - 用户信息或 null
 */
function validateCredentials(username, password) {
    const user = TEST_USERS[username];
    if (user && user.password === password) {
        return {
            username,
            resourcePath: user.resourcePath,
            expireSeconds: user.expireSeconds
        };
    }
    return null;
}

/**
 * 解析请求体 JSON
 * @param {http.IncomingMessage} req - HTTP 请求
 * @returns {Promise<object>} - 解析后的 JSON 对象
 */
function parseRequestBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', chunk => {
            body += chunk.toString();
        });
        req.on('end', () => {
            try {
                resolve(body ? JSON.parse(body) : {});
            } catch (e) {
                reject(new Error('Invalid JSON'));
            }
        });
        req.on('error', reject);
    });
}

/**
 * 发送 JSON 响应
 * Validates: Requirements 4.6
 * 
 * @param {http.ServerResponse} res - HTTP 响应
 * @param {number} statusCode - 状态码
 * @param {object} data - 响应数据
 * @param {string[]} [setCookieHeaders] - Set-Cookie 响应头数组
 */
function sendJsonResponse(res, statusCode, data, setCookieHeaders = []) {
    const headers = {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Credentials': 'true'
    };
    
    // 添加 Set-Cookie 响应头
    if (setCookieHeaders.length > 0) {
        headers['Set-Cookie'] = setCookieHeaders;
    }
    
    res.writeHead(statusCode, headers);
    res.end(JSON.stringify(data));
}

/**
 * 处理登录请求
 * Validates: Requirements 4.1, 4.2, 4.3, 4.4
 * 
 * POST /login
 * Request body: { username: string, password: string }
 * Success response: 200 { success: true, message: string, expiresAt: number }
 * Failure response: 401 { success: false, message: string }
 * 
 * @param {http.IncomingMessage} req - HTTP 请求
 * @param {http.ServerResponse} res - HTTP 响应
 * @param {Object} config - 配置对象
 */
async function handleLogin(req, res, config = DEFAULT_CONFIG) {
    try {
        const { username, password } = await parseRequestBody(req);
        
        // 验证必需字段
        if (!username || !password) {
            sendJsonResponse(res, 400, {
                success: false,
                message: 'Missing username or password'
            });
            return;
        }
        
        // 验证用户凭据 (Requirement 4.1)
        const user = validateCredentials(username, password);
        
        if (!user) {
            // 凭据无效，返回 401 (Requirement 4.3)
            console.log(`[LOGIN] Failed login attempt for user: ${username}`);
            sendJsonResponse(res, 401, {
                success: false,
                message: 'Invalid credentials'
            });
            return;
        }
        
        // 凭据有效，生成签名 Cookie (Requirement 4.2, 4.4)
        console.log(`[LOGIN] Successful login for user: ${username}`);
        
        const signer = new CloudFrontCookieSigner({
            domain: config.domain,
            keyPairId: config.keyPairId,
            privateKeyPath: config.privateKeyPath
        });
        
        const setCookieHeaders = signer.generateSetCookieHeaders(user.resourcePath, {
            expireSeconds: user.expireSeconds
        });
        
        const expiresAt = Math.floor(Date.now() / 1000) + user.expireSeconds;
        
        // 返回成功响应并设置 Set-Cookie 响应头 (Requirement 4.2)
        sendJsonResponse(res, 200, {
            success: true,
            message: `Welcome, ${username}!`,
            expiresAt,
            resourcePath: user.resourcePath
        }, setCookieHeaders);
        
    } catch (error) {
        console.error(`[LOGIN] Error: ${error.message}`);
        sendJsonResponse(res, 500, {
            success: false,
            message: 'Internal server error'
        });
    }
}

/**
 * 处理健康检查请求
 * Validates: Requirements 4.5
 * 
 * GET /health
 * Response: { status: 'healthy', timestamp: number }
 * 
 * @param {http.IncomingMessage} req - HTTP 请求
 * @param {http.ServerResponse} res - HTTP 响应
 */
function handleHealth(req, res) {
    console.log('[HEALTH] Health check requested');
    sendJsonResponse(res, 200, {
        status: 'healthy',
        timestamp: Date.now()
    });
}

/**
 * 创建 HTTP 服务器
 * Validates: Requirements 4.5, 4.6
 * 
 * @param {Object} [config=DEFAULT_CONFIG] - 配置对象
 * @returns {http.Server} - HTTP 服务器实例
 */
function createServer(config = DEFAULT_CONFIG) {
    const server = http.createServer(async (req, res) => {
        const { method, url } = req;
        console.log(`[${new Date().toISOString()}] ${method} ${url}`);
        
        // 处理 CORS 预检请求 (Requirement 4.6)
        if (method === 'OPTIONS') {
            sendJsonResponse(res, 204, {});
            return;
        }
        
        // 路由处理
        if (method === 'POST' && url === '/login') {
            await handleLogin(req, res, config);
        } else if (method === 'GET' && url === '/health') {
            // 健康检查端点 (Requirement 4.5)
            handleHealth(req, res);
        } else {
            sendJsonResponse(res, 404, {
                success: false,
                message: 'Not found'
            });
        }
    });
    
    return server;
}

/**
 * 启动服务器
 * @param {number} [port=3000] - 监听端口
 * @param {Object} [config=DEFAULT_CONFIG] - 配置对象
 * @returns {http.Server} - HTTP 服务器实例
 */
function startServer(port = 3000, config = DEFAULT_CONFIG) {
    const server = createServer(config);
    server.listen(port, () => {
        console.log(`Auth server listening on http://localhost:${port}`);
        console.log('Available endpoints:');
        console.log('  POST /login  - Authenticate and get signed cookies');
        console.log('  GET  /health - Health check endpoint');
    });
    return server;
}

// 如果直接运行此文件，启动服务器
if (require.main === module) {
    const port = parseInt(process.env.PORT) || 3000;
    startServer(port);
}

module.exports = {
    createServer,
    startServer,
    handleLogin,
    handleHealth,
    validateCredentials,
    sendJsonResponse,
    parseRequestBody,
    TEST_USERS,
    DEFAULT_CONFIG
};
