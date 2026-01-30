/**
 * 端到端测试脚本
 * 运行: node scripts/test-e2e.js
 * 
 * 可选参数:
 *   --success-only    只运行成功场景测试 (任务 11.3)
 *   --error-only      只运行错误场景测试 (任务 11.4)
 *   --verbose         显示详细输出
 */

const https = require('https');
const dns = require('dns');
const CloudFrontCookieSigner = require('../src/lib/cookie-signer');
const config = require('../src/config');

// 解析命令行参数
const args = process.argv.slice(2);
const successOnly = args.includes('--success-only');
const errorOnly = args.includes('--error-only');
const verbose = args.includes('--verbose');

/**
 * 检查 CloudFront 分发是否已部署并可访问
 * @returns {Promise<{deployed: boolean, message: string}>}
 */
async function checkCloudFrontDeployment() {
    const domain = config.CLOUDFRONT_DOMAIN;
    
    // 检查域名是否配置
    if (!domain || domain === 'your-cloudfront-domain.cloudfront.net') {
        return {
            deployed: false,
            message: 'CloudFront 域名未配置。请在 src/config/index.js 或环境变量 CLOUDFRONT_DOMAIN 中设置正确的域名。'
        };
    }

    // 检查 DNS 解析
    return new Promise((resolve) => {
        dns.lookup(domain, (err) => {
            if (err) {
                resolve({
                    deployed: false,
                    message: `无法解析 CloudFront 域名 "${domain}"。\n` +
                             `请确保:\n` +
                             `  1. CloudFront 分发已部署 (运行 npm run deploy)\n` +
                             `  2. 域名配置正确\n` +
                             `  3. DNS 已传播完成`
                });
            } else {
                resolve({
                    deployed: true,
                    message: `CloudFront 域名 "${domain}" 已解析成功`
                });
            }
        });
    });
}

/**
 * 发送 HTTP 请求到 CloudFront
 * @param {string} url - 请求 URL
 * @param {Object|null} cookies - 签名 Cookie 对象
 * @returns {Promise<{statusCode: number, headers: Object, body: string}>}
 */
async function makeRequest(url, cookies = null) {
    return new Promise((resolve, reject) => {
        const urlObj = new URL(url);
        const options = {
            hostname: urlObj.hostname,
            path: urlObj.pathname + urlObj.search,
            method: 'GET',
            headers: {},
            timeout: 10000 // 10 秒超时
        };

        if (cookies) {
            const cookieStr = Object.entries(cookies)
                .map(([k, v]) => `${k}=${v}`)
                .join('; ');
            options.headers['Cookie'] = cookieStr;
        }

        if (verbose) {
            console.log(`   [DEBUG] 请求: ${options.method} ${url}`);
            if (cookies) {
                console.log(`   [DEBUG] Cookie: ${Object.keys(cookies).join(', ')}`);
            }
        }

        const req = https.request(options, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                if (verbose) {
                    console.log(`   [DEBUG] 响应状态: ${res.statusCode}`);
                    console.log(`   [DEBUG] 响应头: ${JSON.stringify(res.headers, null, 2)}`);
                }
                resolve({
                    statusCode: res.statusCode,
                    headers: res.headers,
                    body: data
                });
            });
        });

        req.on('error', (err) => {
            reject(new Error(`请求失败: ${err.message}`));
        });

        req.on('timeout', () => {
            req.destroy();
            reject(new Error('请求超时 (10秒)'));
        });

        req.end();
    });
}

/**
 * 测试结果对象
 */
class TestResult {
    constructor(name) {
        this.name = name;
        this.passed = false;
        this.error = null;
        this.details = {};
    }

    pass(details = {}) {
        this.passed = true;
        this.details = details;
        return this;
    }

    fail(error, details = {}) {
        this.passed = false;
        this.error = error;
        this.details = details;
        return this;
    }
}

/**
 * 任务 11.3: 端到端测试 - 成功场景
 * - 生成签名 Cookie
 * - 使用签名 Cookie 访问私有资源
 * - 验证返回正确内容
 */
async function testSuccessScenario(signer, baseUrl) {
    console.log('\n📌 测试: 使用有效签名 Cookie 访问私有资源 (任务 11.3)');
    console.log('   描述: 生成签名 Cookie，访问私有资源，验证返回正确内容');
    
    const result = new TestResult('成功场景测试');
    
    try {
        // 步骤 1: 生成签名 Cookie
        console.log('\n   步骤 1: 生成签名 Cookie');
        const resourcePath = '/private/*';
        const cookies = signer.generateSignedCookies(resourcePath, { 
            expireSeconds: 3600 // 1 小时有效期
        });
        
        // 验证 Cookie 结构
        const requiredCookies = ['CloudFront-Policy', 'CloudFront-Signature', 'CloudFront-Key-Pair-Id'];
        const missingCookies = requiredCookies.filter(name => !cookies[name]);
        
        if (missingCookies.length > 0) {
            return result.fail(`签名 Cookie 缺少必需字段: ${missingCookies.join(', ')}`);
        }
        
        console.log(`   ✓ 已生成签名 Cookie:`);
        console.log(`     - CloudFront-Policy: ${cookies['CloudFront-Policy'].substring(0, 50)}...`);
        console.log(`     - CloudFront-Signature: ${cookies['CloudFront-Signature'].substring(0, 50)}...`);
        console.log(`     - CloudFront-Key-Pair-Id: ${cookies['CloudFront-Key-Pair-Id']}`);
        
        // 步骤 2: 使用签名 Cookie 访问私有资源
        console.log('\n   步骤 2: 使用签名 Cookie 访问私有资源');
        const testUrl = `${baseUrl}/private/secret.json`;
        console.log(`   请求 URL: ${testUrl}`);
        
        const response = await makeRequest(testUrl, cookies);
        
        console.log(`   响应状态码: ${response.statusCode}`);
        
        // 步骤 3: 验证返回正确内容
        console.log('\n   步骤 3: 验证返回正确内容');
        
        // 验证状态码
        if (response.statusCode !== 200) {
            console.log(`   ✗ 预期状态码 200，实际: ${response.statusCode}`);
            console.log(`   响应内容: ${response.body.substring(0, 200)}`);
            return result.fail(`预期状态码 200，实际: ${response.statusCode}`, {
                statusCode: response.statusCode,
                body: response.body
            });
        }
        console.log(`   ✓ 状态码正确: 200`);
        
        // 验证响应内容
        let bodyContent;
        try {
            bodyContent = JSON.parse(response.body);
            console.log(`   ✓ 响应内容是有效的 JSON`);
        } catch (e) {
            // 如果不是 JSON，也可以接受其他内容类型
            bodyContent = response.body;
            console.log(`   ✓ 响应内容: ${response.body.substring(0, 100)}${response.body.length > 100 ? '...' : ''}`);
        }
        
        // 验证响应不为空
        if (!response.body || response.body.trim() === '') {
            return result.fail('响应内容为空');
        }
        console.log(`   ✓ 响应内容不为空 (${response.body.length} 字节)`);
        
        // 验证 Content-Type 头
        const contentType = response.headers['content-type'];
        if (contentType) {
            console.log(`   ✓ Content-Type: ${contentType}`);
        }
        
        return result.pass({
            statusCode: response.statusCode,
            contentType: contentType,
            bodyLength: response.body.length,
            body: typeof bodyContent === 'object' ? bodyContent : response.body.substring(0, 200)
        });
        
    } catch (error) {
        console.log(`   ✗ 错误: ${error.message}`);
        return result.fail(error.message);
    }
}

/**
 * 任务 11.4: 端到端测试 - 错误场景
 */
async function testErrorScenarios(signer, baseUrl) {
    const results = [];
    
    // 测试 1: 无 Cookie 访问 (MissingKey)
    console.log('\n📌 测试: 无 Cookie 访问私有资源 (MissingKey)');
    const result1 = new TestResult('无 Cookie 访问');
    try {
        const res = await makeRequest(`${baseUrl}/private/secret.json`);
        console.log(`   状态码: ${res.statusCode}`);
        console.log(`   预期: 403 (MissingKey)`);
        
        if (res.statusCode === 403) {
            console.log(`   ✓ 测试通过`);
            result1.pass({ statusCode: res.statusCode });
        } else {
            console.log(`   ✗ 测试失败`);
            result1.fail(`预期状态码 403，实际: ${res.statusCode}`);
        }
    } catch (e) {
        console.log(`   ✗ 错误: ${e.message}`);
        result1.fail(e.message);
    }
    results.push(result1);

    // 测试 2: 过期 Cookie (AccessDenied)
    console.log('\n📌 测试: 使用过期签名 Cookie 访问 (AccessDenied)');
    const result2 = new TestResult('过期 Cookie 访问');
    try {
        const expiredCookies = signer.generateSignedCookies('/private/*', { expireSeconds: -10 });
        const res = await makeRequest(`${baseUrl}/private/secret.json`, expiredCookies);
        console.log(`   状态码: ${res.statusCode}`);
        console.log(`   预期: 403 (AccessDenied)`);
        
        if (res.statusCode === 403) {
            console.log(`   ✓ 测试通过`);
            result2.pass({ statusCode: res.statusCode });
        } else {
            console.log(`   ✗ 测试失败`);
            result2.fail(`预期状态码 403，实际: ${res.statusCode}`);
        }
    } catch (e) {
        console.log(`   ✗ 错误: ${e.message}`);
        result2.fail(e.message);
    }
    results.push(result2);

    // 测试 3: 路径不匹配 (AccessDenied)
    console.log('\n📌 测试: 路径不匹配 (AccessDenied)');
    const result3 = new TestResult('路径不匹配');
    try {
        const limitedCookies = signer.generateSignedCookies('/video/*', { expireSeconds: 3600 });
        const res = await makeRequest(`${baseUrl}/private/secret.json`, limitedCookies);
        console.log(`   状态码: ${res.statusCode}`);
        console.log(`   预期: 403 (AccessDenied)`);
        
        if (res.statusCode === 403) {
            console.log(`   ✓ 测试通过`);
            result3.pass({ statusCode: res.statusCode });
        } else {
            console.log(`   ✗ 测试失败`);
            result3.fail(`预期状态码 403，实际: ${res.statusCode}`);
        }
    } catch (e) {
        console.log(`   ✗ 错误: ${e.message}`);
        result3.fail(e.message);
    }
    results.push(result3);

    return results;
}

/**
 * 打印测试摘要
 */
function printSummary(results) {
    console.log('\n' + '='.repeat(60));
    console.log('测试摘要');
    console.log('='.repeat(60));
    
    const passed = results.filter(r => r.passed).length;
    const failed = results.filter(r => !r.passed).length;
    
    results.forEach(r => {
        const status = r.passed ? '✅ 通过' : '❌ 失败';
        console.log(`  ${status} - ${r.name}`);
        if (!r.passed && r.error) {
            console.log(`         原因: ${r.error}`);
        }
    });
    
    console.log('');
    console.log(`总计: ${results.length} 个测试, ${passed} 个通过, ${failed} 个失败`);
    console.log('='.repeat(60));
    
    return failed === 0;
}

/**
 * 主函数
 */
async function runTests() {
    console.log('='.repeat(60));
    console.log('CloudFront 签名 Cookie 端到端测试');
    console.log('='.repeat(60));
    console.log(`\n配置信息:`);
    console.log(`  CloudFront 域名: ${config.CLOUDFRONT_DOMAIN}`);
    console.log(`  Key-Pair-Id: ${config.KEY_PAIR_ID}`);
    console.log(`  私钥路径: ${config.PRIVATE_KEY_PATH}`);
    
    // 检查 CloudFront 部署状态
    console.log('\n检查 CloudFront 部署状态...');
    const deploymentCheck = await checkCloudFrontDeployment();
    
    if (!deploymentCheck.deployed) {
        console.log('\n❌ CloudFront 未部署或无法访问');
        console.log('');
        console.log(deploymentCheck.message);
        console.log('\n部署说明:');
        console.log('  1. 确保 AWS 凭证已配置');
        console.log('  2. 运行: npm run deploy');
        console.log('  3. 部署完成后，更新 src/config/index.js 中的 CLOUDFRONT_DOMAIN');
        console.log('  4. 重新运行此测试: npm run test:e2e');
        process.exit(1);
    }
    
    console.log(`✓ ${deploymentCheck.message}`);
    
    // 初始化签名器
    let signer;
    try {
        signer = new CloudFrontCookieSigner();
        console.log('✓ Cookie 签名器初始化成功');
    } catch (error) {
        console.log(`\n❌ Cookie 签名器初始化失败: ${error.message}`);
        if (error.details && error.details.suggestion) {
            console.log(`   建议: ${error.details.suggestion}`);
        }
        process.exit(1);
    }
    
    const baseUrl = `https://${config.CLOUDFRONT_DOMAIN}`;
    const results = [];
    
    // 运行测试
    if (!errorOnly) {
        // 任务 11.3: 成功场景测试
        const successResult = await testSuccessScenario(signer, baseUrl);
        results.push(successResult);
    }
    
    if (!successOnly) {
        // 任务 11.4: 错误场景测试
        const errorResults = await testErrorScenarios(signer, baseUrl);
        results.push(...errorResults);
    }
    
    // 打印摘要
    const allPassed = printSummary(results);
    
    process.exit(allPassed ? 0 : 1);
}

// 运行测试
runTests().catch(error => {
    console.error('\n❌ 测试执行失败:', error.message);
    process.exit(1);
});
