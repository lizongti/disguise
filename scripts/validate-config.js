/**
 * 部署前配置验证脚本
 * 运行: npm run validate
 * 
 * 验证内容:
 * 1. 检查密钥文件是否存在
 * 2. 验证密钥文件格式是否正确 (PEM 格式)
 * 3. 检查 AWS 凭证配置
 * 
 * Requirements: 6.6
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

// 配置路径
const keysDir = path.join(__dirname, '..', 'keys');
const privateKeyPath = path.join(keysDir, 'private_key.pem');
const publicKeyPath = path.join(keysDir, 'public_key.pem');

// 验证结果
let hasErrors = false;
const errors = [];
const warnings = [];
const successes = [];

/**
 * 记录成功信息
 */
function logSuccess(message) {
    successes.push(message);
}

/**
 * 记录错误信息
 */
function logError(message) {
    hasErrors = true;
    errors.push(message);
}

/**
 * 记录警告信息
 */
function logWarning(message) {
    warnings.push(message);
}

/**
 * 检查文件是否存在
 */
function checkFileExists(filePath, description) {
    if (fs.existsSync(filePath)) {
        logSuccess(`${description} 存在: ${filePath}`);
        return true;
    } else {
        logError(`${description} 不存在: ${filePath}`);
        return false;
    }
}

/**
 * 验证 PEM 格式
 * PEM 文件应该以 -----BEGIN 开头，以 -----END 结尾
 */
function validatePemFormat(filePath, keyType) {
    try {
        const content = fs.readFileSync(filePath, 'utf8').trim();
        
        // 检查私钥格式
        if (keyType === 'private') {
            const validHeaders = [
                '-----BEGIN PRIVATE KEY-----',
                '-----BEGIN RSA PRIVATE KEY-----',
                '-----BEGIN EC PRIVATE KEY-----'
            ];
            const validFooters = [
                '-----END PRIVATE KEY-----',
                '-----END RSA PRIVATE KEY-----',
                '-----END EC PRIVATE KEY-----'
            ];
            
            const hasValidHeader = validHeaders.some(header => content.startsWith(header));
            const hasValidFooter = validFooters.some(footer => content.endsWith(footer));
            
            if (hasValidHeader && hasValidFooter) {
                logSuccess(`私钥文件格式正确 (PEM 格式)`);
                return true;
            } else {
                logError(`私钥文件格式错误: 不是有效的 PEM 格式`);
                return false;
            }
        }
        
        // 检查公钥格式
        if (keyType === 'public') {
            const validHeaders = [
                '-----BEGIN PUBLIC KEY-----',
                '-----BEGIN RSA PUBLIC KEY-----'
            ];
            const validFooters = [
                '-----END PUBLIC KEY-----',
                '-----END RSA PUBLIC KEY-----'
            ];
            
            const hasValidHeader = validHeaders.some(header => content.startsWith(header));
            const hasValidFooter = validFooters.some(footer => content.endsWith(footer));
            
            if (hasValidHeader && hasValidFooter) {
                logSuccess(`公钥文件格式正确 (PEM 格式)`);
                return true;
            } else {
                logError(`公钥文件格式错误: 不是有效的 PEM 格式`);
                return false;
            }
        }
        
        return false;
    } catch (err) {
        logError(`读取密钥文件失败: ${err.message}`);
        return false;
    }
}

/**
 * 检查 AWS 凭证配置
 * 支持多种配置方式:
 * 1. 环境变量 (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)
 * 2. AWS CLI 配置文件 (~/.aws/credentials)
 * 3. AWS Profile
 */
function checkAwsCredentials() {
    // 检查环境变量
    const hasEnvCredentials = process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY;
    
    if (hasEnvCredentials) {
        logSuccess('AWS 凭证已通过环境变量配置');
        return true;
    }
    
    // 检查 AWS CLI 配置
    const homeDir = process.env.HOME || process.env.USERPROFILE;
    const awsCredentialsPath = path.join(homeDir, '.aws', 'credentials');
    const awsConfigPath = path.join(homeDir, '.aws', 'config');
    
    const hasCredentialsFile = fs.existsSync(awsCredentialsPath);
    const hasConfigFile = fs.existsSync(awsConfigPath);
    
    if (hasCredentialsFile || hasConfigFile) {
        // 尝试使用 AWS CLI 验证凭证
        try {
            const profile = process.env.AWS_PROFILE || 'aws-3';
            execSync(`aws sts get-caller-identity --profile ${profile}`, {
                stdio: 'pipe',
                encoding: 'utf8'
            });
            logSuccess(`AWS 凭证有效 (Profile: ${profile})`);
            return true;
        } catch (err) {
            // AWS CLI 可能未安装，检查凭证文件内容
            if (hasCredentialsFile) {
                try {
                    const credContent = fs.readFileSync(awsCredentialsPath, 'utf8');
                    const profile = process.env.AWS_PROFILE || 'aws-3';
                    
                    // 检查是否包含指定的 profile 或 default
                    if (credContent.includes(`[${profile}]`) || credContent.includes('[default]')) {
                        logSuccess(`AWS 凭证文件存在并包含配置 (Profile: ${profile})`);
                        logWarning('无法验证凭证有效性 (AWS CLI 未安装或凭证无效)');
                        return true;
                    }
                } catch (readErr) {
                    // 忽略读取错误
                }
            }
            
            logError(`AWS 凭证验证失败: ${err.message}`);
            return false;
        }
    }
    
    logError('未找到 AWS 凭证配置');
    logError('请通过以下方式之一配置 AWS 凭证:');
    logError('  1. 设置环境变量 AWS_ACCESS_KEY_ID 和 AWS_SECRET_ACCESS_KEY');
    logError('  2. 运行 "aws configure" 配置 AWS CLI');
    logError('  3. 创建 ~/.aws/credentials 文件');
    return false;
}

/**
 * 主验证函数
 */
function validate() {
    console.log('');
    console.log('🔍 CloudFront 签名 Cookie 部署前配置验证');
    console.log('='.repeat(50));
    console.log('');
    
    // 1. 检查密钥文件存在
    console.log('📁 检查密钥文件...');
    const privateKeyExists = checkFileExists(privateKeyPath, '私钥文件');
    const publicKeyExists = checkFileExists(publicKeyPath, '公钥文件');
    console.log('');
    
    // 2. 验证密钥文件格式
    console.log('🔐 验证密钥文件格式...');
    if (privateKeyExists) {
        validatePemFormat(privateKeyPath, 'private');
    }
    if (publicKeyExists) {
        validatePemFormat(publicKeyPath, 'public');
    }
    console.log('');
    
    // 3. 检查 AWS 凭证
    console.log('☁️  检查 AWS 凭证配置...');
    checkAwsCredentials();
    console.log('');
    
    // 输出结果摘要
    console.log('='.repeat(50));
    console.log('📋 验证结果摘要');
    console.log('='.repeat(50));
    console.log('');
    
    // 输出成功项
    if (successes.length > 0) {
        console.log('✅ 成功:');
        successes.forEach(msg => console.log(`   ${msg}`));
        console.log('');
    }
    
    // 输出警告项
    if (warnings.length > 0) {
        console.log('⚠️  警告:');
        warnings.forEach(msg => console.log(`   ${msg}`));
        console.log('');
    }
    
    // 输出错误项
    if (errors.length > 0) {
        console.log('❌ 错误:');
        errors.forEach(msg => console.log(`   ${msg}`));
        console.log('');
    }
    
    // 最终结果
    if (hasErrors) {
        console.log('❌ 配置验证失败，请修复上述错误后重试');
        console.log('');
        console.log('💡 提示:');
        console.log('   - 运行 "npm run generate-keys" 生成密钥对');
        console.log('   - 运行 "aws configure --profile aws-3" 配置 AWS 凭证');
        process.exit(1);
    } else {
        console.log('✅ 配置验证通过，可以进行部署');
        process.exit(0);
    }
}

// 运行验证
validate();
