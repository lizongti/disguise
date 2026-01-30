/**
 * 生成 RSA 密钥对
 * 运行: node generate-keys.js
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// 密钥输出目录 - 相对于此脚本的位置
const keysDir = path.join(__dirname, '..', 'keys');

// 确保 keys 目录存在
if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true });
}

// 生成 2048 位 RSA 密钥对
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

// 保存密钥
fs.writeFileSync(path.join(keysDir, 'private_key.pem'), privateKey);
fs.writeFileSync(path.join(keysDir, 'public_key.pem'), publicKey);

console.log('✅ 密钥对已生成:');
console.log('   - shared/keys/private_key.pem (私钥 - 用于签名)');
console.log('   - shared/keys/public_key.pem  (公钥 - 上传到 CloudFront)');
console.log('');
console.log('📋 下一步:');
console.log('   1. 将 public_key.pem 内容上传到 CloudFront Public Keys');
console.log('   2. 记录生成的 Key-Pair-Id');
console.log('   3. 在客户端配置中设置 KEY_PAIR_ID 和私钥路径');
console.log('   4. 在服务端配置中设置 KEY_PAIR_ID 和公钥路径');
console.log('');
console.log('📁 密钥路径示例:');
console.log('   - js-client: ../../shared/keys/private_key.pem');
console.log('   - js-server: ../../shared/keys/public_key.pem');
console.log('   - go-client: ../../shared/keys/private_key.pem');
console.log('   - go-server: ../../shared/keys/public_key.pem');
