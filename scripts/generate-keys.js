/**
 * 生成 RSA 密钥对
 * 运行: npm run generate-keys
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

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
console.log('   - keys/private_key.pem (私钥 - 用于签名)');
console.log('   - keys/public_key.pem  (公钥 - 上传到 CloudFront)');
console.log('');
console.log('📋 下一步:');
console.log('   1. 将 public_key.pem 内容上传到 CloudFront Public Keys');
console.log('   2. 记录生成的 Key-Pair-Id');
console.log('   3. 更新 src/config/index.js 中的 KEY_PAIR_ID');
