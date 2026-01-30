# Shared Keys

此目录存放 RSA 密钥对，用于 CloudFront 签名 Cookie 的生成和验证。

## 文件说明

- `private_key.pem` - RSA 私钥，用于签名生成（客户端使用）
- `public_key.pem` - RSA 公钥，用于签名验证（服务端使用）

## 生成密钥

使用 `../scripts/generate-keys.js` 脚本生成新的密钥对：

```bash
node ../scripts/generate-keys.js
```

## 安全注意事项

- **私钥** 应妥善保管，不要提交到版本控制系统
- **公钥** 需要上传到 AWS CloudFront 控制台
- 建议使用 2048 位或更长的 RSA 密钥

## CloudFront 配置

1. 登录 AWS 控制台
2. 进入 CloudFront > Public keys
3. 创建新的公钥，粘贴 `public_key.pem` 内容
4. 创建密钥组，关联该公钥
5. 在 CloudFront 分发的 Behavior 中启用签名验证
