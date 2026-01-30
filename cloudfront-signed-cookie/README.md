# CloudFront Signed Cookie System

CloudFront 签名 Cookie 系统 - 多语言实现

## 概述

本系统提供安全的私有内容访问控制机制，通过生成和验证签名 Cookie（CloudFront-Policy、CloudFront-Signature、CloudFront-Key-Pair-Id）来保护 CloudFront 分发的私有资源。

## 特性

- **多语言支持**: JavaScript 和 Golang 两种语言的客户端和服务端实现
- **跨语言兼容**: 任意客户端可与任意服务端配套使用
- **AWS SAM 部署**: 使用 Serverless Application Model 进行部署
- **完整测试覆盖**: 单元测试、属性测试和跨语言兼容性测试

## 目录结构

```
cloudfront-signed-cookie/
├── js-client/          # JavaScript 客户端库
│   ├── src/
│   │   ├── cookie-signer.js
│   │   ├── base64.js
│   │   └── index.js
│   └── test/
│
├── js-server/          # JavaScript 服务端
│   ├── src/
│   │   ├── lambda/
│   │   ├── lib/
│   │   └── server/
│   ├── test/
│   └── template.yaml   # AWS SAM 配置
│
├── go-client/          # Golang 客户端库
│   ├── pkg/
│   │   ├── signer/
│   │   └── base64/
│   ├── cmd/
│   │   └── example/
│   └── test/
│
├── go-server/          # Golang 服务端
│   ├── pkg/
│   │   ├── verifier/
│   │   └── handler/
│   ├── cmd/
│   │   └── lambda/
│   ├── test/
│   └── template.yaml   # AWS SAM 配置
│
├── shared/             # 共享资源
│   ├── keys/           # RSA 密钥对
│   └── scripts/        # 工具脚本
│
└── test/               # 跨语言兼容性测试
    └── fixtures/
```

## 快速开始

### 1. 生成密钥

```bash
cd shared/scripts
node generate-keys.js
```

### 2. JavaScript 客户端

```javascript
const { CloudFrontCookieSigner } = require('./js-client/src');

const signer = new CloudFrontCookieSigner({
  domain: 'd111111abcdef8.cloudfront.net',
  keyPairId: 'APKAEIBAERJR2EXAMPLE',
  privateKeyPath: './shared/keys/private_key.pem'
});

const cookies = signer.generateSignedCookies('/private/*', {
  expireSeconds: 3600
});
```

### 3. Golang 客户端

```go
import "github.com/your-org/cloudfront-signed-cookie/go-client/pkg/signer"

s, _ := signer.NewCookieSigner(signer.SignerOptions{
    Domain:         "d111111abcdef8.cloudfront.net",
    KeyPairId:      "APKAEIBAERJR2EXAMPLE",
    PrivateKeyPath: "./shared/keys/private_key.pem",
})

cookies, _ := s.GenerateSignedCookies("/private/*", signer.CookieOptions{
    ExpireSeconds: 3600,
})
```

### 4. 部署服务端

```bash
# JavaScript 服务端
cd js-server
sam build && sam deploy --guided

# Golang 服务端
cd go-server
make build && sam build && sam deploy --guided
```

## 跨语言兼容性

所有实现遵循相同的规范：

- **签名算法**: RSA-SHA1 (PKCS#1 v1.5 填充)
- **Base64 编码**: URL 安全格式 (`+` → `-`, `=` → `_`, `/` → `~`)
- **Policy 格式**: 紧凑 JSON（无空白字符）
- **错误响应**: 统一 XML 格式

## 测试

```bash
# 运行所有测试
npm test

# 运行跨语言兼容性测试
npm test -- --grep "cross-language"
```

## 许可证

MIT License
