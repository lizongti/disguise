# JavaScript Server (js-server)

CloudFront 签名 Cookie JavaScript 服务端，包含 Lambda@Edge 验证和 AWS SAM 部署配置。

## 功能

- Cookie 验证器 (CloudFrontCookieVerifier)
- Lambda@Edge viewer-request 函数
- 认证服务器 API
- AWS SAM 部署配置

## 部署

```bash
# 构建
sam build

# 部署
sam deploy --guided
```

## 目录结构

```
js-server/
├── src/
│   ├── lambda/
│   │   └── viewer-request.js   # Lambda@Edge 函数
│   ├── lib/
│   │   ├── cookie-verifier.js  # Cookie 验证器
│   │   └── cookie-parser.js    # Cookie 解析器
│   └── server/
│       └── auth-server.js      # 认证服务器
├── test/
├── template.yaml               # AWS SAM 部署配置
├── samconfig.toml              # SAM 配置参数
├── package.json
└── README.md
```

## API 端点

- `POST /login` - 用户登录，返回签名 Cookie
- `GET /health` - 健康检查端点
