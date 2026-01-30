# Golang Server (go-server)

CloudFront 签名 Cookie Golang 服务端，包含验证逻辑和 AWS SAM 部署配置。

## 功能

- Cookie 验证器 (CloudFrontCookieVerifier)
- Lambda 处理函数
- AWS SAM 部署配置

## 构建

```bash
# 使用 Makefile 构建
make build

# 或手动构建
GOOS=linux GOARCH=amd64 go build -o bootstrap cmd/lambda/main.go
```

## 部署

```bash
# 构建
make build
sam build

# 部署
sam deploy --guided
```

## 目录结构

```
go-server/
├── pkg/
│   ├── verifier/
│   │   └── cookie_verifier.go  # Cookie 验证器
│   └── handler/
│       └── lambda_handler.go   # Lambda 处理函数
├── cmd/
│   └── lambda/
│       └── main.go             # Lambda 入口
├── test/
├── template.yaml               # AWS SAM 部署配置
├── samconfig.toml              # SAM 配置参数
├── Makefile                    # Go 构建脚本
├── go.mod
└── README.md
```
