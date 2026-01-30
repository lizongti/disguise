# CloudFront Signed Cookie - AWS SAM Deployment Guide

本文档提供 CloudFront 签名 Cookie 系统的完整部署指南，包括 JavaScript 服务端和 Golang 服务端的部署步骤。

## 目录

- [前置条件](#前置条件)
- [部署前验证](#部署前验证)
- [JavaScript 服务端部署](#javascript-服务端部署)
- [Golang 服务端部署](#golang-服务端部署)
- [上传测试文件到 S3](#上传测试文件到-s3)
- [验证部署](#验证部署)
- [清理资源](#清理资源)
- [故障排除](#故障排除)

## 前置条件

在开始部署之前，请确保已安装以下工具：

### 必需工具

1. **AWS CLI** - AWS 命令行工具
   ```bash
   # macOS
   brew install awscli
   
   # Windows
   choco install awscli
   
   # 验证安装
   aws --version
   ```

2. **AWS SAM CLI** - Serverless Application Model CLI
   ```bash
   # macOS
   brew install aws-sam-cli
   
   # Windows
   choco install aws-sam-cli
   
   # 验证安装
   sam --version
   ```

3. **Node.js** (v18+) - JavaScript 服务端部署需要
   ```bash
   node --version
   npm --version
   ```

4. **Go** (v1.21+) - Golang 服务端部署需要
   ```bash
   go version
   ```

### 可选工具

- **Docker** - 某些 SAM 构建操作可能需要
  ```bash
  docker --version
  ```

### AWS 凭证配置

确保已配置 AWS 凭证：

```bash
# 方式 1: 使用 aws configure
aws configure

# 方式 2: 设置环境变量
export AWS_ACCESS_KEY_ID=your_access_key
export AWS_SECRET_ACCESS_KEY=your_secret_key
export AWS_DEFAULT_REGION=us-east-1

# 方式 3: 使用 AWS Profile
export AWS_PROFILE=your_profile_name
```

## 部署前验证

运行验证脚本检查所有部署先决条件：

```bash
cd cloudfront-signed-cookie/shared/scripts
node validate-deployment.js
```

确保所有必需检查通过后再进行部署。

### 生成 RSA 密钥对

如果尚未生成密钥对：

```bash
cd cloudfront-signed-cookie/shared/scripts
node generate-keys.js
```

密钥将保存到 `shared/keys/` 目录：
- `private_key.pem` - 私钥（用于签名生成）
- `public_key.pem` - 公钥（用于签名验证）

## JavaScript 服务端部署

### 步骤 1: 进入 js-server 目录

```bash
cd cloudfront-signed-cookie/js-server
```

### 步骤 2: 安装依赖

```bash
npm install
```

### 步骤 3: 构建 SAM 应用

```bash
sam build
```

### 步骤 4: 部署到 AWS

首次部署使用 `--guided` 参数：

```bash
sam deploy --guided
```

按照提示输入以下参数：

| 参数 | 说明 | 示例值 |
|------|------|--------|
| Stack Name | CloudFormation 堆栈名称 | `cf-signed-cookie-js-dev` |
| AWS Region | 部署区域（Lambda@Edge 必须在 us-east-1） | `us-east-1` |
| Environment | 环境名称 | `dev` |
| PublicKeyPem | 公钥内容（从 shared/keys/public_key.pem 复制） | `-----BEGIN PUBLIC KEY-----...` |

**重要**: 输入 PublicKeyPem 时，需要将整个公钥内容（包括 BEGIN/END 标记）作为单行输入，或使用以下命令：

```bash
# 读取公钥内容
cat ../shared/keys/public_key.pem
```

### 步骤 5: 记录输出值

部署完成后，记录以下输出值：

```
CloudFrontDomain: d1234567890abc.cloudfront.net
BucketName: cf-signed-cookie-dev-123456789012
KeyPairId: K1234567890ABC
```

这些值将用于：
- `CloudFrontDomain` - 客户端访问的域名
- `BucketName` - 上传私有内容的 S3 存储桶
- `KeyPairId` - 签名 Cookie 中的 Key-Pair-Id

### 后续部署

配置保存后，后续部署可以直接运行：

```bash
sam build && sam deploy
```

## Golang 服务端部署

### 步骤 1: 进入 go-server 目录

```bash
cd cloudfront-signed-cookie/go-server
```

### 步骤 2: 构建 Go Lambda 函数

```bash
make build
```

这将编译 Go 代码并生成 `bootstrap` 可执行文件。

### 步骤 3: 构建 SAM 应用

```bash
sam build
```

### 步骤 4: 部署到 AWS

首次部署使用 `--guided` 参数：

```bash
sam deploy --guided
```

按照提示输入以下参数：

| 参数 | 说明 | 示例值 |
|------|------|--------|
| Stack Name | CloudFormation 堆栈名称 | `cf-signed-cookie-go-dev` |
| AWS Region | 部署区域 | `us-east-1` |
| Environment | 环境名称 | `dev` |
| PublicKeyPem | 公钥内容（从 shared/keys/public_key.pem 复制） | `-----BEGIN PUBLIC KEY-----...` |

### 步骤 5: 记录输出值

部署完成后，记录以下输出值：

```
CloudFrontDomain: d0987654321xyz.cloudfront.net
BucketName: cf-signed-cookie-go-dev-123456789012
KeyPairId: K0987654321XYZ
ViewerRequestFunctionUrl: https://abc123.lambda-url.us-east-1.on.aws/
```

### 后续部署

配置保存后，后续部署可以直接运行：

```bash
make build && sam build && sam deploy
```

## 上传测试文件到 S3

### 步骤 1: 创建测试文件

```bash
# 创建测试目录和文件
mkdir -p test-content/private
echo "This is a private test file" > test-content/private/test.txt
echo "<html><body><h1>Private Content</h1></body></html>" > test-content/private/index.html
```

### 步骤 2: 上传到 S3

使用部署输出的 BucketName：

```bash
# JavaScript 服务端的 S3 存储桶
aws s3 cp test-content/private/ s3://cf-signed-cookie-dev-123456789012/private/ --recursive

# Golang 服务端的 S3 存储桶
aws s3 cp test-content/private/ s3://cf-signed-cookie-go-dev-123456789012/private/ --recursive
```

### 步骤 3: 验证文件无法直接访问

尝试直接访问文件（应该返回 403 错误）：

```bash
# 使用 CloudFront 域名直接访问（无 Cookie）
curl -I https://d1234567890abc.cloudfront.net/private/test.txt
```

预期响应：
```
HTTP/2 403
```

## 验证部署

### 使用 JavaScript 客户端测试

```javascript
const { CloudFrontCookieSigner } = require('../js-client');

const signer = new CloudFrontCookieSigner({
  domain: 'd1234567890abc.cloudfront.net',
  keyPairId: 'K1234567890ABC',
  privateKeyPath: '../shared/keys/private_key.pem'
});

// 生成签名 Cookie
const cookies = signer.generateSignedCookies('/private/*', {
  expireSeconds: 3600
});

console.log('Signed Cookies:', cookies);
```

### 使用 curl 测试

```bash
# 设置 Cookie 并访问私有内容
curl -b "CloudFront-Policy=xxx; CloudFront-Signature=yyy; CloudFront-Key-Pair-Id=K1234567890ABC" \
  https://d1234567890abc.cloudfront.net/private/test.txt
```

## 清理资源

删除部署的资源：

```bash
# 删除 JavaScript 服务端
cd js-server
sam delete --stack-name cf-signed-cookie-js-dev

# 删除 Golang 服务端
cd go-server
sam delete --stack-name cf-signed-cookie-go-dev
```

**注意**: 删除前请确保 S3 存储桶为空，或使用 `--no-prompts` 参数强制删除。

## 故障排除

### 常见问题

#### 1. Lambda@Edge 部署失败

**问题**: Lambda@Edge 函数必须部署在 us-east-1 区域。

**解决方案**: 确保使用 `us-east-1` 区域进行部署：
```bash
sam deploy --guided --region us-east-1
```

#### 2. 公钥格式错误

**问题**: PublicKeyPem 参数格式不正确。

**解决方案**: 确保公钥包含完整的 PEM 格式，包括 `-----BEGIN PUBLIC KEY-----` 和 `-----END PUBLIC KEY-----` 标记。

#### 3. CloudFront 分发创建缓慢

**问题**: CloudFront 分发创建可能需要 15-30 分钟。

**解决方案**: 耐心等待，可以在 AWS 控制台查看分发状态。

#### 4. S3 存储桶名称冲突

**问题**: S3 存储桶名称必须全局唯一。

**解决方案**: 修改 `template.yaml` 中的存储桶名称，或使用不同的 Environment 参数。

#### 5. Go 构建失败

**问题**: `make build` 失败。

**解决方案**: 
```bash
# 确保 Go 版本正确
go version

# 手动构建
cd cmd/lambda
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bootstrap
```

### 获取帮助

如果遇到其他问题，请检查：

1. AWS CloudFormation 控制台中的堆栈事件
2. CloudWatch Logs 中的 Lambda 函数日志
3. SAM CLI 输出的详细错误信息

## 部署架构图

```
┌─────────────────────────────────────────────────────────────┐
│                        AWS Cloud                             │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                  CloudFront Distribution             │    │
│  │                                                      │    │
│  │  ┌──────────────┐    ┌──────────────────────────┐   │    │
│  │  │ Public Key   │    │ Lambda@Edge (JS)         │   │    │
│  │  │ Key Group    │    │ or Go Lambda             │   │    │
│  │  └──────────────┘    └──────────────────────────┘   │    │
│  │                              │                       │    │
│  └──────────────────────────────┼───────────────────────┘    │
│                                 │                            │
│                                 ▼                            │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                    S3 Bucket                         │    │
│  │                                                      │    │
│  │  /private/                                           │    │
│  │    ├── test.txt                                      │    │
│  │    └── index.html                                    │    │
│  │                                                      │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## 相关文档

- [AWS SAM 开发者指南](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/)
- [CloudFront 签名 Cookie 文档](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-signed-cookies.html)
- [Lambda@Edge 开发者指南](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/lambda-at-the-edge.html)
