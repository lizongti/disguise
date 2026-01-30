# 实施计划: CloudFront 签名 Cookie 系统 (多语言版)

## 概述

将现有的 CloudFront 签名 Cookie 系统重构为四目录架构（js-client、js-server、go-client、go-server），使用 AWS SAM 进行部署，确保跨语言完全兼容。

## 任务

- [x] 1. 项目结构重构
  - [x] 1.1 创建四目录架构
    - 创建 js-client/、js-server/、go-client/、go-server/ 目录
    - 创建 shared/keys/ 和 shared/scripts/ 目录
    - 创建 test/ 跨语言测试目录
    - _Requirements: 9.1_
  
  - [x] 1.2 迁移现有 JavaScript 代码
    - 将 src/lib/cookie-signer.js 迁移到 js-client/src/
    - 将 src/lib/cookie-verifier.js 迁移到 js-server/src/lib/
    - 将 src/lambda/ 迁移到 js-server/src/lambda/
    - 将 src/server/ 迁移到 js-server/src/server/
    - _Requirements: 9.2, 9.3_
  
  - [x] 1.3 迁移密钥和脚本
    - 将 keys/ 迁移到 shared/keys/
    - 将 scripts/generate-keys.js 迁移到 shared/scripts/
    - 更新所有密钥路径引用
    - _Requirements: 5.1, 5.2_

- [x] 2. JavaScript 客户端 (js-client)
  - [x] 2.1 完善 Cookie 签名生成器
    - 实现 CloudFrontCookieSigner 类
    - 实现 generateSignedCookies 方法
    - 实现 generateSetCookieHeaders 方法
    - 实现 URL 安全 Base64 编码
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8_
  
  - [x] 2.2 创建 npm 包配置
    - 创建 js-client/package.json
    - 配置导出入口 js-client/src/index.js
    - _Requirements: 9.2_
  
  - [x] 2.3 编写 js-client 单元测试
    - 测试签名生成
    - 测试 Policy 构建
    - 测试 URL 安全 Base64 编码
    - _Requirements: 8.1_

- [x] 3. JavaScript 服务端 (js-server)
  - [x] 3.1 完善 Cookie 验证器
    - 实现 CloudFrontCookieVerifier 类
    - 实现必需 Cookie 检查
    - 实现 RSA-SHA1 签名验证
    - 实现时间条件验证
    - 实现 IP CIDR 匹配
    - 实现路径通配符匹配
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 2.13, 2.14_
  
  - [x] 3.2 完善 Lambda@Edge 函数
    - 实现 Cookie 解析逻辑
    - 实现验证结果 JSON 构建
    - 实现 ETag 头传递
    - 实现 XML 错误响应生成
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9_
  
  - [x] 3.3 创建 AWS SAM 部署配置
    - 创建 js-server/template.yaml
    - 定义 S3 存储桶、CloudFront OAC、公钥、密钥组
    - 定义 Lambda@Edge 函数和 IAM 角色
    - 定义 CloudFront 分发
    - 创建 js-server/samconfig.toml
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.7, 6.8, 9.9_
  
  - [x] 3.4 编写 js-server 单元测试
    - 测试 Cookie 验证器
    - 测试 Lambda@Edge 函数
    - _Requirements: 8.2, 8.7_

- [x] 4. 检查点 - JavaScript 实现验证
  - 确保所有 JavaScript 测试通过，如有问题请询问用户。

- [x] 5. Golang 客户端 (go-client)
  - [x] 5.1 实现 Cookie 签名生成器
    - 创建 go-client/pkg/signer/cookie_signer.go
    - 实现 NewCookieSigner 构造函数
    - 实现 GenerateSignedCookies 方法
    - 实现 GenerateSetCookieHeaders 方法
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.7, 1.8, 9.4_
  
  - [x] 5.2 实现 URL 安全 Base64 编码
    - 创建 go-client/pkg/base64/urlsafe.go
    - 实现 ToUrlSafeBase64 函数
    - 实现 FromUrlSafeBase64 函数
    - _Requirements: 1.6, 11.3, 11.4_
  
  - [x] 5.3 创建 Go 模块配置
    - 创建 go-client/go.mod
    - 创建示例程序 go-client/cmd/example/main.go
    - _Requirements: 9.4_
  
  - [x] 5.4 编写 go-client 单元测试
    - 测试签名生成
    - 测试 Policy 构建
    - 测试 URL 安全 Base64 编码
    - _Requirements: 8.1_

- [x] 6. Golang 服务端 (go-server)
  - [x] 6.1 实现 Cookie 验证器
    - 创建 go-server/pkg/verifier/cookie_verifier.go
    - 实现 NewCookieVerifier 构造函数
    - 实现 Verify 方法
    - 实现时间条件验证
    - 实现 IP CIDR 匹配
    - 实现路径通配符匹配
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 2.13, 2.14, 9.5_
  
  - [x] 6.2 实现 Lambda 处理函数
    - 创建 go-server/pkg/handler/lambda_handler.go
    - 实现 Cookie 解析逻辑
    - 实现验证结果 JSON 构建
    - 实现 XML 错误响应生成
    - 创建 go-server/cmd/lambda/main.go
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.7, 3.8, 9.5_
  
  - [x] 6.3 创建 AWS SAM 部署配置
    - 创建 go-server/template.yaml
    - 定义 S3 存储桶、CloudFront OAC、公钥、密钥组
    - 定义 Go Lambda 函数和 IAM 角色
    - 定义 CloudFront 分发
    - 创建 go-server/samconfig.toml
    - 创建 go-server/Makefile 用于构建
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.7, 6.9, 9.10_
  
  - [x] 6.4 编写 go-server 单元测试
    - 测试 Cookie 验证器
    - 测试 Lambda 处理函数
    - _Requirements: 8.2, 8.7_

- [x] 7. 检查点 - Golang 实现验证
  - 确保所有 Golang 测试通过，如有问题请询问用户。

- [x] 8. 跨语言兼容性验证
  - [x] 8.1 实现签名一致性测试
    - 使用相同输入测试 JS 和 Go 签名生成
    - 验证生成的 Policy JSON 完全相同
    - 验证生成的签名完全相同
    - _Requirements: 10.5, 10.6, 11.1, 11.2, 11.5_
  
  - [x] 8.2 编写跨语言签名一致性属性测试
    - **Property 7: 跨语言签名一致性**
    - **Validates: Requirements 10.5, 10.6, 11.1, 11.5**
  
  - [x] 8.3 实现跨语言往返测试
    - JS_Client → JS_Server 验证
    - JS_Client → Go_Server 验证
    - Go_Client → JS_Server 验证
    - Go_Client → Go_Server 验证
    - _Requirements: 10.1, 10.2, 10.3, 10.4_
  
  - [x] 8.4 编写跨语言往返兼容性属性测试
    - **Property 8: 跨语言往返兼容性**
    - **Validates: Requirements 10.1, 10.2, 10.3, 10.4**
  
  - [x] 8.5 实现错误响应格式验证
    - 验证 JS_Server 和 Go_Server 返回相同的 XML 错误格式
    - 验证错误码一致性
    - _Requirements: 10.7, 10.8_
  
  - [x] 8.6 编写错误响应格式一致性属性测试
    - **Property 9: 错误响应格式一致性**
    - **Validates: Requirements 7.2, 10.7, 10.8**

- [x] 9. 属性测试实现
  - [x] 9.1 编写签名往返一致性属性测试
    - **Property 1: 签名往返一致性**
    - **Validates: Requirements 1.7, 2.5, 8.3**
  
  - [x] 9.2 编写 URL 安全 Base64 往返属性测试
    - **Property 2: URL 安全 Base64 往返一致性**
    - **Validates: Requirements 1.6, 11.3, 11.4, 8.6**
  
  - [x] 9.3 编写 Policy 结构完整性属性测试
    - **Property 3: Policy 结构完整性**
    - **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**
  
  - [x] 9.4 编写 IP CIDR 匹配属性测试
    - **Property 4: IP CIDR 匹配正确性**
    - **Validates: Requirements 2.11, 8.4**
  
  - [x] 9.5 编写路径通配符匹配属性测试
    - **Property 5: 路径通配符匹配正确性**
    - **Validates: Requirements 2.13, 8.5**
  
  - [x] 9.6 编写过期时间验证属性测试
    - **Property 6: 过期时间验证正确性**
    - **Validates: Requirements 2.7, 2.8**

- [x] 10. 检查点 - 跨语言兼容性验证
  - 确保所有跨语言测试通过，如有问题请询问用户。

- [x] 11. AWS SAM 部署
  - [x] 11.1 创建部署前验证脚本
    - 验证密钥文件存在
    - 验证 AWS 凭证配置
    - 验证 SAM CLI 安装
    - _Requirements: 6.6_
  
  - [x] 11.2 部署 JavaScript 服务端
    - 执行 sam build
    - 执行 sam deploy --guided
    - 记录 CloudFront 域名和 Key-Pair-Id
    - **JS Server**: d1stdog8dbxn47.cloudfront.net, K35XJGBGIFVCBU
    - _Requirements: 6.2, 6.3, 6.4, 6.5, 6.8_
  
  - [x] 11.3 部署 Golang 服务端
    - 执行 make build
    - 执行 sam build
    - 执行 sam deploy --guided
    - 记录 CloudFront 域名和 Key-Pair-Id
    - **Go Server**: d1e89dm4cy6kt7.cloudfront.net, K2WIHM6YKSW3LR
    - _Requirements: 6.2, 6.3, 6.4, 6.5, 6.9_
  
  - [x] 11.4 上传测试文件到 S3
    - 创建 /private/ 目录下的测试文件
    - 验证文件无法直接访问
    - **JS Bucket**: cf-signed-cookie-dev-255491288557
    - **Go Bucket**: cf-signed-cookie-go-dev-255491288557

- [x] 12. 端到端测试
  - [x] 12.1 JS 客户端 → JS 服务端端到端测试
    - 使用 js-client 生成签名 Cookie
    - 访问 js-server 部署的 CloudFront 分发
    - 验证返回正确内容
    - _Requirements: 10.1_
  
  - [x] 12.2 JS 客户端 → Go 服务端端到端测试
    - 使用 js-client 生成签名 Cookie
    - 访问 go-server 部署的 CloudFront 分发
    - 验证返回正确内容
    - _Requirements: 10.2_
  
  - [x] 12.3 Go 客户端 → JS 服务端端到端测试
    - 使用 go-client 生成签名 Cookie
    - 访问 js-server 部署的 CloudFront 分发
    - 验证返回正确内容
    - _Requirements: 10.3_
  
  - [x] 12.4 Go 客户端 → Go 服务端端到端测试
    - 使用 go-client 生成签名 Cookie
    - 访问 go-server 部署的 CloudFront 分发
    - 验证返回正确内容
    - _Requirements: 10.4_
  
  - [x] 12.5 错误场景端到端测试
    - 测试无 Cookie 访问 (MissingKey)
    - 测试过期 Cookie (AccessDenied)
    - 测试错误签名 (AccessDenied)
    - 测试路径不匹配 (AccessDenied)

- [x] 13. 最终检查点
  - 确保所有测试通过，如有问题请询问用户。

## 备注

- 每个任务都引用了具体的需求以确保可追溯性
- 检查点确保增量验证
- 属性测试验证通用正确性属性
- 单元测试验证特定示例和边界情况
- 跨语言兼容性是本次重构的核心目标
- AWS SAM 部署配置与各语言服务端代码放在同一目录
