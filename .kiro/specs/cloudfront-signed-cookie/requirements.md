# 需求文档

## 简介

CloudFront 签名 Cookie 系统提供安全的私有内容访问控制机制。系统通过生成和验证签名 Cookie（CloudFront-Policy、CloudFront-Signature、CloudFront-Key-Pair-Id）来保护 CloudFront 分发的私有资源，支持过期时间控制、IP 限制和路径匹配等访问策略。

**多语言支持**: 系统提供 JavaScript 和 Golang 两种语言的客户端和服务端实现，所有实现遵循相同的签名算法和数据格式规范，确保跨语言完全兼容。

**部署方式**: 使用 AWS SAM (Serverless Application Model) 进行部署，部署配置与各语言服务端代码放在同一目录。

## 术语表

- **Cookie_Signer**: Cookie 签名生成器，使用私钥生成签名 Cookie
- **Cookie_Verifier**: Cookie 验证器，使用公钥验证签名 Cookie 的有效性
- **Policy**: 访问策略 JSON 对象，定义资源路径、过期时间、IP 限制等条件
- **Signature**: 使用 RSA-SHA1 算法对 Policy 生成的数字签名
- **Key_Pair_Id**: CloudFront 公钥的唯一标识符
- **URL_Safe_Base64**: URL 安全的 Base64 编码，将 `+` 替换为 `-`，`=` 替换为 `_`，`/` 替换为 `~`
- **Lambda_Edge**: AWS Lambda@Edge 函数，在 CloudFront 边缘节点执行
- **Auth_Server**: 认证服务器，处理用户登录并颁发签名 Cookie
- **JS_Client**: JavaScript 客户端库，用于生成签名 Cookie
- **JS_Server**: JavaScript 服务端，包含 Lambda@Edge 验证和 AWS SAM 部署配置
- **Go_Client**: Golang 客户端库，用于生成签名 Cookie
- **Go_Server**: Golang 服务端，包含验证逻辑和 AWS SAM 部署配置
- **AWS_SAM**: AWS Serverless Application Model，用于定义和部署无服务器应用

## 需求

### 需求 1: Cookie 签名生成

**用户故事:** 作为后端开发者，我希望能够生成 CloudFront 签名 Cookie，以便授权用户访问私有资源。

#### 验收标准

1. WHEN 调用签名生成方法并提供资源路径时，THE Cookie_Signer SHALL 返回包含 CloudFront-Policy、CloudFront-Signature 和 CloudFront-Key-Pair-Id 的对象
2. WHEN 生成 Policy 时，THE Cookie_Signer SHALL 构建符合 CloudFront 规范的 JSON 结构，包含 Statement、Resource 和 Condition 字段
3. WHEN 指定过期时间参数时，THE Cookie_Signer SHALL 在 Policy 的 DateLessThan 条件中设置正确的 Unix 时间戳
4. WHEN 指定 IP 限制参数时，THE Cookie_Signer SHALL 在 Policy 的 IpAddress 条件中添加 CIDR 格式的 IP 范围
5. WHEN 指定生效时间参数时，THE Cookie_Signer SHALL 在 Policy 的 DateGreaterThan 条件中设置正确的 Unix 时间戳
6. WHEN 对 Policy 进行编码时，THE Cookie_Signer SHALL 使用 URL 安全的 Base64 编码
7. WHEN 生成签名时，THE Cookie_Signer SHALL 使用 RSA-SHA1 算法和私钥对 Policy JSON 字符串进行签名
8. WHEN 生成 Set-Cookie 响应头时，THE Cookie_Signer SHALL 返回包含 Secure、HttpOnly 和 SameSite=None 属性的 Cookie 字符串数组

### 需求 2: Cookie 签名验证

**用户故事:** 作为系统管理员，我希望能够验证签名 Cookie 的有效性，以便确保只有授权用户能访问私有资源。

#### 验收标准

1. WHEN 验证签名 Cookie 时，THE Cookie_Verifier SHALL 检查 CloudFront-Policy、CloudFront-Signature 和 CloudFront-Key-Pair-Id 三个 Cookie 是否都存在
2. IF 任一必需 Cookie 缺失，THEN THE Cookie_Verifier SHALL 返回 MissingKey 错误
3. WHEN 验证 Key-Pair-Id 时，THE Cookie_Verifier SHALL 检查其是否与配置的公钥 ID 匹配
4. IF Key-Pair-Id 不匹配，THEN THE Cookie_Verifier SHALL 返回 InvalidKey 错误
5. WHEN 验证签名时，THE Cookie_Verifier SHALL 使用公钥和 RSA-SHA1 算法验证签名的正确性
6. IF 签名验证失败，THEN THE Cookie_Verifier SHALL 返回 AccessDenied 错误
7. WHEN 检查过期时间时，THE Cookie_Verifier SHALL 比较当前时间与 Policy 中的 DateLessThan 值
8. IF 当前时间超过过期时间，THEN THE Cookie_Verifier SHALL 返回 AccessDenied 错误并说明 Policy 已过期
9. WHEN Policy 包含 DateGreaterThan 条件时，THE Cookie_Verifier SHALL 检查当前时间是否在生效时间之后
10. IF 当前时间早于生效时间，THEN THE Cookie_Verifier SHALL 返回 AccessDenied 错误并说明 Policy 尚未生效
11. WHEN Policy 包含 IpAddress 条件且提供了客户端 IP 时，THE Cookie_Verifier SHALL 检查客户端 IP 是否在允许的 CIDR 范围内
12. IF 客户端 IP 不在允许范围内，THEN THE Cookie_Verifier SHALL 返回 AccessDenied 错误
13. WHEN 提供请求路径时，THE Cookie_Verifier SHALL 检查请求路径是否匹配 Policy 中的 Resource 模式（支持通配符）
14. IF 请求路径不匹配，THEN THE Cookie_Verifier SHALL 返回 AccessDenied 错误

### 需求 3: Lambda@Edge 集成

**用户故事:** 作为 DevOps 工程师，我希望在 CloudFront 边缘节点验证签名 Cookie，模仿 AWS CloudFront 内置验证机制，并将验证结果传递给后端。

#### 验收标准

1. WHEN Lambda@Edge 函数接收到 viewer-request 事件时，THE Lambda_Edge SHALL 从请求头中解析 Cookie
2. WHEN 解析 Cookie 时，THE Lambda_Edge SHALL 正确处理多个 Cookie 值的分隔和解析
3. WHEN 签名 Cookie 验证完成时，THE Lambda_Edge SHALL 将验证结果构建为 JSON 对象
4. WHEN 构建验证结果时，THE Lambda_Edge SHALL 包含 valid 状态、reason 错误码、policy 内容和 clientIp 信息
5. WHEN 传递验证结果时，THE Lambda_Edge SHALL 将 JSON 对象进行 Base64 编码后放入 ETag 请求头
6. IF 签名 Cookie 验证通过，THEN THE Lambda_Edge SHALL 在验证结果中设置 valid 为 true 并继续请求
7. IF 签名 Cookie 验证失败，THEN THE Lambda_Edge SHALL 返回 403 状态码和 XML 格式的错误响应
8. WHEN 返回错误响应时，THE Lambda_Edge SHALL 包含错误代码（MissingKey、InvalidKey、PolicyNotValid、AccessDenied）和错误消息
9. THE Lambda_Edge SHALL 模仿 AWS CloudFront 内置签名验证的行为和错误响应格式

### 需求 4: 认证服务器 API

**用户故事:** 作为前端开发者，我希望通过 API 获取签名 Cookie，以便在客户端访问私有资源。

#### 验收标准

1. WHEN 用户发送登录请求时，THE Auth_Server SHALL 验证用户凭据
2. IF 用户凭据有效，THEN THE Auth_Server SHALL 生成签名 Cookie 并通过 Set-Cookie 响应头返回
3. IF 用户凭据无效，THEN THE Auth_Server SHALL 返回 401 状态码和错误消息
4. WHEN 生成签名 Cookie 时，THE Auth_Server SHALL 根据用户权限设置适当的资源路径和过期时间
5. THE Auth_Server SHALL 提供健康检查端点以支持负载均衡器探测
6. WHEN 处理 CORS 请求时，THE Auth_Server SHALL 设置适当的 Access-Control 响应头

### 需求 5: 密钥管理

**用户故事:** 作为安全管理员，我希望能够安全地管理 RSA 密钥对，以便保护签名系统的安全性。

#### 验收标准

1. WHEN 执行密钥生成脚本时，THE Key_Manager SHALL 生成 2048 位的 RSA 密钥对
2. WHEN 保存密钥时，THE Key_Manager SHALL 将私钥和公钥分别保存为 PEM 格式文件
3. THE Key_Manager SHALL 提供清晰的说明，指导用户如何将公钥上传到 CloudFront
4. WHEN 加载私钥时，THE Cookie_Signer SHALL 从配置的文件路径读取私钥
5. WHEN 加载公钥时，THE Cookie_Verifier SHALL 从配置的文件路径读取公钥

### 需求 6: AWS SAM 部署

**用户故事:** 作为 DevOps 工程师，我希望能够使用 AWS SAM 自动化部署整个系统到 AWS，以便快速搭建生产环境。

#### 验收标准

1. THE Deployment_Config SHALL 使用 AWS SAM (template.yaml) 定义基础设施，不使用 CDK
2. WHEN 部署时，THE Deployment_Config SHALL 创建 CloudFront 分发并配置私有内容访问
3. WHEN 部署时，THE Deployment_Config SHALL 创建 Lambda@Edge 函数并关联到 CloudFront Behavior
4. WHEN 部署时，THE Deployment_Config SHALL 创建 S3 存储桶作为 CloudFront 源
5. WHEN 部署时，THE Deployment_Config SHALL 配置 CloudFront 公钥和密钥组
6. THE Deployment_Config SHALL 提供部署前的配置验证脚本
7. THE JS_Server 和 Go_Server SHALL 各自包含独立的 template.yaml 部署配置
8. WHEN 部署 JS_Server 时，THE SAM_Template SHALL 部署 JavaScript Lambda@Edge 函数
9. WHEN 部署 Go_Server 时，THE SAM_Template SHALL 部署 Golang Lambda 函数

### 需求 7: 错误处理和日志

**用户故事:** 作为运维工程师，我希望系统有完善的错误处理和日志记录，以便快速定位和解决问题。

#### 验收标准

1. WHEN 发生错误时，THE Cookie_Signer SHALL 抛出包含错误类型和详细消息的异常
2. WHEN 发生错误时，THE Cookie_Verifier SHALL 返回结构化的错误对象，包含 valid、reason 和 message 字段
3. IF 私钥文件不存在或格式错误，THEN THE Cookie_Signer SHALL 抛出明确的配置错误
4. IF 公钥文件不存在或格式错误，THEN THE Cookie_Verifier SHALL 抛出明确的配置错误
5. WHEN Lambda@Edge 处理请求时，THE Lambda_Edge SHALL 记录关键操作的日志信息
6. WHEN Auth_Server 处理请求时，THE Auth_Server SHALL 记录请求方法、路径和响应状态码

### 需求 8: 测试覆盖

**用户故事:** 作为开发者，我希望有完整的测试覆盖，以便确保代码质量和功能正确性。

#### 验收标准

1. THE Test_Suite SHALL 包含 Cookie_Signer 的单元测试，覆盖所有签名生成场景
2. THE Test_Suite SHALL 包含 Cookie_Verifier 的单元测试，覆盖所有验证场景
3. THE Test_Suite SHALL 包含签名生成和验证的往返测试（round-trip test）
4. THE Test_Suite SHALL 包含 IP CIDR 匹配的边界测试
5. THE Test_Suite SHALL 包含路径通配符匹配的测试
6. THE Test_Suite SHALL 包含 URL 安全 Base64 编码和解码的往返测试
7. THE Test_Suite SHALL 包含 Lambda@Edge 函数的集成测试

### 需求 9: 四目录架构

**用户故事:** 作为开发团队，我希望系统采用清晰的四目录架构，以便不同技术栈的项目都能独立使用。

#### 验收标准

1. THE System SHALL 提供四个独立的目录结构：js-client、js-server、go-client、go-server
2. WHEN 实现 JS_Client 时，THE JS_Client SHALL 提供完整的 Cookie 签名生成功能，作为独立的 npm 包
3. WHEN 实现 JS_Server 时，THE JS_Server SHALL 包含 Lambda@Edge 验证函数和 AWS SAM 部署配置
4. WHEN 实现 Go_Client 时，THE Go_Client SHALL 提供完整的 Cookie 签名生成功能，作为独立的 Go 模块
5. WHEN 实现 Go_Server 时，THE Go_Server SHALL 包含验证逻辑和 AWS SAM 部署配置
6. THE JS_Client 和 Go_Client SHALL 使用相同的 RSA-SHA1 签名算法
7. THE JS_Server 和 Go_Server SHALL 使用相同的签名验证逻辑
8. WHEN 部署基础设施时，THE SAM_Template SHALL 与对应语言的服务端代码放在同一目录
9. THE js-server 目录 SHALL 包含 template.yaml 用于部署 JavaScript Lambda@Edge
10. THE go-server 目录 SHALL 包含 template.yaml 用于部署 Golang Lambda

### 需求 10: 跨语言兼容性

**用户故事:** 作为系统架构师，我希望任意客户端都能与任意服务端配套使用，以便灵活部署和迁移。

#### 验收标准

1. WHEN JS_Client 生成签名 Cookie 时，THE JS_Server SHALL 能够正确验证该签名
2. WHEN JS_Client 生成签名 Cookie 时，THE Go_Server SHALL 能够正确验证该签名
3. WHEN Go_Client 生成签名 Cookie 时，THE JS_Server SHALL 能够正确验证该签名
4. WHEN Go_Client 生成签名 Cookie 时，THE Go_Server SHALL 能够正确验证该签名
5. THE JS_Client 和 Go_Client SHALL 生成完全相同格式的 Policy JSON 结构
6. THE JS_Client 和 Go_Client SHALL 使用完全相同的 URL 安全 Base64 编码规则（+ → -，= → _，/ → ~）
7. THE JS_Server 和 Go_Server SHALL 返回完全相同格式的错误响应（XML 格式，相同错误码）
8. THE JS_Server 和 Go_Server SHALL 使用相同的验证结果 JSON 结构（valid、reason、message、policy、clientIp）
9. THE Test_Suite SHALL 包含跨语言兼容性测试，验证所有四种客户端-服务端组合

### 需求 11: 签名算法一致性

**用户故事:** 作为安全工程师，我希望所有语言实现使用完全一致的签名算法，以确保跨语言互操作性。

#### 验收标准

1. THE JS_Client 和 Go_Client SHALL 使用相同的 RSA-SHA1 签名算法（PKCS#1 v1.5 填充）
2. WHEN 生成 Policy JSON 时，THE Cookie_Signer SHALL 不包含任何空白字符（紧凑格式）
3. WHEN 进行 URL 安全 Base64 编码时，THE Cookie_Signer SHALL 按照以下规则转换：`+` → `-`，`=` → `_`，`/` → `~`
4. WHEN 进行 URL 安全 Base64 解码时，THE Cookie_Verifier SHALL 按照以下规则还原：`-` → `+`，`_` → `=`，`~` → `/`
5. FOR ALL 相同的输入（私钥、资源路径、选项），THE JS_Client 和 Go_Client SHALL 生成完全相同的签名 Cookie
6. THE Test_Suite SHALL 包含签名一致性测试，使用相同输入验证两种语言生成的签名完全相同
