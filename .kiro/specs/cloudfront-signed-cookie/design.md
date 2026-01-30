# 设计文档

## 概述

CloudFront 签名 Cookie 系统是一个完整的私有内容访问控制解决方案，提供 JavaScript 和 Golang 两种语言的实现。系统采用四目录架构，确保任意客户端可与任意服务端配套使用。

### 核心组件

1. **js-client** - JavaScript 客户端库，提供 Cookie 签名生成功能
2. **js-server** - JavaScript 服务端，包含 Lambda@Edge 验证和 AWS SAM 部署
3. **go-client** - Golang 客户端库，提供 Cookie 签名生成功能
4. **go-server** - Golang 服务端，包含验证逻辑和 AWS SAM 部署

### 跨语言兼容性保证

- RSA-SHA1 签名算法（PKCS#1 v1.5 填充）
- URL 安全 Base64 编码规则：`+` → `-`，`=` → `_`，`/` → `~`
- 紧凑格式 Policy JSON（无空白字符）
- 统一的错误响应格式（XML）

### 部署方式

使用 AWS SAM (Serverless Application Model) 进行部署，每个服务端目录包含独立的 `template.yaml` 配置文件。

## 架构

```mermaid
flowchart TB
    subgraph Clients["客户端"]
        JSClient["js-client<br/>JavaScript 签名库"]
        GoClient["go-client<br/>Golang 签名库"]
    end
    
    subgraph Servers["服务端"]
        subgraph JSServer["js-server"]
            JSEdge["Lambda@Edge<br/>(viewer-request)"]
            JSSAM["AWS SAM<br/>template.yaml"]
        end
        
        subgraph GoServer["go-server"]
            GoLambda["Go Lambda<br/>验证函数"]
            GoSAM["AWS SAM<br/>template.yaml"]
        end
    end
    
    subgraph AWS["AWS 云"]
        CF["CloudFront 分发"]
        S3["S3 存储桶"]
    end
    
    JSClient -->|"签名 Cookie"| CF
    GoClient -->|"签名 Cookie"| CF
    CF --> JSEdge
    CF --> GoLambda
    JSEdge --> S3
    GoLambda --> S3
    
    JSSAM -.->|"sam deploy"| AWS
    GoSAM -.->|"sam deploy"| AWS
```

### 目录结构

```
cloudfront-signed-cookie/
├── js-client/                    # JavaScript 客户端
│   ├── src/
│   │   ├── cookie-signer.js      # Cookie 签名生成器
│   │   ├── base64.js             # URL 安全 Base64 编码
│   │   └── index.js              # 导出入口
│   ├── test/
│   │   └── cookie-signer.test.js
│   ├── package.json
│   └── README.md
│
├── js-server/                    # JavaScript 服务端
│   ├── src/
│   │   ├── lambda/
│   │   │   └── viewer-request.js # Lambda@Edge 函数
│   │   ├── lib/
│   │   │   ├── cookie-verifier.js
│   │   │   └── cookie-parser.js
│   │   └── server/
│   │       └── auth-server.js    # 认证服务器
│   ├── test/
│   ├── template.yaml             # AWS SAM 部署配置
│   ├── samconfig.toml            # SAM 配置参数
│   ├── package.json
│   └── README.md
│
├── go-client/                    # Golang 客户端
│   ├── pkg/
│   │   ├── signer/
│   │   │   └── cookie_signer.go  # Cookie 签名生成器
│   │   └── base64/
│   │       └── urlsafe.go        # URL 安全 Base64 编码
│   ├── cmd/
│   │   └── example/
│   │       └── main.go
│   ├── test/
│   ├── go.mod
│   └── README.md
│
├── go-server/                    # Golang 服务端
│   ├── pkg/
│   │   ├── verifier/
│   │   │   └── cookie_verifier.go
│   │   └── handler/
│   │       └── lambda_handler.go # Lambda 函数
│   ├── cmd/
│   │   └── lambda/
│   │       └── main.go
│   ├── template.yaml             # AWS SAM 部署配置
│   ├── samconfig.toml            # SAM 配置参数
│   ├── Makefile                  # Go 构建脚本
│   ├── go.mod
│   └── README.md
│
├── shared/                       # 共享资源
│   ├── keys/                     # RSA 密钥对
│   │   ├── private_key.pem
│   │   └── public_key.pem
│   └── scripts/
│       └── generate-keys.js
│
└── test/                         # 跨语言兼容性测试
    ├── cross-language.test.js
    └── fixtures/
```

### 请求流程

```mermaid
sequenceDiagram
    participant C as 客户端 (JS/Go)
    participant Auth as 认证服务器
    participant CF as CloudFront
    participant Edge as 验证函数 (JS/Go)
    participant S3 as S3 存储桶
    
    C->>Auth: POST /login (credentials)
    Auth->>Auth: 验证凭据
    Auth->>Auth: 使用 Cookie_Signer 生成签名
    Auth-->>C: 200 OK + Set-Cookie
    
    C->>CF: GET /private/file.pdf (Cookie)
    CF->>Edge: 触发验证函数
    Edge->>Edge: 解析 Cookie
    Edge->>Edge: 验证签名 (RSA-SHA1)
    Edge->>Edge: 检查过期/IP/路径
    
    alt 验证通过
        Edge-->>CF: 请求 + ETag 头
        CF->>S3: 获取内容
        S3-->>CF: 文件内容
        CF-->>C: 200 OK + 文件
    else 验证失败
        Edge-->>C: 403 Forbidden (XML)
    end
```

## 组件和接口

### 1. Cookie 签名生成器接口（JS/Go 通用）

#### JavaScript 实现 (js-client)

```javascript
// js-client/src/cookie-signer.js
class CloudFrontCookieSigner {
  constructor(options) {
    this.domain = options.domain;
    this.keyPairId = options.keyPairId;
    this.privateKey = fs.readFileSync(options.privateKeyPath);
  }
  
  generateSignedCookies(resourcePath, options = {}) {
    const policy = this._buildPolicy(resourcePath, options);
    const policyStr = JSON.stringify(policy); // 紧凑格式，无空白
    const signature = this._sign(policyStr);
    
    return {
      'CloudFront-Policy': toUrlSafeBase64(Buffer.from(policyStr).toString('base64')),
      'CloudFront-Signature': toUrlSafeBase64(signature),
      'CloudFront-Key-Pair-Id': this.keyPairId
    };
  }
  
  generateSetCookieHeaders(resourcePath, options = {}) {
    const cookies = this.generateSignedCookies(resourcePath, options);
    const domain = this.domain;
    const attrs = 'Path=/; Secure; HttpOnly; SameSite=None';
    
    return Object.entries(cookies).map(([name, value]) => 
      `${name}=${value}; Domain=${domain}; ${attrs}`
    );
  }
  
  _buildPolicy(resourcePath, options) {
    const condition = {
      DateLessThan: {
        'AWS:EpochTime': Math.floor(Date.now() / 1000) + (options.expireSeconds || 3600)
      }
    };
    
    if (options.startTime) {
      condition.DateGreaterThan = { 'AWS:EpochTime': options.startTime };
    }
    if (options.ipAddress) {
      condition.IpAddress = { 'AWS:SourceIp': options.ipAddress };
    }
    
    return {
      Statement: [{
        Resource: `https://${this.domain}${resourcePath}`,
        Condition: condition
      }]
    };
  }
  
  _sign(data) {
    const sign = crypto.createSign('RSA-SHA1');
    sign.update(data);
    return sign.sign(this.privateKey, 'base64');
  }
}
```

#### Golang 实现 (go-client)

```go
// go-client/pkg/signer/cookie_signer.go
package signer

type SignerOptions struct {
    Domain         string
    KeyPairId      string
    PrivateKeyPath string
}

type CookieOptions struct {
    ExpireSeconds int
    IpAddress     string
    StartTime     int64
}

type SignedCookies struct {
    Policy    string `json:"CloudFront-Policy"`
    Signature string `json:"CloudFront-Signature"`
    KeyPairId string `json:"CloudFront-Key-Pair-Id"`
}

type CloudFrontCookieSigner struct {
    domain     string
    keyPairId  string
    privateKey *rsa.PrivateKey
}

func NewCookieSigner(opts SignerOptions) (*CloudFrontCookieSigner, error) {
    keyData, err := os.ReadFile(opts.PrivateKeyPath)
    if err != nil {
        return nil, fmt.Errorf("failed to read private key: %w", err)
    }
    
    block, _ := pem.Decode(keyData)
    privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
    if err != nil {
        return nil, fmt.Errorf("failed to parse private key: %w", err)
    }
    
    return &CloudFrontCookieSigner{
        domain:     opts.Domain,
        keyPairId:  opts.KeyPairId,
        privateKey: privateKey,
    }, nil
}

func (s *CloudFrontCookieSigner) GenerateSignedCookies(resourcePath string, opts CookieOptions) (*SignedCookies, error) {
    policy := s.buildPolicy(resourcePath, opts)
    policyJSON, _ := json.Marshal(policy) // 紧凑格式
    
    signature, err := s.sign(policyJSON)
    if err != nil {
        return nil, err
    }
    
    return &SignedCookies{
        Policy:    ToUrlSafeBase64(base64.StdEncoding.EncodeToString(policyJSON)),
        Signature: ToUrlSafeBase64(signature),
        KeyPairId: s.keyPairId,
    }, nil
}

func (s *CloudFrontCookieSigner) sign(data []byte) (string, error) {
    hash := sha1.Sum(data)
    signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA1, hash[:])
    if err != nil {
        return "", err
    }
    return base64.StdEncoding.EncodeToString(signature), nil
}
```

### 2. Cookie 验证器接口（JS/Go 通用）

#### JavaScript 实现 (js-server)

```javascript
// js-server/src/lib/cookie-verifier.js
class CloudFrontCookieVerifier {
  constructor(options) {
    this.keyPairId = options.keyPairId;
    this.publicKey = fs.readFileSync(options.publicKeyPath);
  }
  
  verify(cookies, requestPath = null, clientIp = null) {
    // 检查必需 Cookie
    if (!cookies['CloudFront-Policy'] || !cookies['CloudFront-Signature'] || !cookies['CloudFront-Key-Pair-Id']) {
      return { valid: false, reason: 'MissingKey', message: 'Missing required cookie' };
    }
    
    // 检查 Key-Pair-Id
    if (cookies['CloudFront-Key-Pair-Id'] !== this.keyPairId) {
      return { valid: false, reason: 'InvalidKey', message: 'Invalid Key-Pair-Id' };
    }
    
    // 解码 Policy
    let policy;
    try {
      const policyStr = Buffer.from(fromUrlSafeBase64(cookies['CloudFront-Policy']), 'base64').toString();
      policy = JSON.parse(policyStr);
    } catch (e) {
      return { valid: false, reason: 'PolicyNotValid', message: 'Cannot parse policy' };
    }
    
    // 验证签名
    const policyStr = JSON.stringify(policy);
    const signature = Buffer.from(fromUrlSafeBase64(cookies['CloudFront-Signature']), 'base64');
    const verify = crypto.createVerify('RSA-SHA1');
    verify.update(policyStr);
    
    if (!verify.verify(this.publicKey, signature)) {
      return { valid: false, reason: 'AccessDenied', message: 'Signature verification failed' };
    }
    
    // 检查时间条件
    const now = Math.floor(Date.now() / 1000);
    const condition = policy.Statement[0].Condition;
    
    if (now > condition.DateLessThan['AWS:EpochTime']) {
      return { valid: false, reason: 'AccessDenied', message: 'Policy has expired' };
    }
    
    if (condition.DateGreaterThan && now < condition.DateGreaterThan['AWS:EpochTime']) {
      return { valid: false, reason: 'AccessDenied', message: 'Policy not yet valid' };
    }
    
    // 检查 IP 条件
    if (condition.IpAddress && clientIp) {
      if (!this._matchCidr(clientIp, condition.IpAddress['AWS:SourceIp'])) {
        return { valid: false, reason: 'AccessDenied', message: 'IP address not allowed' };
      }
    }
    
    // 检查路径条件
    if (requestPath) {
      const resource = policy.Statement[0].Resource;
      if (!this._matchPath(requestPath, resource)) {
        return { valid: false, reason: 'AccessDenied', message: 'Path not allowed' };
      }
    }
    
    return { valid: true, policy };
  }
}
```

#### Golang 实现 (go-server)

```go
// go-server/pkg/verifier/cookie_verifier.go
package verifier

type VerifyResult struct {
    Valid   bool    `json:"valid"`
    Reason  string  `json:"reason,omitempty"`
    Message string  `json:"message,omitempty"`
    Policy  *Policy `json:"policy,omitempty"`
}

type CloudFrontCookieVerifier struct {
    keyPairId string
    publicKey *rsa.PublicKey
}

func (v *CloudFrontCookieVerifier) Verify(cookies map[string]string, requestPath, clientIp string) *VerifyResult {
    // 检查必需 Cookie
    policy, ok := cookies["CloudFront-Policy"]
    signature, ok2 := cookies["CloudFront-Signature"]
    keyPairId, ok3 := cookies["CloudFront-Key-Pair-Id"]
    
    if !ok || !ok2 || !ok3 {
        return &VerifyResult{Valid: false, Reason: "MissingKey", Message: "Missing required cookie"}
    }
    
    // 检查 Key-Pair-Id
    if keyPairId != v.keyPairId {
        return &VerifyResult{Valid: false, Reason: "InvalidKey", Message: "Invalid Key-Pair-Id"}
    }
    
    // 解码并验证 Policy
    policyData, err := base64.StdEncoding.DecodeString(FromUrlSafeBase64(policy))
    if err != nil {
        return &VerifyResult{Valid: false, Reason: "PolicyNotValid", Message: "Cannot parse policy"}
    }
    
    var policyObj Policy
    if err := json.Unmarshal(policyData, &policyObj); err != nil {
        return &VerifyResult{Valid: false, Reason: "PolicyNotValid", Message: "Cannot parse policy"}
    }
    
    // 验证签名 (RSA-SHA1)
    sigData, _ := base64.StdEncoding.DecodeString(FromUrlSafeBase64(signature))
    hash := sha1.Sum(policyData)
    
    if err := rsa.VerifyPKCS1v15(v.publicKey, crypto.SHA1, hash[:], sigData); err != nil {
        return &VerifyResult{Valid: false, Reason: "AccessDenied", Message: "Signature verification failed"}
    }
    
    // 检查时间和其他条件...
    return &VerifyResult{Valid: true, Policy: &policyObj}
}
```

### 3. URL 安全 Base64 编码（JS/Go 通用规则）

```javascript
// JavaScript
function toUrlSafeBase64(base64) {
  return base64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');
}

function fromUrlSafeBase64(urlSafe) {
  return urlSafe.replace(/-/g, '+').replace(/_/g, '=').replace(/~/g, '/');
}
```

```go
// Golang
func ToUrlSafeBase64(base64Str string) string {
    result := strings.ReplaceAll(base64Str, "+", "-")
    result = strings.ReplaceAll(result, "=", "_")
    result = strings.ReplaceAll(result, "/", "~")
    return result
}

func FromUrlSafeBase64(urlSafe string) string {
    result := strings.ReplaceAll(urlSafe, "-", "+")
    result = strings.ReplaceAll(result, "_", "=")
    result = strings.ReplaceAll(result, "~", "/")
    return result
}
```

### 4. AWS SAM 部署配置

#### JavaScript 服务端 SAM 模板 (js-server/template.yaml)

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Description: CloudFront Signed Cookie - JavaScript Server

Parameters:
  Environment:
    Type: String
    Default: dev
  PublicKeyPem:
    Type: String
    Description: CloudFront public key in PEM format

Globals:
  Function:
    Timeout: 5
    Runtime: nodejs18.x

Resources:
  # S3 存储桶
  ContentBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub 'cf-signed-cookie-${Environment}-${AWS::AccountId}'
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true

  # CloudFront OAC
  CloudFrontOAC:
    Type: AWS::CloudFront::OriginAccessControl
    Properties:
      OriginAccessControlConfig:
        Name: !Sub 'cf-signed-cookie-oac-${Environment}'
        OriginAccessControlOriginType: s3
        SigningBehavior: always
        SigningProtocol: sigv4

  # CloudFront 公钥
  CloudFrontPublicKey:
    Type: AWS::CloudFront::PublicKey
    Properties:
      PublicKeyConfig:
        Name: !Sub 'cf-signed-cookie-key-${Environment}'
        EncodedKey: !Ref PublicKeyPem
        CallerReference: !Sub '${AWS::StackName}-${Environment}'

  # CloudFront 密钥组
  CloudFrontKeyGroup:
    Type: AWS::CloudFront::KeyGroup
    Properties:
      KeyGroupConfig:
        Name: !Sub 'cf-signed-cookie-keygroup-${Environment}'
        Items:
          - !Ref CloudFrontPublicKey

  # Lambda@Edge 函数
  ViewerRequestFunction:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: !Sub 'cf-signed-cookie-viewer-request-${Environment}'
      CodeUri: src/lambda/
      Handler: viewer-request.handler
      Role: !GetAtt LambdaEdgeRole.Arn
      AutoPublishAlias: live

  # Lambda@Edge IAM 角色
  LambdaEdgeRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service:
                - lambda.amazonaws.com
                - edgelambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  # CloudFront 分发
  CloudFrontDistribution:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        DefaultRootObject: index.html
        Origins:
          - Id: S3Origin
            DomainName: !GetAtt ContentBucket.RegionalDomainName
            S3OriginConfig:
              OriginAccessIdentity: ''
            OriginAccessControlId: !Ref CloudFrontOAC
        DefaultCacheBehavior:
          TargetOriginId: S3Origin
          ViewerProtocolPolicy: redirect-to-https
          TrustedKeyGroups:
            - !Ref CloudFrontKeyGroup
          LambdaFunctionAssociations:
            - EventType: viewer-request
              LambdaFunctionARN: !Ref ViewerRequestFunction.Version
          CachePolicyId: 658327ea-f89d-4fab-a63d-7e88639e58f6

Outputs:
  CloudFrontDomain:
    Value: !GetAtt CloudFrontDistribution.DomainName
  BucketName:
    Value: !Ref ContentBucket
  KeyPairId:
    Value: !Ref CloudFrontPublicKey
```

#### Golang 服务端 SAM 模板 (go-server/template.yaml)

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Description: CloudFront Signed Cookie - Golang Server

Parameters:
  Environment:
    Type: String
    Default: dev
  PublicKeyPem:
    Type: String
    Description: CloudFront public key in PEM format

Globals:
  Function:
    Timeout: 5

Resources:
  # S3 存储桶
  ContentBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub 'cf-signed-cookie-go-${Environment}-${AWS::AccountId}'
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true

  # CloudFront OAC
  CloudFrontOAC:
    Type: AWS::CloudFront::OriginAccessControl
    Properties:
      OriginAccessControlConfig:
        Name: !Sub 'cf-signed-cookie-go-oac-${Environment}'
        OriginAccessControlOriginType: s3
        SigningBehavior: always
        SigningProtocol: sigv4

  # CloudFront 公钥
  CloudFrontPublicKey:
    Type: AWS::CloudFront::PublicKey
    Properties:
      PublicKeyConfig:
        Name: !Sub 'cf-signed-cookie-go-key-${Environment}'
        EncodedKey: !Ref PublicKeyPem
        CallerReference: !Sub '${AWS::StackName}-${Environment}'

  # CloudFront 密钥组
  CloudFrontKeyGroup:
    Type: AWS::CloudFront::KeyGroup
    Properties:
      KeyGroupConfig:
        Name: !Sub 'cf-signed-cookie-go-keygroup-${Environment}'
        Items:
          - !Ref CloudFrontPublicKey

  # Go Lambda 函数 (Lambda@Edge 不支持 Go，使用 CloudFront Functions 或 Origin Request)
  ViewerRequestFunction:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: !Sub 'cf-signed-cookie-go-viewer-request-${Environment}'
      CodeUri: cmd/lambda/
      Handler: bootstrap
      Runtime: provided.al2
      Architectures:
        - x86_64
      Role: !GetAtt LambdaEdgeRole.Arn

  # Lambda IAM 角色
  LambdaEdgeRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service:
                - lambda.amazonaws.com
                - edgelambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  # CloudFront 分发
  CloudFrontDistribution:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        DefaultRootObject: index.html
        Origins:
          - Id: S3Origin
            DomainName: !GetAtt ContentBucket.RegionalDomainName
            S3OriginConfig:
              OriginAccessIdentity: ''
            OriginAccessControlId: !Ref CloudFrontOAC
        DefaultCacheBehavior:
          TargetOriginId: S3Origin
          ViewerProtocolPolicy: redirect-to-https
          TrustedKeyGroups:
            - !Ref CloudFrontKeyGroup
          CachePolicyId: 658327ea-f89d-4fab-a63d-7e88639e58f6

Outputs:
  CloudFrontDomain:
    Value: !GetAtt CloudFrontDistribution.DomainName
  BucketName:
    Value: !Ref ContentBucket
  KeyPairId:
    Value: !Ref CloudFrontPublicKey
```

### 5. 错误响应格式（统一 XML）

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>{错误码}</Code>
  <Message>{错误消息}</Message>
</Error>
```

| 错误码 | 触发条件 | HTTP 状态码 |
|--------|----------|-------------|
| `MissingKey` | 缺少任一必需 Cookie | 403 |
| `InvalidKey` | Key-Pair-Id 不匹配 | 403 |
| `PolicyNotValid` | Policy JSON 解析失败 | 403 |
| `AccessDenied` | 签名无效、过期、IP/路径不匹配 | 403 |

## 数据模型

### Policy JSON 结构（跨语言统一）

```json
{
  "Statement": [
    {
      "Resource": "https://d111111abcdef8.cloudfront.net/private/*",
      "Condition": {
        "DateLessThan": {
          "AWS:EpochTime": 1738310400
        },
        "DateGreaterThan": {
          "AWS:EpochTime": 1738224000
        },
        "IpAddress": {
          "AWS:SourceIp": "192.168.1.0/24"
        }
      }
    }
  ]
}
```

**关键规则**:
- JSON 必须为紧凑格式（无空白字符）
- 字段顺序：Statement → Resource → Condition
- Condition 内字段顺序：DateLessThan → DateGreaterThan → IpAddress

### 验证结果 JSON（跨语言统一）

```json
{
  "valid": true,
  "reason": "AccessDenied",
  "message": "Policy has expired",
  "policy": {
    "resource": "/private/*",
    "expireTime": 1738310400
  },
  "clientIp": "192.168.1.100",
  "timestamp": 1738267200
}
```

## 正确性属性

*正确性属性是系统在所有有效执行中应该保持为真的特征或行为。属性作为人类可读规范和机器可验证正确性保证之间的桥梁。*

### Property 1: 签名往返一致性

*For any* 有效的资源路径和签名选项，使用私钥生成的签名 Cookie，使用对应的公钥验证应该返回 valid: true。

**Validates: Requirements 1.7, 2.5, 8.3**

### Property 2: URL 安全 Base64 往返一致性

*For any* 任意字节序列，经过 URL 安全 Base64 编码后再解码，应该得到与原始值相同的字节序列。

**Validates: Requirements 1.6, 11.3, 11.4, 8.6**

### Property 3: Policy 结构完整性

*For any* 有效的资源路径和签名选项组合，生成的 Policy JSON 应该包含 Statement 数组，每个 Statement 包含 Resource 和 Condition 字段，Condition 至少包含 DateLessThan。

**Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5**

### Property 4: IP CIDR 匹配正确性

*For any* 有效的 IPv4 地址和 CIDR 范围，IP 匹配函数应该正确判断该 IP 是否在 CIDR 范围内。

**Validates: Requirements 2.11, 8.4**

### Property 5: 路径通配符匹配正确性

*For any* 资源路径模式（支持 * 通配符）和请求路径，路径匹配函数应该正确判断请求路径是否匹配模式。

**Validates: Requirements 2.13, 8.5**

### Property 6: 过期时间验证正确性

*For any* 签名 Cookie，如果当前时间超过 Policy 中的 DateLessThan 值，验证应该返回 valid: false 和 AccessDenied 错误。

**Validates: Requirements 2.7, 2.8**

### Property 7: 跨语言签名一致性

*For any* 相同的输入（私钥、资源路径、选项），JS_Client 和 Go_Client 生成的签名 Cookie 应该完全相同。

**Validates: Requirements 10.5, 10.6, 11.1, 11.5**

### Property 8: 跨语言往返兼容性

*For any* 有效的签名 Cookie，无论由 JS_Client 还是 Go_Client 生成，都应该能被 JS_Server 和 Go_Server 正确验证。

**Validates: Requirements 10.1, 10.2, 10.3, 10.4**

### Property 9: 错误响应格式一致性

*For any* 验证失败的情况，JS_Server 和 Go_Server 返回的错误响应应该具有相同的 XML 格式和错误码。

**Validates: Requirements 7.2, 10.7, 10.8**

## 错误处理

### 错误类型定义

| 错误码 | 触发条件 | HTTP 状态码 | 用户消息 |
|--------|----------|-------------|----------|
| `MissingKey` | 缺少任一必需 Cookie | 403 | Missing Key-Pair-Id query parameter or cookie value |
| `InvalidKey` | Key-Pair-Id 不匹配 | 403 | Invalid Key-Pair-Id |
| `PolicyNotValid` | Policy JSON 解析失败 | 403 | Cannot parse policy |
| `AccessDenied` | 签名无效、过期、IP/路径不匹配 | 403 | Access Denied |

### 错误处理策略

1. **配置错误** - 在初始化时抛出异常，包含明确的错误类型和修复建议
2. **验证错误** - 返回结构化错误对象，不抛出异常
3. **运行时错误** - 记录日志并返回通用 AccessDenied 错误，避免泄露内部信息

## 测试策略

### 双重测试方法

系统采用单元测试和属性测试相结合的方式，确保全面的测试覆盖：

- **单元测试**: 验证特定示例、边界情况和错误条件
- **属性测试**: 验证所有输入的通用属性

### 属性测试配置

- **JavaScript 测试库**: fast-check
- **Golang 测试库**: gopter 或 rapid
- **迭代次数**: 每个属性测试至少运行 100 次
- **标签格式**: `Feature: cloudfront-signed-cookie, Property {number}: {property_text}`

### 跨语言兼容性测试

跨语言测试需要验证四种组合：

| 客户端 | 服务端 | 测试内容 |
|--------|--------|----------|
| JS_Client | JS_Server | 签名生成 → 验证通过 |
| JS_Client | Go_Server | 签名生成 → 验证通过 |
| Go_Client | JS_Server | 签名生成 → 验证通过 |
| Go_Client | Go_Server | 签名生成 → 验证通过 |

### 测试分类

#### 单元测试（每种语言独立）

| 测试类别 | 覆盖范围 |
|----------|----------|
| Cookie_Signer 单元测试 | 签名生成、Policy 构建、编码转换 |
| Cookie_Verifier 单元测试 | 签名验证、过期检查、IP/路径匹配 |
| 边界测试 | 空值、畸形输入、极端时间戳 |

#### 属性测试

| 属性 | 测试内容 |
|------|----------|
| Property 1 | 签名往返一致性 |
| Property 2 | URL 安全 Base64 往返一致性 |
| Property 3 | Policy 结构完整性 |
| Property 4 | IP CIDR 匹配正确性 |
| Property 5 | 路径通配符匹配正确性 |
| Property 6 | 过期时间验证正确性 |
| Property 7 | 跨语言签名一致性 |
| Property 8 | 跨语言往返兼容性 |
| Property 9 | 错误响应格式一致性 |

#### 集成测试

| 测试场景 | 验证内容 |
|----------|----------|
| 端到端签名流程 | 生成 Cookie → 设置 Cookie → 访问资源 → 验证通过 |
| 跨语言端到端 | JS 客户端 → Go 服务端，Go 客户端 → JS 服务端 |
| 错误场景测试 | 过期 Cookie、错误签名、路径不匹配 |

### SAM 部署测试

| 测试场景 | 验证内容 |
|----------|----------|
| JS 服务端部署 | sam build → sam deploy → 验证 CloudFront 分发 |
| Go 服务端部署 | make build → sam deploy → 验证 CloudFront 分发 |
| 配置验证 | 验证 template.yaml 语法和参数 |
