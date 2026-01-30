# Cross-Language Tests

此目录存放跨语言兼容性测试，验证 JavaScript 和 Golang 实现的互操作性。

## 测试文件

### cross-language.test.js
基础跨语言兼容性测试，包含：
- 签名一致性测试 (8.1)
- JS_Client → JS_Server 往返测试
- 错误响应格式验证 (8.5)

### cross-language-pbt.test.js
属性测试文件，使用 fast-check 进行属性测试：
- **Property 7**: 跨语言签名一致性 (8.2)
- **Property 8**: 跨语言往返兼容性 (8.4)
- **Property 9**: 错误响应格式一致性 (8.6)

### cross-language-integration.test.js
完整的跨语言集成测试，实际调用 Go 代码：
- JS_Client → Go_Server 验证 (10.2)
- Go_Client → JS_Server 验证 (10.3)
- Go_Client → Go_Server 验证 (10.4)
- 错误码一致性验证 (10.7, 10.8)

## 测试内容

### 跨语言签名一致性测试

验证 JS_Client 和 Go_Client 使用相同输入生成完全相同的签名 Cookie：
- Policy JSON 结构完全相同
- URL 安全 Base64 编码规则一致 (+ → -, = → _, / → ~)
- 紧凑 JSON 格式（无空白字符）

### 跨语言往返测试

验证四种客户端-服务端组合都能正常工作：

| 客户端 | 服务端 | 测试内容 | 需求 |
|--------|--------|----------|------|
| JS_Client | JS_Server | 签名生成 → 验证通过 | 10.1 |
| JS_Client | Go_Server | 签名生成 → 验证通过 | 10.2 |
| Go_Client | JS_Server | 签名生成 → 验证通过 | 10.3 |
| Go_Client | Go_Server | 签名生成 → 验证通过 | 10.4 |

### 错误响应格式一致性测试

验证 JS_Server 和 Go_Server 返回相同格式的错误响应：
- 相同的错误码：MissingKey, InvalidKey, PolicyNotValid, AccessDenied
- 相同的 XML 错误响应格式

## 运行测试

```bash
# 安装依赖
npm install

# 运行所有跨语言测试
npm test

# 运行属性测试
npm run test:pbt

# 运行特定测试文件
node --test cross-language.test.js
node --test cross-language-pbt.test.js
node --test cross-language-integration.test.js
```

## 依赖

- Node.js >= 18.0.0
- Go >= 1.20 (用于集成测试)
- fast-check (属性测试库)

## 目录结构

```
test/
├── cross-language.test.js           # 基础跨语言测试
├── cross-language-pbt.test.js       # 属性测试
├── cross-language-integration.test.js # 集成测试
├── fixtures/                        # 测试固定数据
│   └── .gitkeep
├── package.json
└── README.md
```

## 验证的需求

| 需求 | 描述 | 测试覆盖 |
|------|------|----------|
| 10.1 | JS_Client → JS_Server | ✅ |
| 10.2 | JS_Client → Go_Server | ✅ |
| 10.3 | Go_Client → JS_Server | ✅ |
| 10.4 | Go_Client → Go_Server | ✅ |
| 10.5 | Policy JSON 格式一致 | ✅ |
| 10.6 | URL 安全 Base64 编码一致 | ✅ |
| 10.7 | 错误响应格式一致 | ✅ |
| 10.8 | 验证结果 JSON 结构一致 | ✅ |
| 11.1 | RSA-SHA1 签名算法 | ✅ |
| 11.2 | 紧凑 JSON 格式 | ✅ |
| 11.3 | URL 安全 Base64 编码规则 | ✅ |
| 11.4 | URL 安全 Base64 解码规则 | ✅ |
| 11.5 | 相同输入生成相同签名 | ✅ |
