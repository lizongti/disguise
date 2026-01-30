# JavaScript Client (js-client)

CloudFront 签名 Cookie JavaScript 客户端库。

## 功能

- Cookie 签名生成器 (CloudFrontCookieSigner)
- URL 安全 Base64 编码
- 生成 Set-Cookie 响应头

## 安装

```bash
npm install
```

## 使用

```javascript
const { CloudFrontCookieSigner } = require('./src');

const signer = new CloudFrontCookieSigner({
  domain: 'd111111abcdef8.cloudfront.net',
  keyPairId: 'APKAEIBAERJR2EXAMPLE',
  privateKeyPath: '../shared/keys/private_key.pem'
});

const cookies = signer.generateSignedCookies('/private/*', {
  expireSeconds: 3600
});
```

## 目录结构

```
js-client/
├── src/
│   ├── cookie-signer.js    # Cookie 签名生成器
│   ├── base64.js           # URL 安全 Base64 编码
│   └── index.js            # 导出入口
├── test/
│   └── cookie-signer.test.js
├── package.json
└── README.md
```
