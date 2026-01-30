# Shared Scripts

此目录存放共享脚本，用于密钥生成、部署验证和其他通用操作。

## 脚本说明

### generate-keys.js

生成 RSA 密钥对用于 CloudFront 签名 Cookie。

```bash
node generate-keys.js
```

生成的密钥将保存到 `../keys/` 目录：
- `private_key.pem` - 2048 位 RSA 私钥
- `public_key.pem` - 对应的 RSA 公钥

### validate-deployment.js

部署前验证脚本，检查所有部署先决条件。

```bash
node validate-deployment.js
```

验证内容：
- ✓ RSA 密钥文件存在且格式正确
- ✓ AWS 凭证配置（环境变量或配置文件）
- ✓ AWS SAM CLI 安装
- ✓ Node.js 和 npm 安装（js-server 部署需要）
- ✓ Go 安装（go-server 部署需要）
- ✓ SAM 模板文件存在

脚本会输出详细的验证结果，包括：
- 通过的检查项（绿色 ✓）
- 警告项（黄色 ⚠）
- 失败项（红色 ✗）

如果所有必需检查通过，脚本退出码为 0；否则为 1。

## 使用说明

### 密钥生成

1. 确保已安装 Node.js
2. 运行脚本生成密钥：
   ```bash
   cd cloudfront-signed-cookie/shared/scripts
   node generate-keys.js
   ```
3. 将公钥上传到 AWS CloudFront
4. 配置客户端使用私钥路径
5. 配置服务端使用公钥路径

### 部署验证

在部署前运行验证脚本：

```bash
cd cloudfront-signed-cookie/shared/scripts
node validate-deployment.js
```

确保所有必需检查通过后再进行部署。
