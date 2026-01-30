/**
 * 配置管理 - 支持环境变量和默认值
 */

const path = require('path');

module.exports = {
    // CloudFront 分配域名 (部署后更新)
    CLOUDFRONT_DOMAIN: process.env.CLOUDFRONT_DOMAIN || 'dma2jranzlr33.cloudfront.net',
    
    // CloudFront Key-Pair-Id (上传公钥后获得)
    KEY_PAIR_ID: process.env.KEY_PAIR_ID || 'K3F3YJ8WYAHKIO',
    
    // 默认过期时间 (秒)
    DEFAULT_EXPIRE_SECONDS: parseInt(process.env.DEFAULT_EXPIRE_SECONDS) || 3600,
    
    // 密钥文件路径
    PRIVATE_KEY_PATH: process.env.PRIVATE_KEY_PATH || path.join(__dirname, '../../keys/private_key.pem'),
    PUBLIC_KEY_PATH: process.env.PUBLIC_KEY_PATH || path.join(__dirname, '../../keys/public_key.pem'),
    
    // AWS 配置
    AWS_PROFILE: process.env.AWS_PROFILE || 'aws-3',
    AWS_REGION: process.env.AWS_REGION || 'ap-east-1',
    
    // S3 存储桶名称 (部署后更新)
    S3_BUCKET_NAME: process.env.S3_BUCKET_NAME || 'cloudfront-signed-cookie-test'
};
