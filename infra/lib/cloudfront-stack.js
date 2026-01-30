const cdk = require('aws-cdk-lib');
const s3 = require('aws-cdk-lib/aws-s3');
const cloudfront = require('aws-cdk-lib/aws-cloudfront');
const origins = require('aws-cdk-lib/aws-cloudfront-origins');
const s3deploy = require('aws-cdk-lib/aws-s3-deployment');
const path = require('path');
const fs = require('fs');

class CloudFrontSignedCookieStack extends cdk.Stack {
    constructor(scope, id, props) {
        super(scope, id, props);

        const { lambdaEdgeFunction } = props;

        // S3 存储桶 (私有)
        const bucket = new s3.Bucket(this, 'ContentBucket', {
            bucketName: `cloudfront-signed-cookie-${this.account}-${this.region}`,
            blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
            removalPolicy: cdk.RemovalPolicy.DESTROY,
            autoDeleteObjects: true
        });

        // CloudFront OAC
        const oac = new cloudfront.S3OriginAccessControl(this, 'OAC', {
            signing: cloudfront.Signing.SIGV4_ALWAYS
        });

        // 读取公钥
        const publicKeyPath = path.join(__dirname, '../..', 'keys/public_key.pem');
        let publicKeyPem = null;
        if (fs.existsSync(publicKeyPath)) {
            publicKeyPem = fs.readFileSync(publicKeyPath, 'utf8');
        }

        // CloudFront 公钥 (如果存在)
        let keyGroup = null;
        if (publicKeyPem) {
            const cfPublicKey = new cloudfront.PublicKey(this, 'SigningPublicKey', {
                encodedKey: publicKeyPem,
                comment: 'CloudFront Signed Cookie Public Key'
            });

            keyGroup = new cloudfront.KeyGroup(this, 'SigningKeyGroup', {
                items: [cfPublicKey],
                comment: 'CloudFront Signed Cookie Key Group'
            });

            // 输出 Key-Pair-Id
            new cdk.CfnOutput(this, 'KeyPairId', {
                value: cfPublicKey.publicKeyId,
                description: 'CloudFront Public Key ID - 更新到 config.js'
            });
        }

        // CloudFront 分发
        const distribution = new cloudfront.Distribution(this, 'Distribution', {
            defaultBehavior: {
                origin: origins.S3BucketOrigin.withOriginAccessControl(bucket, {
                    originAccessControl: oac
                }),
                viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
                originRequestPolicy: cloudfront.OriginRequestPolicy.CORS_S3_ORIGIN,
                // Lambda@Edge 关联到 viewer-request 事件 (Requirement 6.3)
                edgeLambdas: lambdaEdgeFunction ? [{
                    functionVersion: lambdaEdgeFunction.currentVersion,
                    eventType: cloudfront.LambdaEdgeEventType.VIEWER_REQUEST
                }] : undefined,
                // 关联密钥组以启用签名 Cookie 验证
                trustedKeyGroups: keyGroup ? [keyGroup] : undefined
            },
            defaultRootObject: 'index.html',
            comment: 'CloudFront Signed Cookie Demo'
        });

        // 上传测试文件
        const testFilesPath = path.join(__dirname, '../..', 'test-files');
        if (fs.existsSync(testFilesPath)) {
            new s3deploy.BucketDeployment(this, 'DeployTestFiles', {
                sources: [s3deploy.Source.asset(testFilesPath)],
                destinationBucket: bucket
            });
        }

        // 输出
        new cdk.CfnOutput(this, 'DistributionDomainName', {
            value: distribution.distributionDomainName,
            description: 'CloudFront 域名 - 更新到 config.js'
        });

        new cdk.CfnOutput(this, 'DistributionId', {
            value: distribution.distributionId,
            description: 'CloudFront Distribution ID'
        });

        new cdk.CfnOutput(this, 'BucketName', {
            value: bucket.bucketName,
            description: 'S3 存储桶名称'
        });
    }
}

module.exports = { CloudFrontSignedCookieStack };
