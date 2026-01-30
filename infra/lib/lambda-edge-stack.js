const cdk = require('aws-cdk-lib');
const lambda = require('aws-cdk-lib/aws-lambda');
const iam = require('aws-cdk-lib/aws-iam');
const cloudfront = require('aws-cdk-lib/aws-cloudfront');
const path = require('path');
const fs = require('fs');

/**
 * Lambda@Edge Stack
 * 
 * Creates a Lambda@Edge function for CloudFront viewer-request events.
 * Must be deployed in us-east-1 region (required for Lambda@Edge).
 * 
 * Requirements:
 * - 6.3: Create Lambda@Edge function and associate with CloudFront Behavior
 */
class LambdaEdgeStack extends cdk.Stack {
    constructor(scope, id, props) {
        super(scope, id, props);

        // 读取公钥内容
        const publicKeyPath = path.join(__dirname, '../..', 'keys/public_key.pem');
        let publicKey = 'REPLACE_WITH_YOUR_PUBLIC_KEY';
        if (fs.existsSync(publicKeyPath)) {
            publicKey = fs.readFileSync(publicKeyPath, 'utf8');
        }

        // 读取配置文件获取 KEY_PAIR_ID
        let keyPairId = 'KXXXXXXXXXX';
        try {
            const config = require('../../src/config');
            keyPairId = config.KEY_PAIR_ID || keyPairId;
        } catch (e) {
            // 使用默认值
        }

        // 读取 Lambda 代码并替换公钥和 KEY_PAIR_ID
        const lambdaCodePath = path.join(__dirname, '../..', 'src/lambda/viewer-request.js');
        let lambdaCode = fs.readFileSync(lambdaCodePath, 'utf8');
        lambdaCode = lambdaCode.replace('REPLACE_WITH_YOUR_PUBLIC_KEY', publicKey.replace(/\n/g, '\\n'));
        lambdaCode = lambdaCode.replace(/const KEY_PAIR_ID = process\.env\.KEY_PAIR_ID \|\| 'KXXXXXXXXXX';/, 
            `const KEY_PAIR_ID = '${keyPairId}';`);

        // 创建 Lambda@Edge 执行角色
        // Lambda@Edge 需要同时信任 lambda.amazonaws.com 和 edgelambda.amazonaws.com
        const edgeLambdaRole = new iam.Role(this, 'EdgeLambdaRole', {
            assumedBy: new iam.CompositePrincipal(
                new iam.ServicePrincipal('lambda.amazonaws.com'),
                new iam.ServicePrincipal('edgelambda.amazonaws.com')
            ),
            description: 'IAM role for Lambda@Edge function with edgelambda.amazonaws.com trust policy',
            managedPolicies: [
                iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')
            ]
        });

        // 使用 cloudfront.experimental.EdgeFunction 创建 Lambda@Edge 函数
        // 这会自动处理版本化和跨区域复制
        this.edgeFunction = new cloudfront.experimental.EdgeFunction(this, 'ViewerRequestFunction', {
            runtime: lambda.Runtime.NODEJS_18_X,
            handler: 'index.handler',
            code: lambda.Code.fromInline(lambdaCode),
            role: edgeLambdaRole,
            timeout: cdk.Duration.seconds(5),
            memorySize: 128,
            description: 'CloudFront Signed Cookie Verifier - Lambda@Edge viewer-request handler',
            stackId: 'CloudFrontSignedCookieLambdaEdge'
        });

        // 输出 Lambda ARN
        new cdk.CfnOutput(this, 'LambdaEdgeFunctionArn', {
            value: this.edgeFunction.functionArn,
            exportName: 'CloudFrontSignedCookieLambdaArn',
            description: 'Lambda@Edge Function ARN'
        });

        // 输出 Lambda 版本 ARN (Lambda@Edge 需要版本化的函数)
        new cdk.CfnOutput(this, 'LambdaEdgeFunctionVersionArn', {
            value: this.edgeFunction.currentVersion.functionArn,
            exportName: 'CloudFrontSignedCookieLambdaVersionArn',
            description: 'Lambda@Edge Function Version ARN for CloudFront association'
        });

        // 输出 IAM 角色 ARN
        new cdk.CfnOutput(this, 'EdgeLambdaRoleArn', {
            value: edgeLambdaRole.roleArn,
            description: 'Lambda@Edge IAM Role ARN with edgelambda.amazonaws.com trust policy'
        });
    }
}

module.exports = { LambdaEdgeStack };
