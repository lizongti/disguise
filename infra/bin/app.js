#!/usr/bin/env node

const cdk = require('aws-cdk-lib');
const { CloudFrontSignedCookieStack } = require('../lib/cloudfront-stack');
const { LambdaEdgeStack } = require('../lib/lambda-edge-stack');

const app = new cdk.App();

// Lambda@Edge 必须部署在 us-east-1
const lambdaEdgeStack = new LambdaEdgeStack(app, 'CloudFrontSignedCookieLambdaEdge', {
    env: { region: 'us-east-1' },
    crossRegionReferences: true
});

// CloudFront 和 S3 部署在 ap-east-1
const mainStack = new CloudFrontSignedCookieStack(app, 'CloudFrontSignedCookieMain', {
    env: { region: 'ap-east-1' },
    crossRegionReferences: true,
    lambdaEdgeFunction: lambdaEdgeStack.edgeFunction
});

mainStack.addDependency(lambdaEdgeStack);
