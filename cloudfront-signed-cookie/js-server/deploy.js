#!/usr/bin/env node

/**
 * Deployment script for CloudFront Signed Cookie - JavaScript Server
 * 
 * This script handles the deployment to AWS SAM.
 * It creates the CloudFront public key separately to avoid parameter escaping issues.
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const STACK_NAME = 'cf-signed-cookie-js';
const REGION = 'us-east-1';
const ENVIRONMENT = 'dev';

// Read public key
const publicKeyPath = path.join(__dirname, '..', 'shared', 'keys', 'public_key.pem');
const publicKey = fs.readFileSync(publicKeyPath, 'utf8').trim();

console.log('Deploying CloudFront Signed Cookie - JavaScript Server...');
console.log(`Region: ${REGION}`);
console.log(`Stack: ${STACK_NAME}`);
console.log('');

// Helper function to run commands
function run(cmd, options = {}) {
    return execSync(cmd, { 
        encoding: 'utf8', 
        cwd: __dirname,
        stdio: options.silent ? 'pipe' : 'inherit',
        ...options 
    });
}

// Helper function to run commands and return output
function runOutput(cmd) {
    try {
        return execSync(cmd, { encoding: 'utf8', cwd: __dirname }).trim();
    } catch (e) {
        return null;
    }
}

// Step 1: Clean up any failed stack
console.log('Step 1: Checking for existing stack...');
const stackStatus = runOutput(`aws cloudformation describe-stacks --stack-name ${STACK_NAME} --region ${REGION} --query "Stacks[0].StackStatus" --output text 2>nul`);

if (stackStatus === 'ROLLBACK_COMPLETE' || stackStatus === 'DELETE_FAILED') {
    console.log(`Stack in ${stackStatus} state, deleting...`);
    run(`aws cloudformation delete-stack --stack-name ${STACK_NAME} --region ${REGION}`);
    console.log('Waiting for stack deletion...');
    run(`aws cloudformation wait stack-delete-complete --stack-name ${STACK_NAME} --region ${REGION}`);
    console.log('Stack deleted.');
} else if (stackStatus) {
    console.log(`Stack exists with status: ${stackStatus}`);
} else {
    console.log('No existing stack found.');
}

// Step 2: Create or get CloudFront public key
console.log('\nStep 2: Setting up CloudFront public key...');
const keyName = `cf-signed-cookie-key-${ENVIRONMENT}`;

// Check if key already exists
let keyId = runOutput(`aws cloudfront list-public-keys --query "PublicKeyList.Items[?Name=='${keyName}'].Id" --output text 2>nul`);

if (!keyId) {
    console.log('Creating CloudFront public key...');
    
    // Create a temp file with the key config
    const keyConfig = {
        CallerReference: `${STACK_NAME}-${Date.now()}`,
        Name: keyName,
        EncodedKey: publicKey,
        Comment: 'Public key for CloudFront signed cookie verification'
    };
    
    const configFile = path.join(__dirname, 'key-config.json');
    fs.writeFileSync(configFile, JSON.stringify(keyConfig));
    
    try {
        const result = runOutput(`aws cloudfront create-public-key --public-key-config file://${configFile.replace(/\\/g, '/')}`);
        const parsed = JSON.parse(result);
        keyId = parsed.PublicKey.Id;
        console.log(`Created public key: ${keyId}`);
    } catch (e) {
        console.error('Failed to create public key:', e.message);
        // Try to get existing key
        keyId = runOutput(`aws cloudfront list-public-keys --query "PublicKeyList.Items[?Name=='${keyName}'].Id" --output text`);
    } finally {
        if (fs.existsSync(configFile)) {
            fs.unlinkSync(configFile);
        }
    }
}

if (!keyId) {
    console.error('❌ Failed to create or find CloudFront public key');
    process.exit(1);
}

console.log(`Using public key ID: ${keyId}`);

// Step 3: Update template to use existing key ID instead of creating one
console.log('\nStep 3: Building SAM application...');
run('sam build');

// Step 4: Modify the template to reference existing key
console.log('\nStep 4: Updating template to use existing public key...');

const templatePath = path.join(__dirname, '.aws-sam', 'build', 'template.yaml');
let template = fs.readFileSync(templatePath, 'utf8');

// Remove the PublicKeyPem parameter requirement and CloudFrontPublicKey resource
// Replace with a reference to the existing key

// Read the original template to create a modified version
const originalTemplatePath = path.join(__dirname, 'template.yaml');
let originalTemplate = fs.readFileSync(originalTemplatePath, 'utf8');

// Create a modified template that uses the existing key ID
const modifiedTemplate = originalTemplate
    // Remove PublicKeyPem parameter
    .replace(/\s*PublicKeyPem:[\s\S]*?NoEcho: true\n/m, '\n')
    // Replace CloudFrontPublicKey resource with a simple reference
    .replace(
        /CloudFrontPublicKey:[\s\S]*?CallerReference:.*\n/m,
        `CloudFrontPublicKey:\n    Type: AWS::CloudFront::PublicKey\n    Properties:\n      PublicKeyConfig:\n        Name: !Sub 'cf-signed-cookie-key-\${Environment}-stack'\n        Comment: Public key for CloudFront signed cookie verification\n        EncodedKey: |\n${publicKey.split('\n').map(line => '          ' + line).join('\n')}\n        CallerReference: !Sub '\${AWS::StackName}-\${Environment}-\${AWS::AccountId}'\n`
    );

// Write modified template
const modifiedTemplatePath = path.join(__dirname, 'template-deploy.yaml');
fs.writeFileSync(modifiedTemplatePath, modifiedTemplate);

// Step 5: Deploy with SAM using the modified template
console.log('\nStep 5: Deploying with SAM...');

try {
    run(`sam deploy --template-file template-deploy.yaml --no-confirm-changeset --region ${REGION} --stack-name ${STACK_NAME} --s3-prefix ${STACK_NAME} --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM --resolve-s3 --parameter-overrides Environment=${ENVIRONMENT}`);
    
    console.log('\n✅ Deployment successful!');
    
    // Get outputs
    console.log('\nStack outputs:');
    run(`aws cloudformation describe-stacks --stack-name ${STACK_NAME} --region ${REGION} --query "Stacks[0].Outputs" --output table`);
    
} catch (error) {
    console.error('\n❌ Deployment failed');
    process.exit(1);
} finally {
    // Clean up
    if (fs.existsSync(modifiedTemplatePath)) {
        fs.unlinkSync(modifiedTemplatePath);
    }
}
