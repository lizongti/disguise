#!/usr/bin/env node

/**
 * Deployment Validation Script
 * 
 * This script validates the deployment prerequisites before running AWS SAM deploy.
 * It checks for:
 * - RSA key files existence
 * - AWS credentials configuration
 * - AWS SAM CLI installation
 * 
 * Requirements: 6.6
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

// ANSI color codes for terminal output
const colors = {
  reset: '\x1b[0m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  bold: '\x1b[1m'
};

/**
 * Print a colored message to console
 */
function log(message, color = colors.reset) {
  console.log(`${color}${message}${colors.reset}`);
}

/**
 * Print a success message
 */
function success(message) {
  log(`✓ ${message}`, colors.green);
}

/**
 * Print an error message
 */
function error(message) {
  log(`✗ ${message}`, colors.red);
}

/**
 * Print a warning message
 */
function warning(message) {
  log(`⚠ ${message}`, colors.yellow);
}

/**
 * Print an info message
 */
function info(message) {
  log(`ℹ ${message}`, colors.blue);
}

/**
 * Validation result object
 */
class ValidationResult {
  constructor() {
    this.passed = [];
    this.failed = [];
    this.warnings = [];
  }

  addPass(check) {
    this.passed.push(check);
  }

  addFail(check, details = '') {
    this.failed.push({ check, details });
  }

  addWarning(check, details = '') {
    this.warnings.push({ check, details });
  }

  get isValid() {
    return this.failed.length === 0;
  }
}

/**
 * Validate RSA key files existence
 */
function validateKeyFiles(result) {
  log('\n📁 Checking RSA Key Files...', colors.bold);
  
  const keysDir = path.resolve(__dirname, '../keys');
  const privateKeyPath = path.join(keysDir, 'private_key.pem');
  const publicKeyPath = path.join(keysDir, 'public_key.pem');

  // Check keys directory
  if (!fs.existsSync(keysDir)) {
    result.addFail('Keys directory exists', `Directory not found: ${keysDir}`);
    error(`Keys directory not found: ${keysDir}`);
    info('Run: node shared/scripts/generate-keys.js');
    return;
  }
  success('Keys directory exists');
  result.addPass('Keys directory exists');

  // Check private key
  if (!fs.existsSync(privateKeyPath)) {
    result.addFail('Private key exists', `File not found: ${privateKeyPath}`);
    error(`Private key not found: ${privateKeyPath}`);
    info('Run: node shared/scripts/generate-keys.js');
  } else {
    // Validate private key format
    try {
      const privateKey = fs.readFileSync(privateKeyPath, 'utf8');
      if (!privateKey.includes('-----BEGIN RSA PRIVATE KEY-----') && 
          !privateKey.includes('-----BEGIN PRIVATE KEY-----')) {
        result.addFail('Private key format', 'Invalid PEM format');
        error('Private key has invalid PEM format');
      } else {
        success(`Private key exists: ${privateKeyPath}`);
        result.addPass('Private key exists');
      }
    } catch (err) {
      result.addFail('Private key readable', err.message);
      error(`Cannot read private key: ${err.message}`);
    }
  }

  // Check public key
  if (!fs.existsSync(publicKeyPath)) {
    result.addFail('Public key exists', `File not found: ${publicKeyPath}`);
    error(`Public key not found: ${publicKeyPath}`);
    info('Run: node shared/scripts/generate-keys.js');
  } else {
    // Validate public key format
    try {
      const publicKey = fs.readFileSync(publicKeyPath, 'utf8');
      if (!publicKey.includes('-----BEGIN PUBLIC KEY-----') &&
          !publicKey.includes('-----BEGIN RSA PUBLIC KEY-----')) {
        result.addFail('Public key format', 'Invalid PEM format');
        error('Public key has invalid PEM format');
      } else {
        success(`Public key exists: ${publicKeyPath}`);
        result.addPass('Public key exists');
      }
    } catch (err) {
      result.addFail('Public key readable', err.message);
      error(`Cannot read public key: ${err.message}`);
    }
  }
}

/**
 * Validate AWS credentials configuration
 */
function validateAwsCredentials(result) {
  log('\n🔐 Checking AWS Credentials...', colors.bold);

  // Check AWS_PROFILE or AWS_ACCESS_KEY_ID environment variables
  const awsProfile = process.env.AWS_PROFILE;
  const awsAccessKeyId = process.env.AWS_ACCESS_KEY_ID;
  const awsSecretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;

  if (awsProfile) {
    success(`AWS_PROFILE is set: ${awsProfile}`);
    result.addPass('AWS_PROFILE environment variable');
  } else if (awsAccessKeyId && awsSecretAccessKey) {
    success('AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are set');
    result.addPass('AWS access key environment variables');
  } else {
    // Check for credentials file
    const homeDir = process.env.HOME || process.env.USERPROFILE;
    const credentialsPath = path.join(homeDir, '.aws', 'credentials');
    const configPath = path.join(homeDir, '.aws', 'config');

    if (fs.existsSync(credentialsPath)) {
      success(`AWS credentials file exists: ${credentialsPath}`);
      result.addPass('AWS credentials file');
    } else if (fs.existsSync(configPath)) {
      success(`AWS config file exists: ${configPath}`);
      result.addPass('AWS config file');
    } else {
      result.addFail('AWS credentials', 'No AWS credentials found');
      error('No AWS credentials found');
      info('Configure AWS credentials using one of:');
      info('  - Set AWS_PROFILE environment variable');
      info('  - Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY');
      info('  - Run: aws configure');
      return;
    }
  }

  // Try to verify credentials by calling AWS STS
  try {
    const identity = execSync('aws sts get-caller-identity --output json', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    });
    const identityJson = JSON.parse(identity);
    success(`AWS credentials valid - Account: ${identityJson.Account}`);
    result.addPass('AWS credentials valid');
    info(`  User ARN: ${identityJson.Arn}`);
  } catch (err) {
    result.addWarning('AWS credentials verification', 'Could not verify credentials');
    warning('Could not verify AWS credentials (aws sts get-caller-identity failed)');
    info('This may be due to network issues or invalid credentials');
  }
}

/**
 * Validate AWS SAM CLI installation
 */
function validateSamCli(result) {
  log('\n🛠️  Checking AWS SAM CLI...', colors.bold);

  try {
    const samVersion = execSync('sam --version', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    }).trim();
    success(`SAM CLI installed: ${samVersion}`);
    result.addPass('SAM CLI installed');
  } catch (err) {
    result.addFail('SAM CLI installed', 'SAM CLI not found');
    error('AWS SAM CLI is not installed');
    info('Install SAM CLI:');
    info('  macOS: brew install aws-sam-cli');
    info('  Windows: choco install aws-sam-cli');
    info('  Linux: pip install aws-sam-cli');
    info('  Or visit: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html');
    return;
  }

  // Check for Docker (optional but recommended for sam build)
  try {
    const dockerVersion = execSync('docker --version', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    }).trim();
    success(`Docker installed: ${dockerVersion}`);
    result.addPass('Docker installed');
  } catch (err) {
    result.addWarning('Docker installed', 'Docker not found');
    warning('Docker is not installed (optional but recommended for sam build)');
    info('Some SAM build operations may require Docker');
  }
}

/**
 * Validate Go installation (for go-server deployment)
 */
function validateGoInstallation(result) {
  log('\n🐹 Checking Go Installation (for go-server)...', colors.bold);

  try {
    const goVersion = execSync('go version', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    }).trim();
    success(`Go installed: ${goVersion}`);
    result.addPass('Go installed');
  } catch (err) {
    result.addWarning('Go installed', 'Go not found');
    warning('Go is not installed (required for go-server deployment)');
    info('Install Go from: https://go.dev/dl/');
  }
}

/**
 * Validate Node.js installation (for js-server deployment)
 */
function validateNodeInstallation(result) {
  log('\n📦 Checking Node.js Installation (for js-server)...', colors.bold);

  try {
    const nodeVersion = execSync('node --version', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    }).trim();
    success(`Node.js installed: ${nodeVersion}`);
    result.addPass('Node.js installed');

    // Check npm
    const npmVersion = execSync('npm --version', {
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe']
    }).trim();
    success(`npm installed: ${npmVersion}`);
    result.addPass('npm installed');
  } catch (err) {
    result.addFail('Node.js installed', 'Node.js not found');
    error('Node.js is not installed');
    info('Install Node.js from: https://nodejs.org/');
  }
}

/**
 * Check SAM template files
 */
function validateSamTemplates(result) {
  log('\n📄 Checking SAM Template Files...', colors.bold);

  const baseDir = path.resolve(__dirname, '../..');
  const jsServerTemplate = path.join(baseDir, 'js-server', 'template.yaml');
  const goServerTemplate = path.join(baseDir, 'go-server', 'template.yaml');

  // Check JS server template
  if (fs.existsSync(jsServerTemplate)) {
    success(`JS server template exists: js-server/template.yaml`);
    result.addPass('JS server SAM template');
  } else {
    result.addFail('JS server SAM template', 'File not found');
    error(`JS server template not found: ${jsServerTemplate}`);
  }

  // Check Go server template
  if (fs.existsSync(goServerTemplate)) {
    success(`Go server template exists: go-server/template.yaml`);
    result.addPass('Go server SAM template');
  } else {
    result.addFail('Go server SAM template', 'File not found');
    error(`Go server template not found: ${goServerTemplate}`);
  }

  // Check Go server Makefile
  const goServerMakefile = path.join(baseDir, 'go-server', 'Makefile');
  if (fs.existsSync(goServerMakefile)) {
    success(`Go server Makefile exists: go-server/Makefile`);
    result.addPass('Go server Makefile');
  } else {
    result.addWarning('Go server Makefile', 'File not found');
    warning(`Go server Makefile not found: ${goServerMakefile}`);
  }
}

/**
 * Print summary of validation results
 */
function printSummary(result) {
  log('\n' + '='.repeat(60), colors.bold);
  log('📊 Validation Summary', colors.bold);
  log('='.repeat(60), colors.bold);

  log(`\n✓ Passed: ${result.passed.length}`, colors.green);
  result.passed.forEach(check => {
    log(`  - ${check}`, colors.green);
  });

  if (result.warnings.length > 0) {
    log(`\n⚠ Warnings: ${result.warnings.length}`, colors.yellow);
    result.warnings.forEach(({ check, details }) => {
      log(`  - ${check}${details ? `: ${details}` : ''}`, colors.yellow);
    });
  }

  if (result.failed.length > 0) {
    log(`\n✗ Failed: ${result.failed.length}`, colors.red);
    result.failed.forEach(({ check, details }) => {
      log(`  - ${check}${details ? `: ${details}` : ''}`, colors.red);
    });
  }

  log('\n' + '='.repeat(60), colors.bold);

  if (result.isValid) {
    log('\n🎉 All required checks passed! Ready for deployment.', colors.green);
    log('\nNext steps:', colors.bold);
    log('  1. Deploy JS server:');
    log('     cd js-server && sam build && sam deploy --guided');
    log('  2. Deploy Go server:');
    log('     cd go-server && make build && sam build && sam deploy --guided');
  } else {
    log('\n❌ Some required checks failed. Please fix the issues above before deploying.', colors.red);
  }

  return result.isValid;
}

/**
 * Main validation function
 */
function main() {
  log('\n' + '='.repeat(60), colors.bold);
  log('🚀 CloudFront Signed Cookie - Deployment Validation', colors.bold);
  log('='.repeat(60), colors.bold);

  const result = new ValidationResult();

  // Run all validations
  validateKeyFiles(result);
  validateAwsCredentials(result);
  validateSamCli(result);
  validateNodeInstallation(result);
  validateGoInstallation(result);
  validateSamTemplates(result);

  // Print summary and exit with appropriate code
  const isValid = printSummary(result);
  process.exit(isValid ? 0 : 1);
}

// Run main function
main();
