// Package verifier provides CloudFront signed cookie verification functionality.
//
// Validates: Requirements 2.1-2.14, 9.5
package verifier

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"
)

// VerifyResult represents the result of cookie verification.
type VerifyResult struct {
	Valid   bool    `json:"valid"`
	Reason  string  `json:"reason,omitempty"`
	Message string  `json:"message,omitempty"`
	Policy  *Policy `json:"policy,omitempty"`
}

// Policy represents the CloudFront policy structure.
type Policy struct {
	Statement []Statement `json:"Statement"`
}

// Statement represents a statement in the CloudFront policy.
type Statement struct {
	Resource  string    `json:"Resource"`
	Condition Condition `json:"Condition"`
}

// Condition represents the condition in a CloudFront policy statement.
type Condition struct {
	DateLessThan    *EpochTime `json:"DateLessThan"`
	DateGreaterThan *EpochTime `json:"DateGreaterThan,omitempty"`
	IpAddress       *SourceIp  `json:"IpAddress,omitempty"`
}

// EpochTime represents an AWS epoch time condition.
type EpochTime struct {
	AWSEpochTime int64 `json:"AWS:EpochTime"`
}

// SourceIp represents an AWS source IP condition.
type SourceIp struct {
	AWSSourceIp string `json:"AWS:SourceIp"`
}

// ConfigurationError represents a configuration error.
type ConfigurationError struct {
	Message   string
	ErrorType string
	Details   map[string]string
}

func (e *ConfigurationError) Error() string {
	return e.Message
}

// VerifierOptions contains configuration options for creating a CloudFrontCookieVerifier.
type VerifierOptions struct {
	// KeyPairId is the CloudFront public key ID
	KeyPairId string
	// PublicKeyPath is the path to the RSA public key file in PEM format
	PublicKeyPath string
	// PublicKeyPEM is the public key in PEM format (alternative to PublicKeyPath)
	PublicKeyPEM string
}

// CloudFrontCookieVerifier verifies signed cookies for CloudFront private content.
//
// Example:
//
//	verifier, err := NewCookieVerifier(VerifierOptions{
//	    KeyPairId:     "KXXXXXXXXXX",
//	    PublicKeyPath: "../shared/keys/public_key.pem",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	result := verifier.Verify(cookies, "/private/file.pdf", "192.168.1.100")
//	if result.Valid {
//	    fmt.Println("Verification passed")
//	} else {
//	    fmt.Printf("Verification failed: %s - %s\n", result.Reason, result.Message)
//	}
type CloudFrontCookieVerifier struct {
	keyPairId string
	publicKey *rsa.PublicKey
}

// NewCookieVerifier creates a new CloudFrontCookieVerifier instance.
//
// Validates: Requirements 5.5, 7.2, 7.4
func NewCookieVerifier(opts VerifierOptions) (*CloudFrontCookieVerifier, error) {
	// Validate required options
	if opts.KeyPairId == "" {
		return nil, &ConfigurationError{
			Message:   "缺少必需的配置: keyPairId",
			ErrorType: "MISSING_KEY_PAIR_ID",
			Details:   map[string]string{"suggestion": "请提供 CloudFront 公钥 ID"},
		}
	}
	if opts.PublicKeyPath == "" && opts.PublicKeyPEM == "" {
		return nil, &ConfigurationError{
			Message:   "缺少必需的配置: publicKeyPath 或 publicKeyPEM",
			ErrorType: "MISSING_PUBLIC_KEY",
			Details:   map[string]string{"suggestion": "请提供公钥文件路径或公钥 PEM 内容"},
		}
	}

	// Load public key
	var publicKey *rsa.PublicKey
	var err error

	if opts.PublicKeyPEM != "" {
		publicKey, err = parsePublicKeyPEM([]byte(opts.PublicKeyPEM))
	} else {
		publicKey, err = loadPublicKey(opts.PublicKeyPath)
	}

	if err != nil {
		return nil, err
	}

	return &CloudFrontCookieVerifier{
		keyPairId: opts.KeyPairId,
		publicKey: publicKey,
	}, nil
}

// loadPublicKey loads and validates a public key from a PEM file.
func loadPublicKey(keyPath string) (*rsa.PublicKey, error) {
	// Check if file exists
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("公钥文件不存在: %s", keyPath),
			ErrorType: "PUBLIC_KEY_NOT_FOUND",
			Details: map[string]string{
				"path":       keyPath,
				"suggestion": "请先运行密钥生成脚本生成密钥对，或检查公钥文件路径配置",
			},
		}
	}

	// Read public key file
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("无法读取公钥文件: %s", keyPath),
			ErrorType: "PUBLIC_KEY_READ_ERROR",
			Details: map[string]string{
				"path":          keyPath,
				"originalError": err.Error(),
				"suggestion":    "请检查文件权限或文件是否损坏",
			},
		}
	}

	return parsePublicKeyPEM(keyData)
}

// parsePublicKeyPEM parses a public key from PEM data.
func parsePublicKeyPEM(keyData []byte) (*rsa.PublicKey, error) {
	// Check if data is empty
	if len(keyData) == 0 {
		return nil, &ConfigurationError{
			Message:   "公钥数据为空",
			ErrorType: "PUBLIC_KEY_EMPTY",
			Details: map[string]string{
				"suggestion": "请重新生成密钥对",
			},
		}
	}

	// Decode PEM block
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, &ConfigurationError{
			Message:   "公钥格式错误",
			ErrorType: "PUBLIC_KEY_INVALID_FORMAT",
			Details: map[string]string{
				"expectedFormat": "PEM 格式的公钥 (-----BEGIN PUBLIC KEY-----)",
				"suggestion":     "请确保公钥文件是有效的 PEM 格式",
			},
		}
	}

	// Parse public key
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, &ConfigurationError{
			Message:   "公钥无法用于验证签名",
			ErrorType: "PUBLIC_KEY_UNUSABLE",
			Details: map[string]string{
				"originalError": err.Error(),
				"suggestion":    "公钥可能已损坏或不是有效的 RSA 公钥，请重新生成",
			},
		}
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, &ConfigurationError{
			Message:   "公钥不是 RSA 公钥",
			ErrorType: "PUBLIC_KEY_UNUSABLE",
			Details: map[string]string{
				"suggestion": "请确保公钥是 RSA 公钥",
			},
		}
	}

	return rsaPub, nil
}

// Verify verifies signed cookies.
//
// Validates: Requirements 2.1-2.14
func (v *CloudFrontCookieVerifier) Verify(cookies map[string]string, requestPath, clientIp string) *VerifyResult {
	return v.VerifyWithTime(cookies, requestPath, clientIp, time.Now().Unix())
}

// VerifyWithTime verifies signed cookies with a specific timestamp (for testing).
//
// Validates: Requirements 2.1-2.14
func (v *CloudFrontCookieVerifier) VerifyWithTime(cookies map[string]string, requestPath, clientIp string, now int64) *VerifyResult {
	policy := cookies["CloudFront-Policy"]
	signature := cookies["CloudFront-Signature"]
	keyPairId := cookies["CloudFront-Key-Pair-Id"]

	// Check required cookies (Requirement 2.1, 2.2)
	if policy == "" || signature == "" || keyPairId == "" {
		return &VerifyResult{
			Valid:   false,
			Reason:  "MissingKey",
			Message: "Missing required cookies",
		}
	}

	// Verify Key-Pair-Id (Requirement 2.3, 2.4)
	if keyPairId != v.keyPairId {
		return &VerifyResult{
			Valid:   false,
			Reason:  "InvalidKey",
			Message: "Invalid Key-Pair-Id",
		}
	}

	// Decode Policy
	policyJSON, err := decodePolicy(policy)
	if err != nil {
		return &VerifyResult{
			Valid:   false,
			Reason:  "PolicyNotValid",
			Message: "Cannot parse policy",
		}
	}

	var policyObj Policy
	if err := json.Unmarshal(policyJSON, &policyObj); err != nil {
		return &VerifyResult{
			Valid:   false,
			Reason:  "PolicyNotValid",
			Message: "Cannot parse policy",
		}
	}

	// Verify signature (Requirement 2.5, 2.6)
	if !v.verifySignature(policyJSON, signature) {
		return &VerifyResult{
			Valid:   false,
			Reason:  "AccessDenied",
			Message: "Invalid signature",
		}
	}

	if len(policyObj.Statement) == 0 {
		return &VerifyResult{
			Valid:   false,
			Reason:  "PolicyNotValid",
			Message: "Cannot parse policy",
		}
	}

	statement := policyObj.Statement[0]
	condition := statement.Condition

	// Check expiration time (Requirement 2.7, 2.8)
	if condition.DateLessThan == nil {
		return &VerifyResult{
			Valid:   false,
			Reason:  "PolicyNotValid",
			Message: "Cannot parse policy",
		}
	}

	expireTime := condition.DateLessThan.AWSEpochTime
	if now > expireTime {
		return &VerifyResult{
			Valid:   false,
			Reason:  "AccessDenied",
			Message: "Policy expired",
		}
	}

	// Check start time (Requirement 2.9, 2.10)
	if condition.DateGreaterThan != nil {
		startTime := condition.DateGreaterThan.AWSEpochTime
		if now < startTime {
			return &VerifyResult{
				Valid:   false,
				Reason:  "AccessDenied",
				Message: "Policy not yet valid",
			}
		}
	}

	// Check IP restriction (Requirement 2.11, 2.12)
	if condition.IpAddress != nil && clientIp != "" {
		allowedCidr := condition.IpAddress.AWSSourceIp
		if !IsIpInCidr(clientIp, allowedCidr) {
			return &VerifyResult{
				Valid:   false,
				Reason:  "AccessDenied",
				Message: "IP not allowed",
			}
		}
	}

	// Check resource path (Requirement 2.13, 2.14)
	if requestPath != "" {
		resourcePattern := statement.Resource
		if !MatchResource(requestPath, resourcePattern) {
			return &VerifyResult{
				Valid:   false,
				Reason:  "AccessDenied",
				Message: "Resource not allowed",
			}
		}
	}

	return &VerifyResult{
		Valid:  true,
		Policy: &policyObj,
	}
}

// decodePolicy decodes a URL-safe Base64 encoded policy.
//
// Validates: Requirements 11.4
func decodePolicy(policy string) ([]byte, error) {
	// Convert URL-safe Base64 to standard Base64
	normalized := fromUrlSafeBase64(policy)
	return base64.StdEncoding.DecodeString(normalized)
}

// fromUrlSafeBase64 converts URL-safe Base64 to standard Base64.
func fromUrlSafeBase64(urlSafe string) string {
	result := strings.ReplaceAll(urlSafe, "-", "+")
	result = strings.ReplaceAll(result, "_", "=")
	result = strings.ReplaceAll(result, "~", "/")
	return result
}

// verifySignature verifies the signature using RSA-SHA1.
//
// Validates: Requirements 2.5, 11.1
func (v *CloudFrontCookieVerifier) verifySignature(policyJSON []byte, signature string) bool {
	// Convert URL-safe Base64 to standard Base64
	normalizedSig := fromUrlSafeBase64(signature)

	// Decode signature
	sigData, err := base64.StdEncoding.DecodeString(normalizedSig)
	if err != nil {
		return false
	}

	// Verify signature using RSA-SHA1
	hash := sha1.Sum(policyJSON)
	err = rsa.VerifyPKCS1v15(v.publicKey, crypto.SHA1, hash[:], sigData)
	return err == nil
}

// IsIpInCidr checks if an IP address is within a CIDR range.
//
// Validates: Requirements 2.11
func IsIpInCidr(ip, cidr string) bool {
	// Parse the CIDR
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}

	// Parse the IP
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	return ipNet.Contains(parsedIP)
}

// MatchResource checks if a request path matches a resource pattern.
//
// Validates: Requirements 2.13
func MatchResource(requestPath, resourcePattern string) bool {
	// Extract path from resource pattern (remove https://domain part)
	patternPath := resourcePattern
	if strings.HasPrefix(resourcePattern, "http://") || strings.HasPrefix(resourcePattern, "https://") {
		// Find the first / after the protocol
		idx := strings.Index(resourcePattern[8:], "/")
		if idx >= 0 {
			patternPath = resourcePattern[8+idx:]
		} else {
			patternPath = "/"
		}
	}

	// Convert wildcard pattern to regex
	// Escape special regex characters except *
	escaped := regexp.QuoteMeta(patternPath)
	// Replace escaped \* with .*
	regexPattern := strings.ReplaceAll(escaped, `\*`, `.*`)
	regexPattern = "^" + regexPattern + "$"

	regex, err := regexp.Compile(regexPattern)
	if err != nil {
		return false
	}

	return regex.MatchString(requestPath)
}

// GetKeyPairId returns the configured key pair ID.
func (v *CloudFrontCookieVerifier) GetKeyPairId() string {
	return v.keyPairId
}
