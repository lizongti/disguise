// Package signer provides CloudFront signed cookie generation functionality.
//
// Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.7, 1.8, 9.4
package signer

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	urlsafebase64 "github.com/cloudfront-signed-cookie/go-client/pkg/base64"
)

// SignerOptions contains configuration options for creating a CloudFrontCookieSigner.
type SignerOptions struct {
	// Domain is the CloudFront distribution domain name
	Domain string
	// KeyPairId is the CloudFront public key ID
	KeyPairId string
	// PrivateKeyPath is the path to the RSA private key file in PEM format
	PrivateKeyPath string
	// DefaultExpireSeconds is the default expiration time in seconds (default: 3600)
	DefaultExpireSeconds int
}

// CookieOptions contains options for generating signed cookies.
type CookieOptions struct {
	// ExpireSeconds is the expiration time in seconds from now
	ExpireSeconds int
	// IpAddress is the IP restriction in CIDR format (e.g., "192.168.1.0/24")
	IpAddress string
	// StartTime is the Unix timestamp when the policy becomes valid
	StartTime int64
}

// SignedCookies contains the three CloudFront signed cookies.
type SignedCookies struct {
	Policy    string `json:"CloudFront-Policy"`
	Signature string `json:"CloudFront-Signature"`
	KeyPairId string `json:"CloudFront-Key-Pair-Id"`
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

// CloudFrontCookieSigner generates signed cookies for CloudFront private content.
//
// Example:
//
//	signer, err := NewCookieSigner(SignerOptions{
//	    Domain:         "d111111abcdef8.cloudfront.net",
//	    KeyPairId:      "KXXXXXXXXXX",
//	    PrivateKeyPath: "../shared/keys/private_key.pem",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
//	    ExpireSeconds: 3600,
//	    IpAddress:     "192.168.1.0/24",
//	})
type CloudFrontCookieSigner struct {
	domain               string
	keyPairId            string
	privateKey           *rsa.PrivateKey
	defaultExpireSeconds int
}

// NewCookieSigner creates a new CloudFrontCookieSigner instance.
//
// Validates: Requirements 5.4, 7.1, 7.3
func NewCookieSigner(opts SignerOptions) (*CloudFrontCookieSigner, error) {
	// Validate required options
	if opts.Domain == "" {
		return nil, &ConfigurationError{
			Message:   "缺少必需的配置: domain",
			ErrorType: "MISSING_DOMAIN",
			Details:   map[string]string{"suggestion": "请提供 CloudFront 分发域名"},
		}
	}
	if opts.KeyPairId == "" {
		return nil, &ConfigurationError{
			Message:   "缺少必需的配置: keyPairId",
			ErrorType: "MISSING_KEY_PAIR_ID",
			Details:   map[string]string{"suggestion": "请提供 CloudFront 公钥 ID"},
		}
	}
	if opts.PrivateKeyPath == "" {
		return nil, &ConfigurationError{
			Message:   "缺少必需的配置: privateKeyPath",
			ErrorType: "MISSING_PRIVATE_KEY_PATH",
			Details:   map[string]string{"suggestion": "请提供私钥文件路径"},
		}
	}

	// Load private key
	privateKey, err := loadPrivateKey(opts.PrivateKeyPath)
	if err != nil {
		return nil, err
	}

	defaultExpireSeconds := opts.DefaultExpireSeconds
	if defaultExpireSeconds == 0 {
		defaultExpireSeconds = 3600
	}

	return &CloudFrontCookieSigner{
		domain:               opts.Domain,
		keyPairId:            opts.KeyPairId,
		privateKey:           privateKey,
		defaultExpireSeconds: defaultExpireSeconds,
	}, nil
}

// loadPrivateKey loads and validates a private key from a PEM file.
func loadPrivateKey(keyPath string) (*rsa.PrivateKey, error) {
	// Check if file exists
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("私钥文件不存在: %s", keyPath),
			ErrorType: "PRIVATE_KEY_NOT_FOUND",
			Details: map[string]string{
				"path":       keyPath,
				"suggestion": "请先运行密钥生成脚本生成密钥对，或检查私钥文件路径配置",
			},
		}
	}

	// Read private key file
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("无法读取私钥文件: %s", keyPath),
			ErrorType: "PRIVATE_KEY_READ_ERROR",
			Details: map[string]string{
				"path":          keyPath,
				"originalError": err.Error(),
				"suggestion":    "请检查文件权限或文件是否损坏",
			},
		}
	}

	// Check if file is empty
	if len(keyData) == 0 {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("私钥文件为空: %s", keyPath),
			ErrorType: "PRIVATE_KEY_EMPTY",
			Details: map[string]string{
				"path":       keyPath,
				"suggestion": "请重新生成密钥对",
			},
		}
	}

	// Decode PEM block
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("私钥格式错误: %s", keyPath),
			ErrorType: "PRIVATE_KEY_INVALID_FORMAT",
			Details: map[string]string{
				"path":           keyPath,
				"expectedFormat": "PEM 格式的 RSA 私钥 (-----BEGIN RSA PRIVATE KEY----- 或 -----BEGIN PRIVATE KEY-----)",
				"suggestion":     "请确保私钥文件是有效的 PEM 格式",
			},
		}
	}

	// Parse private key (try PKCS1 first, then PKCS8)
	var privateKey *rsa.PrivateKey

	if block.Type == "RSA PRIVATE KEY" {
		// PKCS#1 format
		privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, &ConfigurationError{
				Message:   fmt.Sprintf("私钥无法用于签名: %s", keyPath),
				ErrorType: "PRIVATE_KEY_UNUSABLE",
				Details: map[string]string{
					"path":          keyPath,
					"originalError": err.Error(),
					"suggestion":    "私钥可能已损坏或不是有效的 RSA 私钥，请重新生成",
				},
			}
		}
	} else if block.Type == "PRIVATE KEY" {
		// PKCS#8 format
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, &ConfigurationError{
				Message:   fmt.Sprintf("私钥无法用于签名: %s", keyPath),
				ErrorType: "PRIVATE_KEY_UNUSABLE",
				Details: map[string]string{
					"path":          keyPath,
					"originalError": err.Error(),
					"suggestion":    "私钥可能已损坏或不是有效的 RSA 私钥，请重新生成",
				},
			}
		}
		var ok bool
		privateKey, ok = key.(*rsa.PrivateKey)
		if !ok {
			return nil, &ConfigurationError{
				Message:   fmt.Sprintf("私钥不是 RSA 私钥: %s", keyPath),
				ErrorType: "PRIVATE_KEY_UNUSABLE",
				Details: map[string]string{
					"path":       keyPath,
					"suggestion": "请确保私钥是 RSA 私钥",
				},
			}
		}
	} else {
		return nil, &ConfigurationError{
			Message:   fmt.Sprintf("私钥格式错误: %s", keyPath),
			ErrorType: "PRIVATE_KEY_INVALID_FORMAT",
			Details: map[string]string{
				"path":           keyPath,
				"expectedFormat": "PEM 格式的 RSA 私钥 (-----BEGIN RSA PRIVATE KEY----- 或 -----BEGIN PRIVATE KEY-----)",
				"suggestion":     "请确保私钥文件是有效的 PEM 格式",
			},
		}
	}

	return privateKey, nil
}

// GenerateSignedCookies generates signed cookies for CloudFront private content.
//
// Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7
func (s *CloudFrontCookieSigner) GenerateSignedCookies(resourcePath string, opts CookieOptions) (*SignedCookies, error) {
	expireSeconds := opts.ExpireSeconds
	if expireSeconds == 0 {
		expireSeconds = s.defaultExpireSeconds
	}

	expireTime := time.Now().Unix() + int64(expireSeconds)
	policy := s.buildPolicy(resourcePath, expireTime, opts.IpAddress, opts.StartTime)

	// Generate compact JSON (no whitespace)
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal policy: %w", err)
	}

	// Encode policy to URL-safe Base64
	policyBase64 := urlsafebase64.ToUrlSafeBase64(base64.StdEncoding.EncodeToString(policyJSON))

	// Sign the policy
	signature, err := s.sign(policyJSON)
	if err != nil {
		return nil, err
	}

	return &SignedCookies{
		Policy:    policyBase64,
		Signature: signature,
		KeyPairId: s.keyPairId,
	}, nil
}

// GenerateSetCookieHeaders generates Set-Cookie response headers.
//
// Validates: Requirements 1.8
func (s *CloudFrontCookieSigner) GenerateSetCookieHeaders(resourcePath string, opts CookieOptions) ([]string, error) {
	cookies, err := s.GenerateSignedCookies(resourcePath, opts)
	if err != nil {
		return nil, err
	}

	domain := s.extractDomain()
	cookieOptions := fmt.Sprintf("Path=/; Domain=.%s; Secure; HttpOnly; SameSite=None", domain)

	return []string{
		fmt.Sprintf("CloudFront-Policy=%s; %s", cookies.Policy, cookieOptions),
		fmt.Sprintf("CloudFront-Signature=%s; %s", cookies.Signature, cookieOptions),
		fmt.Sprintf("CloudFront-Key-Pair-Id=%s; %s", cookies.KeyPairId, cookieOptions),
	}, nil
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

// buildPolicy builds the CloudFront policy JSON object.
//
// Validates: Requirements 1.2, 1.3, 1.4, 1.5
func (s *CloudFrontCookieSigner) buildPolicy(resourcePath string, expireTime int64, ipAddress string, startTime int64) *Policy {
	resource := fmt.Sprintf("https://%s%s", s.domain, resourcePath)

	condition := Condition{
		DateLessThan: &EpochTime{AWSEpochTime: expireTime},
	}

	// Add DateGreaterThan if startTime is provided
	if startTime > 0 {
		condition.DateGreaterThan = &EpochTime{AWSEpochTime: startTime}
	}

	// Add IpAddress if provided
	if ipAddress != "" {
		condition.IpAddress = &SourceIp{AWSSourceIp: ipAddress}
	}

	return &Policy{
		Statement: []Statement{
			{
				Resource:  resource,
				Condition: condition,
			},
		},
	}
}

// sign signs the data using RSA-SHA1 algorithm.
//
// Validates: Requirements 1.7, 11.1
func (s *CloudFrontCookieSigner) sign(data []byte) (string, error) {
	hash := sha1.Sum(data)
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA1, hash[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign data: %w", err)
	}
	return urlsafebase64.ToUrlSafeBase64(base64.StdEncoding.EncodeToString(signature)), nil
}

// extractDomain extracts the top-level domain from the full domain.
func (s *CloudFrontCookieSigner) extractDomain() string {
	parts := strings.Split(s.domain, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return s.domain
}

// GetDomain returns the configured domain.
func (s *CloudFrontCookieSigner) GetDomain() string {
	return s.domain
}

// GetKeyPairId returns the configured key pair ID.
func (s *CloudFrontCookieSigner) GetKeyPairId() string {
	return s.keyPairId
}
