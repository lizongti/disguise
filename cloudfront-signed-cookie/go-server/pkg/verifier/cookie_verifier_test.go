// Package verifier tests for CloudFront cookie verification.
//
// Validates: Requirements 8.2, 8.7
package verifier

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cloudfront-signed-cookie/go-client/pkg/signer"
)

// Test configuration
const (
	testDomain    = "d111111abcdef8.cloudfront.net"
	testKeyPairId = "KXXXXXXXXXX"
)

// getKeysDir returns the path to the shared keys directory
func getKeysDir() string {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		panic("Failed to get current file path")
	}
	baseDir := filepath.Dir(filename)
	return filepath.Join(baseDir, "..", "..", "..", "shared", "keys")
}

// getPrivateKeyPath returns the path to the test private key
func getPrivateKeyPath() string {
	return filepath.Join(getKeysDir(), "private_key.pem")
}

// getPublicKeyPath returns the path to the test public key
func getPublicKeyPath() string {
	return filepath.Join(getKeysDir(), "public_key.pem")
}

// createTestVerifier creates a verifier for testing
func createTestVerifier(t *testing.T) *CloudFrontCookieVerifier {
	verifier, err := NewCookieVerifier(VerifierOptions{
		KeyPairId:     testKeyPairId,
		PublicKeyPath: getPublicKeyPath(),
	})
	if err != nil {
		t.Fatalf("Failed to create verifier: %v", err)
	}
	return verifier
}

// createTestSigner creates a signer for testing
func createTestSigner(t *testing.T) *signer.CloudFrontCookieSigner {
	s, err := signer.NewCookieSigner(signer.SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: getPrivateKeyPath(),
	})
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}
	return s
}

// generateValidCookies generates valid signed cookies for testing
func generateValidCookies(t *testing.T, resourcePath string, opts signer.CookieOptions) map[string]string {
	s := createTestSigner(t)
	cookies, err := s.GenerateSignedCookies(resourcePath, opts)
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}
	return map[string]string{
		"CloudFront-Policy":      cookies.Policy,
		"CloudFront-Signature":   cookies.Signature,
		"CloudFront-Key-Pair-Id": cookies.KeyPairId,
	}
}

// TestVerify_MissingCookies tests that MissingKey error is returned when cookies are missing
// Validates: Requirements 2.1, 2.2
func TestVerify_MissingCookies(t *testing.T) {
	verifier := createTestVerifier(t)

	testCases := []struct {
		name    string
		cookies map[string]string
	}{
		{
			name:    "All cookies missing",
			cookies: map[string]string{},
		},
		{
			name: "Policy missing",
			cookies: map[string]string{
				"CloudFront-Signature":   "test",
				"CloudFront-Key-Pair-Id": testKeyPairId,
			},
		},
		{
			name: "Signature missing",
			cookies: map[string]string{
				"CloudFront-Policy":      "test",
				"CloudFront-Key-Pair-Id": testKeyPairId,
			},
		},
		{
			name: "Key-Pair-Id missing",
			cookies: map[string]string{
				"CloudFront-Policy":    "test",
				"CloudFront-Signature": "test",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := verifier.Verify(tc.cookies, "", "")
			if result.Valid {
				t.Error("Expected verification to fail")
			}
			if result.Reason != "MissingKey" {
				t.Errorf("Expected reason 'MissingKey', got '%s'", result.Reason)
			}
		})
	}
}

// TestVerify_InvalidKeyPairId tests that InvalidKey error is returned when Key-Pair-Id doesn't match
// Validates: Requirements 2.3, 2.4
func TestVerify_InvalidKeyPairId(t *testing.T) {
	verifier := createTestVerifier(t)

	cookies := map[string]string{
		"CloudFront-Policy":      "test",
		"CloudFront-Signature":   "test",
		"CloudFront-Key-Pair-Id": "INVALID_KEY_ID",
	}

	result := verifier.Verify(cookies, "", "")
	if result.Valid {
		t.Error("Expected verification to fail")
	}
	if result.Reason != "InvalidKey" {
		t.Errorf("Expected reason 'InvalidKey', got '%s'", result.Reason)
	}
}

// TestVerify_InvalidPolicy tests that PolicyNotValid error is returned when policy is invalid
// Validates: Requirements 2.5
func TestVerify_InvalidPolicy(t *testing.T) {
	verifier := createTestVerifier(t)

	testCases := []struct {
		name   string
		policy string
	}{
		{
			name:   "Invalid Base64",
			policy: "not-valid-base64!!!",
		},
		{
			name:   "Invalid JSON",
			policy: base64.StdEncoding.EncodeToString([]byte("not json")),
		},
		{
			name:   "Empty JSON",
			policy: base64.StdEncoding.EncodeToString([]byte("{}")),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cookies := map[string]string{
				"CloudFront-Policy":      tc.policy,
				"CloudFront-Signature":   "test",
				"CloudFront-Key-Pair-Id": testKeyPairId,
			}

			result := verifier.Verify(cookies, "", "")
			if result.Valid {
				t.Error("Expected verification to fail")
			}
			if result.Reason != "PolicyNotValid" && result.Reason != "AccessDenied" {
				t.Errorf("Expected reason 'PolicyNotValid' or 'AccessDenied', got '%s'", result.Reason)
			}
		})
	}
}

// TestVerify_InvalidSignature tests that AccessDenied error is returned when signature is invalid
// Validates: Requirements 2.5, 2.6
func TestVerify_InvalidSignature(t *testing.T) {
	verifier := createTestVerifier(t)

	// Create a valid policy but with wrong signature
	policy := Policy{
		Statement: []Statement{
			{
				Resource: "https://" + testDomain + "/private/*",
				Condition: Condition{
					DateLessThan: &EpochTime{AWSEpochTime: time.Now().Unix() + 3600},
				},
			},
		},
	}
	policyJSON, _ := json.Marshal(policy)
	policyBase64 := base64.StdEncoding.EncodeToString(policyJSON)

	cookies := map[string]string{
		"CloudFront-Policy":      policyBase64,
		"CloudFront-Signature":   "invalid_signature",
		"CloudFront-Key-Pair-Id": testKeyPairId,
	}

	result := verifier.Verify(cookies, "", "")
	if result.Valid {
		t.Error("Expected verification to fail")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
}

// TestVerify_ExpiredPolicy tests that AccessDenied error is returned when policy is expired
// Validates: Requirements 2.7, 2.8
func TestVerify_ExpiredPolicy(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies that expire in the past
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 1,
	})

	// Wait for expiration
	time.Sleep(2 * time.Second)

	result := verifier.Verify(cookies, "", "")
	if result.Valid {
		t.Error("Expected verification to fail for expired policy")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
	if result.Message != "Policy expired" {
		t.Errorf("Expected message 'Policy expired', got '%s'", result.Message)
	}
}

// TestVerify_NotYetValid tests that AccessDenied error is returned when policy is not yet valid
// Validates: Requirements 2.9, 2.10
func TestVerify_NotYetValid(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies that start in the future
	futureTime := time.Now().Unix() + 3600 // 1 hour from now
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		StartTime:     futureTime,
		ExpireSeconds: 7200,
	})

	result := verifier.Verify(cookies, "", "")
	if result.Valid {
		t.Error("Expected verification to fail for not yet valid policy")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
	if result.Message != "Policy not yet valid" {
		t.Errorf("Expected message 'Policy not yet valid', got '%s'", result.Message)
	}
}

// TestVerify_IpNotAllowed tests that AccessDenied error is returned when IP is not in allowed range
// Validates: Requirements 2.11, 2.12
func TestVerify_IpNotAllowed(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies with IP restriction
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		IpAddress:     "192.168.1.0/24",
		ExpireSeconds: 3600,
	})

	// Verify with IP outside the allowed range
	result := verifier.Verify(cookies, "", "10.0.0.1")
	if result.Valid {
		t.Error("Expected verification to fail for IP not in allowed range")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
	if result.Message != "IP not allowed" {
		t.Errorf("Expected message 'IP not allowed', got '%s'", result.Message)
	}
}

// TestVerify_IpAllowed tests that verification passes when IP is in allowed range
// Validates: Requirements 2.11
func TestVerify_IpAllowed(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies with IP restriction
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		IpAddress:     "192.168.1.0/24",
		ExpireSeconds: 3600,
	})

	// Verify with IP inside the allowed range
	result := verifier.Verify(cookies, "", "192.168.1.100")
	if !result.Valid {
		t.Errorf("Expected verification to pass, got error: %s - %s", result.Reason, result.Message)
	}
}

// TestVerify_ResourceNotAllowed tests that AccessDenied error is returned when resource path doesn't match
// Validates: Requirements 2.13, 2.14
func TestVerify_ResourceNotAllowed(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies for /private/*
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})

	// Verify with path outside the allowed pattern
	result := verifier.Verify(cookies, "/public/file.txt", "")
	if result.Valid {
		t.Error("Expected verification to fail for resource not allowed")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
	if result.Message != "Resource not allowed" {
		t.Errorf("Expected message 'Resource not allowed', got '%s'", result.Message)
	}
}

// TestVerify_ResourceAllowed tests that verification passes when resource path matches
// Validates: Requirements 2.13
func TestVerify_ResourceAllowed(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies for /private/*
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})

	// Verify with path inside the allowed pattern
	result := verifier.Verify(cookies, "/private/file.txt", "")
	if !result.Valid {
		t.Errorf("Expected verification to pass, got error: %s - %s", result.Reason, result.Message)
	}
}

// TestVerify_ValidCookies tests that verification passes for valid cookies
// Validates: Requirements 2.1-2.14
func TestVerify_ValidCookies(t *testing.T) {
	verifier := createTestVerifier(t)

	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})

	result := verifier.Verify(cookies, "/private/test.txt", "")
	if !result.Valid {
		t.Errorf("Expected verification to pass, got error: %s - %s", result.Reason, result.Message)
	}
	if result.Policy == nil {
		t.Error("Expected policy to be returned")
	}
}

// TestVerify_ValidCookiesWithAllConditions tests verification with all conditions
func TestVerify_ValidCookiesWithAllConditions(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies with all conditions
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
		StartTime:     time.Now().Unix() - 60, // Started 1 minute ago
		IpAddress:     "192.168.1.0/24",
	})

	result := verifier.Verify(cookies, "/private/test.txt", "192.168.1.50")
	if !result.Valid {
		t.Errorf("Expected verification to pass, got error: %s - %s", result.Reason, result.Message)
	}
}

// TestIsIpInCidr tests the IP CIDR matching function
// Validates: Requirements 2.11, 8.4
func TestIsIpInCidr(t *testing.T) {
	testCases := []struct {
		ip       string
		cidr     string
		expected bool
	}{
		// Basic tests
		{"192.168.1.1", "192.168.1.0/24", true},
		{"192.168.1.255", "192.168.1.0/24", true},
		{"192.168.2.1", "192.168.1.0/24", false},

		// /32 (single IP)
		{"10.0.0.1", "10.0.0.1/32", true},
		{"10.0.0.2", "10.0.0.1/32", false},

		// /16
		{"172.16.0.1", "172.16.0.0/16", true},
		{"172.16.255.255", "172.16.0.0/16", true},
		{"172.17.0.1", "172.16.0.0/16", false},

		// /8
		{"10.0.0.1", "10.0.0.0/8", true},
		{"10.255.255.255", "10.0.0.0/8", true},
		{"11.0.0.1", "10.0.0.0/8", false},

		// Edge cases
		{"0.0.0.0", "0.0.0.0/0", true},
		{"255.255.255.255", "0.0.0.0/0", true},
	}

	for _, tc := range testCases {
		t.Run(tc.ip+"_in_"+tc.cidr, func(t *testing.T) {
			result := IsIpInCidr(tc.ip, tc.cidr)
			if result != tc.expected {
				t.Errorf("IsIpInCidr(%s, %s) = %v, expected %v", tc.ip, tc.cidr, result, tc.expected)
			}
		})
	}
}

// TestMatchResource tests the resource path matching function
// Validates: Requirements 2.13, 8.5
func TestMatchResource(t *testing.T) {
	testCases := []struct {
		requestPath string
		pattern     string
		expected    bool
	}{
		// Exact match
		{"/private/file.txt", "https://example.com/private/file.txt", true},
		{"/private/file.txt", "https://example.com/private/other.txt", false},

		// Wildcard at end
		{"/private/file.txt", "https://example.com/private/*", true},
		{"/private/subdir/file.txt", "https://example.com/private/*", true},
		{"/public/file.txt", "https://example.com/private/*", false},

		// Wildcard in middle
		{"/private/user1/file.txt", "https://example.com/private/*/file.txt", true},
		{"/private/user2/file.txt", "https://example.com/private/*/file.txt", true},
		{"/private/user1/other.txt", "https://example.com/private/*/file.txt", false},

		// Multiple wildcards
		{"/a/b/c/d", "https://example.com/a/*/c/*", true},
		{"/a/x/c/y", "https://example.com/a/*/c/*", true},
		{"/a/b/d/e", "https://example.com/a/*/c/*", false},

		// Root path
		{"/", "https://example.com/*", true},
		{"/anything", "https://example.com/*", true},
	}

	for _, tc := range testCases {
		t.Run(tc.requestPath+"_matches_"+tc.pattern, func(t *testing.T) {
			result := MatchResource(tc.requestPath, tc.pattern)
			if result != tc.expected {
				t.Errorf("MatchResource(%s, %s) = %v, expected %v", tc.requestPath, tc.pattern, result, tc.expected)
			}
		})
	}
}

// TestNewCookieVerifier_MissingKeyPairId tests that error is returned when keyPairId is missing
// Validates: Requirements 7.2, 7.4
func TestNewCookieVerifier_MissingKeyPairId(t *testing.T) {
	_, err := NewCookieVerifier(VerifierOptions{
		PublicKeyPath: getPublicKeyPath(),
	})

	if err == nil {
		t.Fatal("Expected error when keyPairId is missing")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "MISSING_KEY_PAIR_ID" {
		t.Errorf("Expected error type 'MISSING_KEY_PAIR_ID', got '%s'", configErr.ErrorType)
	}
}

// TestNewCookieVerifier_MissingPublicKey tests that error is returned when public key is missing
func TestNewCookieVerifier_MissingPublicKey(t *testing.T) {
	_, err := NewCookieVerifier(VerifierOptions{
		KeyPairId: testKeyPairId,
	})

	if err == nil {
		t.Fatal("Expected error when public key is missing")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "MISSING_PUBLIC_KEY" {
		t.Errorf("Expected error type 'MISSING_PUBLIC_KEY', got '%s'", configErr.ErrorType)
	}
}

// TestNewCookieVerifier_PublicKeyNotFound tests that error is returned when public key file doesn't exist
func TestNewCookieVerifier_PublicKeyNotFound(t *testing.T) {
	_, err := NewCookieVerifier(VerifierOptions{
		KeyPairId:     testKeyPairId,
		PublicKeyPath: "/nonexistent/path/public_key.pem",
	})

	if err == nil {
		t.Fatal("Expected error when public key file doesn't exist")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "PUBLIC_KEY_NOT_FOUND" {
		t.Errorf("Expected error type 'PUBLIC_KEY_NOT_FOUND', got '%s'", configErr.ErrorType)
	}
}

// TestGetKeyPairId tests the getter method
func TestGetKeyPairId(t *testing.T) {
	verifier := createTestVerifier(t)

	if verifier.GetKeyPairId() != testKeyPairId {
		t.Errorf("Expected keyPairId '%s', got '%s'", testKeyPairId, verifier.GetKeyPairId())
	}
}

// TestVerifyWithTime tests verification with a specific timestamp
func TestVerifyWithTime(t *testing.T) {
	verifier := createTestVerifier(t)

	// Generate cookies that expire in 1 hour
	cookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})

	// Verify at current time (should pass)
	result := verifier.VerifyWithTime(cookies, "", "", time.Now().Unix())
	if !result.Valid {
		t.Errorf("Expected verification to pass at current time, got error: %s - %s", result.Reason, result.Message)
	}

	// Verify at future time (should fail - expired)
	futureTime := time.Now().Unix() + 7200 // 2 hours from now
	result = verifier.VerifyWithTime(cookies, "", "", futureTime)
	if result.Valid {
		t.Error("Expected verification to fail at future time")
	}
	if result.Reason != "AccessDenied" {
		t.Errorf("Expected reason 'AccessDenied', got '%s'", result.Reason)
	}
}
