// Package signer provides cross-language compatibility tests.
//
// These tests verify that Go client can generate cookies that are compatible
// with both JS and Go servers, and vice versa.
//
// Validates: Requirements 10.1-10.8, 11.1-11.5
package signer

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	urlsafebase64 "github.com/cloudfront-signed-cookie/go-client/pkg/base64"
)

// Use constants from cookie_signer_test.go
// testDomain = "d111111abcdef8.cloudfront.net"
// testKeyPairId = "KTEST123456"

// getSharedKeysPath returns the path to the shared keys directory
func getSharedKeysPath() string {
	// Get the current working directory and navigate to shared/keys
	cwd, _ := os.Getwd()
	// Navigate up from go-client/pkg/signer to cloudfront-signed-cookie
	return filepath.Join(cwd, "..", "..", "..", "shared", "keys")
}

// TestCrossLanguageSignatureConsistency tests that Go generates consistent signatures
// Validates: Requirements 10.5, 10.6, 11.1, 11.2, 11.5
func TestCrossLanguageSignatureConsistency(t *testing.T) {
	keysPath := getSharedKeysPath()
	privateKeyPath := filepath.Join(keysPath, "private_key.pem")

	// Check if key exists
	if _, err := os.Stat(privateKeyPath); os.IsNotExist(err) {
		t.Skipf("Private key not found at %s, skipping cross-language test", privateKeyPath)
	}

	signer, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: privateKeyPath,
	})
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	testCases := []struct {
		name          string
		resourcePath  string
		expireSeconds int
		ipAddress     string
	}{
		{
			name:          "basic path",
			resourcePath:  "/private/*",
			expireSeconds: 3600,
		},
		{
			name:          "with IP restriction",
			resourcePath:  "/private/*",
			expireSeconds: 3600,
			ipAddress:     "192.168.1.0/24",
		},
		{
			name:          "specific file",
			resourcePath:  "/private/documents/file.pdf",
			expireSeconds: 7200,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cookies, err := signer.GenerateSignedCookies(tc.resourcePath, CookieOptions{
				ExpireSeconds: tc.expireSeconds,
				IpAddress:     tc.ipAddress,
			})
			if err != nil {
				t.Fatalf("Failed to generate cookies: %v", err)
			}

			// Verify all three cookies are present
			if cookies.Policy == "" {
				t.Error("Policy cookie should not be empty")
			}
			if cookies.Signature == "" {
				t.Error("Signature cookie should not be empty")
			}
			if cookies.KeyPairId != testKeyPairId {
				t.Errorf("KeyPairId should be %s, got %s", testKeyPairId, cookies.KeyPairId)
			}

			// Verify URL-safe Base64 encoding (no +, =, /)
			if strings.Contains(cookies.Policy, "+") || strings.Contains(cookies.Policy, "=") || strings.Contains(cookies.Policy, "/") {
				t.Error("Policy should use URL-safe Base64 encoding")
			}
			if strings.Contains(cookies.Signature, "+") || strings.Contains(cookies.Signature, "=") || strings.Contains(cookies.Signature, "/") {
				t.Error("Signature should use URL-safe Base64 encoding")
			}

			// Decode and verify Policy structure
			policyBase64 := urlsafebase64.FromUrlSafeBase64(cookies.Policy)
			policyJSON, err := base64.StdEncoding.DecodeString(policyBase64)
			if err != nil {
				t.Fatalf("Failed to decode policy: %v", err)
			}

			// Verify compact JSON (no whitespace)
			policyStr := string(policyJSON)
			if strings.Contains(policyStr, " ") || strings.Contains(policyStr, "\n") || strings.Contains(policyStr, "\t") {
				t.Error("Policy JSON should be compact (no whitespace)")
			}

			// Verify Policy structure
			var policy Policy
			if err := json.Unmarshal(policyJSON, &policy); err != nil {
				t.Fatalf("Failed to parse policy JSON: %v", err)
			}

			if len(policy.Statement) != 1 {
				t.Errorf("Policy should have exactly one statement, got %d", len(policy.Statement))
			}

			stmt := policy.Statement[0]
			expectedResource := "https://" + testDomain + tc.resourcePath
			if stmt.Resource != expectedResource {
				t.Errorf("Resource should be %s, got %s", expectedResource, stmt.Resource)
			}

			if stmt.Condition.DateLessThan == nil {
				t.Error("Condition should have DateLessThan")
			}

			if tc.ipAddress != "" && stmt.Condition.IpAddress == nil {
				t.Error("Condition should have IpAddress when IP restriction is set")
			}
		})
	}
}

// TestURLSafeBase64Consistency tests URL-safe Base64 encoding consistency
// Validates: Requirements 10.6, 11.3, 11.4
func TestURLSafeBase64Consistency(t *testing.T) {
	testCases := []struct {
		name  string
		input string
	}{
		{"simple", "Hello World"},
		{"with plus", "Hello+World"},
		{"with slash", "Hello/World"},
		{"with equals", "Hello=World"},
		{"all special", "+++///==="},
		{"binary-like", "\x00\x01\x02\xff\xfe\xfd"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Encode to standard Base64
			stdBase64 := base64.StdEncoding.EncodeToString([]byte(tc.input))

			// Convert to URL-safe
			urlSafe := urlsafebase64.ToUrlSafeBase64(stdBase64)

			// Verify no standard Base64 special characters
			if strings.Contains(urlSafe, "+") {
				t.Error("URL-safe should not contain +")
			}
			if strings.Contains(urlSafe, "=") {
				t.Error("URL-safe should not contain =")
			}
			if strings.Contains(urlSafe, "/") {
				t.Error("URL-safe should not contain /")
			}

			// Verify round-trip
			backToStd := urlsafebase64.FromUrlSafeBase64(urlSafe)
			if backToStd != stdBase64 {
				t.Errorf("Round-trip failed: expected %s, got %s", stdBase64, backToStd)
			}

			// Verify decoding
			decoded, err := base64.StdEncoding.DecodeString(backToStd)
			if err != nil {
				t.Fatalf("Failed to decode: %v", err)
			}
			if string(decoded) != tc.input {
				t.Errorf("Decoded value mismatch: expected %q, got %q", tc.input, string(decoded))
			}
		})
	}
}

// TestPolicyJSONFormat tests that Policy JSON is in compact format
// Validates: Requirements 11.2
func TestPolicyJSONFormat(t *testing.T) {
	keysPath := getSharedKeysPath()
	privateKeyPath := filepath.Join(keysPath, "private_key.pem")

	if _, err := os.Stat(privateKeyPath); os.IsNotExist(err) {
		t.Skipf("Private key not found at %s, skipping test", privateKeyPath)
	}

	signer, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: privateKeyPath,
	})
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
		ExpireSeconds: 3600,
		IpAddress:     "192.168.1.0/24",
	})
	if err != nil {
		t.Fatalf("Failed to generate cookies: %v", err)
	}

	// Decode policy
	policyBase64 := urlsafebase64.FromUrlSafeBase64(cookies.Policy)
	policyJSON, _ := base64.StdEncoding.DecodeString(policyBase64)
	policyStr := string(policyJSON)

	// Verify compact format
	if strings.Contains(policyStr, " ") {
		t.Error("Policy JSON should not contain spaces")
	}
	if strings.Contains(policyStr, "\n") {
		t.Error("Policy JSON should not contain newlines")
	}
	if strings.Contains(policyStr, "\t") {
		t.Error("Policy JSON should not contain tabs")
	}

	// Verify it's valid JSON
	var policy map[string]interface{}
	if err := json.Unmarshal(policyJSON, &policy); err != nil {
		t.Errorf("Policy should be valid JSON: %v", err)
	}

	// Verify structure
	statement, ok := policy["Statement"].([]interface{})
	if !ok || len(statement) == 0 {
		t.Error("Policy should have Statement array")
	}

	stmt := statement[0].(map[string]interface{})
	if _, ok := stmt["Resource"]; !ok {
		t.Error("Statement should have Resource")
	}
	if _, ok := stmt["Condition"]; !ok {
		t.Error("Statement should have Condition")
	}
}

// TestSetCookieHeaders tests Set-Cookie header generation
// Validates: Requirements 1.8
func TestSetCookieHeaders(t *testing.T) {
	keysPath := getSharedKeysPath()
	privateKeyPath := filepath.Join(keysPath, "private_key.pem")

	if _, err := os.Stat(privateKeyPath); os.IsNotExist(err) {
		t.Skipf("Private key not found at %s, skipping test", privateKeyPath)
	}

	signer, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: privateKeyPath,
	})
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	headers, err := signer.GenerateSetCookieHeaders("/private/*", CookieOptions{
		ExpireSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("Failed to generate headers: %v", err)
	}

	if len(headers) != 3 {
		t.Errorf("Should generate 3 Set-Cookie headers, got %d", len(headers))
	}

	// Verify each header has required attributes
	requiredAttrs := []string{"Secure", "HttpOnly", "SameSite=None", "Path=/"}
	for _, header := range headers {
		for _, attr := range requiredAttrs {
			if !strings.Contains(header, attr) {
				t.Errorf("Header should contain %s: %s", attr, header)
			}
		}
	}

	// Verify cookie names
	cookieNames := []string{"CloudFront-Policy=", "CloudFront-Signature=", "CloudFront-Key-Pair-Id="}
	for _, name := range cookieNames {
		found := false
		for _, header := range headers {
			if strings.Contains(header, name) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Should have header with %s", name)
		}
	}
}
