// Package handler tests for Lambda handler.
//
// Validates: Requirements 8.2, 8.7
package handler

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cloudfront-signed-cookie/go-client/pkg/signer"
	"github.com/cloudfront-signed-cookie/go-server/pkg/verifier"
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

// readPublicKeyPEM reads the public key PEM content
func readPublicKeyPEM(t *testing.T) string {
	data, err := os.ReadFile(getPublicKeyPath())
	if err != nil {
		t.Fatalf("Failed to read public key: %v", err)
	}
	return string(data)
}

// createTestHandler creates a handler for testing
func createTestHandler(t *testing.T) *Handler {
	handler, err := NewHandler(Config{
		PublicKeyPEM: readPublicKeyPEM(t),
		KeyPairId:    testKeyPairId,
	})
	if err != nil {
		t.Fatalf("Failed to create handler: %v", err)
	}
	return handler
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
func generateValidCookies(t *testing.T, resourcePath string, opts signer.CookieOptions) *signer.SignedCookies {
	s := createTestSigner(t)
	cookies, err := s.GenerateSignedCookies(resourcePath, opts)
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}
	return cookies
}

// createCloudFrontEvent creates a CloudFront request event for testing
func createCloudFrontEvent(uri string, cookies map[string]string, clientIp string) CloudFrontRequestEvent {
	cookieString := ""
	for name, value := range cookies {
		if cookieString != "" {
			cookieString += "; "
		}
		cookieString += name + "=" + value
	}

	headers := map[string][]CloudFrontHeader{
		"host": {
			{Key: "Host", Value: testDomain},
		},
	}

	if cookieString != "" {
		headers["cookie"] = []CloudFrontHeader{
			{Key: "Cookie", Value: cookieString},
		}
	}

	if clientIp != "" {
		headers["x-forwarded-for"] = []CloudFrontHeader{
			{Key: "X-Forwarded-For", Value: clientIp},
		}
	}

	return CloudFrontRequestEvent{
		Records: []CloudFrontRequestRecord{
			{
				CF: CloudFrontData{
					Request: CloudFrontRequest{
						URI:     uri,
						Headers: headers,
					},
				},
			},
		},
	}
}

// TestParseCookies tests the cookie parsing function
// Validates: Requirements 3.1, 3.2
func TestParseCookies(t *testing.T) {
	testCases := []struct {
		name     string
		headers  map[string][]CloudFrontHeader
		expected map[string]string
	}{
		{
			name:     "No cookies",
			headers:  map[string][]CloudFrontHeader{},
			expected: map[string]string{},
		},
		{
			name: "Single cookie",
			headers: map[string][]CloudFrontHeader{
				"cookie": {
					{Key: "Cookie", Value: "name=value"},
				},
			},
			expected: map[string]string{"name": "value"},
		},
		{
			name: "Multiple cookies",
			headers: map[string][]CloudFrontHeader{
				"cookie": {
					{Key: "Cookie", Value: "name1=value1; name2=value2; name3=value3"},
				},
			},
			expected: map[string]string{
				"name1": "value1",
				"name2": "value2",
				"name3": "value3",
			},
		},
		{
			name: "Cookie with equals in value",
			headers: map[string][]CloudFrontHeader{
				"cookie": {
					{Key: "Cookie", Value: "CloudFront-Policy=abc=def=ghi"},
				},
			},
			expected: map[string]string{"CloudFront-Policy": "abc=def=ghi"},
		},
		{
			name: "Multiple cookie headers",
			headers: map[string][]CloudFrontHeader{
				"cookie": {
					{Key: "Cookie", Value: "name1=value1"},
					{Key: "Cookie", Value: "name2=value2"},
				},
			},
			expected: map[string]string{
				"name1": "value1",
				"name2": "value2",
			},
		},
		{
			name: "Cookies with whitespace",
			headers: map[string][]CloudFrontHeader{
				"cookie": {
					{Key: "Cookie", Value: "  name1=value1  ;  name2=value2  "},
				},
			},
			expected: map[string]string{
				"name1": "value1",
				"name2": "value2",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := ParseCookies(tc.headers)
			if len(result) != len(tc.expected) {
				t.Errorf("Expected %d cookies, got %d", len(tc.expected), len(result))
			}
			for name, expectedValue := range tc.expected {
				if result[name] != expectedValue {
					t.Errorf("Expected cookie '%s' = '%s', got '%s'", name, expectedValue, result[name])
				}
			}
		})
	}
}

// TestGetClientIp tests the client IP extraction function
func TestGetClientIp(t *testing.T) {
	testCases := []struct {
		name     string
		headers  map[string][]CloudFrontHeader
		expected string
	}{
		{
			name:     "No X-Forwarded-For",
			headers:  map[string][]CloudFrontHeader{},
			expected: "0.0.0.0",
		},
		{
			name: "Single IP",
			headers: map[string][]CloudFrontHeader{
				"x-forwarded-for": {
					{Key: "X-Forwarded-For", Value: "192.168.1.1"},
				},
			},
			expected: "192.168.1.1",
		},
		{
			name: "Multiple IPs",
			headers: map[string][]CloudFrontHeader{
				"x-forwarded-for": {
					{Key: "X-Forwarded-For", Value: "192.168.1.1, 10.0.0.1, 172.16.0.1"},
				},
			},
			expected: "192.168.1.1",
		},
		{
			name: "IP with whitespace",
			headers: map[string][]CloudFrontHeader{
				"x-forwarded-for": {
					{Key: "X-Forwarded-For", Value: "  192.168.1.1  "},
				},
			},
			expected: "192.168.1.1",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := GetClientIp(tc.headers)
			if result != tc.expected {
				t.Errorf("Expected '%s', got '%s'", tc.expected, result)
			}
		})
	}
}

// TestErrorResponse tests the error response generation
// Validates: Requirements 3.7, 3.8
func TestErrorResponse(t *testing.T) {
	testCases := []struct {
		code    string
		message string
	}{
		{"MissingKey", "Missing Key-Pair-Id query parameter or cookie value"},
		{"InvalidKey", "Invalid Key-Pair-Id"},
		{"PolicyNotValid", "Cannot parse policy"},
		{"AccessDenied", "Access Denied"},
	}

	for _, tc := range testCases {
		t.Run(tc.code, func(t *testing.T) {
			response := ErrorResponse(tc.code, tc.message)

			if response.Status != "403" {
				t.Errorf("Expected status '403', got '%s'", response.Status)
			}

			if response.StatusDescription != "Forbidden" {
				t.Errorf("Expected status description 'Forbidden', got '%s'", response.StatusDescription)
			}

			// Check Content-Type header
			contentType := response.Headers["content-type"]
			if len(contentType) == 0 || contentType[0].Value != "application/xml" {
				t.Error("Expected Content-Type 'application/xml'")
			}

			// Check XML body
			if !strings.Contains(response.Body, "<Code>"+tc.code+"</Code>") {
				t.Errorf("Expected body to contain '<Code>%s</Code>'", tc.code)
			}
			if !strings.Contains(response.Body, "<Message>"+tc.message+"</Message>") {
				t.Errorf("Expected body to contain '<Message>%s</Message>'", tc.message)
			}
			if !strings.Contains(response.Body, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>") {
				t.Error("Expected body to contain XML declaration")
			}
		})
	}
}

// TestGenerateErrorXML tests the XML error generation
func TestGenerateErrorXML(t *testing.T) {
	xml := GenerateErrorXML("TestCode", "Test Message")

	expectedParts := []string{
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
		"<Error>",
		"<Code>TestCode</Code>",
		"<Message>Test Message</Message>",
		"</Error>",
	}

	for _, part := range expectedParts {
		if !strings.Contains(xml, part) {
			t.Errorf("Expected XML to contain '%s'", part)
		}
	}
}

// TestBuildValidationResult tests the validation result building
// Validates: Requirements 3.3, 3.4
func TestBuildValidationResult(t *testing.T) {
	now := time.Now().Unix()
	expireTime := now + 3600
	startTime := now - 60
	ipRestriction := "192.168.1.0/24"

	result := &verifier.VerifyResult{
		Valid: true,
		Policy: &verifier.Policy{
			Statement: []verifier.Statement{
				{
					Resource: "https://example.com/private/*",
					Condition: verifier.Condition{
						DateLessThan:    &verifier.EpochTime{AWSEpochTime: expireTime},
						DateGreaterThan: &verifier.EpochTime{AWSEpochTime: startTime},
						IpAddress:       &verifier.SourceIp{AWSSourceIp: ipRestriction},
					},
				},
			},
		},
	}

	validationResult := BuildValidationResult(result, "192.168.1.100", now)

	if !validationResult.Valid {
		t.Error("Expected valid to be true")
	}
	if validationResult.ClientIp != "192.168.1.100" {
		t.Errorf("Expected clientIp '192.168.1.100', got '%s'", validationResult.ClientIp)
	}
	if validationResult.Timestamp != now {
		t.Errorf("Expected timestamp %d, got %d", now, validationResult.Timestamp)
	}
	if validationResult.Policy == nil {
		t.Fatal("Expected policy to be set")
	}
	if validationResult.Policy.Resource != "https://example.com/private/*" {
		t.Errorf("Expected resource 'https://example.com/private/*', got '%s'", validationResult.Policy.Resource)
	}
	if validationResult.Policy.ExpireTime != expireTime {
		t.Errorf("Expected expireTime %d, got %d", expireTime, validationResult.Policy.ExpireTime)
	}
	if validationResult.Policy.StartTime == nil || *validationResult.Policy.StartTime != startTime {
		t.Errorf("Expected startTime %d", startTime)
	}
	if validationResult.Policy.IpRestriction == nil || *validationResult.Policy.IpRestriction != ipRestriction {
		t.Errorf("Expected ipRestriction '%s'", ipRestriction)
	}
}

// TestBuildValidationResult_MinimalPolicy tests validation result with minimal policy
func TestBuildValidationResult_MinimalPolicy(t *testing.T) {
	now := time.Now().Unix()
	expireTime := now + 3600

	result := &verifier.VerifyResult{
		Valid: true,
		Policy: &verifier.Policy{
			Statement: []verifier.Statement{
				{
					Resource: "https://example.com/private/*",
					Condition: verifier.Condition{
						DateLessThan: &verifier.EpochTime{AWSEpochTime: expireTime},
					},
				},
			},
		},
	}

	validationResult := BuildValidationResult(result, "0.0.0.0", now)

	if validationResult.Policy.StartTime != nil {
		t.Error("Expected startTime to be nil")
	}
	if validationResult.Policy.IpRestriction != nil {
		t.Error("Expected ipRestriction to be nil")
	}
}

// TestHandler_MissingCookies tests handler with missing cookies
func TestHandler_MissingCookies(t *testing.T) {
	handler := createTestHandler(t)

	event := createCloudFrontEvent("/private/test.txt", map[string]string{}, "")

	response, err := handler.HandleRequest(nil, event)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if response.Status != "403" {
		t.Errorf("Expected status '403', got '%s'", response.Status)
	}
	if !strings.Contains(response.Body, "<Code>MissingKey</Code>") {
		t.Error("Expected body to contain MissingKey error code")
	}
}

// TestHandler_InvalidKeyPairId tests handler with invalid Key-Pair-Id
func TestHandler_InvalidKeyPairId(t *testing.T) {
	handler := createTestHandler(t)

	cookies := map[string]string{
		"CloudFront-Policy":      "test",
		"CloudFront-Signature":   "test",
		"CloudFront-Key-Pair-Id": "INVALID_KEY",
	}

	event := createCloudFrontEvent("/private/test.txt", cookies, "")

	response, err := handler.HandleRequest(nil, event)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if response.Status != "403" {
		t.Errorf("Expected status '403', got '%s'", response.Status)
	}
	if !strings.Contains(response.Body, "<Code>InvalidKey</Code>") {
		t.Error("Expected body to contain InvalidKey error code")
	}
}

// TestHandler_ValidCookies tests handler with valid cookies
func TestHandler_ValidCookies(t *testing.T) {
	handler := createTestHandler(t)

	signedCookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})

	cookies := map[string]string{
		"CloudFront-Policy":      signedCookies.Policy,
		"CloudFront-Signature":   signedCookies.Signature,
		"CloudFront-Key-Pair-Id": signedCookies.KeyPairId,
	}

	event := createCloudFrontEvent("/private/test.txt", cookies, "192.168.1.100")

	response, err := handler.HandleRequest(nil, event)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if response.Status != "200" {
		t.Logf("Response body: %s", response.Body)
		t.Errorf("Expected status '200', got '%s'", response.Status)
	}

	// Check that verification result is in header
	verificationHeader := response.Headers["x-verification-result"]
	if len(verificationHeader) == 0 {
		t.Fatal("Expected x-verification-result header")
	}

	// Decode and verify the result
	resultJSON, err := base64.StdEncoding.DecodeString(verificationHeader[0].Value)
	if err != nil {
		t.Fatalf("Failed to decode verification result: %v", err)
	}

	var result ValidationResult
	if err := json.Unmarshal(resultJSON, &result); err != nil {
		t.Fatalf("Failed to unmarshal verification result: %v", err)
	}

	if !result.Valid {
		t.Error("Expected valid to be true")
	}
	if result.ClientIp != "192.168.1.100" {
		t.Errorf("Expected clientIp '192.168.1.100', got '%s'", result.ClientIp)
	}
}

// TestHandler_ExpiredCookies tests handler with expired cookies
func TestHandler_ExpiredCookies(t *testing.T) {
	handler := createTestHandler(t)

	// Generate cookies that expire in 1 second
	signedCookies := generateValidCookies(t, "/private/*", signer.CookieOptions{
		ExpireSeconds: 1,
	})

	// Wait for expiration
	time.Sleep(2 * time.Second)

	cookies := map[string]string{
		"CloudFront-Policy":      signedCookies.Policy,
		"CloudFront-Signature":   signedCookies.Signature,
		"CloudFront-Key-Pair-Id": signedCookies.KeyPairId,
	}

	event := createCloudFrontEvent("/private/test.txt", cookies, "")

	response, err := handler.HandleRequest(nil, event)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if response.Status != "403" {
		t.Errorf("Expected status '403', got '%s'", response.Status)
	}
	if !strings.Contains(response.Body, "<Code>AccessDenied</Code>") {
		t.Error("Expected body to contain AccessDenied error code")
	}
}

// TestNewHandler_InvalidConfig tests handler creation with invalid config
func TestNewHandler_InvalidConfig(t *testing.T) {
	_, err := NewHandler(Config{
		PublicKeyPEM: "",
		KeyPairId:    testKeyPairId,
	})

	if err == nil {
		t.Fatal("Expected error when public key is empty")
	}
}
