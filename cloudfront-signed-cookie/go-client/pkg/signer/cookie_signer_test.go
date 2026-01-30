// Package signer tests for CloudFront cookie signing.
//
// Validates: Requirements 8.1
package signer

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	urlsafebase64 "github.com/cloudfront-signed-cookie/go-client/pkg/base64"
)

// Test configuration
const (
	testDomain    = "d111111abcdef8.cloudfront.net"
	testKeyPairId = "KXXXXXXXXXX"
)

// getPrivateKeyPath returns the path to the test private key
func getPrivateKeyPath() string {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		panic("Failed to get current file path")
	}
	baseDir := filepath.Dir(filename)
	return filepath.Join(baseDir, "..", "..", "..", "shared", "keys", "private_key.pem")
}

// createTestSigner creates a signer for testing
func createTestSigner(t *testing.T) *CloudFrontCookieSigner {
	signer, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: getPrivateKeyPath(),
	})
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}
	return signer
}

// decodePolicyFromCookies decodes the policy from signed cookies
func decodePolicyFromCookies(t *testing.T, cookies *SignedCookies) map[string]interface{} {
	policyBase64 := urlsafebase64.FromUrlSafeBase64(cookies.Policy)
	policyBytes, err := base64.StdEncoding.DecodeString(policyBase64)
	if err != nil {
		t.Fatalf("Failed to decode policy Base64: %v", err)
	}

	var policy map[string]interface{}
	if err := json.Unmarshal(policyBytes, &policy); err != nil {
		t.Fatalf("Failed to unmarshal policy JSON: %v", err)
	}
	return policy
}

// TestGenerateSignedCookies_ReturnsAllThreeCookies tests that all three cookies are returned
// Validates: Requirements 1.1
func TestGenerateSignedCookies_ReturnsAllThreeCookies(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	if cookies.Policy == "" {
		t.Error("CloudFront-Policy should not be empty")
	}
	if cookies.Signature == "" {
		t.Error("CloudFront-Signature should not be empty")
	}
	if cookies.KeyPairId == "" {
		t.Error("CloudFront-Key-Pair-Id should not be empty")
	}
}

// TestGenerateSignedCookies_CorrectKeyPairId tests that the correct Key-Pair-Id is returned
func TestGenerateSignedCookies_CorrectKeyPairId(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	if cookies.KeyPairId != testKeyPairId {
		t.Errorf("Expected Key-Pair-Id '%s', got '%s'", testKeyPairId, cookies.KeyPairId)
	}
}

// TestGenerateSignedCookies_DifferentSignaturesForDifferentPaths tests that different paths produce different signatures
func TestGenerateSignedCookies_DifferentSignaturesForDifferentPaths(t *testing.T) {
	signer := createTestSigner(t)

	cookies1, err := signer.GenerateSignedCookies("/private/path1/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	cookies2, err := signer.GenerateSignedCookies("/private/path2/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	if cookies1.Signature == cookies2.Signature {
		t.Error("Different paths should produce different signatures")
	}
}

// TestPolicyStructure_HasStatementArray tests that Policy has Statement array
// Validates: Requirements 1.2
func TestPolicyStructure_HasStatementArray(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)

	statement, ok := policy["Statement"]
	if !ok {
		t.Fatal("Policy should have Statement field")
	}

	statementArray, ok := statement.([]interface{})
	if !ok {
		t.Fatal("Statement should be an array")
	}

	if len(statementArray) != 1 {
		t.Errorf("Statement array should have 1 element, got %d", len(statementArray))
	}
}

// TestPolicyStructure_HasResourceField tests that Statement has Resource field
func TestPolicyStructure_HasResourceField(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})

	resource, ok := statement["Resource"]
	if !ok {
		t.Fatal("Statement should have Resource field")
	}

	expectedResource := "https://" + testDomain + "/private/*"
	if resource != expectedResource {
		t.Errorf("Expected Resource '%s', got '%s'", expectedResource, resource)
	}
}

// TestPolicyStructure_HasConditionField tests that Statement has Condition field
func TestPolicyStructure_HasConditionField(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})

	_, ok := statement["Condition"]
	if !ok {
		t.Fatal("Statement should have Condition field")
	}
}

// TestPolicyStructure_CompactJSON tests that Policy JSON is compact (no whitespace)
func TestPolicyStructure_CompactJSON(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policyBase64 := urlsafebase64.FromUrlSafeBase64(cookies.Policy)
	policyBytes, err := base64.StdEncoding.DecodeString(policyBase64)
	if err != nil {
		t.Fatalf("Failed to decode policy Base64: %v", err)
	}

	policyString := string(policyBytes)

	// Compact JSON should not have newlines or extra spaces
	if strings.Contains(policyString, "\n") {
		t.Error("Policy JSON should not contain newlines")
	}
	if strings.Contains(policyString, "  ") {
		t.Error("Policy JSON should not contain multiple consecutive spaces")
	}
}

// TestDateLessThan_CorrectExpiration tests that DateLessThan is set correctly
// Validates: Requirements 1.3
func TestDateLessThan_CorrectExpiration(t *testing.T) {
	signer := createTestSigner(t)
	expireSeconds := 3600

	beforeTime := time.Now().Unix()
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
		ExpireSeconds: expireSeconds,
	})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}
	afterTime := time.Now().Unix()

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})
	dateLessThan := condition["DateLessThan"].(map[string]interface{})
	epochTime := int64(dateLessThan["AWS:EpochTime"].(float64))

	// Expiration should be within the expected range
	if epochTime < beforeTime+int64(expireSeconds) {
		t.Errorf("Expiration time %d is less than expected minimum %d", epochTime, beforeTime+int64(expireSeconds))
	}
	if epochTime > afterTime+int64(expireSeconds) {
		t.Errorf("Expiration time %d is greater than expected maximum %d", epochTime, afterTime+int64(expireSeconds))
	}
}

// TestDateLessThan_DefaultExpiration tests that default expiration is used when not specified
func TestDateLessThan_DefaultExpiration(t *testing.T) {
	signer := createTestSigner(t)
	defaultExpireSeconds := 3600

	beforeTime := time.Now().Unix()
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}
	afterTime := time.Now().Unix()

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})
	dateLessThan := condition["DateLessThan"].(map[string]interface{})
	epochTime := int64(dateLessThan["AWS:EpochTime"].(float64))

	if epochTime < beforeTime+int64(defaultExpireSeconds) {
		t.Errorf("Expiration time %d is less than expected minimum %d", epochTime, beforeTime+int64(defaultExpireSeconds))
	}
	if epochTime > afterTime+int64(defaultExpireSeconds) {
		t.Errorf("Expiration time %d is greater than expected maximum %d", epochTime, afterTime+int64(defaultExpireSeconds))
	}
}

// TestDateLessThan_AlwaysPresent tests that DateLessThan is always present
func TestDateLessThan_AlwaysPresent(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	dateLessThan, ok := condition["DateLessThan"]
	if !ok {
		t.Fatal("Condition should have DateLessThan field")
	}

	dateLessThanMap := dateLessThan.(map[string]interface{})
	_, ok = dateLessThanMap["AWS:EpochTime"]
	if !ok {
		t.Fatal("DateLessThan should have AWS:EpochTime field")
	}
}

// TestDateGreaterThan_SetWhenProvided tests that DateGreaterThan is set when startTime is provided
// Validates: Requirements 1.5
func TestDateGreaterThan_SetWhenProvided(t *testing.T) {
	signer := createTestSigner(t)
	startTime := time.Now().Unix() + 600 // 10 minutes from now

	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
		StartTime: startTime,
	})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	dateGreaterThan, ok := condition["DateGreaterThan"]
	if !ok {
		t.Fatal("Condition should have DateGreaterThan field when startTime is provided")
	}

	dateGreaterThanMap := dateGreaterThan.(map[string]interface{})
	epochTime := int64(dateGreaterThanMap["AWS:EpochTime"].(float64))

	if epochTime != startTime {
		t.Errorf("Expected DateGreaterThan %d, got %d", startTime, epochTime)
	}
}

// TestDateGreaterThan_NotSetWhenNotProvided tests that DateGreaterThan is not set when startTime is not provided
func TestDateGreaterThan_NotSetWhenNotProvided(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	_, ok := condition["DateGreaterThan"]
	if ok {
		t.Error("Condition should not have DateGreaterThan field when startTime is not provided")
	}
}

// TestIpAddress_SetWhenProvided tests that IpAddress is set when ipAddress is provided
// Validates: Requirements 1.4
func TestIpAddress_SetWhenProvided(t *testing.T) {
	signer := createTestSigner(t)
	ipAddress := "192.168.1.0/24"

	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
		IpAddress: ipAddress,
	})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	ipAddressCondition, ok := condition["IpAddress"]
	if !ok {
		t.Fatal("Condition should have IpAddress field when ipAddress is provided")
	}

	ipAddressMap := ipAddressCondition.(map[string]interface{})
	sourceIp := ipAddressMap["AWS:SourceIp"].(string)

	if sourceIp != ipAddress {
		t.Errorf("Expected IpAddress '%s', got '%s'", ipAddress, sourceIp)
	}
}

// TestIpAddress_NotSetWhenNotProvided tests that IpAddress is not set when ipAddress is not provided
func TestIpAddress_NotSetWhenNotProvided(t *testing.T) {
	signer := createTestSigner(t)
	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	_, ok := condition["IpAddress"]
	if ok {
		t.Error("Condition should not have IpAddress field when ipAddress is not provided")
	}
}

// TestIpAddress_VariousCIDRFormats tests that various CIDR formats are accepted
func TestIpAddress_VariousCIDRFormats(t *testing.T) {
	signer := createTestSigner(t)
	cidrFormats := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.1/32"}

	for _, ipAddress := range cidrFormats {
		cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
			IpAddress: ipAddress,
		})
		if err != nil {
			t.Fatalf("Failed to generate signed cookies for %s: %v", ipAddress, err)
		}

		policy := decodePolicyFromCookies(t, cookies)
		statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
		condition := statement["Condition"].(map[string]interface{})
		ipAddressCondition := condition["IpAddress"].(map[string]interface{})
		sourceIp := ipAddressCondition["AWS:SourceIp"].(string)

		if sourceIp != ipAddress {
			t.Errorf("Expected IpAddress '%s', got '%s'", ipAddress, sourceIp)
		}
	}
}

// TestCombinedConditions tests that all conditions are included when all options are provided
func TestCombinedConditions(t *testing.T) {
	signer := createTestSigner(t)
	startTime := time.Now().Unix() + 600
	ipAddress := "192.168.1.0/24"
	expireSeconds := 7200

	cookies, err := signer.GenerateSignedCookies("/private/*", CookieOptions{
		ExpireSeconds: expireSeconds,
		StartTime:     startTime,
		IpAddress:     ipAddress,
	})
	if err != nil {
		t.Fatalf("Failed to generate signed cookies: %v", err)
	}

	policy := decodePolicyFromCookies(t, cookies)
	statement := policy["Statement"].([]interface{})[0].(map[string]interface{})
	condition := statement["Condition"].(map[string]interface{})

	if _, ok := condition["DateLessThan"]; !ok {
		t.Error("Condition should have DateLessThan field")
	}
	if _, ok := condition["DateGreaterThan"]; !ok {
		t.Error("Condition should have DateGreaterThan field")
	}
	if _, ok := condition["IpAddress"]; !ok {
		t.Error("Condition should have IpAddress field")
	}
}

// TestSetCookieHeaders_CorrectAttributes tests that Set-Cookie headers have correct attributes
// Validates: Requirements 1.8
func TestSetCookieHeaders_CorrectAttributes(t *testing.T) {
	signer := createTestSigner(t)
	headers, err := signer.GenerateSetCookieHeaders("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate Set-Cookie headers: %v", err)
	}

	if len(headers) != 3 {
		t.Errorf("Expected 3 headers, got %d", len(headers))
	}

	for _, header := range headers {
		if !strings.Contains(header, "Secure") {
			t.Errorf("Header should contain 'Secure': %s", header)
		}
		if !strings.Contains(header, "HttpOnly") {
			t.Errorf("Header should contain 'HttpOnly': %s", header)
		}
		if !strings.Contains(header, "SameSite=None") {
			t.Errorf("Header should contain 'SameSite=None': %s", header)
		}
		if !strings.Contains(header, "Path=/") {
			t.Errorf("Header should contain 'Path=/': %s", header)
		}
	}
}

// TestSetCookieHeaders_IncludesDomain tests that Set-Cookie headers include domain
func TestSetCookieHeaders_IncludesDomain(t *testing.T) {
	signer := createTestSigner(t)
	headers, err := signer.GenerateSetCookieHeaders("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate Set-Cookie headers: %v", err)
	}

	for _, header := range headers {
		if !strings.Contains(header, "Domain=") {
			t.Errorf("Header should contain 'Domain=': %s", header)
		}
	}
}

// TestSetCookieHeaders_AllCookieNames tests that all three cookie names are in headers
func TestSetCookieHeaders_AllCookieNames(t *testing.T) {
	signer := createTestSigner(t)
	headers, err := signer.GenerateSetCookieHeaders("/private/*", CookieOptions{})
	if err != nil {
		t.Fatalf("Failed to generate Set-Cookie headers: %v", err)
	}

	headerString := strings.Join(headers, "\n")

	if !strings.Contains(headerString, "CloudFront-Policy=") {
		t.Error("Headers should contain 'CloudFront-Policy='")
	}
	if !strings.Contains(headerString, "CloudFront-Signature=") {
		t.Error("Headers should contain 'CloudFront-Signature='")
	}
	if !strings.Contains(headerString, "CloudFront-Key-Pair-Id=") {
		t.Error("Headers should contain 'CloudFront-Key-Pair-Id='")
	}
}

// TestErrorHandling_MissingDomain tests that ConfigurationError is thrown when domain is missing
// Validates: Requirements 7.1, 7.3
func TestErrorHandling_MissingDomain(t *testing.T) {
	_, err := NewCookieSigner(SignerOptions{
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: getPrivateKeyPath(),
	})

	if err == nil {
		t.Fatal("Expected error when domain is missing")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "MISSING_DOMAIN" {
		t.Errorf("Expected error type 'MISSING_DOMAIN', got '%s'", configErr.ErrorType)
	}
}

// TestErrorHandling_MissingKeyPairId tests that ConfigurationError is thrown when keyPairId is missing
func TestErrorHandling_MissingKeyPairId(t *testing.T) {
	_, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		PrivateKeyPath: getPrivateKeyPath(),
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

// TestErrorHandling_MissingPrivateKeyPath tests that ConfigurationError is thrown when privateKeyPath is missing
func TestErrorHandling_MissingPrivateKeyPath(t *testing.T) {
	_, err := NewCookieSigner(SignerOptions{
		Domain:    testDomain,
		KeyPairId: testKeyPairId,
	})

	if err == nil {
		t.Fatal("Expected error when privateKeyPath is missing")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "MISSING_PRIVATE_KEY_PATH" {
		t.Errorf("Expected error type 'MISSING_PRIVATE_KEY_PATH', got '%s'", configErr.ErrorType)
	}
}

// TestErrorHandling_PrivateKeyNotFound tests that ConfigurationError is thrown when private key file does not exist
func TestErrorHandling_PrivateKeyNotFound(t *testing.T) {
	_, err := NewCookieSigner(SignerOptions{
		Domain:         testDomain,
		KeyPairId:      testKeyPairId,
		PrivateKeyPath: "/nonexistent/path/private_key.pem",
	})

	if err == nil {
		t.Fatal("Expected error when private key file does not exist")
	}

	configErr, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}

	if configErr.ErrorType != "PRIVATE_KEY_NOT_FOUND" {
		t.Errorf("Expected error type 'PRIVATE_KEY_NOT_FOUND', got '%s'", configErr.ErrorType)
	}
}

// TestErrorHandling_EmptyOptions tests that ConfigurationError is thrown when no options provided
func TestErrorHandling_EmptyOptions(t *testing.T) {
	_, err := NewCookieSigner(SignerOptions{})

	if err == nil {
		t.Fatal("Expected error when no options provided")
	}

	_, ok := err.(*ConfigurationError)
	if !ok {
		t.Fatalf("Expected ConfigurationError, got %T", err)
	}
}

// TestGetters tests the getter methods
func TestGetters(t *testing.T) {
	signer := createTestSigner(t)

	if signer.GetDomain() != testDomain {
		t.Errorf("Expected domain '%s', got '%s'", testDomain, signer.GetDomain())
	}

	if signer.GetKeyPairId() != testKeyPairId {
		t.Errorf("Expected keyPairId '%s', got '%s'", testKeyPairId, signer.GetKeyPairId())
	}
}
