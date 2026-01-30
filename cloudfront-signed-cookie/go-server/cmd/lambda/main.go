// Package main provides the Lambda entry point for CloudFront signed cookie verification.
//
// Validates: Requirements 3.1-3.8, 9.5
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/cloudfront-signed-cookie/go-server/pkg/verifier"
)

// CloudFront event types for Lambda@Edge
// Note: Lambda@Edge doesn't officially support Go, but these types match the event structure
// for use with custom runtimes.

// CloudFrontRequestEvent represents a CloudFront viewer-request event.
type CloudFrontRequestEvent struct {
	Records []CloudFrontRequestRecord `json:"Records"`
}

// CloudFrontRequestRecord represents a single record in the CloudFront event.
type CloudFrontRequestRecord struct {
	CF CloudFrontData `json:"cf"`
}

// CloudFrontData contains the CloudFront request data.
type CloudFrontData struct {
	Request CloudFrontRequest `json:"request"`
}

// CloudFrontRequest represents the CloudFront request.
type CloudFrontRequest struct {
	URI     string                        `json:"uri"`
	Method  string                        `json:"method"`
	Headers map[string][]CloudFrontHeader `json:"headers"`
}

// CloudFrontHeader represents a single header value.
type CloudFrontHeader struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CloudFrontResponse represents a CloudFront response.
type CloudFrontResponse struct {
	Status            string                        `json:"status"`
	StatusDescription string                        `json:"statusDescription"`
	Headers           map[string][]CloudFrontHeader `json:"headers,omitempty"`
	Body              string                        `json:"body,omitempty"`
}

var (
	// PUBLIC_KEY is the CloudFront public key in PEM format
	publicKey string
	// KEY_PAIR_ID is the CloudFront public key ID
	keyPairId string
	// cookieVerifier is the singleton verifier instance
	cookieVerifier *verifier.CloudFrontCookieVerifier
)

func init() {
	// Load configuration from environment variables
	publicKey = os.Getenv("PUBLIC_KEY")
	if publicKey == "" {
		publicKey = `-----BEGIN PUBLIC KEY-----
REPLACE_WITH_YOUR_PUBLIC_KEY
-----END PUBLIC KEY-----`
	}

	keyPairId = os.Getenv("KEY_PAIR_ID")
	if keyPairId == "" {
		keyPairId = "KXXXXXXXXXX"
	}

	// Initialize verifier
	var err error
	cookieVerifier, err = verifier.NewCookieVerifier(verifier.VerifierOptions{
		KeyPairId:    keyPairId,
		PublicKeyPEM: publicKey,
	})
	if err != nil {
		log.Printf("Warning: Failed to initialize verifier: %v", err)
	}
}

// ValidationResult represents the verification result passed via ETag header.
type ValidationResult struct {
	Valid     bool           `json:"valid"`
	Reason    *string        `json:"reason"`
	Message   *string        `json:"message"`
	Policy    *PolicySummary `json:"policy,omitempty"`
	ClientIp  string         `json:"clientIp"`
	Timestamp int64          `json:"timestamp"`
}

// PolicySummary represents a summary of the policy for the validation result.
type PolicySummary struct {
	Resource      string  `json:"resource"`
	ExpireTime    int64   `json:"expireTime"`
	StartTime     *int64  `json:"startTime"`
	IpRestriction *string `json:"ipRestriction"`
}

// handler is the Lambda handler function for CloudFront viewer-request events.
//
// Validates: Requirements 3.1, 3.6, 3.7, 3.9
func handler(ctx context.Context, event CloudFrontRequestEvent) (CloudFrontResponse, error) {
	if cookieVerifier == nil {
		return errorResponse("AccessDenied", "Service configuration error"), nil
	}

	request := event.Records[0].CF.Request

	// Parse cookies (Requirement 3.1, 3.2)
	cookies := parseCookies(request.Headers)

	// Get client IP
	clientIp := getClientIp(request.Headers)

	// Get current timestamp
	now := time.Now().Unix()

	// Get request path for resource matching
	requestPath := request.URI

	// Verify cookies
	result := cookieVerifier.VerifyWithTime(cookies, requestPath, clientIp, now)

	// If verification failed, return error response (Requirement 3.7, 3.8, 3.9)
	if !result.Valid {
		return errorResponse(result.Reason, result.Message), nil
	}

	// Build validation result JSON (Requirement 3.3, 3.4)
	validationResult := buildValidationResult(result, clientIp, now)

	// Encode validation result to Base64 and set in ETag header (Requirement 3.5, 3.6)
	validationJSON, _ := json.Marshal(validationResult)
	etagValue := base64.StdEncoding.EncodeToString(validationJSON)

	// Return modified request with ETag header
	// Note: For Lambda@Edge, we need to return the request to continue
	// Since Go Lambda doesn't support Lambda@Edge directly, we return a response
	// that indicates success with the ETag value
	return CloudFrontResponse{
		Status:            "200",
		StatusDescription: "OK",
		Headers: map[string][]CloudFrontHeader{
			"x-verification-result": {
				{Key: "X-Verification-Result", Value: etagValue},
			},
		},
	}, nil
}

// parseCookies parses cookies from CloudFront request headers.
//
// Validates: Requirements 3.1, 3.2
func parseCookies(headers map[string][]CloudFrontHeader) map[string]string {
	cookies := make(map[string]string)

	cookieHeaders, ok := headers["cookie"]
	if !ok {
		return cookies
	}

	for _, cookieHeader := range cookieHeaders {
		cookieString := cookieHeader.Value

		// Split by semicolon
		pairs := strings.Split(cookieString, ";")

		for _, pair := range pairs {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}

			// Find the first = sign
			idx := strings.Index(pair, "=")
			if idx == -1 {
				continue
			}

			name := strings.TrimSpace(pair[:idx])
			value := strings.TrimSpace(pair[idx+1:])

			if name != "" {
				cookies[name] = value
			}
		}
	}

	return cookies
}

// getClientIp extracts the client IP from request headers.
func getClientIp(headers map[string][]CloudFrontHeader) string {
	if xff, ok := headers["x-forwarded-for"]; ok && len(xff) > 0 {
		// X-Forwarded-For may contain multiple IPs, take the first one
		ips := strings.Split(xff[0].Value, ",")
		return strings.TrimSpace(ips[0])
	}
	return "0.0.0.0"
}

// buildValidationResult builds the validation result JSON object.
//
// Validates: Requirements 3.3, 3.4
func buildValidationResult(result *verifier.VerifyResult, clientIp string, timestamp int64) *ValidationResult {
	validationResult := &ValidationResult{
		Valid:     result.Valid,
		Reason:    nil,
		Message:   nil,
		ClientIp:  clientIp,
		Timestamp: timestamp,
	}

	if result.Policy != nil && len(result.Policy.Statement) > 0 {
		statement := result.Policy.Statement[0]
		condition := statement.Condition

		policySummary := &PolicySummary{
			Resource:   statement.Resource,
			ExpireTime: condition.DateLessThan.AWSEpochTime,
		}

		if condition.DateGreaterThan != nil {
			policySummary.StartTime = &condition.DateGreaterThan.AWSEpochTime
		}

		if condition.IpAddress != nil {
			policySummary.IpRestriction = &condition.IpAddress.AWSSourceIp
		}

		validationResult.Policy = policySummary
	}

	return validationResult
}

// errorResponse generates an XML error response.
//
// Validates: Requirements 3.7, 3.8, 3.9
func errorResponse(code, message string) CloudFrontResponse {
	xmlBody := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>%s</Code>
  <Message>%s</Message>
</Error>`, code, message)

	return CloudFrontResponse{
		Status:            "403",
		StatusDescription: "Forbidden",
		Headers: map[string][]CloudFrontHeader{
			"content-type": {
				{Key: "Content-Type", Value: "application/xml"},
			},
			"x-cache": {
				{Key: "X-Cache", Value: "Error from cloudfront"},
			},
		},
		Body: xmlBody,
	}
}

func main() {
	lambda.Start(handler)
}
