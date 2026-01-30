// Package base64 provides URL-safe Base64 encoding/decoding utilities for CloudFront.
//
// CloudFront uses special URL-safe Base64 encoding rules:
//   - Standard Base64 '+' is replaced with '-'
//   - Standard Base64 '=' is replaced with '_'
//   - Standard Base64 '/' is replaced with '~'
//
// Validates: Requirements 1.6, 11.3, 11.4
package base64

import (
	"encoding/base64"
	"strings"
)

// ToUrlSafeBase64 converts a standard Base64 string to URL-safe Base64.
// Transformation rules: + → -, = → _, / → ~
//
// Validates: Requirements 1.6, 11.3
func ToUrlSafeBase64(base64Str string) string {
	result := strings.ReplaceAll(base64Str, "+", "-")
	result = strings.ReplaceAll(result, "=", "_")
	result = strings.ReplaceAll(result, "/", "~")
	return result
}

// FromUrlSafeBase64 converts a URL-safe Base64 string back to standard Base64.
// Transformation rules: - → +, _ → =, ~ → /
//
// Validates: Requirements 11.4
func FromUrlSafeBase64(urlSafe string) string {
	result := strings.ReplaceAll(urlSafe, "-", "+")
	result = strings.ReplaceAll(result, "_", "=")
	result = strings.ReplaceAll(result, "~", "/")
	return result
}

// EncodeUrlSafeBase64 encodes a byte slice to URL-safe Base64 string.
func EncodeUrlSafeBase64(data []byte) string {
	base64Str := base64.StdEncoding.EncodeToString(data)
	return ToUrlSafeBase64(base64Str)
}

// DecodeUrlSafeBase64 decodes a URL-safe Base64 string to byte slice.
func DecodeUrlSafeBase64(urlSafe string) ([]byte, error) {
	base64Str := FromUrlSafeBase64(urlSafe)
	return base64.StdEncoding.DecodeString(base64Str)
}

// EncodeStringUrlSafeBase64 encodes a string to URL-safe Base64 string.
func EncodeStringUrlSafeBase64(str string) string {
	return EncodeUrlSafeBase64([]byte(str))
}

// DecodeStringUrlSafeBase64 decodes a URL-safe Base64 string to string.
func DecodeStringUrlSafeBase64(urlSafe string) (string, error) {
	data, err := DecodeUrlSafeBase64(urlSafe)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
