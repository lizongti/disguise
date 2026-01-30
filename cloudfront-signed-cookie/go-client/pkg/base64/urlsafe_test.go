// Package base64 tests for URL-safe Base64 encoding/decoding.
//
// Validates: Requirements 8.1
package base64

import (
	"testing"
)

// TestToUrlSafeBase64_ReplacePlus tests that + is replaced with -
// Validates: Requirements 1.6, 11.3
func TestToUrlSafeBase64_ReplacePlus(t *testing.T) {
	input := "abc+def+ghi"
	result := ToUrlSafeBase64(input)

	if result != "abc-def-ghi" {
		t.Errorf("Expected 'abc-def-ghi', got '%s'", result)
	}

	// Should not contain +
	for _, c := range result {
		if c == '+' {
			t.Error("Result should not contain '+'")
		}
	}
}

// TestToUrlSafeBase64_ReplaceEquals tests that = is replaced with _
func TestToUrlSafeBase64_ReplaceEquals(t *testing.T) {
	input := "abc=="
	result := ToUrlSafeBase64(input)

	if result != "abc__" {
		t.Errorf("Expected 'abc__', got '%s'", result)
	}

	// Should not contain =
	for _, c := range result {
		if c == '=' {
			t.Error("Result should not contain '='")
		}
	}
}

// TestToUrlSafeBase64_ReplaceSlash tests that / is replaced with ~
func TestToUrlSafeBase64_ReplaceSlash(t *testing.T) {
	input := "abc/def/ghi"
	result := ToUrlSafeBase64(input)

	if result != "abc~def~ghi" {
		t.Errorf("Expected 'abc~def~ghi', got '%s'", result)
	}

	// Should not contain /
	for _, c := range result {
		if c == '/' {
			t.Error("Result should not contain '/'")
		}
	}
}

// TestToUrlSafeBase64_AllTransformations tests all transformations together
func TestToUrlSafeBase64_AllTransformations(t *testing.T) {
	input := "a+b/c="
	result := ToUrlSafeBase64(input)

	if result != "a-b~c_" {
		t.Errorf("Expected 'a-b~c_', got '%s'", result)
	}
}

// TestToUrlSafeBase64_NoModification tests that characters not needing transformation are unchanged
func TestToUrlSafeBase64_NoModification(t *testing.T) {
	input := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := ToUrlSafeBase64(input)

	if result != input {
		t.Errorf("Expected '%s', got '%s'", input, result)
	}
}

// TestFromUrlSafeBase64_ReplaceDash tests that - is replaced with +
// Validates: Requirements 11.4
func TestFromUrlSafeBase64_ReplaceDash(t *testing.T) {
	input := "abc-def-ghi"
	result := FromUrlSafeBase64(input)

	if result != "abc+def+ghi" {
		t.Errorf("Expected 'abc+def+ghi', got '%s'", result)
	}
}

// TestFromUrlSafeBase64_ReplaceUnderscore tests that _ is replaced with =
func TestFromUrlSafeBase64_ReplaceUnderscore(t *testing.T) {
	input := "abc__"
	result := FromUrlSafeBase64(input)

	if result != "abc==" {
		t.Errorf("Expected 'abc==', got '%s'", result)
	}
}

// TestFromUrlSafeBase64_ReplaceTilde tests that ~ is replaced with /
func TestFromUrlSafeBase64_ReplaceTilde(t *testing.T) {
	input := "abc~def~ghi"
	result := FromUrlSafeBase64(input)

	if result != "abc/def/ghi" {
		t.Errorf("Expected 'abc/def/ghi', got '%s'", result)
	}
}

// TestFromUrlSafeBase64_AllTransformations tests all transformations together
func TestFromUrlSafeBase64_AllTransformations(t *testing.T) {
	input := "a-b~c_"
	result := FromUrlSafeBase64(input)

	if result != "a+b/c=" {
		t.Errorf("Expected 'a+b/c=', got '%s'", result)
	}
}

// TestRoundTrip_StandardBase64 tests round-trip encoding/decoding
func TestRoundTrip_StandardBase64(t *testing.T) {
	original := "SGVsbG8gV29ybGQh" // "Hello World!" in Base64
	urlSafe := ToUrlSafeBase64(original)
	restored := FromUrlSafeBase64(urlSafe)

	if restored != original {
		t.Errorf("Round-trip failed: expected '%s', got '%s'", original, restored)
	}
}

// TestRoundTrip_SpecialCharacters tests round-trip with special characters
func TestRoundTrip_SpecialCharacters(t *testing.T) {
	original := "a+b/c=="
	urlSafe := ToUrlSafeBase64(original)
	restored := FromUrlSafeBase64(urlSafe)

	if restored != original {
		t.Errorf("Round-trip failed: expected '%s', got '%s'", original, restored)
	}
}

// TestEncodeDecodeUrlSafeBase64 tests encoding and decoding strings
func TestEncodeDecodeUrlSafeBase64(t *testing.T) {
	testCases := []string{
		"Hello World!",
		"Test with spaces",
		`{"key": "value"}`,
		"Special chars: !@#$%^&*()",
	}

	for _, original := range testCases {
		encoded := EncodeStringUrlSafeBase64(original)
		decoded, err := DecodeStringUrlSafeBase64(encoded)
		if err != nil {
			t.Errorf("Failed to decode '%s': %v", original, err)
			continue
		}
		if decoded != original {
			t.Errorf("Round-trip failed for '%s': got '%s'", original, decoded)
		}
	}
}

// TestEncodeUrlSafeBase64_NoSpecialChars tests that encoded string has no standard Base64 special chars
func TestEncodeUrlSafeBase64_NoSpecialChars(t *testing.T) {
	input := "Hello World!"
	encoded := EncodeStringUrlSafeBase64(input)

	for _, c := range encoded {
		if c == '+' || c == '/' {
			t.Errorf("Encoded string should not contain '+' or '/', got '%s'", encoded)
			break
		}
	}
}

// TestDecodeUrlSafeBase64_InvalidInput tests decoding invalid input
func TestDecodeUrlSafeBase64_InvalidInput(t *testing.T) {
	// Invalid Base64 string (after conversion)
	_, err := DecodeUrlSafeBase64("!!!invalid!!!")
	if err == nil {
		t.Error("Expected error for invalid Base64 input")
	}
}
