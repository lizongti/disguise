// Example program demonstrating CloudFront signed cookie generation.
//
// Validates: Requirements 9.4
package main

import (
	"fmt"
	"log"
	"path/filepath"
	"runtime"

	"github.com/cloudfront-signed-cookie/go-client/pkg/signer"
)

func main() {
	// Get the directory of this source file to find the keys
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		log.Fatal("Failed to get current file path")
	}
	baseDir := filepath.Dir(filename)
	privateKeyPath := filepath.Join(baseDir, "..", "..", "..", "shared", "keys", "private_key.pem")

	// Create a new cookie signer
	cookieSigner, err := signer.NewCookieSigner(signer.SignerOptions{
		Domain:         "d111111abcdef8.cloudfront.net",
		KeyPairId:      "KXXXXXXXXXX",
		PrivateKeyPath: privateKeyPath,
	})
	if err != nil {
		log.Fatalf("Failed to create cookie signer: %v", err)
	}

	fmt.Println("=== CloudFront Signed Cookie Generator Example ===")
	fmt.Println()

	// Example 1: Basic signed cookies
	fmt.Println("1. Basic signed cookies (1 hour expiration):")
	cookies, err := cookieSigner.GenerateSignedCookies("/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})
	if err != nil {
		log.Fatalf("Failed to generate signed cookies: %v", err)
	}
	fmt.Printf("   CloudFront-Policy: %s...\n", truncate(cookies.Policy, 50))
	fmt.Printf("   CloudFront-Signature: %s...\n", truncate(cookies.Signature, 50))
	fmt.Printf("   CloudFront-Key-Pair-Id: %s\n", cookies.KeyPairId)
	fmt.Println()

	// Example 2: Signed cookies with IP restriction
	fmt.Println("2. Signed cookies with IP restriction:")
	cookies, err = cookieSigner.GenerateSignedCookies("/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
		IpAddress:     "192.168.1.0/24",
	})
	if err != nil {
		log.Fatalf("Failed to generate signed cookies: %v", err)
	}
	fmt.Printf("   CloudFront-Policy: %s...\n", truncate(cookies.Policy, 50))
	fmt.Printf("   CloudFront-Signature: %s...\n", truncate(cookies.Signature, 50))
	fmt.Printf("   CloudFront-Key-Pair-Id: %s\n", cookies.KeyPairId)
	fmt.Println()

	// Example 3: Set-Cookie headers
	fmt.Println("3. Set-Cookie headers:")
	headers, err := cookieSigner.GenerateSetCookieHeaders("/private/*", signer.CookieOptions{
		ExpireSeconds: 3600,
	})
	if err != nil {
		log.Fatalf("Failed to generate Set-Cookie headers: %v", err)
	}
	for _, header := range headers {
		fmt.Printf("   %s...\n", truncate(header, 80))
	}
	fmt.Println()

	// Example 4: Signed cookies with start time (delayed activation)
	fmt.Println("4. Signed cookies with delayed activation (starts in 10 minutes):")
	cookies, err = cookieSigner.GenerateSignedCookies("/private/*", signer.CookieOptions{
		ExpireSeconds: 7200,
		StartTime:     1738310400, // Example Unix timestamp
	})
	if err != nil {
		log.Fatalf("Failed to generate signed cookies: %v", err)
	}
	fmt.Printf("   CloudFront-Policy: %s...\n", truncate(cookies.Policy, 50))
	fmt.Printf("   CloudFront-Signature: %s...\n", truncate(cookies.Signature, 50))
	fmt.Printf("   CloudFront-Key-Pair-Id: %s\n", cookies.KeyPairId)
	fmt.Println()

	fmt.Println("=== Example completed successfully ===")
}

// truncate truncates a string to the specified length and adds "..." if truncated.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
