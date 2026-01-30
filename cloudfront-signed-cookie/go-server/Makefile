# Makefile for CloudFront Signed Cookie - Go Server
#
# This Makefile provides commands for building, testing, and deploying
# the Go Lambda function for CloudFront signed cookie verification.

.PHONY: all build clean test lint fmt deps sam-build sam-deploy sam-local help

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOFMT=gofmt
GOLINT=golangci-lint

# Binary name
BINARY_NAME=bootstrap
LAMBDA_DIR=cmd/lambda

# Build flags for Lambda
LDFLAGS=-ldflags "-s -w"
CGO_ENABLED=0
GOOS=linux
GOARCH=amd64

# Default target
all: deps lint test build

# Build the Lambda binary
build:
	@echo "Building Lambda binary..."
	cd $(LAMBDA_DIR) && CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(GOARCH) $(GOBUILD) $(LDFLAGS) -o $(BINARY_NAME) .
	@echo "Build complete: $(LAMBDA_DIR)/$(BINARY_NAME)"

# Build for ARM64 architecture
build-arm64:
	@echo "Building Lambda binary for ARM64..."
	cd $(LAMBDA_DIR) && CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=arm64 $(GOBUILD) $(LDFLAGS) -o $(BINARY_NAME) .
	@echo "Build complete: $(LAMBDA_DIR)/$(BINARY_NAME)"

# Clean build artifacts
clean:
	@echo "Cleaning..."
	$(GOCLEAN)
	rm -f $(LAMBDA_DIR)/$(BINARY_NAME)
	rm -rf .aws-sam
	@echo "Clean complete"

# Run tests
test:
	@echo "Running tests..."
	$(GOTEST) -v -race -cover ./...

# Run tests with coverage report
test-coverage:
	@echo "Running tests with coverage..."
	$(GOTEST) -v -race -coverprofile=coverage.out ./...
	$(GOCMD) tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

# Run linter
lint:
	@echo "Running linter..."
	@if command -v $(GOLINT) > /dev/null; then \
		$(GOLINT) run ./...; \
	else \
		echo "golangci-lint not installed, skipping lint"; \
	fi

# Format code
fmt:
	@echo "Formatting code..."
	$(GOFMT) -s -w .

# Download dependencies
deps:
	@echo "Downloading dependencies..."
	$(GOMOD) download
	$(GOMOD) tidy

# Verify dependencies
verify:
	@echo "Verifying dependencies..."
	$(GOMOD) verify

# SAM build
sam-build: build
	@echo "Running SAM build..."
	sam build

# SAM deploy (guided)
sam-deploy: sam-build
	@echo "Running SAM deploy..."
	sam deploy --guided

# SAM deploy to specific environment
sam-deploy-dev: sam-build
	@echo "Deploying to dev environment..."
	sam deploy --config-env dev

sam-deploy-staging: sam-build
	@echo "Deploying to staging environment..."
	sam deploy --config-env staging

sam-deploy-prod: sam-build
	@echo "Deploying to prod environment..."
	sam deploy --config-env prod

# SAM local invoke
sam-local:
	@echo "Running SAM local invoke..."
	sam local invoke ViewerRequestFunction --event events/test-event.json

# SAM local start API
sam-local-api:
	@echo "Starting SAM local API..."
	sam local start-api

# SAM validate template
sam-validate:
	@echo "Validating SAM template..."
	sam validate --lint

# Create test event file
create-test-event:
	@mkdir -p events
	@echo '{"Records":[{"cf":{"request":{"uri":"/private/test.txt","headers":{"host":[{"key":"Host","value":"example.cloudfront.net"}],"cookie":[{"key":"Cookie","value":"CloudFront-Policy=test; CloudFront-Signature=test; CloudFront-Key-Pair-Id=test"}]}}}}]}' > events/test-event.json
	@echo "Created events/test-event.json"

# Help
help:
	@echo "CloudFront Signed Cookie - Go Server Makefile"
	@echo ""
	@echo "Usage:"
	@echo "  make              - Run deps, lint, test, and build"
	@echo "  make build        - Build the Lambda binary for x86_64"
	@echo "  make build-arm64  - Build the Lambda binary for ARM64"
	@echo "  make clean        - Clean build artifacts"
	@echo "  make test         - Run tests"
	@echo "  make test-coverage - Run tests with coverage report"
	@echo "  make lint         - Run linter"
	@echo "  make fmt          - Format code"
	@echo "  make deps         - Download dependencies"
	@echo "  make verify       - Verify dependencies"
	@echo ""
	@echo "SAM Commands:"
	@echo "  make sam-build    - Build with SAM"
	@echo "  make sam-deploy   - Deploy with SAM (guided)"
	@echo "  make sam-deploy-dev     - Deploy to dev environment"
	@echo "  make sam-deploy-staging - Deploy to staging environment"
	@echo "  make sam-deploy-prod    - Deploy to prod environment"
	@echo "  make sam-local    - Run SAM local invoke"
	@echo "  make sam-local-api - Start SAM local API"
	@echo "  make sam-validate - Validate SAM template"
	@echo ""
	@echo "Other:"
	@echo "  make create-test-event - Create test event file"
	@echo "  make help         - Show this help message"
