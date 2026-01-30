module github.com/cloudfront-signed-cookie/go-server

go 1.21

require (
	github.com/aws/aws-lambda-go v1.47.0
	github.com/cloudfront-signed-cookie/go-client v0.0.0
)

replace github.com/cloudfront-signed-cookie/go-client => ../go-client
