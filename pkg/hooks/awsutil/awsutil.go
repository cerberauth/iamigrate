// Package awsutil loads the AWS configuration the SQS, SNS and EventBridge
// handler kinds share: credentials from the SDK's default chain, never from
// hooks.yaml, and outbound HTTP through httpx.Transport.
package awsutil

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/cerberauth/iamigrate/pkg/httpx"
)

// Load returns the AWS configuration for region, taken from the default
// chain's environment (AWS_REGION, ...) when empty. Credentials are the
// default chain's too: the environment, the shared files, a role. They are
// resolved at the first call, so a run isn't stopped by a missing network.
func Load(ctx context.Context, region string) (aws.Config, error) {
	opts := []func(*config.LoadOptions) error{
		config.WithHTTPClient(&http.Client{Transport: httpx.NewTransport(nil, nil)}),
	}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("aws: %w", err)
	}
	if cfg.Region == "" {
		return aws.Config{}, errors.New("aws: no region: set `region`, or $AWS_REGION")
	}
	return cfg, nil
}

var regionInHost = regexp.MustCompile(`^(?:sqs|sns|events)\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$`)

// RegionFromURL is the region of an AWS endpoint URL such as
// https://sqs.eu-west-1.amazonaws.com/123/queue, "" for any other.
func RegionFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if m := regionInHost.FindStringSubmatch(u.Hostname()); m != nil {
		return m[1]
	}
	return ""
}

// RegionFromARN is the region of an ARN, "" when it has none.
func RegionFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	return parts[3]
}

// CheckEndpoint reports an endpoint_url that isn't an absolute http(s) URL.
func CheckEndpoint(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("endpoint_url %q must be an absolute http(s) URL", raw)
	}
	return nil
}
