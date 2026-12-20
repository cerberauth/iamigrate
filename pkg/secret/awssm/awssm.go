// Package awssm registers the awssm:// and awsssm:// secret reference
// schemes, for AWS Secrets Manager and the SecureString parameters of AWS
// Systems Manager Parameter Store.
//
//	awssm://iamigrate/prod#auth0_token                         a key of a JSON secret
//	awssm://iamigrate/prod?stage=AWSPREVIOUS                   a version stage
//	awssm://iamigrate/prod?version=a1b2c3d4-...                a version ID
//	awssm://arn:aws:secretsmanager:eu-west-1:1111:secret:x-AbCd an ARN
//	awsssm:///iamigrate/auth0_token                            a parameter, by its name (/iamigrate/auth0_token)
//	awsssm://token#auth0                                       a flat parameter name, a key of its JSON value
//
// The part after # selects a key of a secret or parameter whose value is a
// JSON object. Credentials and the region come from the AWS SDK's default
// chain (environment, shared config, IRSA, instance profile); `region=`
// overrides the region, and $AWS_ENDPOINT_URL_SECRETS_MANAGER and
// $AWS_ENDPOINT_URL_SSM (or $AWS_ENDPOINT_URL) reach an emulator. A parameter
// is read decrypted, which needs kms:Decrypt on the key of a SecureString.
package awssm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/cerberauth/iamigrate/pkg/secret"
)

// The reference schemes this package registers.
const (
	Scheme    = "awssm"
	SSMScheme = "awsssm"
)

func init() {
	secret.Register(Scheme, resolveSecret)
	secret.Register(SSMScheme, resolveParameter)
}

// SecretsAPI is the part of the Secrets Manager client used, for tests to
// replace.
type SecretsAPI interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// ParametersAPI is the part of the SSM client used, for tests to replace.
type ParametersAPI interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Clients are made by these, which tests replace. region is empty for the
// SDK's own.
var (
	NewSecretsClient = func(ctx context.Context, region string) (SecretsAPI, error) {
		cfg, err := loadConfig(ctx, region)
		if err != nil {
			return nil, err
		}
		return secretsmanager.NewFromConfig(cfg), nil
	}
	NewParametersClient = func(ctx context.Context, region string) (ParametersAPI, error) {
		cfg, err := loadConfig(ctx, region)
		if err != nil {
			return nil, err
		}
		return ssm.NewFromConfig(cfg), nil
	}
)

func loadConfig(ctx context.Context, region string) (aws.Config, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("loading the AWS configuration: %w", err)
	}
	return cfg, nil
}

var (
	mu      sync.Mutex
	secrets = map[string]SecretsAPI{}
	params  = map[string]ParametersAPI{}
)

func secretsClient(ctx context.Context, region string) (SecretsAPI, error) {
	mu.Lock()
	defer mu.Unlock()
	if c, ok := secrets[region]; ok {
		return c, nil
	}
	c, err := NewSecretsClient(ctx, region)
	if err != nil {
		return nil, err
	}
	secrets[region] = c
	return c, nil
}

func parametersClient(ctx context.Context, region string) (ParametersAPI, error) {
	mu.Lock()
	defer mu.Unlock()
	if c, ok := params[region]; ok {
		return c, nil
	}
	c, err := NewParametersClient(ctx, region)
	if err != nil {
		return nil, err
	}
	params[region] = c
	return c, nil
}

// reference is a parsed awssm:// or awsssm:// reference.
type reference struct {
	name   string
	query  url.Values
	key    string
	region string
}

func parseRef(ref, scheme string) (reference, error) {
	rest := strings.TrimPrefix(ref, scheme+"://")
	rest, key, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	if rest == "" {
		return reference{}, fmt.Errorf("names no secret: want %s://<name>[#key]", scheme)
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return reference{}, fmt.Errorf("invalid query: %w", err)
	}
	r := reference{name: rest, query: q, key: key, region: q.Get("region")}
	// An ARN names its region.
	if a, err := arn.Parse(rest); err == nil && a.Region != "" {
		r.region = a.Region
	}
	return r, nil
}

func (r reference) only(allowed ...string) error {
	for k := range r.query {
		ok := k == "region"
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return fmt.Errorf("unknown option %q", k)
		}
	}
	return nil
}

func resolveSecret(ctx context.Context, ref string) (string, error) {
	r, err := parseRef(ref, Scheme)
	if err != nil {
		return "", err
	}
	if err := r.only("stage", "version"); err != nil {
		return "", err
	}
	if r.query.Get("stage") != "" && r.query.Get("version") != "" {
		return "", errors.New("stage and version are mutually exclusive")
	}
	c, err := secretsClient(ctx, r.region)
	if err != nil {
		return "", err
	}
	in := &secretsmanager.GetSecretValueInput{SecretId: aws.String(r.name)}
	if v := r.query.Get("stage"); v != "" {
		in.VersionStage = aws.String(v)
	}
	if v := r.query.Get("version"); v != "" {
		in.VersionId = aws.String(v)
	}
	out, err := c.GetSecretValue(ctx, in)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", r.name, err)
	}
	value := aws.ToString(out.SecretString)
	if out.SecretString == nil {
		value = string(out.SecretBinary)
	}
	return selectKey(value, r.key, r.name)
}

func resolveParameter(ctx context.Context, ref string) (string, error) {
	r, err := parseRef(ref, SSMScheme)
	if err != nil {
		return "", err
	}
	if err := r.only(); err != nil {
		return "", err
	}
	c, err := parametersClient(ctx, r.region)
	if err != nil {
		return "", err
	}
	out, err := c.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(r.name), WithDecryption: aws.Bool(true)})
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", r.name, err)
	}
	if out.Parameter == nil {
		return "", fmt.Errorf("reading %s: no parameter returned", r.name)
	}
	return selectKey(aws.ToString(out.Parameter.Value), r.key, r.name)
}

// selectKey returns value, or, with a key, that key of the JSON object value.
func selectKey(value, key, name string) (string, error) {
	if key == "" {
		return value, nil
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(value), &fields); err != nil {
		return "", fmt.Errorf("%s is not a JSON object, so #%s selects nothing", name, key)
	}
	v, ok := fields[key]
	if !ok {
		return "", fmt.Errorf("%s has no key %q", name, key)
	}
	switch t := v.(type) {
	case string:
		return t, nil
	case nil:
		return "", fmt.Errorf("key %q of %s is null", key, name)
	default:
		b, _ := json.Marshal(t)
		return string(b), nil
	}
}
