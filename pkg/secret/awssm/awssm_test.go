package awssm

import (
	"context"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeSecrets struct {
	inputs []*secretsmanager.GetSecretValueInput
	values map[string]string
	binary bool
}

func (f *fakeSecrets) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.inputs = append(f.inputs, in)
	v, ok := f.values[aws.ToString(in.SecretId)]
	if !ok {
		return nil, assert.AnError
	}
	if f.binary {
		return &secretsmanager.GetSecretValueOutput{SecretBinary: []byte(v)}, nil
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String(v)}, nil
}

type fakeParams struct {
	inputs []*ssm.GetParameterInput
	values map[string]string
}

func (f *fakeParams) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.inputs = append(f.inputs, in)
	v, ok := f.values[aws.ToString(in.Name)]
	if !ok {
		return nil, assert.AnError
	}
	return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: aws.String(v)}}, nil
}

func useFakes(t *testing.T) (*fakeSecrets, *fakeParams, *[]string) {
	t.Helper()
	fs := &fakeSecrets{values: map[string]string{
		"iamigrate/prod": `{"auth0_token":"tok","other":"x","n":3}`,
		"plain":          "plain-value",
		"arn:aws:secretsmanager:eu-west-1:111122223333:secret:x-AbCdEf": "arn-value",
	}}
	fp := &fakeParams{values: map[string]string{"/iamigrate/auth0": "param-value", "flat": `{"k":"v"}`}}
	var regions []string
	oldS, oldP := NewSecretsClient, NewParametersClient
	NewSecretsClient = func(_ context.Context, region string) (SecretsAPI, error) {
		regions = append(regions, region)
		return fs, nil
	}
	NewParametersClient = func(_ context.Context, region string) (ParametersAPI, error) { return fp, nil }
	mu.Lock()
	secrets, params = map[string]SecretsAPI{}, map[string]ParametersAPI{}
	mu.Unlock()
	t.Cleanup(func() { NewSecretsClient, NewParametersClient = oldS, oldP })
	return fs, fp, &regions
}

func TestSecretsManager(t *testing.T) {
	fs, _, regions := useFakes(t)
	ctx := context.Background()

	got, err := resolveSecret(ctx, "awssm://iamigrate/prod#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok", got)

	got, err = resolveSecret(ctx, "awssm://plain")
	require.NoError(t, err)
	assert.Equal(t, "plain-value", got)

	got, err = resolveSecret(ctx, "awssm://iamigrate/prod")
	require.NoError(t, err)
	assert.JSONEq(t, `{"auth0_token":"tok","other":"x","n":3}`, got, "without a key, the whole value")

	got, err = resolveSecret(ctx, "awssm://iamigrate/prod#n")
	require.NoError(t, err)
	assert.Equal(t, "3", got)

	_, err = resolveSecret(ctx, "awssm://iamigrate/prod?stage=AWSPREVIOUS#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "AWSPREVIOUS", aws.ToString(fs.inputs[len(fs.inputs)-1].VersionStage))

	_, err = resolveSecret(ctx, "awssm://iamigrate/prod?version=abc-123#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "abc-123", aws.ToString(fs.inputs[len(fs.inputs)-1].VersionId))

	// The region of an ARN, else the query's.
	_, err = resolveSecret(ctx, "awssm://arn:aws:secretsmanager:eu-west-1:111122223333:secret:x-AbCdEf")
	require.NoError(t, err)
	_, err = resolveSecret(ctx, "awssm://plain?region=us-east-2")
	require.NoError(t, err)
	assert.Equal(t, []string{"", "eu-west-1", "us-east-2"}, *regions)

	for _, bad := range []string{
		"awssm://", "awssm://plain#k", "awssm://iamigrate/prod#missing", "awssm://plain?stage=a&version=b", "awssm://plain?foo=1", "awssm://nope",
	} {
		_, err := resolveSecret(ctx, bad)
		assert.Error(t, err, bad)
	}
}

func TestBinarySecret(t *testing.T) {
	fs, _, _ := useFakes(t)
	fs.binary = true
	got, err := resolveSecret(context.Background(), "awssm://plain")
	require.NoError(t, err)
	assert.Equal(t, "plain-value", got)
}

func TestParameterStore(t *testing.T) {
	_, fp, _ := useFakes(t)
	ctx := context.Background()

	got, err := resolveParameter(ctx, "awsssm:///iamigrate/auth0")
	require.NoError(t, err)
	assert.Equal(t, "param-value", got)
	assert.True(t, aws.ToBool(fp.inputs[0].WithDecryption), "a SecureString is read decrypted")
	assert.Equal(t, "/iamigrate/auth0", aws.ToString(fp.inputs[0].Name))

	got, err = resolveParameter(ctx, "awsssm://flat#k")
	require.NoError(t, err)
	assert.Equal(t, "v", got)

	_, err = resolveParameter(ctx, "awsssm://flat?stage=x")
	assert.Error(t, err, "a parameter has no stage")
}

func TestRegistered(t *testing.T) {
	assert.Contains(t, secret.Schemes(), "awssm")
	assert.Contains(t, secret.Schemes(), "awsssm")
}

// TestLocalStack reads a secret and a parameter through LocalStack, when
// AWS_ENDPOINT_URL is set (see .docker/localstack).
//
//	docker compose -f .docker/localstack/docker-compose.yml up --wait
//	AWS_ENDPOINT_URL=http://127.0.0.1:14566 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=eu-west-1 \
//	  go test ./pkg/secret/awssm/ -run TestLocalStack
func TestLocalStack(t *testing.T) {
	if os.Getenv("AWS_ENDPOINT_URL") == "" {
		t.Skip("AWS_ENDPOINT_URL is not set")
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	require.NoError(t, err)
	mu.Lock()
	secrets, params = map[string]SecretsAPI{}, map[string]ParametersAPI{}
	mu.Unlock()

	sm := secretsmanager.NewFromConfig(cfg)
	_, err = sm.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: aws.String("iamigrate/prod"), SecretString: aws.String(`{"auth0_token":"tok-1"}`)})
	require.NoError(t, err)
	got, err := resolveSecret(ctx, "awssm://iamigrate/prod#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got)

	// A new version: the current one, and the previous by its stage.
	_, err = sm.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{SecretId: aws.String("iamigrate/prod"), SecretString: aws.String(`{"auth0_token":"tok-2"}`)})
	require.NoError(t, err)
	got, err = resolveSecret(ctx, "awssm://iamigrate/prod#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-2", got)
	got, err = resolveSecret(ctx, "awssm://iamigrate/prod?stage=AWSPREVIOUS#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got)

	ps := ssm.NewFromConfig(cfg)
	_, err = ps.PutParameter(ctx, &ssm.PutParameterInput{Name: aws.String("/iamigrate/auth0"), Value: aws.String("param-secret"), Type: ssmtypes.ParameterTypeSecureString, Overwrite: aws.Bool(true)})
	require.NoError(t, err)
	got, err = resolveParameter(ctx, "awsssm:///iamigrate/auth0")
	require.NoError(t, err)
	assert.Equal(t, "param-secret", got)
}
