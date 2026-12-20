package gcpkms

import (
	"context"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
)

// NewClient makes the KMS client, with Application Default Credentials.
// Tests replace it.
var NewClient = func(ctx context.Context) (API, error) {
	c, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcpkms: creating the KMS client: %w", err)
	}
	return c, nil
}
