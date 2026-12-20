// Package s3 registers the s3:// storage scheme, for Amazon S3 and
// S3-compatible stores (MinIO, Cloudflare R2, Ceph, ...).
//
//	s3://bucket/exports/users.cmf.jsonl.gz
//
// Credentials come from the AWS SDK's default chain: environment variables,
// shared config and profiles, IRSA and the instance profile. They never go in
// the URI. Options go in its query string:
//
//	region          the bucket's region (else AWS_REGION, else the profile's)
//	endpoint        the API URL of an S3-compatible store
//	use_path_style  "true" to address the bucket as endpoint/bucket/key
//	disable_https   "true" for an http:// endpoint (a local MinIO)
//	ssetype         server-side encryption: AES256 (SSE-S3), aws:kms or aws:kms:dsse
//	kmskeyid        the KMS key ID or ARN for ssetype aws:kms
//	accelerate      "true" for S3 Transfer Acceleration
//
// Large files are uploaded in 16 MiB parts, as a multipart upload.
package s3

import (
	"github.com/cerberauth/iamigrate/pkg/storage/blobstore"
	_ "gocloud.dev/blob/s3blob" // the s3 bucket opener
)

// Scheme is the URI scheme this package registers.
const Scheme = "s3"

func init() { blobstore.Register(Scheme, nil) }
