package cmd

// The storage schemes available to every path and URI iamigrate takes.
import (
	_ "github.com/cerberauth/iamigrate/pkg/storage/awskms"
	_ "github.com/cerberauth/iamigrate/pkg/storage/azblob"
	_ "github.com/cerberauth/iamigrate/pkg/storage/azurekeyvault"
	_ "github.com/cerberauth/iamigrate/pkg/storage/gcpkms"
	_ "github.com/cerberauth/iamigrate/pkg/storage/gs"
	_ "github.com/cerberauth/iamigrate/pkg/storage/s3"
	_ "github.com/cerberauth/iamigrate/pkg/storage/sftp"
)
