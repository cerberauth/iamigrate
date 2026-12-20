package cmd

// The secret reference schemes available to every credential iamigrate takes.
import (
	_ "github.com/cerberauth/iamigrate/pkg/secret/awssm"
	_ "github.com/cerberauth/iamigrate/pkg/secret/azkv"
	_ "github.com/cerberauth/iamigrate/pkg/secret/gcpsm"
	_ "github.com/cerberauth/iamigrate/pkg/secret/vault"
)
