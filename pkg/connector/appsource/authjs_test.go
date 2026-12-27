package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestAuthJS(t *testing.T) {
	for app, tables := range map[string][2]string{"authjs": {"users", "accounts"}, "authjs-prisma": {"User", "Account"}} {
		t.Run(app, func(t *testing.T) {
			path := newDB(t,
				`CREATE TABLE "`+tables[0]+`" ("id" TEXT, "name" TEXT, "email" TEXT, "emailVerified" TEXT)`,
				`CREATE TABLE "`+tables[1]+`" ("userId" TEXT, "type" TEXT, "provider" TEXT, "providerAccountId" TEXT)`,
				`INSERT INTO "`+tables[0]+`" VALUES ('1', 'Jane', 'jane@example.com', '2024-01-01')`,
				`INSERT INTO "`+tables[0]+`" VALUES ('2', NULL, 'john@example.com', NULL)`,
				`INSERT INTO "`+tables[1]+`" VALUES ('1', 'oauth', 'github', '42')`,
				`INSERT INTO "`+tables[1]+`" VALUES ('1', 'credentials', 'credentials', '1')`,
				`INSERT INTO "`+tables[1]+`" VALUES ('1', 'webauthn', 'passkey', 'credential')`,
			)
			m, users := export(t, app, path, appsource.ExportOptions{})
			assert.Equal(t, 2, m.RecordCount)
			assert.Equal(t, "Jane", users["1"].Profile.Name)
			assert.Nil(t, users["1"].Password)
			assert.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "github", Subject: "42"}}, users["1"].LinkedIdentities)
			assert.False(t, users["2"].Emails[0].Verified)
		})
	}
}
