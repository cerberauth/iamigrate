package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestMedusa(t *testing.T) {
	if testDriver == "mysql" {
		t.Skip("Medusa runs on PostgreSQL")
	}
	path := newDB(t,
		`CREATE TABLE customer (id TEXT, email TEXT, first_name TEXT, last_name TEXT, phone TEXT,
			has_account BOOLEAN, deleted_at TEXT)`,
		`CREATE TABLE auth_identity (id TEXT, app_metadata JSON, deleted_at TEXT)`,
		`CREATE TABLE provider_identity (id TEXT, auth_identity_id TEXT, provider TEXT, entity_id TEXT,
			provider_metadata JSON, deleted_at TEXT)`,
		`INSERT INTO customer VALUES ('cus_1', 'jane@example.com', 'Jane', 'Doe', NULL, TRUE, NULL)`,
		`INSERT INTO customer VALUES ('cus_2', 'guest@example.com', '', '', NULL, FALSE, NULL)`,
		`INSERT INTO auth_identity VALUES ('a1', '{"customer_id": "cus_1"}', NULL)`,
		`INSERT INTO auth_identity VALUES ('a2', '{"user_id": "user_1"}', NULL)`,
		`INSERT INTO provider_identity VALUES ('p1', 'a1', 'emailpass', 'jane@example.com', '{"password": "c2NyeXB0AA8AAAAIAAAAAbILi6nEiqxctyznLIrjCTW8"}', NULL)`,
		`INSERT INTO provider_identity VALUES ('p2', 'a1', 'google', '1234', NULL, NULL)`,
		`INSERT INTO provider_identity VALUES ('p3', 'a2', 'emailpass', 'admin@example.com', NULL, NULL)`,
	)
	m, users := export(t, "medusa", path, appsource.ExportOptions{})
	assert.Equal(t, 1, m.RecordCount)
	assert.Equal(t, []string{"cus_1"}, m.RequiresPasswordReset)
	jane := users["cus_1"]
	assertReset(t, jane, cmf.AlgScrypt)
	assert.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "1234"}}, jane.LinkedIdentities)
}
