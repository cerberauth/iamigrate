package kratos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

const emailsSchemaFile = "../../../.docker/kratos/emails.schema.json"

func severalContacts() cmf.User {
	u := bcryptUser("many")
	u.Emails = []cmf.Contact{{Value: "b@example.com", Verified: true}, {Value: "a@example.com", Verified: true, Primary: true}, {Value: "c@example.com"}}
	u.Phones = []cmf.Contact{{Value: "+12025550142", Verified: true}, {Value: "+12025550143"}}
	return u
}

// arraysServer serves the emails schema, records the identities created, and
// lists them back.
func arraysServer(t *testing.T, created *[]map[string]any) *httptest.Server {
	t.Helper()
	schema, err := os.ReadFile(emailsSchemaFile)
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/schemas/emails":
			_, _ = w.Write(schema)
		case r.Method == http.MethodPost:
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			body["id"] = "id-1"
			*created = append(*created, body)
			_ = json.NewEncoder(w).Encode(body)
		default:
			_ = json.NewEncoder(w).Encode(*created)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestImportWritesEveryEmailAndPhone(t *testing.T) {
	var created []map[string]any
	c := kratos.New(kratos.NewClient(arraysServer(t, &created).URL), "emails")
	report, err := c.Import(context.Background(), writeUsers(t, []cmf.User{severalContacts()}), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)

	traits := created[0]["traits"].(map[string]any)
	require.Equal(t, []any{"a@example.com", "b@example.com", "c@example.com"}, traits["emails"], "the primary first")
	require.Equal(t, []any{"+12025550142", "+12025550143"}, traits["phones"])
	require.NotContains(t, traits, "email", "the schema doesn't declare it")
	require.NotContains(t, traits, "phone")
	var verified, recovery []string
	for _, a := range created[0]["verifiable_addresses"].([]any) {
		verified = append(verified, a.(map[string]any)["value"].(string))
	}
	for _, a := range created[0]["recovery_addresses"].([]any) {
		recovery = append(recovery, a.(map[string]any)["value"].(string))
	}
	require.ElementsMatch(t, []string{"a@example.com", "b@example.com", "+12025550142"}, verified)
	require.ElementsMatch(t, []string{"a@example.com", "b@example.com", "c@example.com"}, recovery)

	// And they are read back.
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	created[0]["credentials"] = map[string]any{}
	_, err = c.Export(context.Background(), w, kratos.ExportOptions{})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	u, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, []cmf.Contact{
		{Value: "a@example.com", Verified: true, Primary: true},
		{Value: "b@example.com", Verified: true},
		{Value: "c@example.com"},
	}, u.Emails)
	require.Len(t, u.Phones, 2)
}

// target_fields names the array trait, over what the schema says.
func TestImportTargetFieldNamesTheEmailsTrait(t *testing.T) {
	var created []map[string]any
	c := kratos.New(kratos.NewClient(arraysServer(t, &created).URL), "emails")
	m := mapping.Mapping{TargetFields: []mapping.TargetField{{CMF: "emails", Target: "traits.addresses"}}}
	_, err := c.Import(context.Background(), writeUsers(t, []cmf.User{severalContacts()}), m, connector.ImportOptions{})
	require.NoError(t, err)
	traits := created[0]["traits"].(map[string]any)
	require.Equal(t, []any{"a@example.com", "b@example.com", "c@example.com"}, traits["addresses"])
	require.NotContains(t, traits, "emails")
}

func TestValidateAgainstAnArraySchema(t *testing.T) {
	schema, err := kratos.LoadIdentitySchema(emailsSchemaFile)
	require.NoError(t, err)
	c := &kratos.Connector{IdentitySchema: schema}
	require.Empty(t, c.ValidateUser(severalContacts()))
	noEmail := severalContacts()
	noEmail.Emails = nil
	require.NotEmpty(t, c.ValidateUser(noEmail), "the schema requires emails")
}
