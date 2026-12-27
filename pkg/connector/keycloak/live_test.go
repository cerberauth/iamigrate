package keycloak_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/fixture"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
)

// liveClientID is the public client, with direct access grants enabled,
// that setupRealm creates for the tests to log in through.
const liveClientID = "iamigrate-e2e"

// TestLiveKeycloakLogin is the gated, live-instance integration test:
// testdata generate -> import keycloak -> log in as every fixture user with
// their real password (and TOTP code, where enrolled) through the direct
// access grant, against a disposable Keycloak instance (see
// .docker/keycloak/docker-compose.yml). Each test creates, then deletes,
// its own realm.
//
// It only runs when KEYCLOAK_URL is set, so it's silently skipped in
// ordinary `go test ./...` runs.
//
// Env vars:
//
//	KEYCLOAK_URL             e.g. http://127.0.0.1:8080 (required)
//	KEYCLOAK_ADMIN_USERNAME  master realm admin (default: admin)
//	KEYCLOAK_ADMIN_PASSWORD  (default: admin)
func TestLiveKeycloakLogin(t *testing.T) {
	admin := newLiveAdmin(t)
	ctx := context.Background()

	users, key := generateFixture(t, []fixture.IdentifierSpec{
		{fixture.IdentifierEmail},
		{fixture.IdentifierUsername},
		{fixture.IdentifierPhone},
		{fixture.IdentifierEmail, fixture.IdentifierUsername, fixture.IdentifierPhone},
	})

	realm := admin.setupRealm(t)
	target := keycloak.New(admin.client(realm))
	importUsers(t, target, users)
	loginAll(t, admin.baseURL, realm, key)

	// diff finds every imported user by its identifier.
	diff, err := target.Verify(ctx, readerOf(t, users))
	require.NoError(t, err)
	require.Empty(t, diff.MissingInTarget)
	require.Empty(t, diff.NoIdentifier)
	require.Empty(t, diff.AttributeDrift)
}

// TestLiveKeycloakExportRoundTrip imports fixture users into one realm,
// exports that realm with `kc.sh export` inside the Keycloak container,
// exports the realm file to CMF, imports the result into a second realm,
// and logs in there: proving exported hashes and TOTP secrets survive the
// trip.
//
// On top of TestLiveKeycloakLogin's env vars, it needs:
//
//	KEYCLOAK_CONTAINER  the Keycloak container name, for `docker exec`
//	                    (iamigrate-keycloak with the compose file)
func TestLiveKeycloakExportRoundTrip(t *testing.T) {
	admin := newLiveAdmin(t)
	container := os.Getenv("KEYCLOAK_CONTAINER")
	if container == "" {
		t.Skip("skipping live Keycloak export test: KEYCLOAK_CONTAINER not set")
	}
	ctx := context.Background()

	users, key := generateFixture(t, []fixture.IdentifierSpec{
		{fixture.IdentifierEmail},
		{fixture.IdentifierUsername},
		{fixture.IdentifierPhone},
	})

	source := admin.setupRealm(t)
	importUsers(t, keycloak.New(admin.client(source)), users)

	exportPath := filepath.Join(t.TempDir(), "realm.json")
	kcExport(t, container, source, exportPath)

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := keycloak.New(nil).Export(ctx, w, keycloak.ExportOptions{Path: exportPath})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Equal(t, len(key.Entries), manifest.RecordCount, "skipped: %+v", manifest.SkippedRecords)

	// Every identifier comes back as it was imported.
	exported := map[string]bool{}
	r := readerOf(t, buf.Bytes())
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		exported["username:"+u.Username] = true
		for _, e := range u.Emails {
			exported["email:"+e.Value] = true
		}
		for _, p := range u.Phones {
			exported["phone:"+p.Value] = true
		}
	}
	for _, entry := range key.Entries {
		for kind, v := range map[string]string{"email": entry.Email, "username": entry.Username, "phone": entry.Phone} {
			if v != "" {
				require.True(t, exported[kind+":"+strings.ToLower(v)] || exported[kind+":"+v], "%s %s not exported", kind, v)
			}
		}
	}

	dest := admin.setupRealm(t)
	importUsers(t, keycloak.New(admin.client(dest)), buf.Bytes())
	loginAll(t, admin.baseURL, dest, key)
}

// TestLiveKeycloakExportOrganizations checks the organization, role and
// group fields of a real `kc.sh export` are the ones read.
func TestLiveKeycloakExportOrganizations(t *testing.T) {
	admin := newLiveAdmin(t)
	container := os.Getenv("KEYCLOAK_CONTAINER")
	if container == "" {
		t.Skip("skipping live Keycloak export test: KEYCLOAK_CONTAINER not set")
	}
	realm := admin.setupRealm(t)
	base := "/admin/realms/" + realm
	admin.do(t, http.MethodPut, base, map[string]any{"organizationsEnabled": true}, nil)
	admin.do(t, http.MethodPost, base+"/roles", map[string]any{"name": "admin"}, nil)
	admin.do(t, http.MethodPost, base+"/groups", map[string]any{"name": "staff"}, nil)
	admin.do(t, http.MethodPost, base+"/users", map[string]any{"username": "jane", "email": "jane@acme.test", "enabled": true}, nil)
	admin.do(t, http.MethodPost, base+"/organizations",
		map[string]any{"name": "Acme Corp", "alias": "acme", "domains": []map[string]any{{"name": "acme.test"}}}, nil)

	var role map[string]any
	var groups, users, orgs []struct {
		ID string `json:"id"`
	}
	admin.do(t, http.MethodGet, base+"/roles/admin", nil, &role)
	admin.do(t, http.MethodGet, base+"/groups", nil, &groups)
	admin.do(t, http.MethodGet, base+"/users?username=jane", nil, &users)
	admin.do(t, http.MethodGet, base+"/organizations", nil, &orgs)
	admin.do(t, http.MethodPut, base+"/users/"+users[0].ID+"/groups/"+groups[0].ID, nil, nil)
	admin.do(t, http.MethodPost, base+"/groups/"+groups[0].ID+"/role-mappings/realm", []any{role}, nil)
	admin.do(t, http.MethodPost, base+"/organizations/"+orgs[0].ID+"/members", users[0].ID, nil)

	exportPath := filepath.Join(t.TempDir(), "realm.json")
	kcExport(t, container, realm, exportPath)

	for name, c := range map[string]struct {
		groupsAsOrgs bool
		organization string
	}{
		"organizations": {false, "acme"},
		"groups":        {true, "staff"},
	} {
		t.Run(name, func(t *testing.T) {
			kc := keycloak.New(nil)
			var buf bytes.Buffer
			w := cmf.NewWriter(&buf)
			_, err := kc.Export(context.Background(), w, keycloak.ExportOptions{
				Path: exportPath, Organizations: true, GroupsAsOrganizations: c.groupsAsOrgs,
			})
			require.NoError(t, err)
			require.NoError(t, w.Close())
			dir := kc.Directory()
			require.Len(t, dir.Organizations, 1)
			require.Equal(t, c.organization, dir.Organizations[0].Name)
			require.Len(t, dir.Roles, 1)
			u, err := readerOf(t, buf.Bytes()).ReadUser()
			require.NoError(t, err)
			require.Len(t, u.Memberships, 1)
			require.Equal(t, dir.Organizations[0].SourceID, u.Memberships[0].Organization)
			if c.groupsAsOrgs {
				require.Equal(t, []string{dir.Roles[0].SourceID}, u.Memberships[0].Roles)
			} else {
				require.Equal(t, []string{dir.Roles[0].SourceID}, u.GlobalRoles)
			}
		})
	}
}

// generateFixture generates one user per identifier spec and hash
// algorithm Keycloak verifies natively, half of them TOTP-enrolled,
// returning the CMF bytes and the answer key.
func generateFixture(t *testing.T, identifiers []fixture.IdentifierSpec) ([]byte, fixture.AnswerKey) {
	t.Helper()
	hashes := []fixture.HashSpec{
		{Algorithm: cmf.AlgPBKDF2, Params: map[string]string{"digest": "sha256", "iterations": "1000"}},
		{Algorithm: cmf.AlgPBKDF2, Params: map[string]string{"digest": "sha512", "iterations": "1000", "keylen": "64"}},
		{Algorithm: cmf.AlgPBKDF2, Params: map[string]string{"digest": "sha1", "iterations": "1000", "keylen": "20"}},
		{Algorithm: cmf.AlgArgon2, Params: map[string]string{"memory": "7168", "time": "2", "parallelism": "1"}},
	}
	opts := fixture.ExportOptions{
		Count:         len(identifiers) * len(hashes),
		Hashes:        hashes,
		MFAs:          []fixture.MFASpec{{Type: cmf.MFATOTP, Rate: 0.5}},
		Identifiers:   identifiers,
		Seed:          time.Now().UnixNano(),
		AnswerKeyPath: filepath.Join(t.TempDir(), "answer-key.json"),
	}

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	_, err := fixture.New().Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	b, err := os.ReadFile(opts.AnswerKeyPath)
	require.NoError(t, err)
	var key fixture.AnswerKey
	require.NoError(t, json.Unmarshal(b, &key))
	return buf.Bytes(), key
}

func readerOf(t *testing.T, users []byte) *cmf.Reader {
	t.Helper()
	r, err := cmf.NewReader(bytes.NewReader(users))
	require.NoError(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func importUsers(t *testing.T, target *keycloak.Connector, users []byte) {
	t.Helper()
	report, err := target.Import(context.Background(), readerOf(t, users), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed, "import had failures: %+v", report.Failed)
}

// loginAll logs in as every answer-key user with each identifier Keycloak
// accepts for them: their email, and their username -- which is the
// phone for a user with neither username nor email.
func loginAll(t *testing.T, baseURL, realm string, key fixture.AnswerKey) {
	t.Helper()
	for _, entry := range key.Entries {
		entry := entry
		t.Run(entry.SourceID, func(t *testing.T) {
			identifiers := []string{entry.Email, entry.Username}
			if entry.Email == "" && entry.Username == "" {
				identifiers = []string{entry.Phone}
			}
			for _, identifier := range identifiers {
				if identifier != "" {
					require.NoError(t, login(baseURL, realm, identifier, entry.Password, entry.TOTPSecret))
				}
			}
		})
	}
}

// login runs Keycloak's direct access grant (resource owner password
// credentials), which also checks a TOTP code for OTP-enrolled users.
func login(baseURL, realm, identifier, password, totpSecret string) error {
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {liveClientID},
		"username":   {identifier},
		"password":   {password},
	}
	if totpSecret != "" {
		code, err := totp.GenerateCode(totpSecret, time.Now())
		if err != nil {
			return err
		}
		form.Set("totp", code)
	}

	resp, err := http.PostForm(keycloak.TokenURL(baseURL, realm), form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.AccessToken == "" {
		return fmt.Errorf("login for %s failed (status %d): %s: %s", identifier, resp.StatusCode, out.Error, out.ErrorDescription)
	}
	return nil
}

// kcExport runs `kc.sh export` for realm inside container and copies the
// realm file to dest. The export runs next to the live server, so its
// management interface is moved off the server's port.
func kcExport(t *testing.T, container, realm, dest string) {
	t.Helper()
	file := "/tmp/" + realm + ".json"
	out, err := exec.Command("docker", "exec", container, "/opt/keycloak/bin/kc.sh", "export",
		"--realm", realm, "--file", file, "--users", "same_file", "--http-management-port", "9001").CombinedOutput()
	require.NoError(t, err, "kc.sh export: %s", out)

	out, err = exec.Command("docker", "cp", container+":"+file, dest).CombinedOutput()
	require.NoError(t, err, "docker cp: %s", out)
	_ = exec.Command("docker", "exec", container, "rm", "-f", file).Run()
}

// liveAdmin is a master realm admin session on the live Keycloak.
type liveAdmin struct {
	baseURL string
	creds   *keycloak.Credentials
	http    *http.Client
}

func newLiveAdmin(t *testing.T) *liveAdmin {
	t.Helper()
	baseURL := os.Getenv("KEYCLOAK_URL")
	if baseURL == "" {
		t.Skip("skipping live Keycloak integration test: KEYCLOAK_URL not set")
	}
	username := envOr("KEYCLOAK_ADMIN_USERNAME", "admin")
	password := envOr("KEYCLOAK_ADMIN_PASSWORD", "admin")
	return &liveAdmin{
		baseURL: baseURL,
		creds: &keycloak.Credentials{
			TokenURL: keycloak.TokenURL(baseURL, "master"),
			ClientID: "admin-cli",
			Username: username,
			Password: password,
		},
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

func (a *liveAdmin) client(realm string) *keycloak.Client {
	return keycloak.NewClient(a.baseURL, realm, a.creds)
}

// setupRealm creates a uniquely named realm configured the way the
// connector's docs ask for, deleting it when t ends:
//   - unmanaged user attributes enabled, so phoneNumber and metadata
//     attributes are kept;
//   - the Verify Profile required action off, so users without an email or
//     name can log in without first completing their profile;
//   - TOTP codes reusable within their period;
//   - a public client with direct access grants, to log in through.
func (a *liveAdmin) setupRealm(t *testing.T) string {
	t.Helper()
	realm := fmt.Sprintf("iamigrate-%d", time.Now().UnixNano())

	a.do(t, http.MethodPost, "/admin/realms", map[string]any{
		"realm":   realm,
		"enabled": true,
		// loginAll logs a user in once per identifier, all within one
		// TOTP period. Keycloak only reads the OTP policy as a whole.
		"otpPolicyType":            "totp",
		"otpPolicyAlgorithm":       "HmacSHA1",
		"otpPolicyDigits":          6,
		"otpPolicyPeriod":          30,
		"otpPolicyLookAheadWindow": 1,
		"otpPolicyCodeReusable":    true,
		"clients": []map[string]any{{
			"clientId":                  liveClientID,
			"publicClient":              true,
			"directAccessGrantsEnabled": true,
			"standardFlowEnabled":       false,
		}},
	}, nil)
	t.Cleanup(func() { a.do(t, http.MethodDelete, "/admin/realms/"+realm, nil, nil) })

	a.do(t, http.MethodPut, "/admin/realms/"+realm+"/authentication/required-actions/VERIFY_PROFILE",
		map[string]any{"alias": "VERIFY_PROFILE", "enabled": false}, nil)

	var profile map[string]any
	a.do(t, http.MethodGet, "/admin/realms/"+realm+"/users/profile", nil, &profile)
	profile["unmanagedAttributePolicy"] = "ENABLED"
	a.do(t, http.MethodPut, "/admin/realms/"+realm+"/users/profile", profile, nil)

	return realm
}

func (a *liveAdmin) do(t *testing.T, method, path string, body, out any) {
	t.Helper()
	var reqBody bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&reqBody).Encode(body))
	}
	req, err := http.NewRequest(method, a.baseURL+path, &reqBody)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	token, err := a.creds.Token(context.Background(), a.http)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := a.http.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var msg bytes.Buffer
		_, _ = msg.ReadFrom(resp.Body)
		require.Failf(t, "admin request failed", "%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(msg.String()))
	}
	if out != nil {
		require.NoError(t, json.NewDecoder(resp.Body).Decode(out))
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// TestLiveKeycloakExportRecord runs the export.record strategy over a real
// `kc.sh export` file: one user is dropped, another replaced (its first name
// changed), and the rest kept. Its credentials never reach the handler, yet
// after the replacement the exported users still log in on a second realm,
// the replaced one included: the credentials were put back.
func TestLiveKeycloakExportRecord(t *testing.T) {
	admin := newLiveAdmin(t)
	container := os.Getenv("KEYCLOAK_CONTAINER")
	if container == "" {
		t.Skip("skipping live Keycloak export test: KEYCLOAK_CONTAINER not set")
	}

	users, key := generateFixture(t, []fixture.IdentifierSpec{{fixture.IdentifierEmail, fixture.IdentifierUsername}})
	require.GreaterOrEqual(t, len(key.Entries), 3)
	source := admin.setupRealm(t)
	importUsers(t, keycloak.New(admin.client(source)), users)
	exportPath := filepath.Join(t.TempDir(), "realm.json")
	kcExport(t, container, source, exportPath)

	matches := func(rec map[string]any, e fixture.AnswerKeyEntry) bool {
		u, _ := rec["username"].(string)
		return strings.EqualFold(u, e.Username) || strings.EqualFold(u, e.Email)
	}
	dropped, replaced := key.Entries[0], key.Entries[1]
	h := exportrecordtest.New(t, func(_ string, rec map[string]any) map[string]any {
		switch {
		case matches(rec, dropped):
			return exportrecordtest.Drop("internal account")
		case matches(rec, replaced):
			rec["firstName"] = "Replaced"
			return exportrecordtest.Replace(rec)
		}
		return map[string]any{"action": "keep"}
	})

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := keycloak.New(nil).Export(h.Context, w, keycloak.ExportOptions{Path: exportPath, Mapping: h.Mapping})
	require.NoError(t, err)
	require.NoError(t, w.Close())

	require.Len(t, h.Keys(), len(key.Entries), "every user of the realm export reached the handler, keyed by its Keycloak ID")
	for _, k := range h.Keys() {
		require.NotContains(t, h.Record(k), "credentials", "no password hash or OTP secret is sent")
	}
	require.Equal(t, len(key.Entries)-1, manifest.RecordCount)
	require.Len(t, manifest.SkippedRecords, 1)
	require.Equal(t, "internal account", manifest.SkippedRecords[0].Reason)

	var sawReplaced bool
	r := readerOf(t, buf.Bytes())
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if strings.EqualFold(u.Username, replaced.Username) {
			sawReplaced = true
			require.Equal(t, "Replaced", u.Profile.GivenName)
			require.NotNil(t, u.Password, "the replaced user keeps its password hash")
		}
	}
	require.True(t, sawReplaced)

	dest := admin.setupRealm(t)
	importUsers(t, keycloak.New(admin.client(dest)), buf.Bytes())
	kept := fixture.AnswerKey{Entries: key.Entries[1:]}
	loginAll(t, admin.baseURL, dest, kept)
}

// TestLiveKeycloakUpsertAndMerge imports fixture users into a realm, then
// imports them again with Upsert and with Merge, and logs in as every user
// (the password, and the TOTP code where enrolled) after each: an upsert
// replaces the credentials with the incoming ones through partialImport, and
// a merge whose incoming users carry none keeps the ones the users have.
func TestLiveKeycloakUpsertAndMerge(t *testing.T) {
	admin := newLiveAdmin(t)
	ctx := context.Background()

	users, key := generateFixture(t, []fixture.IdentifierSpec{{fixture.IdentifierEmail, fixture.IdentifierUsername}})
	realm := admin.setupRealm(t)
	target := keycloak.New(admin.client(realm))
	importUsers(t, target, users)
	loginAll(t, admin.baseURL, realm, key)

	// rewrite returns the users after change
	rewrite := func(change func(*cmf.User)) []byte {
		var out bytes.Buffer
		w := cmf.NewWriter(&out)
		r := readerOf(t, users)
		for {
			u, err := r.ReadUser()
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			change(&u)
			require.NoError(t, w.WriteUser(u))
		}
		require.NoError(t, w.Close())
		return out.Bytes()
	}

	report, err := target.Import(ctx, readerOf(t, users), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Len(t, report.Failed, len(key.Entries), "without Upsert or Merge a second import fails every user")
	require.True(t, target.IsConflict(report.Failed[0]))

	// merge, the incoming users carrying no credentials: the realm's are kept
	merged := rewrite(func(u *cmf.User) { u.Password, u.MFAFactors = nil, nil; u.Profile.GivenName = "Merged" })
	report, err = target.Import(ctx, readerOf(t, merged), mapping.Mapping{}, connector.ImportOptions{Merge: true})
	require.NoError(t, err)
	require.Empty(t, report.Failed, "%+v", report.Failed)
	require.Len(t, report.Merged, len(key.Entries))
	loginAll(t, admin.baseURL, realm, key)
	var found []struct {
		FirstName string `json:"firstName"`
	}
	admin.do(t, http.MethodGet, "/admin/realms/"+realm+"/users?max=100", nil, &found)
	require.Len(t, found, len(key.Entries))
	for _, u := range found {
		require.Equal(t, "Merged", u.FirstName)
	}

	// upsert: the credentials are replaced by the incoming ones, which still log in
	upserted := rewrite(func(u *cmf.User) { u.Profile.GivenName = "Replaced" })
	report, err = target.Import(ctx, readerOf(t, upserted), mapping.Mapping{}, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Empty(t, report.Failed, "%+v", report.Failed)
	require.Len(t, report.Upserted, len(key.Entries))
	loginAll(t, admin.baseURL, realm, key)
	admin.do(t, http.MethodGet, "/admin/realms/"+realm+"/users?max=100", nil, &found)
	for _, u := range found {
		require.Equal(t, "Replaced", u.FirstName)
	}
}
