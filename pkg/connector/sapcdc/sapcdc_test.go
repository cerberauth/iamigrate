package sapcdc_test

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

var secret = base64.StdEncoding.EncodeToString([]byte("application-secret"))

// site is a fake SAP Customer Data Cloud site, answering as its REST
// reference describes and refusing any request it can't verify the signature
// of.
type site struct {
	*httptest.Server
	mu       sync.Mutex
	pages    map[string]string // accounts.search answer by query or cursor
	accounts map[string]url.Values
	calls    []string
	limited  int
}

func newSite(t *testing.T) (*site, *sapcdc.Client) {
	t.Helper()
	s := &site{pages: map[string]string{}, accounts: map[string]url.Values{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		require.NoError(t, r.ParseForm())
		params := url.Values{}
		for k, v := range r.PostForm {
			if k != "sig" {
				params[k] = v
			}
		}
		want, err := sapcdc.Sign(r.Method, "http://"+r.Host+r.URL.Path, params, secret)
		require.NoError(t, err)
		require.Equal(t, want, r.PostForm.Get("sig"), "signature")
		require.Equal(t, "api", r.PostForm.Get("apiKey"))
		require.Equal(t, "user", r.PostForm.Get("userKey"))
		require.NotContains(t, r.PostForm.Encode(), "application-secret")

		fail := func(code int, message string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": code, "errorMessage": message, "statusCode": 400})
		}
		method := strings.TrimPrefix(r.URL.Path, "/")
		s.calls = append(s.calls, method)
		if s.limited > 0 {
			s.limited--
			fail(403048, "Api rate limit exceeded")
			return
		}
		uid := r.PostForm.Get("uid")
		if uid == "" {
			uid = r.PostForm.Get("UID")
		}
		switch method {
		case "accounts.search":
			key := r.PostForm.Get("cursorId")
			if key == "" {
				require.Equal(t, "true", r.PostForm.Get("openCursor"))
				key = r.PostForm.Get("query")
			}
			body, ok := s.pages[key]
			require.True(t, ok, "unexpected search %q", key)
			_, _ = w.Write([]byte(body))
		case "accounts.tfa.getProviders":
			_, _ = w.Write([]byte(`{"errorCode":0,"activeProviders":[{"name":"gigyaTotp"},{"name":"unknown"}]}`))
		case "accounts.importFullAccount":
			if _, ok := s.accounts[uid]; ok && r.PostForm.Get("importPolicy") == "insert" {
				fail(400003, "Unique identifier exists")
				return
			}
			s.accounts[uid] = r.PostForm
			_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": 0, "UID": uid})
		case "accounts.getAccountInfo":
			a, ok := s.accounts[uid]
			if !ok {
				fail(403005, "Unknown user")
				return
			}
			// Only the parts asked for are answered.
			account := map[string]any{"errorCode": 0, "UID": uid, "isActive": a.Get("isActive") == "true"}
			if strings.Contains(r.PostForm.Get("include"), "loginIDs") {
				account["loginIDs"] = json.RawMessage(a.Get("loginIds"))
			}
			_ = json.NewEncoder(w).Encode(account)
		case "accounts.deleteAccount":
			delete(s.accounts, uid)
			_, _ = w.Write([]byte(`{"errorCode":0}`))
		default:
			t.Errorf("unexpected method %s", method)
		}
	}))
	t.Cleanup(s.Close)
	client, err := sapcdc.NewClient("eu1", "api", "user", secret)
	require.NoError(t, err)
	client.BaseURL = s.URL
	client.Retry.Initial = time.Millisecond
	return s, client
}

const password = "correct horse battery staple"

// pbkdf2Password is a password as CDC hashes it by default.
func pbkdf2Password(t *testing.T) (hash, salt string) {
	t.Helper()
	s := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha512.New, password, s, 10000, 64)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(key), base64.StdEncoding.EncodeToString(s)
}

func accountsPage(t *testing.T, next string, accounts ...string) string {
	t.Helper()
	return `{"errorCode":0,"results":[` + strings.Join(accounts, ",") + `],"nextCursorId":"` + next + `"}`
}

func exportUsers(t *testing.T, client *sapcdc.Client, opts sapcdc.ExportOptions) (map[string]cmf.User, connector.Manifest) {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	manifest, err := sapcdc.New(client).Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			return users, manifest
		}
		require.NoError(t, err)
		users[u.SourceID] = u
	}
}

const selected = "SELECT UID, isActive, isRegistered, isVerified, created, lastLogin, loginIDs, emails, phoneNumber, " +
	"profile, data, preferences, password, identities, socialProviders FROM accounts"

func exportSite(t *testing.T) (*site, *sapcdc.Client) {
	t.Helper()
	hash, salt := pbkdf2Password(t)
	s, client := newSite(t)
	s.pages[selected+" LIMIT 500"] = accountsPage(t, "c1",
		`{"UID":"ada","isActive":true,"isRegistered":true,"created":"2024-01-02T00:00:00Z","lastLogin":"2024-06-01T00:00:00Z",
		  "loginIDs":{"username":"ada","emails":["ada@example.com"]},"emails":{"verified":["ada@example.com"],"unverified":["old@example.com"]},
		  "phoneNumber":"+33612345678",
		  "profile":{"firstName":"Ada","lastName":"Lovelace","email":"ada@example.com","locale":"fr","gender":"f"},
		  "data":{"plan":"pro"},"preferences":{"terms":{"isConsentGranted":true}},
		  "password":{"hash":"`+hash+`","hashSettings":{"algorithm":"pbkdf2_sha512","rounds":10000,"salt":"`+salt+`"}},
		  "identities":[{"provider":"site"},{"provider":"googleplus"}]}`,
		`{"UID":"half","isRegistered":false}`)
	s.pages["c1"] = accountsPage(t, "",
		`{"UID":"social","isActive":false,"profile":{"email":"s@example.com"},"identities":[{"provider":"facebook"}]}`,
		`{"UID":"odd","loginIDs":{"username":"odd"},"password":{"hash":"eA==","hashSettings":{"algorithm":"drupal"}}}`)
	s.pages["SELECT UID FROM emailAccounts LIMIT 500"] = accountsPage(t, "", `{"UID":"lite"}`)
	return s, client
}

func TestExport(t *testing.T) {
	s, client := exportSite(t)
	s.limited = 2 // the first page is retried
	users, manifest := exportUsers(t, client, sapcdc.ExportOptions{CountTFA: true})

	require.Len(t, users, 3)
	ada := users["ada"]
	require.Equal(t, "ada", ada.Username)
	require.Equal(t, []cmf.Contact{{Value: "ada@example.com", Verified: true, Primary: true}, {Value: "old@example.com"}}, ada.Emails)
	require.Equal(t, "+33612345678", ada.Phones[0].Value)
	require.Equal(t, cmf.Profile{GivenName: "Ada", FamilyName: "Lovelace", Name: "Ada Lovelace", Locale: "fr"}, ada.Profile)
	require.Equal(t, map[string]any{"gender": "f"}, ada.UserMetadata)
	require.Equal(t, "pro", ada.AppMetadata["plan"])
	require.Contains(t, ada.AppMetadata, "preferences")
	require.Equal(t, "2024-06-01T00:00:00Z", ada.AppMetadata["last_login"])

	// The password the site hashed with its default verifies from CMF.
	require.Equal(t, cmf.AlgPBKDF2, ada.Password.Algorithm)
	require.Equal(t, "sha512", ada.Password.Params["digest"])
	salt, err := base64.StdEncoding.DecodeString(ada.Password.Salt.Value)
	require.NoError(t, err)
	key, err := pbkdf2.Key(sha512.New, password, salt, 10000, 64)
	require.NoError(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString(key), ada.Password.Hash.Value)

	require.True(t, users["social"].Blocked)
	require.False(t, users["odd"].Password.Portable)
	require.Equal(t, "drupal", users["odd"].Password.Params["sap_cdc_algorithm"])
	require.Equal(t, []connector.SkippedRecord{
		{SourceID: "half", Reason: "registration not completed"},
		{SourceID: "lite", Reason: "lite account (emailAccounts): no sign-in to migrate"},
	}, manifest.SkippedRecords)
	require.ElementsMatch(t, []string{"social", "odd"}, manifest.RequiresPasswordReset)
	require.Equal(t, 2, manifest.NonPortableIdentities)
	require.Equal(t, 3, manifest.NonPortableMFACounts[cmf.MFATOTP])
}

func TestExportQueryAndLimit(t *testing.T) {
	s, client := newSite(t)
	s.pages[selected+" WHERE isActive = true LIMIT 1"] = accountsPage(t, "c1", `{"UID":"a","loginIDs":{"username":"a"}}`)
	users, _ := exportUsers(t, client, sapcdc.ExportOptions{Query: "isActive = true", Limit: 1})
	require.Len(t, users, 1)
	require.Len(t, s.calls, 1, "neither the next page nor lite accounts")
}

func cmfReader(t *testing.T, users ...cmf.User) *cmf.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	for _, u := range users {
		require.NoError(t, w.WriteUser(u))
	}
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	return r
}

// The round trip: what one site exports, another imports, with the same hash.
func TestImportRoundTripDiffAndRollback(t *testing.T) {
	_, from := exportSite(t)
	exported, _ := exportUsers(t, from, sapcdc.ExportOptions{})
	users := []cmf.User{exported["ada"], exported["social"], exported["odd"]}

	s, client := newSite(t)
	c := sapcdc.New(client)
	ctx := context.Background()
	report, err := c.Import(ctx, cmfReader(t, users...), mapping.Mapping{TargetFields: []mapping.TargetField{{CMF: "source_id", Target: "data.legacyId"}}}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []string{"ada", "social", "odd"}, report.Succeeded)
	require.Equal(t, []string{"social", "odd"}, report.RequiresPasswordReset)

	hash, salt := pbkdf2Password(t)
	ada := s.accounts["ada"]
	require.JSONEq(t, `{"hashedPassword":"`+hash+`","hashSettings":{"algorithm":"pbkdf2_sha512","rounds":10000,"salt":"`+salt+`"}}`, ada.Get("password"))
	require.JSONEq(t, `{"username":"ada","emails":["ada@example.com"],"unverifiedEmails":["old@example.com"]}`, ada.Get("loginIds"))
	require.JSONEq(t, `{"plan":"pro","legacyId":"ada"}`, ada.Get("data"))
	require.Contains(t, ada.Get("preferences"), "isConsentGranted")
	require.Contains(t, ada.Get("profile"), `"gender":"f"`)
	require.Equal(t, "+33612345678", ada.Get("phoneNumber"))
	require.Equal(t, "2024-01-02T00:00:00Z", ada.Get("created"))
	require.Equal(t, "false", s.accounts["social"].Get("isActive"))

	again, err := c.Import(ctx, cmfReader(t, users[0]), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.True(t, c.IsConflict(again.Failed[0]), "%+v", again.Failed)
	again, err = c.Import(ctx, cmfReader(t, users[0]), mapping.Mapping{}, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Empty(t, again.Failed)

	diff, err := c.Verify(ctx, cmfReader(t, users[0], cmf.User{CMFVersion: cmf.Version, SourceID: "gone", Username: "gone", Provenance: users[0].Provenance}))
	require.NoError(t, err)
	require.Equal(t, []string{"gone"}, diff.MissingInTarget)
	require.Empty(t, diff.AttributeDrift)

	requests := []connector.DeleteRequest{{User: users[0]}, {User: users[1], TargetID: "social"}}
	dry, err := c.DeleteUsers(ctx, requests, true)
	require.NoError(t, err)
	require.Len(t, dry.Deleted, 2)
	require.Len(t, s.accounts, 3)
	_, err = c.DeleteUsers(ctx, requests, false)
	require.NoError(t, err)
	require.Len(t, s.accounts, 1)
}

func TestImportDigestsAndValidation(t *testing.T) {
	s, client := newSite(t)
	c := sapcdc.New(client)
	provenance := cmf.Provenance{SourceConnector: "t", ExportedAt: time.Now()}
	digest := cmf.User{CMFVersion: cmf.Version, SourceID: "d", Username: "d", Provenance: provenance, Password: &cmf.Password{
		Algorithm: cmf.AlgMD5, Portable: true,
		Hash: cmf.HashValue{Value: "5f4dcc3b5aa765d61d8327deb882cf99", Encoding: cmf.EncodingHex},
		Salt: &cmf.SaltValue{Value: "salt", Encoding: cmf.EncodingUTF8, Position: cmf.SaltPrefix},
	}}
	bcrypt := digest
	bcrypt.SourceID, bcrypt.Username = "b", "b"
	bcrypt.Password = &cmf.Password{Algorithm: cmf.AlgBcrypt, Portable: true, Hash: cmf.HashValue{Value: "$2b$10$jSTQjfDV/IlpY/Ix05MjZu48Y8D0QpllULBdx0U40N/VqKqjN91dW", Encoding: cmf.EncodingUTF8}}
	_, err := c.Import(context.Background(), cmfReader(t, digest, bcrypt), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.JSONEq(t, `{"hashedPassword":"X03MO1qnZdYdgyfeuILPmQ==","hashSettings":{"algorithm":"md5","rounds":1,"salt":"c2FsdA==","format":"$salt$password"}}`, s.accounts["d"].Get("password"))
	require.JSONEq(t, `{"compoundHashedPassword":"`+bcrypt.Password.Hash.Value+`"}`, s.accounts["b"].Get("password"))

	require.Empty(t, c.ValidateUser(digest))
	long := digest
	long.Password = &cmf.Password{Algorithm: cmf.AlgSHA512, Portable: true, Hash: cmf.HashValue{Value: strings.Repeat("ab", 65), Encoding: cmf.EncodingHex}}
	long.Phones = []cmf.Contact{{Value: "0612345678"}}
	require.Len(t, c.ValidateUser(long), 2)
	require.False(t, c.Capabilities().SupportsAlgorithm(cmf.AlgMD4))
	require.NoError(t, c.CheckTargetField("profile.x"))
	require.Error(t, c.CheckTargetField("isActive"))
}

func TestNewClientRefuses(t *testing.T) {
	for _, c := range [][4]string{{"", "a", "u", secret}, {"eu1.evil.example/", "a", "u", secret}, {"eu1", "", "u", secret}, {"eu1", "a", "u", "not base64!"}} {
		_, err := sapcdc.NewClient(c[0], c[1], c[2], c[3])
		require.Error(t, err, "%q", c[0])
		require.NotContains(t, err.Error(), secret)
	}
}

// What the site can't hold is reported, and metadata from another source under
// the names the connector gives a meaning is kept as data.
func TestImportReportsWhatIsLeftOut(t *testing.T) {
	s, client := newSite(t)
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	require.NoError(t, w.WriteUser(cmf.User{
		CMFVersion: cmf.Version, SourceID: "u1", Emails: []cmf.Contact{{Value: "a@example.com"}, {Value: "b@example.com"}},
		Phones:           []cmf.Contact{{Value: "+12025550142"}, {Value: "+12025550143"}},
		AppMetadata:      map[string]any{"created": 1700000000, "preferences": "none"},
		LinkedIdentities: []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"}},
		Provenance:       cmf.Provenance{SourceConnector: "test", ExportedAt: time.Now()},
	}))
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	report, err := sapcdc.New(client).Import(t.Context(), r, mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []connector.PendingLink{{SourceID: "u1", Provider: "google", Subject: "1"}}, report.PendingLinks)
	require.Equal(t, []connector.DroppedIdentifier{{SourceID: "u1", Kind: "phone", Value: "+12025550143"}}, report.DroppedIdentifiers)
	require.JSONEq(t, `{"created":1700000000,"preferences":"none"}`, s.accounts["u1"].Get("data"))
	require.Empty(t, s.accounts["u1"].Get("created"))
	require.Empty(t, s.accounts["u1"].Get("preferences"))
}
