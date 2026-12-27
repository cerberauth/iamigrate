package verifier

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/connector"
)

// maxBody is the largest request a hook sends.
const maxBody = 64 * 1024

// Handler answers the targets' login hooks:
//
//   - POST /kratos, Kratos' password migration web hook: {identifier,
//     password}, answered {"status": "password_match"}, else 403.
//   - POST /auth0, for a custom database's login script: {email or username,
//     password}, answered the user's profile, else 401.
//   - POST /cognito, for a user migration Lambda: {userName, password},
//     answered the response fields of the trigger, else 401.
//
// Every request must carry token as "Authorization: Bearer <token>". Each
// match is reported to migrated, whose error fails the request, so that no
// sign-in goes unrecorded.
func Handler(t *Table, token string, migrated func(e connector.VerifierEntry, identifier string) error) http.Handler {
	mux := http.NewServeMux()
	route := func(path string, mismatch int, identifier func(body map[string]string) string, answer func(e connector.VerifierEntry) any) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			id := identifier(body)
			e, ok := t.Check(id, body["password"])
			if id == "" || body["password"] == "" || !ok {
				http.Error(w, "no match", mismatch)
				return
			}
			if err := migrated(e, id); err != nil {
				http.Error(w, "recording the sign-in failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(answer(e))
		})
	}
	route("/kratos", http.StatusForbidden,
		func(b map[string]string) string { return b["identifier"] },
		func(connector.VerifierEntry) any { return map[string]string{"status": "password_match"} })
	route("/auth0", http.StatusUnauthorized,
		func(b map[string]string) string {
			if b["email"] != "" {
				return b["email"]
			}
			return b["username"]
		},
		auth0Profile)
	route("/cognito", http.StatusUnauthorized,
		func(b map[string]string) string { return b["userName"] },
		cognitoResponse)

	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// auth0Profile is the profile a custom database login script hands back.
func auth0Profile(e connector.VerifierEntry) any {
	id := e.TargetID
	if id == "" {
		id = e.SourceID
	}
	out := struct {
		UserID string `json:"user_id"`
		connector.VerifierProfile
	}{UserID: strings.TrimPrefix(id, "auth0|"), VerifierProfile: e.Profile}
	return out
}

// cognitoResponse is what a user migration Lambda puts in event.response.
func cognitoResponse(e connector.VerifierEntry) any {
	p := e.Profile
	attrs := map[string]string{}
	set := func(name, value string) {
		if value != "" {
			attrs[name] = value
		}
	}
	set("email", p.Email)
	if p.Email != "" {
		attrs["email_verified"] = strconv.FormatBool(p.EmailVerified)
	}
	set("phone_number", p.Phone)
	if p.Phone != "" {
		attrs["phone_number_verified"] = strconv.FormatBool(p.PhoneVerified)
	}
	set("preferred_username", p.Username)
	set("given_name", p.GivenName)
	set("family_name", p.FamilyName)
	set("name", p.Name)
	return map[string]any{"userAttributes": attrs, "finalUserStatus": "CONFIRMED", "messageAction": "SUPPRESS"}
}
