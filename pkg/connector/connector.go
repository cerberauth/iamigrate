// Package connector defines the SourceConnector and TargetConnector
// interfaces every provider implements, plus the supporting types those
// interfaces exchange.
package connector

import (
	"context"
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/mapping"
)

// ExportOptions is a marker interface for connector-specific export
// configuration (e.g. fixture's count/hash/mfa/locale/seed, flatfile's
// input path and format). Each connector defines its own concrete options
// type embedding BaseExportOptions, then type-asserts back to it in
// Export.
type ExportOptions interface {
	isExportOptions()
}

// BaseExportOptions is embedded by every connector's concrete
// ExportOptions type to satisfy the ExportOptions interface, since its
// marker method is unexported and can otherwise only be implemented from
// within this package.
type BaseExportOptions struct{}

func (BaseExportOptions) isExportOptions() {}

// ImportOptions configures a TargetConnector.Import call.
type ImportOptions struct {
	ConnectionID string
	// Upsert updates a user the target already has to match the incoming
	// one, for a target with Capabilities().SupportsUpsert.
	Upsert bool
	// Merge updates a user the target already has with what the incoming one
	// brings, keeping the rest, for a target with Capabilities().SupportsMerge.
	// Merge wins over Upsert.
	Merge bool
	// Organizations and Roles are populated by the caller (cmd/iamigrate)
	// when organizations.cmf.jsonl / roles.cmf.jsonl sit alongside the
	// users file, so a target that supports them (Capabilities().
	// SupportsOrgs / SupportsRoles) can run its second phase without a
	// second CLI invocation.
	Organizations []cmf.Organization
	Roles         []cmf.Role
}

// Capabilities declares what a TargetConnector accepts, so validate can
// fail fast, before any API call, on a CMF file containing a hash
// algorithm or MFA type the target can't import.
type Capabilities struct {
	HashAlgorithms []cmf.Algorithm
	// NoPasswords is whether the target takes no password hash at all, of
	// any algorithm: a user's password is then no validation problem, but
	// something the import reports as needing a reset.
	NoPasswords   bool
	MFATypes      []cmf.MFAType
	SupportsOrgs  bool
	SupportsRoles bool
	// SupportsLinkedIdentities is whether Import brings a user's local
	// linked identities, each with its own credential.
	SupportsLinkedIdentities bool
	// LazyMigration is how the target's login hook can have a password
	// checked at sign-in, empty when it has no such hook.
	LazyMigration LazyMode
	// SupportsCustomID is whether the target creates a user with the ID it
	// is given (a CMF user's TargetIDs), rather than generating its own.
	SupportsCustomID bool
	// SupportsUpsert is whether the target can update a user it already
	// has (ImportOptions.Upsert).
	SupportsUpsert bool
	// SupportsMerge is whether the target can merge an incoming user into one
	// it already has (ImportOptions.Merge): it must also be an ExistingFinder.
	SupportsMerge bool
	// PrimaryIdentifiers are the kinds of identifier the target can make a
	// user's primary one (the mapping's identity.primary strategy): the
	// ones it carries as a login. Empty, the target has no such choice.
	PrimaryIdentifiers []cmf.Identifier
	// LoginIdentifiers is how many identifiers of each kind a user can log
	// in with, AnyNumber for no limit, 0 for none.
	LoginIdentifiers map[cmf.Identifier]int
}

// SupportsAlgorithm reports whether alg is in the capability set.
func (c Capabilities) SupportsAlgorithm(alg cmf.Algorithm) bool {
	for _, a := range c.HashAlgorithms {
		if a == alg {
			return true
		}
	}
	return false
}

// SupportsMFAType reports whether t is in the capability set.
func (c Capabilities) SupportsMFAType(t cmf.MFAType) bool {
	for _, m := range c.MFATypes {
		if m == t {
			return true
		}
	}
	return false
}

// Problem is one field on one user that a target's offline validation
// rules reject. It's raised by ValidateUser (per-target field rules such
// as username length or email format) as well as by `validate`'s own
// capability and cross-user duplicate checks.
type Problem struct {
	SourceID string
	Field    string
	Rule     string
	Value    string
}

// String renders p as the "source_id: field rule (value=...)" line
// `validate` prints for each problem it finds.
func (p Problem) String() string {
	return fmt.Sprintf("%s: %s %s (value=%q)", p.SourceID, p.Field, p.Rule, p.Value)
}

// SkippedRecord notes a source record an exporter couldn't fully translate.
type SkippedRecord struct {
	SourceID string `json:"source_id"`
	Reason   string `json:"reason"`
}

// DroppedIdentifier is a way a user signs in that was left out.
type DroppedIdentifier struct {
	SourceID string `json:"source_id"`
	Kind     string `json:"kind"`
	Value    string `json:"value"`
}

// Manifest summarizes an export run: record counts, per-algorithm hash
// counts, non-portable MFA counts, any skipped records, and the SHA-256 of
// each file the export wrote.
type Manifest struct {
	RecordCount          int                   `json:"record_count"`
	HashAlgorithmCounts  map[cmf.Algorithm]int `json:"hash_algorithm_counts,omitempty"`
	NonPortableMFACounts map[cmf.MFAType]int   `json:"non_portable_mfa_counts,omitempty"`
	SkippedRecords       []SkippedRecord       `json:"skipped_records,omitempty"`
	// Files maps the name of each file the export wrote, next to its
	// manifest, to the hex SHA-256 of its bytes as stored. validate and
	// import check a file against it when it is there.
	Files map[string]string `json:"files,omitempty"`
	// DroppedIdentifiers are the ways users sign in the export left out.
	DroppedIdentifiers []DroppedIdentifier `json:"dropped_identifiers,omitempty"`
	// RequiresPasswordReset are the users exported without the password they
	// have in the source, which it never gives out.
	RequiresPasswordReset []string `json:"requires_password_reset,omitempty"`
	// NonPortableIdentities counts the social and federated sign-ins of the
	// exported users, which aren't carried.
	NonPortableIdentities int `json:"non_portable_identities,omitempty"`
}

// ImportError is a single user's failure during a target import.
type ImportError struct {
	SourceID string `json:"source_id"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// ImportReport summarizes a target import run.
type ImportReport struct {
	Succeeded                 []string          `json:"succeeded"`
	Failed                    []ImportError     `json:"failed"`
	OrgIDMap                  map[string]string `json:"org_id_map,omitempty"`
	RoleIDMap                 map[string]string `json:"role_id_map,omitempty"`
	RequiresPasswordReset     []string          `json:"requires_password_reset,omitempty"`
	RequiresReenrollment      []string          `json:"requires_reenrollment,omitempty"`
	RequiresRecoveryCodeRegen []string          `json:"requires_recovery_code_regen,omitempty"`
	// TargetIDs is the user ID the target gave each imported user, by
	// source ID: the one iamigrate chose for a target that accepts it, the
	// one the target generated otherwise. Later phases (orgs/roles, verify)
	// address users by it.
	TargetIDs map[string]string `json:"target_ids,omitempty"`
	// Upserted and Merged are the users that already existed in the target and
	// were updated: replaced by the incoming user (upsert), or merged with it.
	// They are also in Succeeded.
	Upserted []string `json:"upserted,omitempty"`
	Merged   []string `json:"merged,omitempty"`
	// Skipped are the users not imported on purpose: by an import.user
	// hook, or as already existing when the mapping's conflict says skip.
	Skipped []ImportError `json:"skipped,omitempty"`
	// PendingLinks are the federated identities of imported users that the
	// target can't attach itself.
	PendingLinks []PendingLink `json:"pending_links,omitempty"`
	// Verifiers is the verifier table of the lazy strategies. It holds
	// password hashes, so it is written to a file of its own, not here.
	Verifiers []VerifierEntry `json:"-"`
	// LinkedPasswordResets are the passwords of linked identities the target
	// couldn't keep: their users are in RequiresPasswordReset too.
	LinkedPasswordResets []PendingReset `json:"linked_password_resets,omitempty"`
	// DroppedIdentifiers are the identifiers imported users can't log in
	// with: left out, or kept somewhere other than a login.
	DroppedIdentifiers []DroppedIdentifier `json:"dropped_identifiers,omitempty"`
}

// PendingReset is a password that stops working, with the identifier it was
// used with.
type PendingReset struct {
	SourceID   string `json:"source_id"`
	Identifier string `json:"identifier"`
}

// PendingLink is a federated identity still to link to an imported user.
type PendingLink struct {
	SourceID string `json:"source_id"`
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
}

// SetTargetID records the user ID the target gave the user sourceID.
func (r *ImportReport) SetTargetID(sourceID, targetID string) {
	if r.TargetIDs == nil {
		r.TargetIDs = map[string]string{}
	}
	r.TargetIDs[sourceID] = targetID
}

// DriftEntry is one attribute mismatch found by Verify.
type DriftEntry struct {
	SourceID string   `json:"source_id"`
	Fields   []string `json:"fields"`
}

// DiffReport summarizes a reconciliation between CMF and a live target.
type DiffReport struct {
	// SourceCount is how many users the CMF file holds, and TargetCount how
	// many of them were found in the target. They differ by the users
	// missing from it and by those with no identifier to look up.
	SourceCount     int          `json:"source_count"`
	TargetCount     int          `json:"target_count"`
	MissingInTarget []string     `json:"missing_in_target"`
	AttributeDrift  []DriftEntry `json:"attribute_drift,omitempty"`
	// NoIdentifier lists users with no email, username, or phone to look
	// them up by, so they couldn't be checked at all.
	NoIdentifier []string `json:"no_identifier,omitempty"`
	// Skipped lists users the import skipped on purpose (an import.user
	// hook), so not looked for: they count in neither SourceCount nor
	// TargetCount.
	Skipped []string `json:"skipped,omitempty"`
}

// CountMismatch reports whether fewer users were found in the target than
// the CMF file holds.
func (r DiffReport) CountMismatch() bool { return r.SourceCount != r.TargetCount }

// SourceConnector exports identities from a provider into CMF.
type SourceConnector interface {
	Name() string
	Export(ctx context.Context, w *cmf.Writer, opts ExportOptions) (Manifest, error)
}

// TargetFieldChecker is a TargetConnector whose Import applies
// mapping.yaml's target_fields: it reports whether it can set a target
// path, so validate can reject a mapping before an import does.
type TargetFieldChecker interface {
	CheckTargetField(path string) error
}

// ConflictDetector is a TargetConnector telling which import failures are
// for users it already has, so a mapping's conflict.on_duplicate: skip can
// report them as skipped rather than failed.
type ConflictDetector interface {
	IsConflict(e ImportError) bool
}

// ExistingUser is what a target already has for a user an import found in
// conflict: its ID, and the record without its credentials.
type ExistingUser struct {
	ID     string         `json:"id"`
	Record map[string]any `json:"record"`
}

// ExistingFinder is a TargetConnector that can show the user it already has
// for one an import found in conflict, so an import.conflict handler can
// decide what to do with it. found is false when the target has none for u.
type ExistingFinder interface {
	Existing(ctx context.Context, u cmf.User) (existing ExistingUser, found bool, err error)
}

// DeleteRequest is one user rollback asks a target to delete: a CMF user,
// with the target ID an import report recorded for it, if any.
type DeleteRequest struct {
	User     cmf.User
	TargetID string
}

// DeletedUser is a user rollback deleted (or, on a dry run, would delete).
type DeletedUser struct {
	SourceID string `json:"source_id"`
	TargetID string `json:"target_id"`
}

// RollbackReport summarizes a rollback run.
type RollbackReport struct {
	DryRun bool `json:"dry_run,omitempty"`
	// Deleted are the users deleted, or on a dry run the ones that would be.
	Deleted []DeletedUser `json:"deleted"`
	// NotFound are the users the target has no match for, by source ID.
	NotFound []string `json:"not_found"`
	// NoIdentifier are the users with no target ID nor identifier to look
	// them up by, by source ID.
	NoIdentifier []string      `json:"no_identifier,omitempty"`
	Failed       []ImportError `json:"failed"`
}

// Deleter is a TargetConnector that can delete the users of a CMF file
// (rollback): each one alone, by the target ID the import gave it, else by
// looking it up by identifier. It never deletes anything else.
type Deleter interface {
	DeleteUsers(ctx context.Context, users []DeleteRequest, dryRun bool) (RollbackReport, error)
}

// TargetConnector imports CMF identities into a provider.
type TargetConnector interface {
	Name() string
	Capabilities() Capabilities
	// ValidateUser applies the target's offline field rules to u (e.g.
	// Auth0's username length/characters or Kratos' identity schema),
	// beyond the hash algorithm/MFA type checks Capabilities already
	// covers. It makes no network
	// calls, so any rule that needs live configuration (an Auth0
	// connection's validation.username, a Kratos identity schema) only
	// applies once the connector's been given that configuration
	// out-of-band (see auth0.Connector.ConnectionConfig,
	// kratos.Connector.IdentitySchema).
	ValidateUser(u cmf.User) []Problem
	Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts ImportOptions) (ImportReport, error)
	Verify(ctx context.Context, r *cmf.Reader) (DiffReport, error)
}
