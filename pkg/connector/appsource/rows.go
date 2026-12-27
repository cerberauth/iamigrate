package appsource

// Column names frameworks share.
const (
	colID        = "id"
	colEmail     = "email"
	colDeletedAt = "deleted_at"
)

// unconfirmed reports whether the table has the column recording when the
// email was confirmed, and this user's is empty.
func unconfirmed(row Record, column string) bool {
	return row.Has(column) && row.Get(column) == ""
}
