package cmd

import (
	"bytes"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckJobParamsRefusesABadPublishPrefix(t *testing.T) {
	params := map[string]string{jobs.ParamTarget: "kratos", paramAdminURL: "http://127.0.0.1:1"}
	for _, bad := range []string{"nosuch://bucket/reports", "s3://AKIA:secret@bucket/reports", "https://example.com/reports?X-Amz-Signature=abc"} {
		params[jobs.ParamPublish] = bad
		err := checkJobParams(params)
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), "publish", bad)
		assert.NotContains(t, err.Error(), "secret@")
	}
}

func TestJobStatusShowsWhereTheReportsWent(t *testing.T) {
	var out bytes.Buffer
	printJob(&out, &jobs.Job{ID: "abc", State: jobs.Done, Published: &jobs.Publication{
		Location: "s3://bucket/reports/abc?region=eu-west-1", Files: []string{"report.json", "index.json"},
		Skipped: []string{"passwords.csv: only published encrypted"},
	}})
	assert.Contains(t, out.String(), "published: s3://bucket/reports/abc (2 files)")
	assert.Contains(t, out.String(), "not published: passwords.csv")

	out.Reset()
	printJob(&out, &jobs.Job{ID: "abc", State: jobs.Done, Published: &jobs.Publication{Location: "s3://bucket/reports/abc", Error: "access denied"}})
	assert.Contains(t, out.String(), "published: failed to s3://bucket/reports/abc: access denied")
}
