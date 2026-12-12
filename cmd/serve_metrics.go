package cmd

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/cerberauth/x/telemetryx"
	"github.com/getargvio/argvio-go"
	"github.com/getargvio/argvio-go/httpsdk"

	"github.com/cerberauth/iamigrate/internal/api"
	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/internal/jobs/azblobstore"
	"github.com/cerberauth/iamigrate/internal/jobs/gcsstore"
	"github.com/cerberauth/iamigrate/internal/jobs/s3store"
)

const jobsRunningGauge = "serve.jobs-running"

// serveJobs counts the jobs `serve` ran to a final state, whoever started
// them (Argvio catalog).
var serveJobs = argvio.NewCounter("serve.job", argvio.Dims("state", "failed_in"))

var activeServer atomic.Pointer[api.Server]

func serveServiceOptions() []argvio.ServiceOption {
	return []argvio.ServiceOption{
		argvio.WithGauge(jobsRunningGauge, func() float64 {
			srv := activeServer.Load()
			if srv == nil {
				return -1
			}
			return float64(srv.Running())
		}, argvio.WithUnit(argvio.UnitCount)),
	}
}

func recordServeJob(j *jobs.Job) {
	state, failedIn := jobOutcome(j)
	serveJobs.Add(context.Background(), 1, state, failedIn)
}

func withServeOperations(next http.Handler) http.Handler {
	return httpsdk.Middleware(argvio.Default(), next)
}

type serveSettingsInput struct {
	store     string
	token     bool
	loopback  bool
	hooks     bool
	execHooks bool
	watch     bool
	rescan    bool
}

func (in serveSettingsInput) settings() map[string]string {
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	return map[string]string{
		"store":      storeKind(in.store),
		"auth":       onOff(in.token),
		"loopback":   onOff(in.loopback),
		"hooks":      onOff(in.hooks),
		"exec-hooks": onOff(in.execHooks),
		"watch":      onOff(in.watch),
		"rescan":     onOff(in.rescan),
	}
}

func storeKind(location string) string {
	scheme, _, ok := strings.Cut(location, "://")
	if !ok {
		return "dir"
	}
	return telemetryx.Vocab(scheme, s3store.Scheme, gcsstore.Scheme, azblobstore.Scheme)
}
