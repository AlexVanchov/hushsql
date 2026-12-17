// Package metrics holds the process counters and serves them in the
// Prometheus text format. Label values come from the code or from
// configured names, never from client input.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Counter struct{ n atomic.Uint64 }

func (c *Counter) Inc()          { c.n.Add(1) }
func (c *Counter) Add(n uint64)  { c.n.Add(n) }
func (c *Counter) Value() uint64 { return c.n.Load() }

// Vec is a counter per label value.
type Vec struct {
	mu sync.Mutex
	m  map[string]*Counter
}

func (v *Vec) With(label string) *Counter {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil {
		v.m = map[string]*Counter{}
	}
	c := v.m[label]
	if c == nil {
		c = &Counter{}
		v.m[label] = c
	}
	return c
}

func (v *Vec) Inc(label string) { v.With(label).Inc() }

func (v *Vec) Value(label string) uint64 { return v.With(label).Value() }

func (v *Vec) snapshot() ([]string, map[string]uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	keys := make([]string, 0, len(v.m))
	vals := make(map[string]uint64, len(v.m))
	for k, c := range v.m {
		keys = append(keys, k)
		vals[k] = c.Value()
	}
	sort.Strings(keys)
	return keys, vals
}

var (
	Connections         Counter // accepted client connections
	ConnectionsRejected Vec     // reason: limit, user_limit, lockout
	Sessions            Vec     // authenticated sessions by configured role
	AuthFailures        Counter
	AuthLockouts        Counter
	Statements          Vec // outcome: ok, error, HSHnnn
	Reveals             Counter
	Masks               Counter
	BudgetOverruns      Counter
	AuditFailures       Counter
	BackendErrors       Counter
	LimitsHit           Vec // which limit
	Panics              Counter
	ShapesNotLearned    Counter
)

type family struct {
	name, help string
	c          *Counter
	v          *Vec
	label      string
}

var families = []family{
	{name: "hushsql_connections_total", help: "Client connections accepted.", c: &Connections},
	{name: "hushsql_connections_rejected_total", help: "Client connections refused before or at login.", v: &ConnectionsRejected, label: "reason"},
	{name: "hushsql_sessions_total", help: "Authenticated sessions.", v: &Sessions, label: "role"},
	{name: "hushsql_auth_failures_total", help: "Failed logins.", c: &AuthFailures},
	{name: "hushsql_auth_lockouts_total", help: "Source addresses locked out after failed logins.", c: &AuthLockouts},
	{name: "hushsql_statements_total", help: "Statements by outcome (ok, error, or the HSH code).", v: &Statements, label: "outcome"},
	{name: "hushsql_reveals_total", help: "Sensitive cells returned in plaintext.", c: &Reveals},
	{name: "hushsql_masks_total", help: "Sensitive cells returned masked.", c: &Masks},
	{name: "hushsql_budget_overruns_total", help: "Statements that ran out of plaintext budget.", c: &BudgetOverruns},
	{name: "hushsql_audit_failures_total", help: "Audit entries that could not be written.", c: &AuditFailures},
	{name: "hushsql_backend_errors_total", help: "Backend connections lost or unavailable.", c: &BackendErrors},
	{name: "hushsql_limits_hit_total", help: "Resource limits reached.", v: &LimitsHit, label: "limit"},
	{name: "hushsql_panics_total", help: "Recovered session panics.", c: &Panics},
	{name: "hushsql_shapes_not_learned_total", help: "Statement shapes not recorded because the registry is full.", c: &ShapesNotLearned},
}

// Write renders every counter in the Prometheus text exposition format.
func Write(w io.Writer) {
	for _, f := range families {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", f.name, f.help, f.name)
		if f.c != nil {
			fmt.Fprintf(w, "%s %d\n", f.name, f.c.Value())
			continue
		}
		keys, vals := f.v.snapshot()
		for _, k := range keys {
			fmt.Fprintf(w, "%s{%s=%q} %d\n", f.name, f.label, k, vals[k])
		}
	}
}

// Ready reports why the server cannot serve right now, or nil.
type Ready func() error

// Handler serves /metrics, /healthz (process up) and /readyz (ready()).
func Handler(ready Ready) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		Write(w)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if ready != nil {
			if err := ready(); err != nil {
				// The reason is a fixed word; details go to the log only.
				http.Error(w, "not ready: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	return mux
}

// NewServer returns the HTTP server for the metrics listener.
func NewServer(ready Ready) *http.Server {
	return &http.Server{
		Handler:           Handler(ready),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
}
