package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/checkpointer"
	"github.com/guardana/control/internal/gateway"
	"github.com/guardana/control/internal/metrics"
	"github.com/guardana/control/internal/pause"
	"github.com/guardana/control/internal/policywatch"
	"github.com/guardana/control/internal/reaction"
)

// healthSchema names the shape of the health answer, so a reader tells it
// from an answer with no schema member.
const healthSchema = "3"

// healthAnswer is what the plane says about itself. It carries no
// credential: the mode, the bundle it serves, the plane's id, what each
// seam counted, and whether the plane still takes material calls. GET
// /healthz answers it counted; health.socket answers it whole.
type healthAnswer struct {
	Schema  string       `json:"schema"`
	Status  string       `json:"status"`
	Mode    string       `json:"mode"`
	Adapter string       `json:"adapter"`
	UptimeS float64      `json:"uptime_seconds"`
	Halted  bool         `json:"halted"`
	Halt    haltAnswer   `json:"halt"`
	Bundle  bundleAnswer `json:"bundle"`
	// Policy is how the bundle stands against its freshness statement.
	Policy   policyAnswer   `json:"policy"`
	Pipeline map[string]any `json:"pipeline"`
	// Approvals is where a held request is kept, whether this plane keeps a
	// durable record of its own holds, and what its reconciliation settled.
	Approvals map[string]any `json:"approvals"`
	// Trust and Operators are the trust roster and the operator ports the
	// signed authority judges answers with, each not_configured otherwise.
	Trust     map[string]any `json:"trust"`
	Operators map[string]any `json:"operators"`
	// Runs says whether runs are local or opened by the operator, and what
	// the listener refused and the pipeline could not read or raise.
	Runs map[string]any `json:"runs"`
	// Enforce is what an enforcement API listener's adapter counted, left
	// out on an MCP listener.
	Enforce  map[string]any `json:"enforce,omitempty"`
	Spool    map[string]any `json:"spool"`
	Exporter map[string]any `json:"exporter"`
	// Checkpoints is whether the integrity of the trail's checkpoints is
	// known, each cause of an unknown one, and what the signer and its
	// exporter counted; off where no checkpoint key is configured.
	Checkpoints map[string]any `json:"checkpoints"`
	// Pause is the operator's pause state as a call admitted now would be
	// decided under it.
	Pause pauseAnswer `json:"pause"`
	// Stops is the stop state as a call admitted now would be decided
	// under it.
	Stops stopsAnswer `json:"stops"`
	// Listener is the listener's authenticator: its kind, the principals it
	// names and the requests it refused, never a token or a digest.
	Listener map[string]any `json:"listener"`
	Problems []string       `json:"problems,omitempty"`
}

// pauseAnswer is the pause state without a reason in it: the state, how many
// entries are in force and whether one is global, the entries that pause
// only calls to names no upstream lists, the share of this plane's calls each
// entry can cover, how old the read is, why an unknown state is unknown, and
// what the reader counted.
type pauseAnswer struct {
	State   string `json:"state"`
	Cause   string `json:"cause,omitempty"`
	Entries int    `json:"entries"`
	Global  bool   `json:"global"`
	// UnlistedOnly names the entries of an upstream this plane does not have,
	// or of a tool its upstream does not list: each pauses only calls that
	// carry no provider, which are calls to names no upstream lists. On an
	// enforce_api plane it names the entries of a provider or a tool its tool
	// table lacks, which pause no call the plane runs.
	UnlistedOnly []string `json:"unlisted_only"`
	// Coverage is, by entry id, all, some or none of this plane's calls.
	Coverage map[string]string `json:"coverage"`
	// CoverageCauses names, by entry id, why a run entry covers none, and
	// why a principal entry covers other calls than the configured
	// principal's.
	CoverageCauses map[string]string `json:"coverage_causes,omitempty"`
	// AgeMS is left out where nothing was read: a plane with no pause file.
	AgeMS *int64 `json:"age_ms,omitempty"`
	// Polls is what the reader counted: its reads, the failed ones by cause
	// and the changes of the snapshot. It is left out where nothing reads.
	Polls map[string]any `json:"polls,omitempty"`
	// Signed is the signed document in force under the signed authority and
	// the floor the plane holds, left out where no signed document stands
	// behind the state. Only health.socket names the operator.
	Signed *pauseSigned `json:"signed,omitempty"`
}

type pauseSigned struct {
	Subject string `json:"subject,omitempty"`
	KeyID   string `json:"key_id,omitempty"`
	Serial  int64  `json:"serial"`
	Floor   int64  `json:"floor"`
}

// signedAnswer is the health page's member for a snapshot signed by by, and
// nil where ok says no signed document stands behind it.
func signedAnswer(by pause.SignedBy, ok bool) *pauseSigned {
	if !ok {
		return nil
	}
	return &pauseSigned{Subject: by.Subject, KeyID: by.KeyID, Serial: by.Serial, Floor: by.Floor}
}

// haltAnswer names the plane's halts of ADR-0013 by what raised each. A
// mismatch that halted one opened run halts neither flag; RunsHalted counts
// it.
type haltAnswer struct {
	ExecutedArgsMismatch bool `json:"executed_args_mismatch"`
	EvidenceUnwritable   bool `json:"evidence_unwritable"`
}

type bundleAnswer struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
	Serial  int64  `json:"serial"`
	// ConfirmedAt is empty while no statement confirms the bundle.
	ConfirmedAt string `json:"confirmed_at,omitempty"`
}

// healthMux answers the plane's own state and what the product is called.
func (p *plane) healthMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", p.serveHealth)
	mux.HandleFunc("GET /metrics", p.serveMetrics)
	mux.HandleFunc("GET /brand", brandHandler(p.logger))
	return mux
}

// serveMetrics answers every statistic in the text exposition format. A spool
// that cannot answer is reported by a flag, with its metrics left out rather
// than written as zero; a reading the text cannot carry truthfully is 503
// with no body.
func (p *plane) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	body, err := p.metrics(p.pauseSource(), time.Now)
	if err != nil {
		p.logger.Warn("metrics cannot be reported", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", metrics.ContentType)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil {
		p.logger.Debug("answer not delivered", "err", err)
	}
}

// metrics reads every seam's statistics, the pause state from src before
// the clock, as health does.
func (p *plane) metrics(src gateway.PauseSource, clock func() time.Time) ([]byte, error) {
	snap := src.Current().At(clock())
	spoolStats, err := p.spool.Stats()
	if err != nil {
		p.logger.Warn("metrics: the spool cannot report", "err", err)
	}
	r := metrics.Reading{
		Pipeline:   p.pipeline.Stats(),
		PauseState: snap.State(), PauseEntries: len(snap.Entries()),
		Spool: spoolStats, SpoolBroken: err != nil,
		Exporter: p.exporter.Stats(), ExporterStopped: p.stopped.Load() != nil,
		Checkpoints: p.checkpoints.reading(),
	}
	if p.adapter != nil {
		r.Adapter = p.adapter.Stats()
	}
	if p.enforce != nil {
		r.EnforceAPI, r.Enforce = true, metrics.EnforceOf(p.enforce.Stats())
	}
	if p.poller != nil {
		r.Pause = p.poller.Stats()
	}
	if p.stops != nil {
		r.Stops = p.stops.poller.Stats()
	}
	r.PolicyFreshness, _, r.PolicySecondsLeft = p.freshness(p.holder.Current(), clock())
	if p.policy != nil && p.policy.refresher != nil {
		r.Policy = metrics.RefreshOf(p.policy.refresher.Stats())
		r.PolicySecondsSincePoll = int64(p.policy.refresher.SincePoll() / time.Second)
	}
	return metrics.Render(r)
}

func (p *plane) serveHealth(w http.ResponseWriter, _ *http.Request) {
	answer, ok := p.health(p.pauseSource(), time.Now)
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, p.logger, status, answer.counted())
}

// health reads every seam's counters, the pause and stop states before the
// clock, as a call takes them. ok is false when the plane takes no material
// call, either halt of ADR-0013 or a spool that cannot answer, and when it
// takes no call at all because its pause or stop state is unknown. An
// operator's pause and a stop are not problems; a policy that is not
// confirmed is degraded, since every mode but OBSERVE blocks material calls
// under it and a restart does not fix it, and so is a stop list past nine
// tenths of a bound and a trail whose checkpoint integrity is unknown.
func (p *plane) health(src gateway.PauseSource, clock func() time.Time) (healthAnswer, bool) {
	snap := src.Current()
	stops := p.stopSource().Current()
	now := clock()
	stats := p.pipeline.Stats()
	// The spool before the exporter: the exporter counts a release only once
	// the spool made it, so in this order a released spool never shows with
	// its records uncounted.
	spoolStats, spoolErr := p.spool.Stats()
	answer := healthAnswer{
		Schema:      healthSchema,
		Status:      "ok",
		Mode:        p.cfg.ModeName,
		Adapter:     p.seam().Name(),
		UptimeS:     now.Sub(p.started).Seconds(),
		Halted:      stats.Halted,
		Halt:        haltOf(stats),
		Approvals:   approvalCounters(p.authorityHealth(context.Background(), stats.Answers), stats),
		Trust:       p.trustHealth(context.Background()),
		Operators:   p.operatorsHealth(context.Background()),
		Exporter:    exporterCounters(p.exporter.Stats()),
		Checkpoints: p.checkpoints.health(),
		Listener:    listenerHealth(p.listenerStatus(), principalSource(p.cfg)),
	}
	answer.Approvals["sweep"] = p.sweeps.counters()
	if p.enforce != nil {
		es := p.enforce.Stats()
		answer.Pipeline, answer.Enforce = pipelineOnly(stats), enforceCounters(es)
		answer.Runs = map[string]any{"kind": "opened", "refused_at_request": es.RunsRefused, "state_failures": stats.RunStateFailures}
	} else {
		answer.Pipeline = pipelineCounters(stats, p.adapter.Stats())
		answer.Runs = runCounters(p.runsDir != nil, stats, p.adapter.Stats())
	}
	answer.Runs = p.withSignedRuns(answer.Runs)
	policySnap := p.holder.Current()
	if policySnap != nil {
		ref := policySnap.Ref()
		answer.Bundle = bundleAnswer{
			ID: ref.GetBundleId(), Version: ref.GetVersion(), Digest: ref.GetDigest(),
			Serial: policySnap.Serial(),
		}
		if !policySnap.ConfirmedAt().IsZero() {
			answer.Bundle.ConfirmedAt = policySnap.ConfirmedAt().UTC().Format(time.RFC3339)
		}
	} else {
		answer.Problems = append(answer.Problems, "no policy bundle is installed")
	}
	answer.Pause = p.pauseAnswer(snap.At(now), now)
	if answer.Pause.State == pause.Unknown.String() {
		answer.Problems = append(answer.Problems,
			"pause: the pause state is unknown ("+answer.Pause.Cause+"), so every call is blocked")
	}
	answer.Stops = p.stopsAnswer(stops, now)
	if answer.Stops.State == reaction.Unknown.String() {
		answer.Problems = append(answer.Problems,
			"stops: the stop state is unknown ("+answer.Stops.Cause+"), so every call is blocked")
	}
	if reason := p.stopped.Load(); reason != nil {
		answer.Exporter["stopped"] = (*reason).Error()
	}
	if spoolErr != nil {
		answer.Problems = append(answer.Problems, "spool: "+spoolErr.Error())
	} else {
		answer.Spool = map[string]any{
			"segments": spoolStats.Segments, "bytes": spoolStats.Bytes,
			"unacknowledged": spoolStats.Unacknowledged, "reserved": spoolStats.Reserved,
			"open_trails": spoolStats.OpenTrails, "quarantined_records": spoolStats.QuarantinedRecords,
			"quarantined_bytes": spoolStats.QuarantinedBytes, "truncated": spoolStats.Truncated,
			"oldest_segment": spoolStats.Oldest.Segment, "oldest_offset": spoolStats.Oldest.Offset,
		}
	}
	answer.Policy = p.policyAnswer(policySnap, now)
	switch {
	case answer.Halted || len(answer.Problems) > 0:
		answer.Status = "halted"
		return answer, false
	case answer.degraded():
		// Not a problem that halts: a restart cannot confirm a policy or
		// empty a list, and the plane still answers what it blocks and why.
		answer.Status = "degraded"
	}
	return answer, true
}

// degraded reports a policy not confirmed, a stop list near its bound, or
// a trail whose checkpoint integrity is unknown.
func (a healthAnswer) degraded() bool {
	return a.Policy.Freshness != policywatch.Confirmed.String() || a.Stops.Degraded ||
		a.Checkpoints["integrity"] == checkpointer.StateUnknown
}

// pauseAnswer is snap, the pause state a call admitted at now would take.
func (p *plane) pauseAnswer(snap pause.Snapshot, now time.Time) pauseAnswer {
	entries := snap.Entries()
	out := pauseAnswer{
		State: snap.State().String(), Entries: len(entries), Global: hasGlobal(entries), UnlistedOnly: []string{},
	}
	stray := p.strayEntries(entries)
	for _, e := range stray {
		out.UnlistedOnly = append(out.UnlistedOnly, e.id)
	}
	out.Coverage = map[string]string{}
	for id, c := range coverage(entries, p.cfg, p.listenerAuth, stray, p.runsDir, now) {
		out.Coverage[id] = c.share
		if c.cause != "" {
			if out.CoverageCauses == nil {
				out.CoverageCauses = map[string]string{}
			}
			out.CoverageCauses[id] = c.cause
		}
	}
	if snap.State() == pause.Unknown {
		out.Cause = string(snap.Cause())
	}
	out.Signed = signedAnswer(snap.SignedBy())
	if !snap.ReadAt().IsZero() {
		age := now.Sub(snap.ReadAt()).Milliseconds()
		out.AgeMS = &age
	}
	if p.poller != nil {
		stats := p.poller.Stats()
		failed := make(map[string]uint64, len(stats.Failed))
		for cause, n := range stats.Failed {
			failed[string(cause)] = n
		}
		out.Polls = map[string]any{"made": stats.Polls, "failed": failed, "changes": stats.Changes}
	}
	return out
}

// brandHandler answers what the product is called, which is what the brand
// package holds and nothing a configuration can change.
func brandHandler(logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, logger, http.StatusOK, map[string]string{
			"name": brand.Name, "slug": brand.Slug, "command": brand.Gateway,
			"version": version, "proto_package": brand.ProtoPackage, "otel_namespace": brand.OTelNamespace,
		})
	}
}

// writeJSON answers one document. A write that fails has nobody left to tell:
// the status line is already sent, so the error goes to the log.
func writeJSON(w http.ResponseWriter, logger *slog.Logger, status int, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "cannot encode the answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(append(raw, '\n')); err != nil {
		logger.Debug("answer not delivered", "err", err)
	}
}

// withSignedRuns adds to the runs member what a signed runs directory
// counted, under signed; elsewhere it is runs as it was.
func (p *plane) withSignedRuns(runs map[string]any) map[string]any {
	if p.runsDir.Signed() {
		runs["signed"] = p.runsDir.SignedCounts()
	}
	return runs
}
