package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/guardana/control/adapters/otel"
	"github.com/guardana/control/internal/checkpointlog"
	"github.com/guardana/control/internal/files"
	"github.com/guardana/control/internal/trailfile"
)

// logsPath is where OTLP/HTTP sends logs, and the one path collect answers.
const logsPath = "/v1/logs"

// The collector's HTTP bounds. A request is one batch the exporter holds
// until it is answered, and an answer waits on the file's sync.
const (
	collectReadHeaderTimeout = 10 * time.Second
	collectReadTimeout       = time.Minute
	collectIdleTimeout       = 2 * time.Minute
	collectShutdown          = 10 * time.Second
)

// The collector's byte bounds when not told: a segment is sealed at
// defaultSegmentBytes, and appends are refused once the segments not pruned
// hold defaultMaxBytes.
const (
	defaultSegmentBytes int64 = 64 << 20
	defaultMaxBytes     int64 = 1 << 30
)

const collectForm = "--listen unix:///<path> --dir <dir> --tenant <id> --project <id> --credential-file <file> " +
	"[--segment-bytes <n>] [--max-bytes <n>]"

// collectorConfig is what a collector keeps and whom it takes it from.
type collectorConfig struct {
	dir, tenant, project   string
	cred                   otel.Credential
	segmentBytes, maxBytes int64
}

func declareCollect(flags *flag.FlagSet) commandFunc {
	listen := flags.String("listen", "", "unix:///<path>, the path escaped as in a URL, a socket created there that a plane reaches with "+
		"export.collector_uid set to this account")
	dir := flags.String("dir", "", "the directory of trail segments to append what arrives to, created when absent")
	tenant := flags.String("tenant", "", "the tenant the trail is bound to; an event of another is refused")
	project := flags.String("project", "", "the project the trail is bound to; an event of another is refused")
	credFile := flags.String("credential-file", "", "the file holding the credential every request carries as "+
		"Authorization: Bearer <credential>; mode 0600 or narrower, of this account")
	segmentBytes := flags.Int64("segment-bytes", defaultSegmentBytes, "the bytes a segment holds before it is sealed")
	maxBytes := flags.Int64("max-bytes", defaultMaxBytes, "the bytes the segments not pruned may hold; past them "+
		"every request is answered 503 until an operator prunes, and nothing is pruned automatically")
	return func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
		for _, f := range []struct{ value, name, says string }{
			{*listen, "listen", "the unix socket to listen on"},
			{*dir, "dir", "the directory of trail segments to append to"},
			{*tenant, "tenant", "the tenant the trail is bound to"},
			{*project, "project", "the project the trail is bound to"},
			{*credFile, "credential-file", "the file holding the credential every request carries"},
		} {
			if f.value == "" {
				writeLine(stderr, flags.Name()+": --"+f.name+" names "+f.says)
				return exitUsage
			}
		}
		if len(args) > 0 {
			writeLine(stderr, flags.Name()+": unexpected argument "+oneLine(args[0]))
			return exitUsage
		}
		if err := checkBounds(*segmentBytes, *maxBytes); err != nil {
			writeLine(stderr, flags.Name()+": "+err.Error())
			return exitUsage
		}
		cred, err := readCredential(*credFile)
		if err != nil {
			return fail(stderr, "collect", fmt.Errorf("--credential-file %w", err))
		}
		return collect(ctx, *listen, collectorConfig{dir: *dir, tenant: *tenant, project: *project, cred: cred,
			segmentBytes: *segmentBytes, maxBytes: *maxBytes}, stdout, stderr)
	}
}

// checkBounds refuses a segment bound below the largest request a plane
// sends, so no one request goes alone into a segment past it and leaves a
// full log with nothing sealed to prune, and a log bound below twice it.
func checkBounds(segmentBytes, maxBytes int64) error {
	switch {
	case segmentBytes < otel.MaxRequestBytes:
		return fmt.Errorf("--segment-bytes is at least %d, the largest request a plane sends", otel.MaxRequestBytes)
	case maxBytes/2 < segmentBytes:
		return fmt.Errorf("--max-bytes is at least twice --segment-bytes, so a full log holds a sealed segment to prune")
	}
	return nil
}

// readCredential reads the credential a collector requires from a file of
// this account that the group and others cannot read. One line ending is
// taken off its end, as an editor or echo leaves one.
func readCredential(path string) (otel.Credential, error) {
	raw, err := files.ReadOwned(path, otel.MaxCredentialBytes+2, 0o077, os.Geteuid())
	if err != nil {
		return otel.Credential{}, fmt.Errorf("%s: %w", strconv.Quote(path), err)
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	cred, err := otel.NewCredential(token)
	if err != nil {
		return otel.Credential{}, fmt.Errorf("%s: %w", strconv.Quote(path), err)
	}
	return cred, nil
}

// collect receives OTLP/HTTP logs on a unix socket and appends the evidence
// each one carries to the trail segments in cfg.dir, until ctx ends. A plane
// sends only to a collector of the account it names; the credential keeps
// any other local account from writing to the trail or filling its bound.
func collect(ctx context.Context, listen string, cfg collectorConfig, stdout, stderr io.Writer) int {
	ln, err := collectListener(listen)
	if err != nil {
		return fail(stderr, "collect", err)
	}
	c, err := startCollector(ln, cfg, stderr)
	if err != nil {
		return fail(stderr, "collect", fmt.Errorf("--dir %w", err))
	}
	if _, err := fmt.Fprintf(stdout, "collect: listening on %s\ncollect: appending to %s for tenant %s, project %s\n"+
		"collect: a plane sends here with export.endpoint: %s, %s and "+
		"export.headers.Authorization: Bearer <the credential>\n",
		c.url, oneLine(logName(cfg.dir)), shown(cfg.tenant), shown(cfg.project), c.url, c.planeSetting); err != nil {
		return fail(stderr, "collect", errors.Join(fmt.Errorf("writing to standard output: %w", err), c.stop()))
	}
	select {
	case err := <-c.served:
		return fail(stderr, "collect", c.serveFailed(err, collectShutdown))
	case <-ctx.Done():
	}
	if err := c.stop(); err != nil {
		return fail(stderr, "collect", err)
	}
	return exitOK
}

// collector is a collect serving on a listener it was handed: the server,
// the trail and the checkpoint log it appends to, the URL a plane sends to, its path escaped as
// a plane's export.endpoint reads it, and what Serve returned once it stops.
type collector struct {
	srv   *http.Server
	trail io.Closer
	url   string
	// planeSetting is the key beside export.endpoint a plane needs to send
	// here.
	planeSetting string
	served       chan error
}

// startCollector opens the trail segments in cfg.dir and serves ln, a unix
// socket, until stop. It takes ln over: a refusal closes it, and names the
// directory.
func startCollector(ln net.Listener, cfg collectorConfig, stderr io.Writer) (*collector, error) {
	if ln.Addr().Network() != "unix" {
		return nil, errors.Join(errors.New("a collector serves a unix socket only"), ln.Close())
	}
	w, err := trailfile.OpenLog(trailfile.LogConfig{Dir: cfg.dir, Tenant: cfg.tenant, Project: cfg.project,
		SegmentBytes: cfg.segmentBytes, MaxBytes: cfg.maxBytes})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", strconv.Quote(logName(cfg.dir)), err), ln.Close())
	}
	cps, err := checkpointlog.Open(checkpointlog.Config{Dir: logName(cfg.dir),
		Binding: checkpointlog.Binding{Tenant: cfg.tenant, Project: cfg.project}})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", strconv.Quote(checkpointlog.DirOf(logName(cfg.dir))), err), w.Close(), ln.Close())
	}
	log := slog.New(printableLog(slog.NewTextHandler(stderr, nil)))
	receiver, err := otel.NewReceiver(w, log, cfg.cred, otel.WithCheckpoints(newCollectedCheckpoints(cps, log)))
	if err != nil {
		return nil, errors.Join(err, cps.Close(), w.Close(), ln.Close())
	}
	mux := http.NewServeMux()
	mux.Handle(logsPath, receiver)
	c := &collector{
		srv: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: collectReadHeaderTimeout,
			ReadTimeout:       collectReadTimeout,
			IdleTimeout:       collectIdleTimeout,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		},
		trail:        closers{w, cps},
		url:          (&url.URL{Scheme: "unix", Path: ln.Addr().String()}).String(),
		planeSetting: "export.collector_uid: " + strconv.Itoa(os.Geteuid()),
		served:       make(chan error, 1),
	}
	go func() { c.served <- c.srv.Serve(ln) }()
	return c, nil
}

// stop waits for the requests in flight, each of which answers only after
// the trail holds its records or refuses them, and closes the trail, for
// collectShutdown in all.
func (c *collector) stop() error { return c.stopWithin(collectShutdown) }

// stopWithin is stop bounded by wait.
func (c *collector) stopWithin(wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	err := c.srv.Shutdown(ctx)
	if err != nil {
		err = fmt.Errorf("stopping: %w", err)
	}
	return errors.Join(err, c.closeTrail(ctx, wait))
}

// serveFailed closes the trail once the server stopped serving on its own,
// served, bounded by wait as a stop is.
func (c *collector) serveFailed(served error, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return errors.Join(served, c.closeTrail(ctx, wait))
}

// closeTrail closes the trail until ctx, of wait, ends. An append waiting on
// the disk holds the trail, so a close not done by then is reported and left
// to the process's exit; the request it serves was not answered, and is sent
// again.
func (c *collector) closeTrail(ctx context.Context, wait time.Duration) error {
	closed := make(chan error, 1)
	go func() { closed <- c.trail.Close() }()
	select {
	case err := <-closed:
		return err
	case <-ctx.Done():
		return fmt.Errorf("stopping: the trail was not closed within %s, as an append still waits on the disk", wait)
	}
}

// closers closes each in turn and joins what they return.
type closers []io.Closer

func (cs closers) Close() error {
	var errs []error
	for _, c := range cs {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

// collectedCheckpoints is the collector's checkpoint log as its receiver
// appends to it: each line kept byte for byte, or refused for good when it
// is no checkpoint of the collector's tenant and project. A plane sends at
// least once, so a line whose envelope is held already, in any spelling, is
// skipped and counted; a line of a sequence held with another envelope is a
// fork, kept so a verifier reads it, and counted. A line at or below what a prune removed of its plane is skipped
// and counted too: the log no longer holds what it would be told against.
type collectedCheckpoints struct {
	log                       *checkpointlog.Log
	logger                    *slog.Logger
	duplicates, forks, pruned *atomic.Uint64
}

func newCollectedCheckpoints(log *checkpointlog.Log, logger *slog.Logger) collectedCheckpoints {
	return collectedCheckpoints{log: log, logger: logger, duplicates: new(atomic.Uint64), forks: new(atomic.Uint64),
		pruned: new(atomic.Uint64)}
}

func (c collectedCheckpoints) AppendCheckpoints(ctx context.Context, lines [][]byte) error {
	for _, line := range lines {
		kept, err := c.log.Keep(ctx, line)
		switch {
		case errors.Is(err, checkpointlog.ErrLine) || errors.Is(err, checkpointlog.ErrBinding):
			return fmt.Errorf("%w: %w", otel.ErrSinkRefused, err)
		case err != nil:
			return err
		}
		c.note(kept, line)
	}
	return nil
}

// note logs and counts a line skipped as one held or pruned, or kept as a
// fork.
func (c collectedCheckpoints) note(kept checkpointlog.Kept, line []byte) {
	if kept == checkpointlog.KeptNew {
		return
	}
	e, _ := checkpointlog.Parse(line)
	switch kept {
	case checkpointlog.KeptDuplicate:
		c.logger.Info("collect: a checkpoint held already was sent again and skipped",
			"plane", e.Plane, "sequence", e.Sequence, "checkpoint_duplicates", c.duplicates.Add(1))
	case checkpointlog.KeptPruned:
		c.logger.Warn("collect: a checkpoint at or below what a prune removed of its plane was skipped; a fork of it is not kept",
			"plane", e.Plane, "sequence", e.Sequence, "checkpoint_pruned_resends", c.pruned.Add(1))
	case checkpointlog.KeptFork:
		c.logger.Warn("collect: a checkpoint forks one held with the same sequence; both are kept, so a verifier reads the fork",
			"plane", e.Plane, "sequence", e.Sequence, "checkpoint_forks", c.forks.Add(1))
	}
}
