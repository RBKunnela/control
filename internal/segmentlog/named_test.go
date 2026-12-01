package segmentlog

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guardana/control/internal/recordlog"
)

// TestALogIDWritesManifestVersion02: a writer given a log id makes a log
// whose manifest is of version 0.2 holding it; one given none makes 0.1,
// and neither opens the other's.
func TestALogIDWritesManifestVersion02(t *testing.T) {
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Manifest().LogID; got != "log-1" {
		t.Errorf("the writer's manifest names log id %q, want log-1", got)
	}
	_ = l.Close()
	raw, err := os.ReadFile(filepath.Join(named.Dir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":"` + ManifestFormat + `","version":"0.2","tenant_id":"t1","project_id":"p1","log_id":"log-1","kind":"notes","dropped":0,"segments":[]}` + "\n"
	if string(raw) != want {
		t.Errorf("the manifest is %s, want %s", raw, want)
	}
	plain := config(logDir(t), 8, 64)
	openLog(t, plain)
	raw, err = os.ReadFile(filepath.Join(plain.Dir, ManifestName))
	if err != nil || !bytes.Contains(raw, []byte(`"version":"0.1"`)) || bytes.Contains(raw, []byte("log_id")) {
		t.Errorf("a log made with no log id: %s, %v", raw, err)
	}
}

// TestAWriterOpensALogOfItsOwnVersion: a writer given no log id refuses a
// named log and one given an id a log named by none; a named log keeps the
// id it was made with; an id that is no identifier is refused.
func TestAWriterOpensALogOfItsOwnVersion(t *testing.T) {
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	plain := config(logDir(t), 8, 64)
	_ = openLog(t, plain).Close()
	unnamed := named
	unnamed.LogID, unnamed.LogKind = "", ""
	if l, err := openKind(unnamed); l != nil || !errors.Is(err, ErrVersion) {
		t.Errorf("a writer with no log id of a named log: %v, %v; want ErrVersion", l, err)
	}
	other := plain
	other.LogID, other.LogKind = "log-2", "notes"
	if l, err := openKind(other); l != nil || !errors.Is(err, ErrVersion) {
		t.Errorf("a writer with a log id of a log named by none: %v, %v; want ErrVersion", l, err)
	}
	again := named
	again.LogID = "log-3"
	l, err = openKind(again)
	if err != nil {
		t.Fatalf("a writer with a new log id of a named log: %v", err)
	}
	if got := l.Manifest().LogID; got != "log-1" {
		t.Errorf("a log opened again names log id %q, want the log-1 it was made with", got)
	}
	_ = l.Close()
	bad := config(logDir(t), 8, 64)
	bad.LogID, bad.LogKind = " log-1", "notes"
	if l, err := openKind(bad); l != nil || !errors.Is(err, ErrConfig) {
		t.Errorf("a log id that is no identifier: %v, %v; want ErrConfig", l, err)
	}
}

// TestAReaderAskingAnotherLogIDIsRefused: a reader given no log id reads a
// named log when it reads any kind, and one asking another id is refused.
func TestAReaderAskingAnotherLogIDIsRefused(t *testing.T) {
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	rc := readConfig(named.Dir)
	rc.AnyKind = true
	if r, err := Inspect(rc); err != nil || r.Manifest().LogID != "log-1" {
		t.Errorf("a reader with no log id: %v", err)
	}
	rc.AnyKind, rc.LogID = false, "log-2"
	if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrBinding) {
		t.Errorf("a reader asking another log id: %v, %v; want ErrBinding", r, err)
	}
}

// TestManifest02IsReadInItsOneSpelling: a 0.2 manifest without its log id or
// its kind, a 0.1 manifest with either, an empty one, one out of place and
// one no identifier is are each refused; the one spelling is read.
func TestManifest02IsReadInItsOneSpelling(t *testing.T) {
	head := `{"format":"` + ManifestFormat + `",`
	good := head + `"version":"0.2","tenant_id":"t1","project_id":"p1","log_id":"log-1","kind":"notes","dropped":0,"segments":[]}` + "\n"
	if m, err := decodeManifest([]byte(good)); err != nil || m.logID != "log-1" {
		t.Fatalf("the one spelling: %+v, %v", m, err)
	}
	for name, raw := range map[string]string{
		"0.2 without log_id":   strings.Replace(good, `"log_id":"log-1",`, "", 1),
		"0.2 with log_id \"\"": strings.Replace(good, `"log-1"`, `""`, 1),
		"0.1 with log_id":      strings.Replace(good, `"0.2"`, `"0.1"`, 1),
		"log_id out of place":  strings.Replace(strings.Replace(good, `"log_id":"log-1",`, "", 1), `"segments":[]`, `"segments":[],"log_id":"log-1"`, 1),
		"log_id not an id":     strings.Replace(good, `"log-1"`, `"log-1 "`, 1),
		"version 0.3":          strings.Replace(good, `"0.2"`, `"0.3"`, 1),
		"0.2 without kind":     strings.Replace(good, `"kind":"notes",`, "", 1),
		"0.2 with kind \"\"":   strings.Replace(good, `"notes"`, `""`, 1),
		"kind out of place":    strings.Replace(strings.Replace(good, `"kind":"notes",`, "", 1), `"log_id"`, `"kind":"notes","log_id"`, 1),
		"kind not an id":       strings.Replace(good, `"notes"`, `"notes "`, 1),
		"0.1 with kind":        strings.Replace(strings.Replace(good, `"0.2"`, `"0.1"`, 1), `"log_id":"log-1",`, "", 1),
	} {
		if _, err := decodeManifest([]byte(raw)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// TestALogIDFoldsIntoTheSegmentKey: two logs holding the same line in their
// first segment answer for their own key alone, and a log named by none for
// the key SegmentKey makes.
func TestALogIDFoldsIntoTheSegmentKey(t *testing.T) {
	logs := map[string]recordlog.Log{}
	for _, id := range []string{"log-1", "log-2", ""} {
		cfg := config(logDir(t), 8, 64)
		cfg.LogID = id
		if id != "" {
			cfg.LogKind = "notes"
		}
		l, err := openKind(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		mustAppend(t, l, "aaa")
		logs[id] = l
	}
	first := sum("aaa")
	for id, l := range logs {
		for asked := range logs {
			got := l.Locate(recordlog.LogSegmentKey(asked, 1, first)).State()
			if want := map[bool]State{true: StateLive, false: StateUnknown}[asked == id]; got != want {
				t.Errorf("log %q asked for the key of log %q: %v, want %v", id, asked, got, want)
			}
		}
	}
	if recordlog.LogSegmentKey("", 1, first) != recordlog.SegmentKey(1, first) {
		t.Error("a log named by none keys its segments otherwise than SegmentKey")
	}
}

// TestPruneTakesALogOfAnyConsumer: Prune holds the log as its writer, so a
// writer holding it refuses the prune, and prunes it as the manifest names
// it, without a consumer's opener.
func TestPruneTakesALogOfAnyConsumer(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	cfg.LogID, cfg.LogKind = "log-1", "notes"
	l, err := openKind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, l, "aaa", "bbb")
	mustAppend(t, l, "ccc")
	if _, err := Prune(cfg.Dir, 1, 1<<10, clockAt(1_800_000_100)); !errors.Is(err, ErrLocked) {
		t.Errorf("a prune while the writer holds the log: %v, want ErrLocked", err)
	}
	_ = l.Close()
	p, err := Prune(cfg.Dir, 1, 1<<10, clockAt(1_800_000_100))
	if err != nil {
		t.Fatal(err)
	}
	if p.Before.Retained != 12 || p.After.Retained != 4 || p.After.LogID != "log-1" || p.After.Segments[0].State != StatePruned {
		t.Errorf("the prune left %+v from %+v", p.After, p.Before)
	}
	if _, err := Prune(cfg.Dir, 2, 1<<10, time.Now); !errors.Is(err, ErrPrune) {
		t.Errorf("a prune of the live segment: %v, want ErrPrune", err)
	}
}

// TestALogOfAnotherKindIsRefused: a writer of another kind of record is
// refused a named log, as is a reader given another kind or one reading a
// log named by none.
func TestALogOfAnotherKindIsRefused(t *testing.T) {
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	other := named
	other.LogKind = "memos"
	if l, err := openKind(other); l != nil || !errors.Is(err, ErrLogKind) ||
		!strings.Contains(err.Error(), `"memos"`) || !strings.Contains(err.Error(), `"notes"`) {
		t.Errorf("a writer of memos over a log of notes: %v, %v; want ErrLogKind naming both", l, err)
	}
	rc := readConfig(named.Dir)
	rc.LogKind = "memos"
	if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrLogKind) {
		t.Errorf("a reader of memos over a log of notes: %v, %v; want ErrLogKind", r, err)
	}
	plain := config(logDir(t), 8, 64)
	_ = openLog(t, plain).Close()
	rc = readConfig(plain.Dir)
	rc.LogKind = "notes"
	if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrLogKind) {
		t.Errorf("a reader of notes over a log named by none: %v, %v; want ErrLogKind", r, err)
	}
}

// TestAReaderGivenNeitherReadsOnlyALogNamedByNone: a reader given neither a
// log id nor a kind reads a log named by none and refuses a named one,
// unless it reads any kind.
func TestAReaderGivenNeitherReadsOnlyALogNamedByNone(t *testing.T) {
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	rc := readConfig(named.Dir)
	if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrLogKind) || !strings.Contains(err.Error(), `"notes"`) {
		t.Errorf("a reader given no log id and no kind over a log of notes: %v, %v; want ErrLogKind naming it", r, err)
	}
	rc.AnyKind = true
	if r, err := Inspect(rc); err != nil || r.Manifest().LogKind != "notes" {
		t.Errorf("a reader of any kind: %v", err)
	}
	plain := config(logDir(t), 8, 64)
	_ = openLog(t, plain).Close()
	rc = readConfig(plain.Dir)
	for _, anyKind := range []bool{false, true} {
		rc.AnyKind = anyKind
		if r, err := Inspect(rc); err != nil || r.Manifest().LogID != "" {
			t.Errorf("a reader given no log id and no kind, any kind %t, over a log named by none: %v", anyKind, err)
		}
	}
}

// TestAnyKindIsAReadersAlone: any kind asked of a writer, or of a reader
// given a log id or a kind, is refused.
func TestAnyKindIsAReadersAlone(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	w, err := Open(recordlog.Config{Kind: cfg.Kind, Location: cfg.Dir, Tenant: cfg.Tenant, Project: cfg.Project, AnyKind: true,
		Bounds: recordlog.Bounds{SegmentBytes: cfg.SegmentBytes, MaxBytes: cfg.MaxBytes, MaxLineBytes: cfg.MaxLineBytes}, Now: cfg.Now},
		Options{OpenLive: cfg.OpenLive})
	if w != nil || !errors.Is(err, ErrConfig) {
		t.Errorf("a writer of any kind: %v, %v; want ErrConfig", w, err)
	}
	if _, err := os.Stat(cfg.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused writer made its directory: %v", err)
	}
	named := config(logDir(t), 8, 64)
	named.LogID, named.LogKind = "log-1", "notes"
	l, err := openKind(named)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	for name, rc := range map[string]recordlog.Config{"a log id": {LogID: "log-1"}, "a kind": {LogKind: "notes"}} {
		rc.Kind, rc.Location, rc.AnyKind, rc.Bounds = recordlog.KindSegments, named.Dir, true, recordlog.Bounds{MaxLineBytes: 1 << 10}
		if r, err := Inspect(rc); r != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("a reader of any kind given %s: %v, %v; want ErrConfig", name, r, err)
		}
	}
}

// TestAWriterGivesALogIDAndAKindTogether: a writer given a log id with no
// kind, or a kind with no log id, is refused.
func TestAWriterGivesALogIDAndAKindTogether(t *testing.T) {
	for name, cfg := range map[string]settings{"an id alone": {LogID: "log-2"}, "a kind alone": {LogKind: "notes"}} {
		c := config(logDir(t), 8, 64)
		c.LogID, c.LogKind = cfg.LogID, cfg.LogKind
		if l, err := openKind(c); l != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("a writer given %s: %v, %v; want ErrConfig", name, l, err)
		}
	}
}

// TestALogOpenedToPruneHoldsItsLiveFileAsRead: the live file a prune's open
// holds, grown since by another hand, is refused when the log would seal it,
// since the manifest would name bytes the log never read; a live file a
// crash left ending in part of a line refuses the prune's open, which cuts
// nothing.
func TestALogOpenedToPruneHoldsItsLiveFileAsRead(t *testing.T) {
	cfg := config(logDir(t), 8, 64)
	l := openLog(t, cfg)
	mustAppend(t, l, "aaa")
	_ = l.Close()
	cfg.OpenLive = openUnwritten
	held := openLog(t, cfg)
	writeIn(t, cfg.Dir, LiveName, "aaa\nbbb\n")
	if err := held.Seal(); !errors.Is(err, ErrLiveChanged) {
		t.Errorf("a seal of a live file grown since the open = %v, want ErrLiveChanged", err)
	}
	_ = held.Close()
	writeIn(t, cfg.Dir, LiveName, "aaa\nbb")
	if _, err := Prune(cfg.Dir, 1, 1<<10, time.Now); !errors.Is(err, ErrLiveTorn) {
		t.Errorf("a prune over a live file ending in part of a line = %v, want ErrLiveTorn", err)
	}
}
