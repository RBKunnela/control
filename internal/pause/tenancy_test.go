package pause_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guardana/control/internal/pause"
)

// The plane every test here reads as, and the two that differ from it in one
// member each.
var (
	ordersPlane  = pause.Tenancy{Tenant: "acme", Project: "orders"}
	billingPlane = pause.Tenancy{Tenant: "acme", Project: "billing"}
	globexPlane  = pause.Tenancy{Tenant: "globex", Project: "orders"}
)

// fileOf is a version 5 file of tenant and project with entries, as an
// operator's file spells it.
func fileOf(tenant, project string, entries ...string) string {
	return `{"schema_version":"5","tenant":"` + tenant + `","project":"` + project + `","entries":[` + strings.Join(entries, ",") + `]}`
}

// TestAPauseFileOfAnotherTenantOrProjectIsUnknown: a version 5 file is taken
// only by the plane of the tenant and project it names. A plane of another
// project, or of another tenant, reads it as unknown with that cause and
// serves none of its entries.
func TestAPauseFileOfAnotherTenantOrProjectIsUnknown(t *testing.T) {
	path := dirWith(t, fileOf("acme", "orders", entryJSON("a", globalScope, "")), 0o600)
	if s := pause.Read(path, ordersPlane, at(), interval); s.State() != pause.Paused || len(s.Entries()) != 1 {
		t.Fatalf("the plane of acme/orders reads its own file as %s with %d entries, want paused with 1", s.State(), len(s.Entries()))
	}
	for name, plane := range map[string]pause.Tenancy{"another project": billingPlane, "another tenant": globexPlane, "no tenancy": {}} {
		s := pause.Read(path, plane, at(), interval)
		if s.State() != pause.Unknown || s.Cause() != pause.CauseOtherScope || len(s.Entries()) != 0 {
			t.Errorf("%s: read as %s, cause %q, %d entries; want unknown, %q, none", name, s.State(), s.Cause(), len(s.Entries()), pause.CauseOtherScope)
		}
	}
}

// sharedRun is the run id both planes of the next test run under.
const sharedRun = "run-0123456789abcdef0123456789abcdef"

// TestTwoOperatorsWithOverlappingRunsPauseOnlyTheirOwnProject: two planes of
// acme, one per project, run a run of one id and read one pause path. The
// billingPlane operator's pause of that run is taken by the billingPlane plane alone;
// the ordersPlane plane reads the file as unknown and never as a pause of its own
// run.
func TestTwoOperatorsWithOverlappingRunsPauseOnlyTheirOwnProject(t *testing.T) {
	path := dirWith(t, fileOf("acme", "billing"), 0o600)
	if err := pause.Add(context.Background(), path, pause.Entry{ID: "r", Scope: pause.Scope{Kind: pause.ScopeRun, ID: sharedRun}, CreatedAt: at()}); err != nil {
		t.Fatal(err)
	}
	run := pause.Vouched{Run: sharedRun}
	if s := pause.Read(path, billingPlane, at(), interval); !s.Covers("tool", "orders", "refund", run) {
		t.Fatalf("the billingPlane plane reads its own pause of the run as %s, covering nothing", s.State())
	}
	s := pause.Read(path, ordersPlane, at(), interval)
	if s.State() != pause.Unknown || s.Covers("tool", "orders", "refund", run) {
		t.Errorf("the orders plane reads the billing pause as %s, covering its run %v; want unknown", s.State(), s.Covers("tool", "orders", "refund", run))
	}
}

// TestAVersion1Or2FileIsRefusedNamingPauseInit: a file of a version that
// names no tenant or project is no pause state a plane can read; the refusal
// names the command that carries it.
func TestAVersion1Or2FileIsRefusedNamingPauseInit(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		body := `{"schema_version":"` + version + `","entries":[` + entryJSON("a", globalScope, "") + `]}`
		_, err := pause.Parse([]byte(body))
		if !errors.Is(err, pause.ErrVersion) || !strings.Contains(err.Error(), "pause init --tenant <t> --project <p> <file>") {
			t.Errorf("version %s: Parse = %v; want ErrVersion naming pause init --tenant --project", version, err)
		}
		s := pause.Read(dirWith(t, body, 0o600), ordersPlane, at(), interval)
		if s.State() != pause.Unknown || s.Cause() != pause.CauseVersion || !strings.Contains(s.Detail(), "pause init --tenant") {
			t.Errorf("version %s: read as %s, cause %q, detail %q; want unknown naming pause init", version, s.State(), s.Cause(), s.Detail())
		}
		if _, err := pause.List(dirWith(t, body, 0o600)); !errors.Is(err, pause.ErrVersion) {
			t.Errorf("version %s: List = %v; want ErrVersion", version, err)
		}
	}
}

// TestTheUnsignedAndSignedVersionsAreDistinct: the unsigned file is version
// 5 and the signed one 4, with 3 its carried version; an unsigned document
// naming a signed version, or one between, is refused, never read.
func TestTheUnsignedAndSignedVersionsAreDistinct(t *testing.T) {
	if pause.SchemaVersion != "5" || pause.SignedVersion != "4" {
		t.Fatalf("the unsigned version is %q and the signed %q, want 5 and 4", pause.SchemaVersion, pause.SignedVersion)
	}
	for _, version := range []string{"3", "4", "6"} {
		body := `{"schema_version":"` + version + `","tenant":"acme","project":"orders","entries":[]}`
		if _, err := pause.Parse([]byte(body)); !errors.Is(err, pause.ErrVersion) {
			t.Errorf("an unsigned document of version %s: %v; want ErrVersion", version, err)
		}
	}
}

// TestAVersion5FileNamesItsTenancy: a version 5 file without its tenant or
// project, or with one outside the identifier rule, is malformed; a written
// file reads back with the tenancy it was made for.
func TestAVersion5FileNamesItsTenancy(t *testing.T) {
	for name, body := range map[string]string{
		"no tenant":       `{"schema_version":"5","project":"orders","entries":[]}`,
		"no project":      `{"schema_version":"5","tenant":"acme","entries":[]}`,
		"an empty tenant": `{"schema_version":"5","tenant":"","project":"orders","entries":[]}`,
		"a spaced tenant": `{"schema_version":"5","tenant":" acme","project":"orders","entries":[]}`,
	} {
		if _, err := pause.Parse([]byte(body)); !errors.Is(err, pause.ErrMalformed) {
			t.Errorf("%s: %v; want ErrMalformed", name, err)
		}
	}
	out, err := pause.Marshal(pause.Unsigned{Tenancy: billingPlane})
	if err != nil {
		t.Fatal(err)
	}
	back, err := pause.Parse(out)
	if err != nil || back.Tenancy != billingPlane || !strings.Contains(string(out), `"schema_version": "5"`) {
		t.Errorf("a written file reads back as %+v, %v from %s", back, err, out)
	}
	if _, err := pause.Marshal(pause.Unsigned{}); !errors.Is(err, pause.ErrMalformed) {
		t.Errorf("a document of no tenancy was written: %v", err)
	}
}

// TestPauseInitCarriesAFileThatNamesNoTenancy: init over a version 1 or 2
// file rewrites it as version 5 of the tenancy given with every entry it
// held, so the upgrade lifts no pause.
func TestPauseInitCarriesAFileThatNamesNoTenancy(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		path := dirWith(t, `{"schema_version":"`+version+`","entries":[`+entryJSON("a", globalScope, "")+","+entryJSON("b", providerScope, "")+`]}`, 0o600)
		done, err := pause.Init(context.Background(), path, ordersPlane)
		if err != nil || done != (pause.Initialized{Carried: version, Entries: 2}) {
			t.Fatalf("version %s: Init = %+v, %v; want carried with 2 entries", version, done, err)
		}
		s := pause.Read(path, ordersPlane, at(), interval)
		if got := s.Entries(); s.State() != pause.Paused || len(got) != 2 || got[0].ID != "a" || got[1].Scope != (pause.Scope{Kind: "provider", Provider: "orders"}) {
			t.Errorf("version %s carried reads as %s with %+v", version, s.State(), got)
		}
	}
}

// TestPauseInitRefusesAVersion5FileAndNeedsATenancy: init over a version 5
// file refuses with ErrExists naming the version and changes nothing; a new
// file reads clear; a tenancy without a project is refused.
func TestPauseInitRefusesAVersion5FileAndNeedsATenancy(t *testing.T) {
	ctx := context.Background()
	path := dirWith(t, fileOf("acme", "billing"), 0o600)
	before, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pause.Init(ctx, path, ordersPlane); !errors.Is(err, pause.ErrExists) || !strings.Contains(err.Error(), "of version 5, which names its tenant and project") {
		t.Errorf("Init over a version 5 file: %v; want ErrExists naming its version", err)
	}
	if after, err := os.ReadFile(filepath.Clean(path)); err != nil || string(after) != string(before) {
		t.Errorf("a refused Init changed the file: %v", err)
	}
	fresh := filepath.Join(filepath.Dir(path), "new.json")
	if done, err := pause.Init(ctx, fresh, ordersPlane); err != nil || done != (pause.Initialized{}) {
		t.Errorf("Init of a new file = %+v, %v", done, err)
	}
	if s := pause.Read(fresh, ordersPlane, at(), interval); s.State() != pause.Clear {
		t.Errorf("a new file reads as %s, %q", s.State(), s.Detail())
	}
	if _, err := pause.Init(ctx, filepath.Join(filepath.Dir(path), "none.json"), pause.Tenancy{Tenant: "acme"}); !errors.Is(err, pause.ErrMalformed) {
		t.Errorf("Init of no project: %v; want ErrMalformed", err)
	}
}

// TestAWriteKeepsTheFilesTenancy: add and remove write version 5 of the
// tenancy the file names, and List says it.
func TestAWriteKeepsTheFilesTenancy(t *testing.T) {
	ctx := context.Background()
	path := dirWith(t, fileOf("acme", "billing"), 0o600)
	if err := pause.Add(ctx, path, pause.Entry{ID: "g", Scope: pause.Scope{Kind: pause.ScopeGlobal}, CreatedAt: at()}); err != nil {
		t.Fatal(err)
	}
	if err := pause.Remove(ctx, path, "g"); err != nil {
		t.Fatal(err)
	}
	l, err := pause.List(path)
	if err != nil || l.Tenancy != billingPlane || l.Signed != nil {
		t.Errorf("List = %+v, %v; want the file of acme/billing", l, err)
	}
	if err := pause.Add(ctx, dirWith(t, docJSONVersion("2"), 0o600), pause.Entry{ID: "g", Scope: pause.Scope{Kind: pause.ScopeGlobal}, CreatedAt: at()}); !errors.Is(err, pause.ErrVersion) {
		t.Errorf("Add to a version 2 file: %v; want ErrVersion", err)
	}
}

func docJSONVersion(version string) string {
	return `{"schema_version":"` + version + `","entries":[]}`
}

// carriedBackup is a backup of a version 2 pause file holding one entry.
var carriedBackup = []byte(`{"schema_version":"2","entries":[` + entryJSON("p", globalScope, "") + `]}`)

// TestARestoreCarriesAVersion2Backup: a backup of
// version 2 is merged as entries of the plane's tenancy, into a missing file
// or its own.
func TestARestoreCarriesAVersion2Backup(t *testing.T) {
	ctx := context.Background()
	backup := carriedBackup
	missing := filepath.Join(filepath.Dir(dirWith(t, fileOf("acme", "orders"), 0o600)), "restored.json")
	if n, err := pause.Merge(ctx, missing, ordersPlane, backup); err != nil || n != 1 {
		t.Fatalf("Merge of a version 2 backup into a missing file: %d, %v", n, err)
	}
	if l, err := pause.List(missing); err != nil || l.Tenancy != ordersPlane || len(l.Entries) != 1 {
		t.Errorf("the restored file lists %+v, %v; want acme/orders with one entry", l, err)
	}
	own := dirWith(t, fileOf("acme", "orders"), 0o600)
	if n, err := pause.Merge(ctx, own, ordersPlane, []byte(fileOf("acme", "orders", entryJSON("q", globalScope, "")))); err != nil || n != 1 {
		t.Errorf("Merge of a backup of the plane's own tenancy: %d, %v", n, err)
	}
}

// TestARestoreRefusesAnotherTenancy: a backup or a live file of another
// tenancy is refused, writing nothing.
func TestARestoreRefusesAnotherTenancy(t *testing.T) {
	ctx := context.Background()
	backup := carriedBackup
	for name, c := range map[string]struct {
		live   string
		backup []byte
	}{
		"a backup of another project": {fileOf("acme", "orders"), []byte(fileOf("acme", "billing", entryJSON("q", globalScope, "")))},
		"a backup of another tenant":  {fileOf("acme", "orders"), []byte(fileOf("globex", "orders", entryJSON("q", globalScope, "")))},
		"a live file of another":      {fileOf("acme", "billing"), backup},
	} {
		path := dirWith(t, c.live, 0o600)
		if err := pause.CheckMerge(ctx, path, ordersPlane, c.backup); !errors.Is(err, pause.ErrOtherTenancy) {
			t.Errorf("%s: CheckMerge = %v; want ErrOtherTenancy", name, err)
		}
		if _, err := pause.Merge(ctx, path, ordersPlane, c.backup); !errors.Is(err, pause.ErrOtherTenancy) {
			t.Errorf("%s: Merge = %v; want ErrOtherTenancy", name, err)
		}
		if after, err := os.ReadFile(filepath.Clean(path)); err != nil || string(after) != c.live {
			t.Errorf("%s: a refused merge changed the file: %v", name, err)
		}
	}
}

// TestAPollerOfAnUnsignedFileNeedsTheTenancy: with no judge, a poller asked
// for with no tenant or no project is refused before it reads.
func TestAPollerOfAnUnsignedFileNeedsTheTenancy(t *testing.T) {
	path := dirWith(t, fileOf("acme", "orders"), 0o600)
	for name, tenancy := range map[string]pause.Tenancy{"none": {}, "no project": {Tenant: "acme"}} {
		if p, err := pause.Open(pause.Options{Path: path, Tenancy: tenancy, Interval: interval, Clock: at}); !errors.Is(err, pause.ErrOptions) || p != nil {
			t.Errorf("%s: Open = %v, %v; want ErrOptions", name, p, err)
		}
	}
	if _, err := pause.Open(pause.Options{Path: path, Tenancy: ordersPlane, Interval: interval, Clock: at}); err != nil {
		t.Errorf("Open of the plane's own file: %v", err)
	}
}

// TestReadUnsignedV2ReadsOnlyTheCarriedVersions: the reader a carry uses
// takes versions 1 and 2 with their entries and refuses 5, which Parse reads,
// and every other version.
func TestReadUnsignedV2ReadsOnlyTheCarriedVersions(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		doc, read, err := pause.ReadUnsignedV2([]byte(`{"schema_version":"` + version + `","entries":[` + entryJSON("a", globalScope, "") + `]}`))
		if err != nil || read != version || len(doc.Entries) != 1 || doc.Entries[0].ID != "a" {
			t.Errorf("version %s: %+v, %q, %v", version, doc, read, err)
		}
	}
	for _, body := range []string{fileOf("acme", "orders"), docJSONVersion("3"), docJSONVersion("4")} {
		if _, _, err := pause.ReadUnsignedV2([]byte(body)); !errors.Is(err, pause.ErrVersion) {
			t.Errorf("%s: %v; want ErrVersion", body, err)
		}
	}
}
