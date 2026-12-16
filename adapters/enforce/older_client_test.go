package enforce_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/guardana/control/adapters/enforce"
	enforcev1 "github.com/guardana/control/api/gen/go/guardana/control/enforce/v1"
	"github.com/guardana/control/internal/brand"
)

// The paths the clients of the v1alpha1 API call.
var olderPaths = []string{"/enforce/v1alpha1/admit", "/enforce/v1alpha1/complete", "/enforce/v1alpha1/abort"}

var errorCodes = []string{
	"ERROR_CODE_UNSPECIFIED", "ERROR_CODE_UNAUTHENTICATED", "ERROR_CODE_MALFORMED",
	"ERROR_CODE_UNSUPPORTED_VERSION", "ERROR_CODE_HANDLE_UNKNOWN", "ERROR_CODE_HANDLE_SPENT",
	"ERROR_CODE_DUPLICATE_REQUEST", "ERROR_CODE_UNAVAILABLE",
}

var endings = []string{"ENDING_UNSPECIFIED", "ENDING_RECORDED", "ENDING_RECORD_FAILED", "ENDING_UNRECORDED", "ENDING_ABANDONED"}

// olderError is the Error message of the v1alpha1 package as the clients
// that call it were built from: written out here, not derived from v1, so
// that a change to v1's Error cannot carry this copy along with it.
func olderError(t testing.TB) protoreflect.MessageDescriptor {
	t.Helper()
	pkg := brand.OTelNamespace + ".enforce.v1alpha1"
	enum := func(name string, values []string) *descriptorpb.EnumDescriptorProto {
		e := &descriptorpb.EnumDescriptorProto{Name: proto.String(name)}
		for i, v := range values {
			e.Value = append(e.Value, &descriptorpb.EnumValueDescriptorProto{Name: proto.String(v), Number: proto.Int32(int32(i))})
		}
		return e
	}
	field := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type, enumName string) *descriptorpb.FieldDescriptorProto {
		f := &descriptorpb.FieldDescriptorProto{
			Name: proto.String(name), JsonName: proto.String(name), Number: proto.Int32(number),
			Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), Type: kind.Enum(),
		}
		if enumName != "" {
			f.TypeName = proto.String("." + pkg + "." + enumName)
		}
		return f
	}
	file := &descriptorpb.FileDescriptorProto{
		Name:     proto.String("older/enforce_error.proto"),
		Package:  proto.String(pkg),
		Syntax:   proto.String("proto3"),
		EnumType: []*descriptorpb.EnumDescriptorProto{enum("ErrorCode", errorCodes), enum("Ending", endings)},
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("Error"),
			Field: []*descriptorpb.FieldDescriptorProto{
				field("code", 1, descriptorpb.FieldDescriptorProto_TYPE_ENUM, "ErrorCode"),
				field("message", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING, ""),
				field("ending", 3, descriptorpb.FieldDescriptorProto_TYPE_ENUM, "Ending"),
			},
		}},
	}
	fd, err := protodesc.NewFile(file, new(protoregistry.Files))
	if err != nil {
		t.Fatalf("the v1alpha1 Error schema does not build: %v", err)
	}
	return fd.Messages().ByName("Error")
}

// olderRefusal reads an answer as a v1alpha1 client does: anything but 200
// strictly as the v1alpha1 Error body. It returns the code's name and the
// message, or the error a client reports as a malformed answer.
func olderRefusal(t testing.TB, status int, body []byte) (code, message string, err error) {
	t.Helper()
	if status == http.StatusOK {
		return "", "", errors.New("a 200 answer is not a refusal")
	}
	return olderDecode(t, body)
}

// olderDecode decodes body strictly as the v1alpha1 Error.
func olderDecode(t testing.TB, body []byte) (code, message string, err error) {
	t.Helper()
	desc := olderError(t)
	m := dynamicpb.NewMessage(desc)
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, m); err != nil {
		return "", "", err
	}
	if v := desc.Fields().ByName("code").Enum().Values().ByNumber(m.Get(desc.Fields().ByName("code")).Enum()); v != nil {
		code = string(v.Name())
	}
	return code, m.Get(desc.Fields().ByName("message")).String(), nil
}

// olderCall is a call as a v1alpha1 client makes it: an admit to the
// v1alpha1 path, its answer read by olderAnswer.
func olderCall(t testing.TB, r *rig, tool func()) (code, message string, err error) {
	t.Helper()
	status, body := r.post(t, runA, olderPaths[0], admitBody("read_file", `{"path":"a"}`))
	return olderAnswer(t, status, body, tool)
}

// olderAnswer reads an admit's answer strictly as the v1alpha1 Error first.
// A body that is one is a refusal and runs nothing, whatever its status; the
// tool runs only on a 200 whose body is not one.
func olderAnswer(t testing.TB, status int, body []byte, tool func()) (code, message string, err error) {
	t.Helper()
	code, message, err = olderDecode(t, body)
	switch {
	case err == nil:
		return code, message, nil
	case status == http.StatusOK:
		tool()
		return "", "", nil
	}
	return "", "", err
}

// olderVector returns the raw body of the answer vector id.
func olderVector(t *testing.T, id string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(filepath.Join(casesDir, "answers", "vectors.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n")) {
		var v struct {
			ID     string `json:"id"`
			Status int    `json:"status"`
			Raw    string `json:"raw"`
		}
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatal(err)
		}
		if v.ID == id {
			if v.Status != http.StatusNotFound {
				t.Fatalf("vector %s answers %d", id, v.Status)
			}
			return []byte(v.Raw)
		}
	}
	t.Fatalf("no vector %s", id)
	return nil
}

func TestTheV1ErrorIsTheV1alpha1Error(t *testing.T) {
	older := olderError(t)
	now := (&enforcev1.Error{}).ProtoReflect().Descriptor()
	if now.Fields().Len() != older.Fields().Len() {
		t.Fatalf("v1's Error has %d fields, v1alpha1's %d", now.Fields().Len(), older.Fields().Len())
	}
	for i := range older.Fields().Len() {
		o := older.Fields().Get(i)
		n := now.Fields().ByNumber(o.Number())
		if n == nil || n.Name() != o.Name() || n.JSONName() != o.JSONName() || n.Kind() != o.Kind() || n.Cardinality() != o.Cardinality() {
			t.Fatalf("field %d %s is %v in v1", o.Number(), o.Name(), n)
		}
		if o.Kind() == protoreflect.EnumKind {
			sameEnum(t, o.Enum(), n.Enum())
		}
	}
}

func sameEnum(t *testing.T, older, now protoreflect.EnumDescriptor) {
	t.Helper()
	ov, nv := older.Values(), now.Values()
	if older.Name() != now.Name() || ov.Len() != nv.Len() {
		t.Fatalf("enum %s has %d values in v1, %d in v1alpha1", now.FullName(), nv.Len(), ov.Len())
	}
	for j := range ov.Len() {
		if v := nv.ByNumber(ov.Get(j).Number()); v == nil || v.Name() != ov.Get(j).Name() {
			t.Fatalf("enum %s value %d is %v in v1, %s in v1alpha1", now.FullName(), ov.Get(j).Number(), v, ov.Get(j).Name())
		}
	}
}

// TestAV1alpha1ClientReadsTheRefusalOfItsPathsAsARefusal: what the receiver
// answers on each v1alpha1 path is the answer vector every client reads as a
// refusal, and the v1alpha1 Error schema decodes it strictly.
func TestAV1alpha1ClientReadsTheRefusalOfItsPathsAsARefusal(t *testing.T) {
	want := &enforcev1.Error{}
	if err := protojson.Unmarshal(olderVector(t, "admit-refusal-older-version-path"), want); err != nil {
		t.Fatal(err)
	}
	r := newRig(t, defaults())
	for _, path := range olderPaths {
		t.Run(path, func(t *testing.T) {
			status, body := r.post(t, runA, path, admitBody("read_file", `{"path":"a"}`))
			got := refusal(t, status, body, http.StatusNotFound, enforcev1.ErrorCode_ERROR_CODE_UNSUPPORTED_VERSION)
			if !proto.Equal(got, want) {
				t.Fatalf("refused with %v, the vector holds %v", got, want)
			}
			code, message, err := olderRefusal(t, status, body)
			if err != nil || code != "ERROR_CODE_UNSUPPORTED_VERSION" || message != want.GetMessage() {
				t.Fatalf("a v1alpha1 client read %q %q: %v", code, message, err)
			}
		})
	}
	ran := false
	code, _, err := olderCall(t, r, func() { ran = true })
	if ran || err != nil || code != "ERROR_CODE_UNSUPPORTED_VERSION" {
		t.Fatalf("a v1alpha1 client ran the tool %v, read %q: %v", ran, code, err)
	}
	if n := len(r.sink.Events()); n != 0 {
		t.Fatalf("%d events written for v1alpha1 requests", n)
	}
}

// Whether the tool runs follows from the decode, not from the status: the
// refusal's body runs nothing even under a 200, and an answer that is not an
// Error runs the tool only under a 200.
func TestAV1alpha1ClientRunsNothingOnTheRefusalBody(t *testing.T) {
	refused := olderVector(t, "admit-refusal-older-version-path")
	execute := []byte(`{"outcome":"OUTCOME_EXECUTE","execution":{"handle":"h-1"}}`)
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
		run    bool
	}{
		{"the refusal under its 404", http.StatusNotFound, refused, false},
		{"the refusal under a 200", http.StatusOK, refused, false},
		{"an execute under a 200", http.StatusOK, execute, true},
		{"an execute under a 404", http.StatusNotFound, execute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ran := false
			code, _, err := olderAnswer(t, tc.status, tc.body, func() { ran = true })
			if ran != tc.run {
				t.Fatalf("ran the tool %v, want %v (read %q: %v)", ran, tc.run, code, err)
			}
			if !tc.run && err == nil && code != "ERROR_CODE_UNSUPPORTED_VERSION" {
				t.Fatalf("read %q as the refusal", code)
			}
		})
	}
}

// The schema refuses what v1alpha1 does not declare, so that its reading of
// the refusal above is a strict one.
func TestTheV1alpha1ErrorSchemaIsStrict(t *testing.T) {
	for _, body := range []string{
		`{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":"m","detail":"x"}`,
		`{"code":"ERROR_CODE_NEWER","message":"m"}`,
		`{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":7}`,
		`{"code":"ERROR_CODE_UNSUPPORTED_VERSION"`,
	} {
		if code, _, err := olderRefusal(t, http.StatusNotFound, []byte(body)); err == nil {
			t.Errorf("read %s as %s", body, code)
		}
	}
}

func TestABodyNamingAVersionIsMalformed(t *testing.T) {
	r := newRig(t, defaults())
	for _, member := range []string{`"apiVersion":"v1alpha1"`, `"version":"v1"`, `"schemaVersion":"1.0"`} {
		body := `{"tool":"read_file","arguments":"` + b64(`{"path":"a"}`) + `",` + member + `}`
		status, answer := r.post(t, runA, enforce.PathAdmit, body)
		refusal(t, status, answer, http.StatusBadRequest, enforcev1.ErrorCode_ERROR_CODE_MALFORMED)
	}
	if n := len(r.sink.Events()); n != 0 {
		t.Fatalf("%d events written for refused bodies", n)
	}
}
