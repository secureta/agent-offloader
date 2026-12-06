package herdr

import (
	"context"
	"reflect"
	"testing"
)

type fakeRunner struct {
	lastBin  string
	lastArgs []string
	lastEnv  map[string]string
	stdout   []byte
	stderr   []byte
	err      error
}

func (f *fakeRunner) Run(_ context.Context, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	f.lastBin = name
	f.lastArgs = append([]string(nil), args...)
	f.lastEnv = extraEnv
	return f.stdout, f.stderr, f.err
}

func TestStartInteractiveAndGet(t *testing.T) {
	fr := &fakeRunner{stdout: []byte("t1\n")}
	c := &Client{Bin: "hc", Runner: fr}

	out, err := c.StartInteractive(context.Background(), "agent", "/workspace", map[string]string{
		"CODEX_HOME": "/run/offloader-creds/codex",
	}, []string{"codex", "--no-daemon", "fix tests"})
	if err != nil {
		t.Fatalf("StartInteractive: %v", err)
	}
	if out != "t1" {
		t.Fatalf("unexpected output: %q", out)
	}
	wantArgs := []string{"run", "--bg", "--name", "agent", "--cwd", "/workspace", "--", "codex", "--no-daemon", "fix tests"}
	if !reflect.DeepEqual(fr.lastArgs, wantArgs) {
		t.Fatalf("args mismatch:\n got: %#v\nwant: %#v", fr.lastArgs, wantArgs)
	}
	if fr.lastEnv["CODEX_HOME"] != "/run/offloader-creds/codex" {
		t.Fatalf("expected CODEX_HOME in extraEnv")
	}

	fr.stdout = []byte(`{"id":"t1","name":"agent","state":"live","status":"blocked"}`)
	info, err := c.Get(context.Background(), "agent")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if info.State != "live" || info.Status != "blocked" {
		t.Fatalf("unexpected terminal info: %+v", info)
	}
}
