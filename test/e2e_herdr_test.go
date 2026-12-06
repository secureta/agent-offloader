package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/secureta/agent-offloader/pkg/adapter"
	"github.com/secureta/agent-offloader/pkg/crypto"
	"github.com/secureta/agent-offloader/pkg/protocol"
	"github.com/secureta/agent-offloader/pkg/workspace"
)

func TestSidecarEndToEndWithRealHerdrCore(t *testing.T) {
	if _, err := exec.LookPath("hc"); err != nil {
		t.Skip("hc (herdr-core) not found on PATH; skipping real herdr-core E2E test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Build offloader-sidecar binary into temp dir.
	tmpRoot := t.TempDir()
	sidecarBin := filepath.Join(tmpRoot, "offloader-sidecar")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", sidecarBin, "../cmd/offloader-sidecar")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build offloader-sidecar: %v\n%s", err, string(out))
	}

	// Prepare isolated herdr-core environment (never touches user's live core).
	// Use short path in /tmp for Unix socket path length limits.
	hcRunDir, err := os.MkdirTemp("/tmp", "hc-e2e-*")
	if err != nil {
		t.Fatalf("mkdirtemp hcRunDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(hcRunDir) })

	hcSession := fmt.Sprintf("offloader-e2e-%d", time.Now().UnixNano())
	credsDir := filepath.Join(tmpRoot, "creds")
	podWorkspaceDir := filepath.Join(tmpRoot, "pod-workspace")
	hcEnv := append(os.Environ(),
		"HC_SESSION="+hcSession,
		"HOME="+filepath.Join(hcRunDir, "home"),
		"XDG_RUNTIME_DIR="+filepath.Join(hcRunDir, "run"),
		"XDG_CONFIG_HOME="+filepath.Join(hcRunDir, "cfg"),
		"XDG_DATA_HOME="+filepath.Join(hcRunDir, "data"),
	)
	for _, sub := range []string{"home", "run", "cfg", "data"} {
		_ = os.MkdirAll(filepath.Join(hcRunDir, sub), 0o700)
	}

	// Ensure isolated test herdr-core daemon is stopped on cleanup.
	t.Cleanup(func() {
		stopCmd := exec.Command("hc", "server", "stop")
		stopCmd.Env = hcEnv
		_ = stopCmd.Run()
	})

	// Pick a free localhost port for sidecar.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	sessionID := "e2esess01"
	sidecarCmd := exec.CommandContext(ctx, sidecarBin,
		"--listen", addr,
		"--session-id", sessionID,
		"--creds-dir", credsDir,
		"--workspace-dir", podWorkspaceDir,
	)
	sidecarCmd.Env = hcEnv
	var sidecarLogs bytes.Buffer
	sidecarCmd.Stdout = &sidecarLogs
	sidecarCmd.Stderr = &sidecarLogs
	if err := sidecarCmd.Start(); err != nil {
		t.Fatalf("start sidecar: %v", err)
	}
	t.Cleanup(func() {
		if sidecarCmd.Process != nil {
			_ = sidecarCmd.Process.Kill()
		}
		_ = sidecarCmd.Wait()
	})

	baseURL := "http://" + addr
	httpClient := &http.Client{Timeout: 10 * time.Second}

	// 1. Wait for sidecar /status and get ephemeral X25519 public key.
	var statusResp protocol.SidecarStatusResponse
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(baseURL + "/status")
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&statusResp)
			_ = resp.Body.Close()
			if statusResp.PublicKey != "" {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if statusResp.PublicKey == "" {
		t.Fatalf("sidecar did not become ready; logs:\n%s", sidecarLogs.String())
	}
	if statusResp.Phase != protocol.PhaseWaitingForBootstrap {
		t.Fatalf("expected WaitingForBootstrap, got %s", statusResp.Phase)
	}

	// 2. Create a local git repo and upload it via PUT /workspace.
	localRepo := filepath.Join(tmpRoot, "local-repo")
	if err := os.MkdirAll(localRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", localRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "alice@example.com")
	runGit("config", "user.name", "Alice")
	if err := os.WriteFile(filepath.Join(localRepo, "hello.txt"), []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-m", "initial")

	var wsArchive bytes.Buffer
	if err := workspace.PackDir(ctx, localRepo, &wsArchive); err != nil {
		t.Fatalf("PackDir: %v", err)
	}
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/workspace", &wsArchive)
	putResp, err := httpClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT /workspace failed: err=%v status=%v", err, putResp)
	}
	_ = putResp.Body.Close()

	// 3. Extract sanitized Codex credentials (stripping refresh_token) and E2E-encrypt.
	fakeAuthPath := filepath.Join(tmpRoot, "local-codex-auth.json")
	if err := os.WriteFile(fakeAuthPath, []byte(`{
		"auth_mode": "chatgpt",
		"tokens": {
			"access_token": "eyJ.ephemeral.v1",
			"refresh_token": "rt_SECRET_MUST_NOT_ARRIVE",
			"account_id": "acct_e2e"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	codexAdp := &adapter.CodexAdapter{AuthFilePath: fakeAuthPath}
	creds, err := codexAdp.ExtractEphemeralCredentials(ctx)
	if err != nil {
		t.Fatalf("ExtractEphemeralCredentials: %v", err)
	}
	// Point CODEX_HOME to our test credsDir instead of /run/offloader-creds.
	creds.Env["CODEX_HOME"] = filepath.Join(credsDir, "codex")

	credJSON, _ := json.Marshal(creds)
	env, err := crypto.Encrypt(statusResp.PublicKey, credJSON, []byte(sessionID))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// 4. Bootstrap an interactive shell inside herdr-core that modifies hello.txt,
	// prints token verification, and waits for interactive approval input.
	script := `echo "after" > hello.txt; echo "TOKEN_CHECK=$(cat "$CODEX_HOME/auth.json")"; echo "NEED_APPROVAL"; read -r ans; echo "APPROVED:$ans"; sleep 30`
	bootBody, _ := json.Marshal(protocol.BootstrapRequest{
		EncryptedCredentials: env,
		Agent:                "codex",
		Command:              []string{"sh", "-c", script},
	})
	bootResp, err := httpClient.Post(baseURL+"/bootstrap", "application/json", bytes.NewReader(bootBody))
	if err != nil {
		t.Fatalf("POST /bootstrap: %v", err)
	}
	defer bootResp.Body.Close()
	if bootResp.StatusCode != http.StatusAccepted {
		raw, _ := io.ReadAll(bootResp.Body)
		t.Fatalf("POST /bootstrap status=%d body=%s\nsidecar logs:\n%s", bootResp.StatusCode, string(raw), sidecarLogs.String())
	}

	// 5. Poll /screen until NEED_APPROVAL appears and verify refresh_token never arrived.
	var screenText string
	waitDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(waitDeadline) {
		resp, err := httpClient.Get(baseURL + "/screen?lines=100")
		if err == nil && resp.StatusCode == http.StatusOK {
			var sr protocol.ScreenResponse
			_ = json.NewDecoder(resp.Body).Decode(&sr)
			_ = resp.Body.Close()
			screenText = sr.Text
			if strings.Contains(screenText, "NEED_APPROVAL") {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(screenText, "NEED_APPROVAL") {
		t.Fatalf("expected NEED_APPROVAL on screen, got:\n%s", screenText)
	}
	if !strings.Contains(screenText, "eyJ.ephemeral.v1") {
		t.Fatalf("expected ephemeral access_token in pod, got:\n%s", screenText)
	}
	if strings.Contains(screenText, "rt_SECRET_MUST_NOT_ARRIVE") {
		t.Fatalf("refresh_token leaked into pod!\n%s", screenText)
	}

	// 6. Test interactive approval via WebSocket /attach (bidirectional PTY)!
	wsURL := "ws://" + addr + "/attach"
	wsConn, _, err := websocket.DefaultDialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial /attach: %v", err)
	}
	// Wait briefly for `hc attach` to connect and stream initial screen bytes.
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := wsConn.ReadMessage(); err != nil {
		t.Fatalf("ws read initial attach frame: %v", err)
	}
	if err := wsConn.WriteMessage(websocket.BinaryMessage, []byte("yes\r")); err != nil {
		t.Fatalf("ws write approval: %v", err)
	}

	// Verify the interactive agent echoed "APPROVED:yes" over WebSocket or /screen.
	approved := false
	waitDeadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(waitDeadline) {
		_ = wsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, data, err := wsConn.ReadMessage()
		if err == nil && strings.Contains(string(data), "APPROVED:yes") {
			approved = true
			break
		}
		resp, err := httpClient.Get(baseURL + "/screen?lines=100")
		if err == nil && resp.StatusCode == http.StatusOK {
			var sr protocol.ScreenResponse
			_ = json.NewDecoder(resp.Body).Decode(&sr)
			_ = resp.Body.Close()
			if strings.Contains(sr.Text, "APPROVED:yes") {
				approved = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = wsConn.Close()
	if !approved {
		t.Fatalf("expected interactive approval APPROVED:yes on screen")
	}

	// 7. Test /refresh-token atomic replacement in credsDir.
	creds.Files[0].Content = []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"eyJ.ephemeral.v2"}}`)
	credJSON2, _ := json.Marshal(creds)
	env2, _ := crypto.Encrypt(statusResp.PublicKey, credJSON2, []byte(sessionID))
	refBody, _ := json.Marshal(protocol.RefreshTokenRequest{EncryptedCredentials: env2})
	refResp, err := httpClient.Post(baseURL+"/refresh-token", "application/json", bytes.NewReader(refBody))
	if err != nil || refResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /refresh-token failed: err=%v resp=%v", err, refResp)
	}
	_ = refResp.Body.Close()
	refreshedBytes, err := os.ReadFile(filepath.Join(credsDir, "codex", "auth.json"))
	if err != nil || !strings.Contains(string(refreshedBytes), "eyJ.ephemeral.v2") {
		t.Fatalf("expected refreshed token v2 on disk, got err=%v content=%q", err, string(refreshedBytes))
	}

	// 8. Test /diff shows the Pod's edit to hello.txt.
	diffResp, err := httpClient.Get(baseURL + "/diff")
	if err != nil || diffResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /diff failed: err=%v resp=%v", err, diffResp)
	}
	var dr protocol.DiffResponse
	_ = json.NewDecoder(diffResp.Body).Decode(&dr)
	_ = diffResp.Body.Close()
	if !strings.Contains(dr.GitDiff, "+after") {
		t.Fatalf("expected +after in git diff, got:\nstatus=%s\ndiff=%s", dr.GitStatus, dr.GitDiff)
	}

	// 9. Test /wipe kills the herdr-core terminal and securely deletes credentials.
	wipeResp, err := httpClient.Post(baseURL+"/wipe", "application/json", nil)
	if err != nil || wipeResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /wipe failed: err=%v resp=%v", err, wipeResp)
	}
	_ = wipeResp.Body.Close()
	if _, err := os.Stat(filepath.Join(credsDir, "codex", "auth.json")); !os.IsNotExist(err) {
		t.Fatalf("expected auth.json to be wiped, stat err=%v", err)
	}
}
