package adapter

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexAdapterStripsRefreshToken(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	raw := `{
		"auth_mode": "chatgpt",
		"OPENAI_API_KEY": "sk-should-not-leak",
		"tokens": {
			"access_token": "eyJ.short-lived.access",
			"refresh_token": "rt_MUST_NEVER_LEAVE_PC",
			"id_token": "eyJ.id.token",
			"account_id": "acct_123"
		},
		"last_refresh": "2026-12-05T00:00:00Z"
	}`
	if err := os.WriteFile(authPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	a := &CodexAdapter{AuthFilePath: authPath}
	payload, err := a.ExtractEphemeralCredentials(context.Background())
	if err != nil {
		t.Fatalf("ExtractEphemeralCredentials: %v", err)
	}

	if len(payload.Files) != 1 {
		t.Fatalf("expected 1 ephemeral file, got %d", len(payload.Files))
	}
	if payload.Files[0].RelPath != "codex/auth.json" {
		t.Fatalf("unexpected rel path: %s", payload.Files[0].RelPath)
	}
	if payload.Env["CODEX_HOME"] != CredsMountPath+"/codex" {
		t.Fatalf("unexpected CODEX_HOME: %q", payload.Env["CODEX_HOME"])
	}

	content := string(payload.Files[0].Content)
	if strings.Contains(content, "rt_MUST_NEVER_LEAVE_PC") || strings.Contains(content, "refresh_token") {
		t.Fatalf("refresh_token leaked into ephemeral payload: %s", content)
	}
	if strings.Contains(content, "sk-should-not-leak") {
		t.Fatalf("OPENAI_API_KEY leaked into ephemeral payload: %s", content)
	}

	var decoded map[string]any
	if err := json.Unmarshal(payload.Files[0].Content, &decoded); err != nil {
		t.Fatalf("unmarshal sanitized auth: %v", err)
	}
	tokens := decoded["tokens"].(map[string]any)
	if tokens["access_token"] != "eyJ.short-lived.access" {
		t.Fatalf("unexpected access_token: %v", tokens["access_token"])
	}
	if tokens["account_id"] != "acct_123" {
		t.Fatalf("unexpected account_id: %v", tokens["account_id"])
	}
}

func TestCodexLaunchCommandIncludesNoDaemon(t *testing.T) {
	a := &CodexAdapter{}
	cmd := a.LaunchCommand("fix the failing test")
	if len(cmd) != 3 || cmd[0] != "codex" || cmd[1] != "--no-daemon" || cmd[2] != "fix the failing test" {
		t.Fatalf("unexpected launch command: %#v", cmd)
	}
}
