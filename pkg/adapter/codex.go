package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/secureta/agent-offloader/pkg/protocol"
)

// CodexAdapter extracts short-lived OAuth tokens from Codex CLI's local auth.json,
// strictly excluding refresh_token, and launches Codex interactively with --no-daemon
// so herdr-core manages its PTY and subcommands.
type CodexAdapter struct {
	// AuthFilePath overrides the default ~/.codex/auth.json location (useful for tests).
	AuthFilePath string
}

type codexAuthFile struct {
	AuthMode    string           `json:"auth_mode,omitempty"`
	LastRefresh string           `json:"last_refresh,omitempty"`
	Tokens      *codexAuthTokens `json:"tokens,omitempty"`
	// Intentionally omit OPENAI_API_KEY and refresh_token when re-marshaling.
}

type codexAuthTokens struct {
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
}

type sanitizedCodexAuthFile struct {
	AuthMode    string                    `json:"auth_mode,omitempty"`
	LastRefresh string                    `json:"last_refresh,omitempty"`
	Tokens      sanitizedCodexAuthTokens  `json:"tokens"`
}

type sanitizedCodexAuthTokens struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token,omitempty"`
	AccountID   string `json:"account_id,omitempty"`
}

func (a *CodexAdapter) Name() string {
	return "codex"
}

func (a *CodexAdapter) authPath() (string, error) {
	if a.AuthFilePath != "" {
		return a.AuthFilePath, nil
	}
	if codexHome := os.Getenv("CODEX_HOME"); codexHome != "" {
		return filepath.Join(codexHome, "auth.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".codex", "auth.json"), nil
}

func (a *CodexAdapter) ExtractEphemeralCredentials(_ context.Context) (*protocol.CredentialPayload, error) {
	path, err := a.authPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read codex auth file %s: %w (run `codex login` first)", path, err)
	}

	var parsed codexAuthFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse codex auth file %s: %w", path, err)
	}
	if parsed.Tokens == nil || parsed.Tokens.AccessToken == "" {
		return nil, errors.New("codex auth file does not contain an OAuth access_token (run `codex login` with OAuth)")
	}

	// Build a strictly sanitized auth.json with refresh_token omitted.
	sanitized := sanitizedCodexAuthFile{
		AuthMode:    parsed.AuthMode,
		LastRefresh: parsed.LastRefresh,
		Tokens: sanitizedCodexAuthTokens{
			AccessToken: parsed.Tokens.AccessToken,
			IDToken:     parsed.Tokens.IDToken,
			AccountID:   parsed.Tokens.AccountID,
		},
	}
	if sanitized.AuthMode == "" {
		sanitized.AuthMode = "chatgpt"
	}

	outBytes, err := json.Marshal(sanitized)
	if err != nil {
		return nil, fmt.Errorf("marshal sanitized codex auth: %w", err)
	}

	return &protocol.CredentialPayload{
		Files: []protocol.EphemeralFile{
			{
				RelPath: "codex/auth.json",
				Content: outBytes,
				Mode:    0o600,
			},
		},
		Env: map[string]string{
			"CODEX_HOME": CredsMountPath + "/codex",
		},
	}, nil
}

func (a *CodexAdapter) LaunchCommand(task string) []string {
	// Per herdr-core manual: Codex must run with --no-daemon, otherwise its
	// commands execute outside hc.
	cmd := []string{"codex", "--no-daemon"}
	if task != "" {
		cmd = append(cmd, task)
	}
	return cmd
}
