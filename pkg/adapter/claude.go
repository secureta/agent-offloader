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

// ClaudeAdapter extracts short-lived OAuth credentials from Claude Code's
// ~/.claude/.credentials.json, stripping refreshToken so only the ephemeral
// accessToken enters the Pod's memory-backed tmpfs.
type ClaudeAdapter struct {
	CredentialsFilePath string
}

type claudeCredentialsFile struct {
	ClaudeAiOauth *claudeOAuth `json:"claudeAiOauth,omitempty"`
}

type claudeOAuth struct {
	AccessToken      string   `json:"accessToken,omitempty"`
	RefreshToken     string   `json:"refreshToken,omitempty"`
	ExpiresAt        int64    `json:"expiresAt,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	SubscriptionType string   `json:"subscriptionType,omitempty"`
}

type sanitizedClaudeCredentials struct {
	ClaudeAiOauth sanitizedClaudeOAuth `json:"claudeAiOauth"`
}

type sanitizedClaudeOAuth struct {
	AccessToken      string   `json:"accessToken"`
	ExpiresAt        int64    `json:"expiresAt,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	SubscriptionType string   `json:"subscriptionType,omitempty"`
}

func (a *ClaudeAdapter) Name() string {
	return "claude"
}

func (a *ClaudeAdapter) credPath() (string, error) {
	if a.CredentialsFilePath != "" {
		return a.CredentialsFilePath, nil
	}
	if cfgDir := os.Getenv("CLAUDE_CONFIG_DIR"); cfgDir != "" {
		return filepath.Join(cfgDir, ".credentials.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".claude", ".credentials.json"), nil
}

func (a *ClaudeAdapter) ExtractEphemeralCredentials(_ context.Context) (*protocol.CredentialPayload, error) {
	path, err := a.credPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read claude credentials %s: %w", path, err)
	}

	var parsed claudeCredentialsFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse claude credentials %s: %w", path, err)
	}
	if parsed.ClaudeAiOauth == nil || parsed.ClaudeAiOauth.AccessToken == "" {
		return nil, errors.New("claude credentials file does not contain an OAuth accessToken")
	}

	sanitized := sanitizedClaudeCredentials{
		ClaudeAiOauth: sanitizedClaudeOAuth{
			AccessToken:      parsed.ClaudeAiOauth.AccessToken,
			ExpiresAt:        parsed.ClaudeAiOauth.ExpiresAt,
			Scopes:           parsed.ClaudeAiOauth.Scopes,
			SubscriptionType: parsed.ClaudeAiOauth.SubscriptionType,
		},
	}
	outBytes, err := json.Marshal(sanitized)
	if err != nil {
		return nil, fmt.Errorf("marshal sanitized claude credentials: %w", err)
	}

	return &protocol.CredentialPayload{
		Files: []protocol.EphemeralFile{
			{
				RelPath: "claude/.credentials.json",
				Content: outBytes,
				Mode:    0o600,
			},
		},
		Env: map[string]string{
			"CLAUDE_CONFIG_DIR": CredsMountPath + "/claude",
		},
	}, nil
}

func (a *ClaudeAdapter) LaunchCommand(task string) []string {
	cmd := []string{"claude"}
	if task != "" {
		cmd = append(cmd, task)
	}
	return cmd
}
