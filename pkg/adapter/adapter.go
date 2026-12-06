package adapter

import (
	"context"
	"fmt"
	"sort"

	"github.com/secureta/agent-offloader/pkg/protocol"
)

// CredsMountPath is the memory-backed tmpfs mount path inside the Agent Pod.
const CredsMountPath = "/run/offloader-creds"

// AgentAdapter abstracts credential extraction and interactive launch commands
// across different coding agents (Codex CLI, Claude Code, Antigravity, etc.).
type AgentAdapter interface {
	// Name returns the canonical adapter identifier (e.g. "codex", "claude", "antigravity").
	Name() string

	// ExtractEphemeralCredentials reads the user's local OAuth credentials and
	// constructs a minimal, short-lived CredentialPayload with refresh tokens
	// explicitly stripped.
	ExtractEphemeralCredentials(ctx context.Context) (*protocol.CredentialPayload, error)

	// LaunchCommand returns the interactive argv to execute inside herdr-core (hc).
	LaunchCommand(task string) []string
}

var registry = map[string]AgentAdapter{
	"codex":       &CodexAdapter{},
	"claude":      &ClaudeAdapter{},
	"antigravity": &AntigravityAdapter{},
}

// Get returns the AgentAdapter registered under name.
func Get(name string) (AgentAdapter, error) {
	a, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unknown agent adapter %q (supported: %v)", name, Names())
	}
	return a, nil
}

// Names returns the sorted list of registered adapter names.
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
