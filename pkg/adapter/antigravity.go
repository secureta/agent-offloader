package adapter

import (
	"context"
	"errors"

	"github.com/secureta/agent-offloader/pkg/protocol"
)

// AntigravityAdapter is the Phase 3 adapter stub for Antigravity CLI (agy).
// LaunchCommand already follows herdr-core's interactive convention (`agy -i <task>`).
type AntigravityAdapter struct{}

func (a *AntigravityAdapter) Name() string {
	return "antigravity"
}

func (a *AntigravityAdapter) ExtractEphemeralCredentials(_ context.Context) (*protocol.CredentialPayload, error) {
	return nil, errors.New("antigravity OAuth credential extraction is planned for Phase 3")
}

func (a *AntigravityAdapter) LaunchCommand(task string) []string {
	cmd := []string{"agy"}
	if task != "" {
		cmd = append(cmd, "-i", task)
	}
	return cmd
}
