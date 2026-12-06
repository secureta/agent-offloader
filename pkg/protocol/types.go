package protocol

import (
	"time"

	"github.com/secureta/agent-offloader/pkg/crypto"
)

// SessionPhase represents the high-level lifecycle state of an offloaded session.
type SessionPhase string

const (
	PhasePending             SessionPhase = "Pending"
	PhaseWaitingForBootstrap SessionPhase = "WaitingForBootstrap"
	PhaseRunning             SessionPhase = "Running"
	PhaseCompleted           SessionPhase = "Completed"
	PhaseFailed              SessionPhase = "Failed"
)

// CreateSessionRequest asks the Control Plane to provision an isolated Pod in
// the authenticated user's Namespace.
type CreateSessionRequest struct {
	Agent      string `json:"agent"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// CreateSessionResponse returns the created session metadata along with the
// Pod's ephemeral X25519 public key for E2E credential encryption.
type CreateSessionResponse struct {
	Session SessionInfo `json:"session"`
}

// SessionInfo describes an offloaded agent session owned by a specific user.
type SessionInfo struct {
	ID          string       `json:"id"`
	Agent       string       `json:"agent"`
	Namespace   string       `json:"namespace"`
	PodName     string       `json:"pod_name"`
	Phase       SessionPhase `json:"phase"`
	AgentState  string       `json:"agent_state,omitempty"`  // live, finished
	AgentStatus string       `json:"agent_status,omitempty"` // working, idle, blocked, done, error
	PublicKey   string       `json:"public_key,omitempty"`   // base64 X25519 public key from sidecar
	CreatedAt   time.Time    `json:"created_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

// ListSessionsResponse lists all sessions belonging to the authenticated user.
type ListSessionsResponse struct {
	Sessions []SessionInfo `json:"sessions"`
}

// EphemeralFile describes a short-lived credential file to materialize inside
// the Pod's memory-backed tmpfs (/run/offloader-creds).
type EphemeralFile struct {
	RelPath string `json:"rel_path"` // relative path under the tmpfs creds root
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode,omitempty"` // defaults to 0600
}

// CredentialPayload is serialized to JSON and E2E-encrypted inside
// SealedEnvelope. It is NEVER persisted to disk or etcd.
type CredentialPayload struct {
	Files []EphemeralFile   `json:"files,omitempty"`
	Env   map[string]string `json:"env,omitempty"`
}

// BootstrapRequest starts the interactive agent inside the Pod using E2E-encrypted
// ephemeral credentials and an initial task prompt.
type BootstrapRequest struct {
	EncryptedCredentials *crypto.SealedEnvelope `json:"encrypted_credentials"`
	Agent                string                 `json:"agent"`
	Command              []string               `json:"command"`
	Task                 string                 `json:"task"`
	Cols                 int                    `json:"cols,omitempty"`
	Rows                 int                    `json:"rows,omitempty"`
}

// RefreshTokenRequest atomically replaces the ephemeral credentials inside the
// Pod's tmpfs without restarting the running interactive agent.
type RefreshTokenRequest struct {
	EncryptedCredentials *crypto.SealedEnvelope `json:"encrypted_credentials"`
}

// ScreenResponse returns the current terminal screen/history from herdr-core.
type ScreenResponse struct {
	Text        string `json:"text"`
	AgentState  string `json:"agent_state,omitempty"`
	AgentStatus string `json:"agent_status,omitempty"`
}

// SendRequest delivers a follow-up message to the running interactive agent.
type SendRequest struct {
	Message string `json:"message"`
	Force   bool   `json:"force,omitempty"`
}

// KeysRequest sends raw keystrokes (e.g. "down", "enter") to resolve prompts
// or approval dialogs.
type KeysRequest struct {
	Keys []string `json:"keys"`
}

// DiffResponse returns the git diff and status of /workspace inside the Pod.
type DiffResponse struct {
	GitStatus string `json:"git_status"`
	GitDiff   string `json:"git_diff"`
}

// WSResizeMessage is sent as a WebSocket text frame to resize the attached PTY.
// Binary WebSocket frames carry raw terminal stdin/stdout bytes.
type WSResizeMessage struct {
	Type string `json:"type"` // "resize"
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// SidecarStatusResponse is returned by the Pod sidecar's internal /status API.
type SidecarStatusResponse struct {
	Phase       SessionPhase `json:"phase"`
	PublicKey   string       `json:"public_key"`
	AgentState  string       `json:"agent_state,omitempty"`
	AgentStatus string       `json:"agent_status,omitempty"`
	TerminalID  string       `json:"terminal_id,omitempty"`
	CredsActive bool         `json:"creds_active"`
}

// ErrorResponse is a uniform JSON error payload.
type ErrorResponse struct {
	Error string `json:"error"`
}
