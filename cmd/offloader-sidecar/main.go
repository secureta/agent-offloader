package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"

	"github.com/secureta/agent-offloader/pkg/crypto"
	"github.com/secureta/agent-offloader/pkg/herdr"
	"github.com/secureta/agent-offloader/pkg/protocol"
	"github.com/secureta/agent-offloader/pkg/workspace"
)

const agentTerminalName = "agent"

type sidecar struct {
	sessionID    string
	credsDir     string
	workspaceDir string
	kp           *crypto.KeyPair
	hc           *herdr.Client
	upgrader     websocket.Upgrader

	mu          sync.Mutex
	phase       protocol.SessionPhase
	credsActive bool
	credFiles   []string
}

func main() {
	var (
		listenAddr   = flag.String("listen", ":9090", "HTTP/WS listen address")
		sessionID    = flag.String("session-id", "", "Session ID used as E2E encryption AAD")
		credsDir     = flag.String("creds-dir", "/run/offloader-creds", "Memory-backed tmpfs directory for ephemeral credentials")
		workspaceDir = flag.String("workspace-dir", "/workspace", "Workspace directory")
		hcBin        = flag.String("hc-bin", "hc", "Path to herdr-core (hc) binary")
	)
	flag.Parse()

	if *sessionID == "" {
		log.Fatal("--session-id is required")
	}

	ensureRuntimeDirs()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		log.Fatalf("generate ephemeral keypair: %v", err)
	}

	s := &sidecar{
		sessionID:    *sessionID,
		credsDir:     *credsDir,
		workspaceDir: *workspaceDir,
		kp:           kp,
		hc:           &herdr.Client{Bin: *hcBin},
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		phase: protocol.PhaseWaitingForBootstrap,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("PUT /workspace", s.handleWorkspaceUpload)
	mux.HandleFunc("POST /bootstrap", s.handleBootstrap)
	mux.HandleFunc("POST /refresh-token", s.handleRefreshToken)
	mux.HandleFunc("GET /screen", s.handleScreen)
	mux.HandleFunc("POST /send", s.handleSend)
	mux.HandleFunc("POST /keys", s.handleKeys)
	mux.HandleFunc("POST /interrupt", s.handleInterrupt)
	mux.HandleFunc("GET /diff", s.handleDiff)
	mux.HandleFunc("GET /pull", s.handlePull)
	mux.HandleFunc("POST /wipe", s.handleWipe)
	mux.HandleFunc("GET /attach", s.handleAttach)

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}

	// Ensure credentials are wiped on pod shutdown.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("shutdown signal received: wiping ephemeral credentials")
		s.wipeCredentials()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("offloader-sidecar listening on %s (session=%s)", *listenAddr, *sessionID)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		s.wipeCredentials()
		log.Fatalf("server error: %v", err)
	}
}

func (s *sidecar) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	phase := s.phase
	credsActive := s.credsActive
	s.mu.Unlock()

	resp := protocol.SidecarStatusResponse{
		Phase:       phase,
		PublicKey:   s.kp.PublicKeyBase64(),
		CredsActive: credsActive,
	}

	if phase == protocol.PhaseRunning || phase == protocol.PhaseCompleted {
		if info, err := s.hc.Get(r.Context(), agentTerminalName); err == nil {
			resp.TerminalID = info.ID
			resp.AgentState = info.State
			resp.AgentStatus = info.Status
			if info.State == "finished" && phase == protocol.PhaseRunning {
				// Agent exited: wipe ephemeral credentials immediately while keeping /workspace intact.
				s.wipeCredentials()
				s.mu.Lock()
				s.phase = protocol.PhaseCompleted
				resp.Phase = protocol.PhaseCompleted
				resp.CredsActive = false
				s.mu.Unlock()
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *sidecar) handleWorkspaceUpload(w http.ResponseWriter, r *http.Request) {
	if err := workspace.Unpack(r.Body, s.workspaceDir); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unpack workspace: %v", err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *sidecar) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	var req protocol.BootstrapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bootstrap request")
		return
	}

	payload, err := s.decryptCredentials(req.EncryptedCredentials)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("decrypt credentials: %v", err))
		return
	}
	defer zeroCredentialPayload(payload)

	if err := s.materializeCredentials(payload); err != nil {
		s.wipeCredentials()
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("materialize credentials: %v", err))
		return
	}

	if _, err := s.hc.StartInteractive(r.Context(), agentTerminalName, s.workspaceDir, payload.Env, req.Command); err != nil {
		s.wipeCredentials()
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("start interactive agent: %v", err))
		return
	}

	s.mu.Lock()
	s.phase = protocol.PhaseRunning
	s.credsActive = true
	s.mu.Unlock()

	writeJSON(w, http.StatusAccepted, map[string]string{"status": "running"})
}

func (s *sidecar) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	var req protocol.RefreshTokenRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid refresh-token request")
		return
	}

	payload, err := s.decryptCredentials(req.EncryptedCredentials)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("decrypt credentials: %v", err))
		return
	}
	defer zeroCredentialPayload(payload)

	if err := s.materializeCredentials(payload); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("refresh credentials: %v", err))
		return
	}

	s.mu.Lock()
	s.credsActive = true
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"status": "refreshed"})
}

func (s *sidecar) handleScreen(w http.ResponseWriter, r *http.Request) {
	lines := 100
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			lines = n
		}
	}
	text, err := s.hc.Read(r.Context(), agentTerminalName, lines)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	resp := protocol.ScreenResponse{Text: text}
	if info, err := s.hc.Get(r.Context(), agentTerminalName); err == nil {
		resp.AgentState = info.State
		resp.AgentStatus = info.Status
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *sidecar) handleSend(w http.ResponseWriter, r *http.Request) {
	var req protocol.SendRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid send request")
		return
	}
	if err := s.hc.Send(r.Context(), agentTerminalName, req.Message, req.Force); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *sidecar) handleKeys(w http.ResponseWriter, r *http.Request) {
	var req protocol.KeysRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid keys request")
		return
	}
	if err := s.hc.Keys(r.Context(), agentTerminalName, req.Keys); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *sidecar) handleInterrupt(w http.ResponseWriter, r *http.Request) {
	if err := s.hc.Interrupt(r.Context(), agentTerminalName); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *sidecar) handleDiff(w http.ResponseWriter, r *http.Request) {
	status, diff, err := workspace.GitDiffAndStatus(r.Context(), s.workspaceDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.DiffResponse{
		GitStatus: status,
		GitDiff:   diff,
	})
}

func (s *sidecar) handlePull(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/gzip")
	if err := workspace.PackDir(r.Context(), s.workspaceDir, w); err != nil {
		log.Printf("pack workspace for pull: %v", err)
	}
}

func (s *sidecar) handleWipe(w http.ResponseWriter, r *http.Request) {
	_ = s.hc.KillAndRemove(r.Context(), agentTerminalName)
	s.wipeCredentials()
	w.WriteHeader(http.StatusNoContent)
}

// handleAttach bridges a WebSocket connection directly to `hc attach agent`
// inside a PTY so the user can interactively approve actions or steer the agent.
func (s *sidecar) handleAttach(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade failed: %v", err)
		return
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	cmd := s.hc.AttachCmd(ctx, agentTerminalName)
	ptmx, err := pty.Start(cmd)
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("failed to attach PTY: %v\r\n", err)))
		return
	}
	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// PTY -> WebSocket
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if werr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// WebSocket -> PTY (binary = raw stdin, text = JSON control e.g. resize)
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			switch msgType {
			case websocket.BinaryMessage:
				if _, werr := ptmx.Write(data); werr != nil {
					return
				}
			case websocket.TextMessage:
				var ctrl protocol.WSResizeMessage
				if err := json.Unmarshal(data, &ctrl); err == nil && ctrl.Type == "resize" && ctrl.Cols > 0 && ctrl.Rows > 0 {
					_ = pty.Setsize(ptmx, &pty.Winsize{Cols: ctrl.Cols, Rows: ctrl.Rows})
				}
			}
		}
	}()

	<-ctx.Done()
	_ = ptmx.Close()
	_ = conn.Close()
	wg.Wait()
}

func (s *sidecar) decryptCredentials(env *crypto.SealedEnvelope) (*protocol.CredentialPayload, error) {
	plaintext, err := s.kp.Decrypt(env, []byte(s.sessionID))
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(plaintext)

	var payload protocol.CredentialPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal credential payload: %w", err)
	}
	return &payload, nil
}

func (s *sidecar) materializeCredentials(payload *protocol.CredentialPayload) error {
	absRoot, err := filepath.Abs(s.credsDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, f := range payload.Files {
		cleaned := filepath.Clean(filepath.FromSlash(f.RelPath))
		if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
			return fmt.Errorf("invalid credential file path %q", f.RelPath)
		}
		target := filepath.Join(absRoot, cleaned)
		if !strings.HasPrefix(target, absRoot+string(filepath.Separator)) {
			return fmt.Errorf("credential path escapes credsDir: %q", f.RelPath)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}

		mode := os.FileMode(f.Mode)
		if mode == 0 {
			mode = 0o600
		}
		// Atomic replace via temp file in same tmpfs directory so refresh-token
		// never exposes a half-written credential file to the running agent.
		tmpPath := target + ".tmp"
		if err := os.WriteFile(tmpPath, f.Content, mode); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, target); err != nil {
			_ = crypto.SecureRemoveFile(tmpPath)
			return err
		}
		s.credFiles = append(s.credFiles, target)
	}
	return nil
}

func (s *sidecar) wipeCredentials() {
	s.mu.Lock()
	files := append([]string(nil), s.credFiles...)
	s.credFiles = nil
	s.credsActive = false
	s.mu.Unlock()

	for _, f := range files {
		_ = crypto.SecureRemoveFile(f)
	}
	// Also sweep any leftover files inside credsDir.
	_ = filepath.Walk(s.credsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || path == s.credsDir {
			return nil
		}
		if !info.IsDir() {
			_ = crypto.SecureRemoveFile(path)
		}
		return nil
	})
}

func ensureRuntimeDirs() {
	for _, envKey := range []string{"HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		if dir := os.Getenv(envKey); dir != "" {
			_ = os.MkdirAll(dir, 0o700)
		}
	}
}

func zeroCredentialPayload(p *protocol.CredentialPayload) {
	if p == nil {
		return
	}
	for i := range p.Files {
		crypto.ZeroBytes(p.Files[i].Content)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg})
}
