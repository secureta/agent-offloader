package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/secureta/agent-offloader/pkg/auth"
	"github.com/secureta/agent-offloader/pkg/k8s"
	"github.com/secureta/agent-offloader/pkg/protocol"
)

type server struct {
	mgr        *k8s.Manager
	httpClient *http.Client
	upgrader   websocket.Upgrader
}

func main() {
	var (
		listenAddr   = flag.String("listen", ":8080", "Control plane HTTP listen address")
		oidcIssuer   = flag.String("oidc-issuer", "", "OIDC issuer URL (required unless --dev-auth is set)")
		oidcClientID = flag.String("oidc-client-id", "", "OIDC client ID / audience")
		devAuth      = flag.Bool("dev-auth", false, "Enable local dev bearer auth (dev:<username>) for testing")
		cpNamespace  = flag.String("control-plane-namespace", "agent-offloader-system", "Namespace where the control plane runs")
		runtimeClass = flag.String("runtime-class", "", "Optional Kubernetes RuntimeClassName (e.g. gvisor, kata)")
		defaultTTL   = flag.Duration("default-ttl", 2*time.Hour, "Default session TTL")
		codexImage   = flag.String("codex-image", "ghcr.io/secureta/agent-offloader-codex:v0.1.0", "Container image for codex agent")
		claudeImage  = flag.String("claude-image", "ghcr.io/secureta/agent-offloader-claude:v0.1.0", "Container image for claude agent")
		agyImage     = flag.String("antigravity-image", "ghcr.io/secureta/agent-offloader-antigravity:v0.1.0", "Container image for antigravity agent")
	)
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var verifier auth.Verifier
	if *devAuth {
		log.Println("WARNING: --dev-auth enabled; do not use in production")
		verifier = auth.DevVerifier{}
	} else {
		if *oidcIssuer == "" {
			log.Fatal("--oidc-issuer is required (or pass --dev-auth for local testing)")
		}
		v, err := auth.NewOIDCVerifier(ctx, *oidcIssuer, *oidcClientID)
		if err != nil {
			log.Fatalf("init OIDC verifier: %v", err)
		}
		verifier = v
	}

	k8sClient, err := buildKubeClient()
	if err != nil {
		log.Fatalf("init kubernetes client: %v", err)
	}

	mgr := k8s.NewManager(k8sClient, k8s.Config{
		ControlPlaneNamespace: *cpNamespace,
		RuntimeClassName:      *runtimeClass,
		DefaultTTL:            *defaultTTL,
		AgentImages: map[string]string{
			"codex":       *codexImage,
			"claude":      *claudeImage,
			"antigravity": *agyImage,
		},
	})
	mgr.StartGC(ctx, time.Minute)

	s := &server{
		mgr:        mgr,
		httpClient: &http.Client{Timeout: 2 * time.Minute},
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /v1/sessions", s.handleCreateSession)
	apiMux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	apiMux.HandleFunc("GET /v1/sessions/{id}", s.handleGetSession)
	apiMux.HandleFunc("DELETE /v1/sessions/{id}", s.handleDeleteSession)
	apiMux.HandleFunc("PUT /v1/sessions/{id}/workspace", s.proxyToSidecar("PUT", "/workspace"))
	apiMux.HandleFunc("POST /v1/sessions/{id}/bootstrap", s.proxyToSidecar("POST", "/bootstrap"))
	apiMux.HandleFunc("POST /v1/sessions/{id}/refresh-token", s.proxyToSidecar("POST", "/refresh-token"))
	apiMux.HandleFunc("GET /v1/sessions/{id}/screen", s.proxyToSidecar("GET", "/screen"))
	apiMux.HandleFunc("POST /v1/sessions/{id}/send", s.proxyToSidecar("POST", "/send"))
	apiMux.HandleFunc("POST /v1/sessions/{id}/keys", s.proxyToSidecar("POST", "/keys"))
	apiMux.HandleFunc("POST /v1/sessions/{id}/interrupt", s.proxyToSidecar("POST", "/interrupt"))
	apiMux.HandleFunc("GET /v1/sessions/{id}/diff", s.proxyToSidecar("GET", "/diff"))
	apiMux.HandleFunc("GET /v1/sessions/{id}/pull", s.proxyToSidecar("GET", "/pull"))
	apiMux.HandleFunc("GET /v1/sessions/{id}/attach", s.handleAttachProxy)

	rootMux := http.NewServeMux()
	rootMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	rootMux.Handle("/v1/", auth.Middleware(verifier, apiMux))

	log.Printf("offloader-server listening on %s", *listenAddr)
	if err := http.ListenAndServe(*listenAddr, rootMux); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func buildKubeClient() (kubernetes.Interface, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		kubeconfig := os.Getenv("KUBECONFIG")
		if kubeconfig == "" {
			home, _ := os.UserHomeDir()
			kubeconfig = filepath.Join(home, ".kube", "config")
		}
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, err
		}
	}
	return kubernetes.NewForConfig(cfg)
}

func (s *server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())

	var req protocol.CreateSessionRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	if req.Agent == "" {
		req.Agent = "codex"
	}
	image, err := s.mgr.ImageForAgent(req.Agent)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.mgr.EnsureUserNamespace(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("provision user namespace: %v", err))
		return
	}

	sessionID := newSessionID()
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if _, err := s.mgr.CreateSessionPod(r.Context(), id, sessionID, req.Agent, image, ttl); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("create session pod: %v", err))
		return
	}

	waitCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	pod, err := s.mgr.WaitForPodIP(waitCtx, id, sessionID)
	if err != nil {
		writeError(w, http.StatusGatewayTimeout, fmt.Sprintf("pod startup failed: %v", err))
		return
	}

	sidecarStatus, err := s.waitForSidecarStatus(waitCtx, pod.Status.PodIP)
	if err != nil {
		writeError(w, http.StatusGatewayTimeout, fmt.Sprintf("sidecar not ready: %v", err))
		return
	}

	info := podToSessionInfo(pod, sidecarStatus)
	writeJSON(w, http.StatusCreated, protocol.CreateSessionResponse{Session: info})
}

func (s *server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	pods, err := s.mgr.ListSessionPods(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	sessions := make([]protocol.SessionInfo, 0, len(pods))
	for i := range pods {
		var st *protocol.SidecarStatusResponse
		if pods[i].Status.PodIP != "" {
			st, _ = s.fetchSidecarStatus(r.Context(), pods[i].Status.PodIP)
		}
		sessions = append(sessions, podToSessionInfo(&pods[i], st))
	}
	writeJSON(w, http.StatusOK, protocol.ListSessionsResponse{Sessions: sessions})
}

func (s *server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	sessionID := r.PathValue("id")

	pod, err := s.mgr.GetSessionPod(r.Context(), id, sessionID)
	if err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	var st *protocol.SidecarStatusResponse
	if pod.Status.PodIP != "" {
		st, _ = s.fetchSidecarStatus(r.Context(), pod.Status.PodIP)
	}
	writeJSON(w, http.StatusOK, podToSessionInfo(pod, st))
}

func (s *server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	sessionID := r.PathValue("id")

	pod, err := s.mgr.GetSessionPod(r.Context(), id, sessionID)
	if err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	if pod.Status.PodIP != "" {
		// Best-effort wipe before deleting Pod.
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, sidecarURL(pod.Status.PodIP, "/wipe"), nil)
		if resp, err := s.httpClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	if err := s.mgr.DeleteSessionPod(r.Context(), id, sessionID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// proxyToSidecar transparently streams HTTP requests to the authenticated user's
// own Pod sidecar without logging or inspecting encrypted credential payloads.
func (s *server) proxyToSidecar(method, sidecarPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := auth.FromContext(r.Context())
		sessionID := r.PathValue("id")

		pod, err := s.mgr.GetSessionPod(r.Context(), id, sessionID)
		if err != nil || pod.Status.PodIP == "" {
			writeError(w, http.StatusNotFound, "session not found or not ready")
			return
		}

		targetURL := sidecarURL(pod.Status.PodIP, sidecarPath)
		if r.URL.RawQuery != "" {
			targetURL += "?" + r.URL.RawQuery
		}

		proxyReq, err := http.NewRequestWithContext(r.Context(), method, targetURL, r.Body)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			proxyReq.Header.Set("Content-Type", ct)
		}

		resp, err := s.httpClient.Do(proxyReq)
		if err != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("sidecar request failed: %v", err))
			return
		}
		defer resp.Body.Close()

		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}

// handleAttachProxy relays interactive WebSocket PTY frames between the user's
// CLI and their isolated Pod's sidecar.
func (s *server) handleAttachProxy(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	sessionID := r.PathValue("id")

	pod, err := s.mgr.GetSessionPod(r.Context(), id, sessionID)
	if err != nil || pod.Status.PodIP == "" {
		writeError(w, http.StatusNotFound, "session not found or not ready")
		return
	}

	backendURL := fmt.Sprintf("ws://%s:%d/attach", pod.Status.PodIP, k8s.SidecarPort)
	backendConn, _, err := websocket.DefaultDialer.DialContext(r.Context(), backendURL, nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("connect to sidecar attach: %v", err))
		return
	}
	defer backendConn.Close()

	clientConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer clientConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(dst, src *websocket.Conn) {
		defer wg.Done()
		for {
			msgType, data, err := src.ReadMessage()
			if err != nil {
				_ = dst.Close()
				return
			}
			if err := dst.WriteMessage(msgType, data); err != nil {
				return
			}
		}
	}

	go pipe(backendConn, clientConn)
	go pipe(clientConn, backendConn)
	wg.Wait()
}

func (s *server) waitForSidecarStatus(ctx context.Context, podIP string) (*protocol.SidecarStatusResponse, error) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		if st, err := s.fetchSidecarStatus(ctx, podIP); err == nil && st.PublicKey != "" {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *server) fetchSidecarStatus(ctx context.Context, podIP string) (*protocol.SidecarStatusResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sidecarURL(podIP, "/status"), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sidecar status %d", resp.StatusCode)
	}
	var st protocol.SidecarStatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func podToSessionInfo(pod *corev1.Pod, st *protocol.SidecarStatusResponse) protocol.SessionInfo {
	info := protocol.SessionInfo{
		ID:        pod.Labels[k8s.LabelSessionID],
		Agent:     pod.Labels[k8s.LabelAgent],
		Namespace: pod.Namespace,
		PodName:   pod.Name,
		Phase:     protocol.PhasePending,
		CreatedAt: pod.CreationTimestamp.Time,
	}
	if rawExp := pod.Annotations[k8s.AnnotationExpiresAt]; rawExp != "" {
		if t, err := time.Parse(time.RFC3339, rawExp); err == nil {
			info.ExpiresAt = t
		}
	}
	if st != nil {
		info.Phase = st.Phase
		info.PublicKey = st.PublicKey
		info.AgentState = st.AgentState
		info.AgentStatus = st.AgentStatus
	} else if pod.Status.Phase == corev1.PodFailed {
		info.Phase = protocol.PhaseFailed
	}
	return info
}

func sidecarURL(podIP, path string) string {
	return fmt.Sprintf("http://%s:%d%s", podIP, k8s.SidecarPort, path)
}

func newSessionID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return strings.ToLower(hex.EncodeToString(b))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg})
}
