package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/term"

	"github.com/secureta/agent-offloader/pkg/adapter"
	"github.com/secureta/agent-offloader/pkg/auth"
	"github.com/secureta/agent-offloader/pkg/crypto"
	"github.com/secureta/agent-offloader/pkg/protocol"
	"github.com/secureta/agent-offloader/pkg/workspace"
)

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(ctx context.Context) *apiClient {
	base := strings.TrimRight(os.Getenv("OFFLOADER_SERVER"), "/")
	token := os.Getenv("OFFLOADER_TOKEN")

	// Fallback to local OIDC login session (~/.config/agent-offloader/session.json)
	// with automatic refresh_token exchange when the id_token is near expiry.
	if token == "" || base == "" {
		if path, err := auth.DefaultSessionPath(); err == nil {
			if sess, err := auth.LoadLocalSession(path); err == nil {
				if base == "" && sess.Server != "" {
					base = strings.TrimRight(sess.Server, "/")
				}
				if token == "" {
					if time.Until(sess.ExpiresAt) < time.Minute && sess.RefreshToken != "" {
						if refreshed, rerr := auth.RefreshLocalSession(ctx, nil, sess); rerr == nil {
							_ = auth.SaveLocalSession(path, refreshed)
							sess = refreshed
						}
					}
					token = sess.IDToken
				}
			}
		}
	}

	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	return &apiClient{
		baseURL: base,
		token:   token,
		http:    &http.Client{Timeout: 3 * time.Minute},
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	ctx := context.Background()

	switch os.Args[1] {
	case "login":
		if err := cmdLogin(ctx, os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	case "logout":
		if err := cmdLogout(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	case "-h", "--help", "help":
		usage()
		return
	}

	c := newAPIClient(ctx)

	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(ctx, c, os.Args[2:])
	case "list", "ls":
		err = cmdList(ctx, c)
	case "status":
		err = cmdStatus(ctx, c, os.Args[2:])
	case "screen":
		err = cmdScreen(ctx, c, os.Args[2:])
	case "attach":
		err = cmdAttach(ctx, c, os.Args[2:])
	case "send":
		err = cmdSend(ctx, c, os.Args[2:])
	case "keys":
		err = cmdKeys(ctx, c, os.Args[2:])
	case "interrupt":
		err = cmdInterrupt(ctx, c, os.Args[2:])
	case "refresh-token":
		err = cmdRefreshToken(ctx, c, os.Args[2:])
	case "diff":
		err = cmdDiff(ctx, c, os.Args[2:])
	case "pull":
		err = cmdPull(ctx, c, os.Args[2:])
	case "rm":
		err = cmdRm(ctx, c, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`offloader - Offload interactive coding agents to isolated Kubernetes Pods

Environment:
  OFFLOADER_SERVER   Control Plane URL (overrides saved login session)
  OFFLOADER_TOKEN    OIDC Bearer token (overrides saved login session; or dev:<user>)

Commands:
  login --issuer <url> --client-id <id> [--server <url>] [--callback-port 8400]
      Authenticate with an OIDC provider (e.g. Pocket ID) using PKCE in your browser.
  logout
      Remove the saved local OIDC login session.
  run [--agent codex] [--dir .] [--ttl 2h] [--attach] "<task>"
      Create an isolated Pod, E2E-encrypt a short-lived OAuth token, upload
      workspace, and start the interactive agent via herdr-core.
  list
      List your offloaded sessions and their observed states (working/blocked/idle/done).
  status <session-id>
      Show detailed status for a session.
  screen <session-id> [--lines 100]
      Read the current terminal screen and scrollback history.
  attach <session-id>
      Attach interactively to the running agent PTY (Ctrl+\ detaches).
  send <session-id> [--force] "<message>"
      Send a follow-up instruction to the running interactive agent.
  keys <session-id> <key>...
      Send keystrokes (e.g. down enter) to resolve approval prompts.
  interrupt <session-id>
      Interrupt the agent's current turn without killing it.
  refresh-token <session-id> [--agent codex]
      Re-extract a fresh short-lived OAuth token locally and E2E-inject it into tmpfs.
  diff <session-id>
      Show git status and diff from the Pod's /workspace.
  pull <session-id> [--out <dir>]
      Download and extract the Pod's /workspace into <dir>.
  rm <session-id>
      Wipe ephemeral credentials and delete the session Pod.
`)
}

func cmdLogin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	issuer := fs.String("issuer", os.Getenv("OFFLOADER_OIDC_ISSUER"), "OIDC issuer URL (e.g. https://id.example.com)")
	clientID := fs.String("client-id", os.Getenv("OFFLOADER_OIDC_CLIENT_ID"), "OIDC public client ID")
	serverURL := fs.String("server", os.Getenv("OFFLOADER_SERVER"), "Control Plane URL to save with this login")
	callbackPort := fs.Int("callback-port", 8400, "Localhost callback port (register http://127.0.0.1:<port>/callback)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *issuer == "" || *clientID == "" {
		return fmt.Errorf("usage: offloader login --issuer <url> --client-id <id> [--server <url>] [--callback-port 8400]")
	}

	loginCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	sess, err := auth.LoginPKCE(loginCtx, auth.LoginConfig{
		Issuer:       *issuer,
		ClientID:     *clientID,
		Server:       *serverURL,
		CallbackPort: *callbackPort,
	})
	if err != nil {
		return err
	}

	path, err := auth.DefaultSessionPath()
	if err != nil {
		return err
	}
	if err := auth.SaveLocalSession(path, sess); err != nil {
		return err
	}
	fmt.Printf("Logged in to %s (session saved to %s, expires %s)\n", sess.Issuer, path, sess.ExpiresAt.Local().Format(time.RFC3339))
	return nil
}

func cmdLogout() error {
	path, err := auth.DefaultSessionPath()
	if err != nil {
		return err
	}
	if err := crypto.SecureRemoveFile(path); err != nil {
		return err
	}
	fmt.Printf("Removed local OIDC session (%s)\n", path)
	return nil
}

func cmdRun(ctx context.Context, c *apiClient, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	agentName := fs.String("agent", "codex", "Coding agent adapter (codex, claude, antigravity)")
	dir := fs.String("dir", ".", "Local workspace directory to upload")
	ttl := fs.Duration("ttl", 2*time.Hour, "Session TTL")
	attach := fs.Bool("attach", false, "Attach interactively right after launch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	task := strings.Join(fs.Args(), " ")

	adp, err := adapter.Get(*agentName)
	if err != nil {
		return err
	}

	// 1. Extract short-lived OAuth token locally (refresh_token stripped).
	creds, err := adp.ExtractEphemeralCredentials(ctx)
	if err != nil {
		return fmt.Errorf("extract local credentials: %w", err)
	}
	defer func() {
		for i := range creds.Files {
			crypto.ZeroBytes(creds.Files[i].Content)
		}
	}()

	// 2. Provision isolated Pod in user's Namespace and obtain Pod's X25519 pubkey.
	fmt.Fprintf(os.Stderr, "Provisioning isolated Kubernetes Pod for %s...\n", adp.Name())
	var createResp protocol.CreateSessionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sessions", protocol.CreateSessionRequest{
		Agent:      adp.Name(),
		TTLSeconds: int(ttl.Seconds()),
	}, &createResp); err != nil {
		return err
	}
	sess := createResp.Session
	if sess.PublicKey == "" {
		return fmt.Errorf("server returned empty X25519 public key for session %s", sess.ID)
	}

	// 3. Upload workspace snapshot directly to Pod's /workspace.
	fmt.Fprintf(os.Stderr, "Uploading workspace %s to session %s...\n", *dir, sess.ID)
	var wsBuf bytes.Buffer
	if err := workspace.PackDir(ctx, *dir, &wsBuf); err != nil {
		return fmt.Errorf("pack workspace: %w", err)
	}
	if err := c.doRaw(ctx, http.MethodPut, "/v1/sessions/"+sess.ID+"/workspace", "application/gzip", &wsBuf); err != nil {
		return fmt.Errorf("upload workspace: %w", err)
	}

	// 4. E2E-encrypt ephemeral credentials bound to sess.ID and bootstrap agent.
	credBytes, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(credBytes)

	envelope, err := crypto.Encrypt(sess.PublicKey, credBytes, []byte(sess.ID))
	if err != nil {
		return fmt.Errorf("encrypt credentials: %w", err)
	}

	bootReq := protocol.BootstrapRequest{
		EncryptedCredentials: envelope,
		Agent:                adp.Name(),
		Command:              adp.LaunchCommand(task),
		Task:                 task,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sessions/"+sess.ID+"/bootstrap", bootReq, nil); err != nil {
		return fmt.Errorf("bootstrap session: %w", err)
	}

	fmt.Printf("Session %s started (namespace: %s, agent: %s)\n", sess.ID, sess.Namespace, sess.Agent)
	fmt.Printf("You can close your PC; the interactive agent continues running in Kubernetes.\n")
	fmt.Printf("Inspect with: offloader status %s | offloader screen %s | offloader attach %s\n", sess.ID, sess.ID, sess.ID)

	if *attach {
		return cmdAttach(ctx, c, []string{sess.ID})
	}
	return nil
}

func cmdList(ctx context.Context, c *apiClient) error {
	var resp protocol.ListSessionsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sessions", nil, &resp); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tAGENT\tPHASE\tSTATE\tSTATUS\tEXPIRES")
	for _, s := range resp.Sessions {
		exp := "-"
		if !s.ExpiresAt.IsZero() {
			exp = time.Until(s.ExpiresAt).Round(time.Minute).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Agent, s.Phase, s.AgentState, s.AgentStatus, exp)
	}
	return tw.Flush()
}

func cmdStatus(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: offloader status <session-id>")
	}
	var info protocol.SessionInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sessions/"+args[0], nil, &info); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(info)
}

func cmdScreen(ctx context.Context, c *apiClient, args []string) error {
	fs := flag.NewFlagSet("screen", flag.ContinueOnError)
	lines := fs.Int("lines", 100, "Number of scrollback lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: offloader screen [--lines 100] <session-id>")
	}
	id := fs.Arg(0)
	var resp protocol.ScreenResponse
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/v1/sessions/%s/screen?lines=%d", id, *lines), nil, &resp); err != nil {
		return err
	}
	if resp.AgentStatus != "" {
		fmt.Fprintf(os.Stderr, "[state=%s status=%s]\n", resp.AgentState, resp.AgentStatus)
	}
	fmt.Print(resp.Text)
	return nil
}

func cmdSend(ctx context.Context, c *apiClient, args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	force := fs.Bool("force", false, "Pass --force to hc send")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: offloader send [--force] <session-id> \"<message>\"")
	}
	id := fs.Arg(0)
	msg := strings.Join(fs.Args()[1:], " ")
	return c.doJSON(ctx, http.MethodPost, "/v1/sessions/"+id+"/send", protocol.SendRequest{
		Message: msg,
		Force:   *force,
	}, nil)
}

func cmdKeys(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: offloader keys <session-id> <key>...")
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/sessions/"+args[0]+"/keys", protocol.KeysRequest{
		Keys: args[1:],
	}, nil)
}

func cmdInterrupt(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: offloader interrupt <session-id>")
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/sessions/"+args[0]+"/interrupt", nil, nil)
}

func cmdRefreshToken(ctx context.Context, c *apiClient, args []string) error {
	fs := flag.NewFlagSet("refresh-token", flag.ContinueOnError)
	agentName := fs.String("agent", "", "Agent adapter name (auto-detected from session if omitted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: offloader refresh-token <session-id>")
	}
	id := fs.Arg(0)

	var info protocol.SessionInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sessions/"+id, nil, &info); err != nil {
		return err
	}
	name := *agentName
	if name == "" {
		name = info.Agent
	}
	adp, err := adapter.Get(name)
	if err != nil {
		return err
	}
	creds, err := adp.ExtractEphemeralCredentials(ctx)
	if err != nil {
		return err
	}
	credBytes, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(credBytes)

	env, err := crypto.Encrypt(info.PublicKey, credBytes, []byte(id))
	if err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sessions/"+id+"/refresh-token", protocol.RefreshTokenRequest{
		EncryptedCredentials: env,
	}, nil); err != nil {
		return err
	}
	fmt.Printf("Refreshed ephemeral token for session %s.\n", id)
	return nil
}

func cmdDiff(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: offloader diff <session-id>")
	}
	var resp protocol.DiffResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sessions/"+args[0]+"/diff", nil, &resp); err != nil {
		return err
	}
	if resp.GitStatus != "" {
		fmt.Println("=== git status ===")
		fmt.Print(resp.GitStatus)
	}
	if resp.GitDiff != "" {
		fmt.Println("=== git diff ===")
		fmt.Print(resp.GitDiff)
	}
	return nil
}

func cmdPull(ctx context.Context, c *apiClient, args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	outDir := fs.String("out", "", "Destination directory (defaults to ./pulled-<session-id>)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: offloader pull [--out <dir>] <session-id>")
	}
	id := fs.Arg(0)
	dest := *outDir
	if dest == "" {
		dest = "pulled-" + id
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/sessions/"+id+"/pull", nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("pull failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := workspace.Unpack(resp.Body, dest); err != nil {
		return err
	}
	fmt.Printf("Extracted workspace for session %s into %s\n", id, dest)
	return nil
}

func cmdRm(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: offloader rm <session-id>")
	}
	if err := c.doJSON(ctx, http.MethodDelete, "/v1/sessions/"+args[0], nil, nil); err != nil {
		return err
	}
	fmt.Printf("Session %s deleted and credentials wiped.\n", args[0])
	return nil
}

func cmdAttach(ctx context.Context, c *apiClient, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: offloader attach <session-id>")
	}
	id := args[0]

	u, err := url.Parse(c.baseURL)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = "/v1/sessions/" + id + "/attach"

	headers := http.Header{}
	if c.token != "" {
		headers.Set("Authorization", "Bearer "+c.token)
	}
	conn, resp, err := websocket.DefaultDialer.DialContext(ctx, u.String(), headers)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("attach failed (%d): %w", resp.StatusCode, err)
		}
		return fmt.Errorf("attach failed: %w", err)
	}
	defer conn.Close()

	stdinFD := int(os.Stdin.Fd())
	if term.IsTerminal(stdinFD) {
		oldState, err := term.MakeRaw(stdinFD)
		if err != nil {
			return err
		}
		defer func() { _ = term.Restore(stdinFD, oldState) }()
	}

	var writeMu sync.Mutex
	sendResize := func() {
		cols, rows, err := term.GetSize(stdinFD)
		if err != nil || cols <= 0 || rows <= 0 {
			return
		}
		msg, _ := json.Marshal(protocol.WSResizeMessage{
			Type: "resize",
			Cols: uint16(cols),
			Rows: uint16(rows),
		})
		writeMu.Lock()
		_ = conn.WriteMessage(websocket.TextMessage, msg)
		writeMu.Unlock()
	}

	sendResize()
	winchCh := make(chan os.Signal, 1)
	signal.Notify(winchCh, syscall.SIGWINCH)
	defer signal.Stop(winchCh)
	go func() {
		for range winchCh {
			sendResize()
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			_, _ = os.Stdout.Write(data)
		}
	}()

	// Stdin -> WebSocket (Ctrl+\ = 0x1c detaches cleanly)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if bytes.IndexByte(buf[:n], 0x1c) >= 0 {
					_ = conn.Close()
					return
				}
				writeMu.Lock()
				werr := conn.WriteMessage(websocket.BinaryMessage, buf[:n])
				writeMu.Unlock()
				if werr != nil {
					return
				}
			}
			if err != nil {
				_ = conn.Close()
				return
			}
		}
	}()

	<-done
	return nil
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("%s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *apiClient) doRaw(ctx context.Context, method, path, contentType string, body io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("%s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
