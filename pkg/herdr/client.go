package herdr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// TerminalInfo represents the observed state returned by `hc get <target>` (JSON).
type TerminalInfo struct {
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	State        string        `json:"state"`  // "live" or "finished"
	Status       string        `json:"status"` // "idle", "working", "done", "blocked", "error", or ""
	FirstMessage *FirstMessage `json:"first_message,omitempty"`
}

// FirstMessage records whether the launch task was delivered to the agent.
type FirstMessage struct {
	Sent   bool   `json:"sent"`
	Reason string `json:"reason,omitempty"`
}

// Runner executes external commands (mockable in tests).
type Runner interface {
	Run(ctx context.Context, extraEnv map[string]string, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		env := os.Environ()
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// Client wraps the local `hc` (herdr-core) CLI inside an Agent Pod.
type Client struct {
	Bin    string
	Runner Runner
}

// NewClient creates a Client using the `hc` binary on PATH.
func NewClient() *Client {
	return &Client{
		Bin:    "hc",
		Runner: execRunner{},
	}
}

func (c *Client) bin() string {
	if c.Bin != "" {
		return c.Bin
	}
	return "hc"
}

func (c *Client) runner() Runner {
	if c.Runner != nil {
		return c.Runner
	}
	return execRunner{}
}

// StartInteractive launches an interactive agent managed by herdr-core in the background.
// extraEnv is passed strictly in-memory to the spawned process (never persisted in PodSpec).
func (c *Client) StartInteractive(ctx context.Context, name, cwd string, extraEnv map[string]string, command []string) (string, error) {
	if len(command) == 0 {
		return "", fmt.Errorf("empty agent command")
	}
	args := []string{"run", "--bg", "--name", name, "--cwd", cwd, "--"}
	args = append(args, command...)

	stdout, stderr, err := c.runner().Run(ctx, extraEnv, c.bin(), args...)
	if err != nil {
		return "", fmt.Errorf("hc run failed: %w (stderr: %s)", err, strings.TrimSpace(string(stderr)))
	}
	return strings.TrimSpace(string(stdout)), nil
}

// Get returns the current state and OSC-7501 status of target.
func (c *Client) Get(ctx context.Context, target string) (*TerminalInfo, error) {
	stdout, stderr, err := c.runner().Run(ctx, nil, c.bin(), "get", target)
	if err != nil {
		return nil, fmt.Errorf("hc get %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	var info TerminalInfo
	if err := json.Unmarshal(stdout, &info); err != nil {
		return nil, fmt.Errorf("parse hc get output: %w (raw: %s)", err, strings.TrimSpace(string(stdout)))
	}
	return &info, nil
}

// Read fetches the visible screen plus up to `lines` lines of scrollback history.
func (c *Client) Read(ctx context.Context, target string, lines int) (string, error) {
	if lines < 0 {
		lines = 100
	}
	stdout, stderr, err := c.runner().Run(ctx, nil, c.bin(), "read", "--lines", strconv.Itoa(lines), target)
	if err != nil {
		return "", fmt.Errorf("hc read %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	return string(stdout), nil
}

// Send delivers a follow-up message to an interactive agent.
func (c *Client) Send(ctx context.Context, target, message string, force bool) error {
	args := []string{"send"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, target, message)
	_, stderr, err := c.runner().Run(ctx, nil, c.bin(), args...)
	if err != nil {
		return fmt.Errorf("hc send %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// Keys sends raw keystrokes (such as "down", "enter") to resolve approval prompts.
func (c *Client) Keys(ctx context.Context, target string, keys []string) error {
	if len(keys) == 0 {
		return fmt.Errorf("no keys specified")
	}
	args := append([]string{"keys", target}, keys...)
	_, stderr, err := c.runner().Run(ctx, nil, c.bin(), args...)
	if err != nil {
		return fmt.Errorf("hc keys %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// Interrupt stops the agent's current turn without killing the process.
func (c *Client) Interrupt(ctx context.Context, target string) error {
	_, stderr, err := c.runner().Run(ctx, nil, c.bin(), "interrupt", target)
	if err != nil {
		return fmt.Errorf("hc interrupt %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// KillAndRemove terminates and cleans up the terminal.
func (c *Client) KillAndRemove(ctx context.Context, target string) error {
	_, _, _ = c.runner().Run(ctx, nil, c.bin(), "kill", target)
	_, stderr, err := c.runner().Run(ctx, nil, c.bin(), "rm", target)
	if err != nil {
		return fmt.Errorf("hc rm %s failed: %w (stderr: %s)", target, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// AttachCmd constructs an *exec.Cmd for `hc attach <target>` to run under a PTY.
func (c *Client) AttachCmd(ctx context.Context, target string) *exec.Cmd {
	return exec.CommandContext(ctx, c.bin(), "attach", target)
}
