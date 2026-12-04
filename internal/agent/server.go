package agent

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/peer"
	"github.com/flaneur2020/keyclave/internal/policy"
)

const extSessionBind = "session-bind@openssh.com"

// Server listens on a Unix domain socket and serves the OpenSSH ExtendedAgent protocol.
type Server struct {
	socketPath string
	registry   *keystore.Registry
	policy     *policy.Engine
	audit      *audit.Logger

	mu                   sync.RWMutex
	listener             net.Listener
	running              bool
	allowEphemeralSSHAdd bool
	ephemeral            agent.Agent
	onEvent              func(audit.Entry)
	ctx                  context.Context
	cancel               context.CancelFunc
	wg                   sync.WaitGroup
}

// NewServer constructs an SSH agent server.
func NewServer(socketPath string, reg *keystore.Registry, pol *policy.Engine, aud *audit.Logger) *Server {
	return &Server{
		socketPath: socketPath,
		registry:   reg,
		policy:     pol,
		audit:      aud,
		ephemeral:  agent.NewKeyring(),
	}
}

// SetAllowEphemeralSSHAdd controls whether external `ssh-add` requests are accepted into memory.
func (s *Server) SetAllowEphemeralSSHAdd(allow bool) {
	s.mu.Lock()
	s.allowEphemeralSSHAdd = allow
	s.mu.Unlock()
}

// SetEventCallback installs a hook invoked on every completed signing event.
func (s *Server) SetEventCallback(fn func(audit.Entry)) {
	s.mu.Lock()
	s.onEvent = fn
	s.mu.Unlock()
}

// SocketPath returns the Unix domain socket path served by this agent.
func (s *Server) SocketPath() string { return s.socketPath }

// IsRunning reports whether the Unix socket listener is active.
func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// Start binds the Unix domain socket (mode 0600) and begins serving connections.
func (s *Server) Start(parentCtx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}

	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("create socket dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	// Remove stale socket if no process is actively listening on it.
	if _, err := os.Lstat(s.socketPath); err == nil {
		probe, dialErr := net.DialTimeout("unix", s.socketPath, 300*time.Millisecond)
		if dialErr == nil {
			_ = probe.Close()
			s.mu.Unlock()
			return fmt.Errorf("another agent is already listening on %s", s.socketPath)
		}
		_ = os.Remove(s.socketPath)
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("listen %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		s.mu.Unlock()
		return fmt.Errorf("chmod socket %s: %w", s.socketPath, err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s.listener = ln
	s.ctx = ctx
	s.cancel = cancel
	s.running = true
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ln, ctx)
	return nil
}

// Stop closes the listener, waits for active connections to drain, and removes the socket file.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	cancel := s.cancel
	s.listener = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var closeErr error
	if ln != nil {
		closeErr = ln.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
	return closeErr
}

func (s *Server) acceptLoop(ln net.Listener, ctx context.Context) {
	defer s.wg.Done()
	myUID := uint32(os.Getuid())

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		caller, credErr := peer.InspectConn(conn)
		if credErr != nil || caller.UID != myUID {
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn, ci peer.CallerInfo) {
			defer s.wg.Done()
			defer c.Close()

			ca := &connAgent{
				server: s,
				ctx:    ctx,
				caller: ci,
			}
			err := agent.ServeAgent(ca, c)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				// Expected when client disconnects abruptly.
				_ = err
			}
		}(conn, caller)
	}
}

// connAgent implements golang.org/x/crypto/ssh/agent.ExtendedAgent per client connection.
type connAgent struct {
	server *Server
	ctx    context.Context
	caller peer.CallerInfo

	mu          sync.Mutex
	isForwarded bool
	hostKeyFP   string
}

func (c *connAgent) List() ([]*agent.Key, error) {
	managed := c.server.registry.List()
	keys := make([]*agent.Key, 0, len(managed))
	for _, m := range managed {
		if m.Unloaded {
			continue
		}
		pub, err := keystore.ParseAuthorizedPublicKey(m.PublicKey)
		if err != nil {
			continue
		}
		comment := m.Comment
		if comment == "" {
			comment = m.Name
		}
		keys = append(keys, &agent.Key{
			Format:  pub.Type(),
			Blob:    pub.Marshal(),
			Comment: comment,
		})
	}

	c.server.mu.RLock()
	allowEph := c.server.allowEphemeralSSHAdd
	c.server.mu.RUnlock()
	if allowEph {
		if eph, err := c.server.ephemeral.List(); err == nil {
			keys = append(keys, eph...)
		}
	}
	return keys, nil
}

func (c *connAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *connAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	meta, ok := c.server.registry.FindByPublicKey(key)
	if ok && meta.Unloaded {
		return nil, fmt.Errorf("key %s is currently unloaded from keyclave agent", meta.Name)
	}
	if !ok {
		c.server.mu.RLock()
		allowEph := c.server.allowEphemeralSSHAdd
		c.server.mu.RUnlock()
		if allowEph {
			if ea, ok := c.server.ephemeral.(agent.ExtendedAgent); ok {
				return ea.SignWithFlags(key, data, flags)
			}
			return c.server.ephemeral.Sign(key, data)
		}
		return nil, fmt.Errorf("key %s not managed by keyclave", ssh.FingerprintSHA256(key))
	}

	payload := InspectSignPayload(data)

	c.mu.Lock()
	forwarded := c.isForwarded
	hostFP := c.hostKeyFP
	c.mu.Unlock()

	sc := auth.SignContext{
		Key:                *meta,
		Caller:             c.caller,
		Purpose:            payload.Purpose,
		SSHUser:            payload.SSHUser,
		SSHSIGNamespace:    payload.SSHSIGNamespace,
		IsForwarded:        forwarded,
		HostKeyFingerprint: hostFP,
		RequirePIN:         meta.HasPIN,
	}

	eval, err := c.server.policy.Evaluate(c.ctx, sc)
	if eval != nil && eval.Result != nil {
		defer eval.Result.Release()
	}

	entry := audit.Entry{
		Timestamp:   time.Now().UTC(),
		KeyID:       meta.ID,
		KeyName:     meta.Name,
		Fingerprint: meta.Fingerprint,
		Backend:     string(meta.Backend),
		CallerPID:   c.caller.PID,
		CallerExe:   c.caller.Executable,
		CallerCmd:   c.caller.Cmdline,
		Purpose:     payload.Purpose,
		SSHUser:     payload.SSHUser,
		IsForwarded: forwarded,
	}

	if err != nil || eval == nil || !eval.Allowed {
		if eval != nil {
			entry.Decision = eval.Decision
			entry.Verifier = eval.Verifier
		} else {
			entry.Decision = audit.DecisionError
		}
		if err != nil {
			entry.Detail = err.Error()
		}
		c.recordAudit(entry)
		if err != nil {
			return nil, err
		}
		return nil, auth.ErrDenied
	}

	signOpts := keystore.SignOptions{
		Flags: uint32(flags),
	}
	if eval.Result != nil {
		signOpts.PIN = eval.Result.PIN
		signOpts.AuthCtx = eval.Result.AuthCtx
	}

	sig, signErr := c.server.registry.Sign(c.ctx, meta.ID, data, signOpts)
	if signErr != nil {
		entry.Decision = audit.DecisionError
		entry.Verifier = eval.Verifier
		entry.Detail = signErr.Error()
		c.recordAudit(entry)
		return nil, signErr
	}

	entry.Decision = eval.Decision
	entry.Verifier = eval.Verifier
	c.recordAudit(entry)
	return sig, nil
}

func (c *connAgent) recordAudit(entry audit.Entry) {
	if c.server.audit != nil {
		_ = c.server.audit.Record(entry)
	}
	c.server.mu.RLock()
	cb := c.server.onEvent
	c.server.mu.RUnlock()
	if cb != nil {
		cb(entry)
	}
}

func (c *connAgent) Add(key agent.AddedKey) error {
	c.server.mu.RLock()
	allow := c.server.allowEphemeralSSHAdd
	c.server.mu.RUnlock()
	if !allow {
		return errors.New("ssh-add is disabled; add or import keys using Keyclave")
	}
	return c.server.ephemeral.Add(key)
}

func (c *connAgent) Remove(key ssh.PublicKey) error {
	c.server.mu.RLock()
	allow := c.server.allowEphemeralSSHAdd
	c.server.mu.RUnlock()
	if !allow {
		return errors.New("ssh-add -d is disabled; delete keys using Keyclave")
	}
	return c.server.ephemeral.Remove(key)
}

func (c *connAgent) RemoveAll() error {
	c.server.mu.RLock()
	allow := c.server.allowEphemeralSSHAdd
	c.server.mu.RUnlock()
	if !allow {
		c.server.policy.LockAll()
		return nil
	}
	return c.server.ephemeral.RemoveAll()
}

func (c *connAgent) Lock(_ []byte) error {
	c.server.policy.LockAll()
	return nil
}

func (c *connAgent) Unlock(_ []byte) error {
	return nil
}

func (c *connAgent) Signers() ([]ssh.Signer, error) {
	// Used internally by Go clients; wrap managed keys as ssh.Signers via List+Sign.
	keys, err := c.List()
	if err != nil {
		return nil, err
	}
	signers := make([]ssh.Signer, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		signers = append(signers, &agentKeySigner{ca: c, pub: pub})
	}
	return signers, nil
}

func (c *connAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == extSessionBind {
		info, err := ParseSessionBind(contents)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if info.IsForwarded {
			c.isForwarded = true
		}
		if info.HostKeyFingerprint != "" {
			c.hostKeyFP = info.HostKeyFingerprint
		}
		c.mu.Unlock()
		return []byte{}, nil
	}
	return nil, agent.ErrExtensionUnsupported
}

type agentKeySigner struct {
	ca  *connAgent
	pub ssh.PublicKey
}

func (a *agentKeySigner) PublicKey() ssh.PublicKey { return a.pub }
func (a *agentKeySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return a.ca.Sign(a.pub, data)
}

// Verify crypto.Signer unused import guard
var _ crypto.PublicKey
