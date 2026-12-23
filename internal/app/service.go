package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/flaneur2020/keyclave/internal/agent"
	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/autostart"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/ipc"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/memsec"
	"github.com/flaneur2020/keyclave/internal/paths"
	"github.com/flaneur2020/keyclave/internal/peer"
	"github.com/flaneur2020/keyclave/internal/policy"
	"github.com/flaneur2020/keyclave/internal/sshconfig"
)

// Version is overridden at link time via -ldflags.
var Version = "0.1.0-dev"

// StatusSnapshot summarizes the live runtime state of Keyclave.
type StatusSnapshot struct {
	Version         string `json:"version"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	AgentRunning    bool   `json:"agent_running"`
	SocketPath      string `json:"socket_path"`
	KeyCount        int    `json:"key_count"`
	LoadedKeyCount  int    `json:"loaded_key_count"`
	HostCount       int    `json:"host_count"`
	CachedApprovals int    `json:"cached_approvals"`
	ManagedSSH      bool   `json:"managed_ssh"`
}

// DoctorReport contains comprehensive diagnostics for CLI and GUI Preferences views.
type DoctorReport struct {
	Version        string                      `json:"version"`
	OS             string                      `json:"os"`
	Arch           string                      `json:"arch"`
	OpenSSHVersion string                      `json:"openssh_version"`
	AgentRunning   bool                        `json:"agent_running"`
	SocketPath     string                      `json:"socket_path"`
	Backends       []keystore.BackendStatus    `json:"backends"`
	Verifiers      []auth.VerifierStatus       `json:"verifiers"`
	SSHConfig      *sshconfig.InspectionReport `json:"ssh_config"`
}

// Options customizes Service initialization (for GUI modal hooks or hermetic tests).
type Options struct {
	Paths             *paths.Paths
	Backends          []keystore.KeyBackend
	Verifier          *auth.ChainVerifier
	GUIModal          auth.Verifier
	OnFprintPrompt    func(auth.SignContext, bool)
	OnFocusGUI        func()
	SkipAutostartInit bool
}

// Service is the decoupled application controller shared by the CLI, headless agent, and mygo GUI.
type Service struct {
	paths             *paths.Paths
	registry          *keystore.Registry
	verifier          *auth.ChainVerifier
	policy            *policy.Engine
	audit             *audit.Logger
	sshMgr            *sshconfig.Manager
	agentSrv          *agent.Server
	ipcSrv            *ipc.Server
	onFocus           func()
	skipAutostartInit bool

	mu       sync.RWMutex
	firstRun bool
	cfg      config.AppConfig
	hosts    []config.HostBinding
	onChange []func()
}

// NewService initializes all Keyclave subsystems.
func NewService(opts Options) (*Service, error) {
	memsec.HardenProcess()

	p := opts.Paths
	if p == nil {
		var err error
		p, err = paths.Default()
		if err != nil {
			return nil, fmt.Errorf("resolve platform paths: %w", err)
		}
	}
	if err := p.EnsureDirs(); err != nil {
		return nil, fmt.Errorf("initialize directories: %w", err)
	}

	_, cfgStatErr := os.Stat(p.ConfigFile)
	configExists := cfgStatErr == nil

	cfg, err := config.LoadAppConfig(p.ConfigFile)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	if configExists && p.AutostartFile != "" {
		cfg.OpenAtLogin = autostart.IsEnabled(p.AutostartFile)
	}
	hosts, err := config.LoadHostBindings(p.HostsFile)
	if err != nil {
		return nil, fmt.Errorf("load host bindings: %w", err)
	}

	backends := opts.Backends
	if len(backends) == 0 {
		backends = keystore.DefaultPlatformBackends(p.KeysDir)
	}
	reg, err := keystore.NewRegistry(p.KeyIndexFile, backends...)
	if err != nil {
		return nil, fmt.Errorf("initialize key registry: %w", err)
	}

	aud, err := audit.NewLogger(p.AuditLogFile)
	if err != nil {
		return nil, fmt.Errorf("initialize audit logger: %w", err)
	}

	ver := opts.Verifier
	if ver == nil {
		ver = auth.DefaultPlatformVerifier(
			time.Duration(cfg.PromptTimeoutSeconds)*time.Second,
			opts.GUIModal,
			opts.OnFprintPrompt,
		)
	}

	pol := policy.NewEngine(ver)
	sshMgr := sshconfig.NewManager(p)
	agentSrv := agent.NewServer(p.AgentSocket, reg, pol, aud)
	agentSrv.SetAllowEphemeralSSHAdd(cfg.AllowEphemeralSSHAdd)

	svc := &Service{
		paths:             p,
		registry:          reg,
		verifier:          ver,
		policy:            pol,
		audit:             aud,
		sshMgr:            sshMgr,
		agentSrv:          agentSrv,
		onFocus:           opts.OnFocusGUI,
		skipAutostartInit: opts.SkipAutostartInit,
		firstRun:          !configExists,
		cfg:               cfg,
		hosts:             hosts,
	}

	svc.ipcSrv = ipc.NewServer(p.ControlSocket, svc.handleRPC)
	pol.OnLock(svc.notifyChanged)

	return svc, nil
}

// Paths returns the active filesystem paths.
func (s *Service) Paths() *paths.Paths { return s.paths }

// SetEventCallback attaches an audit/signing event listener (e.g., for desktop notifications).
func (s *Service) SetEventCallback(fn func(audit.Entry)) {
	s.agentSrv.SetEventCallback(func(e audit.Entry) {
		if fn != nil {
			fn(e)
		}
		s.notifyChanged()
	})
}

// OnChange registers a listener triggered whenever keys, hosts, config, or lock state change.
func (s *Service) OnChange(fn func()) {
	s.mu.Lock()
	s.onChange = append(s.onChange, fn)
	s.mu.Unlock()
}

func (s *Service) notifyChanged() {
	s.mu.RLock()
	cbs := append([]func(){}, s.onChange...)
	s.mu.RUnlock()
	for _, fn := range cbs {
		fn()
	}
}

// Start starts the SSH agent Unix socket, control IPC socket, OS lock watchers, and syncs ~/.ssh/config.
func (s *Service) Start(ctx context.Context) error {
	if err := s.agentSrv.Start(ctx); err != nil {
		return err
	}
	// Control socket is best-effort if another instance owns it.
	_ = s.ipcSrv.Start(ctx)

	policy.StartLockWatcher(
		ctx,
		func() {
			if s.Config().LockOnScreenLock {
				s.LockAll()
			}
		},
		func() {
			if s.Config().LockOnSleep {
				s.LockAll()
			}
		},
	)

	s.mu.Lock()
	isFirstRun := s.firstRun
	if isFirstRun {
		s.firstRun = false
	}
	s.mu.Unlock()
	if !s.skipAutostartInit && s.paths.AutostartFile != "" {
		if isFirstRun {
			cfg := s.Config()
			if cfg.OpenAtLogin && !autostart.IsEnabled(s.paths.AutostartFile) {
				if err := autostart.SetEnabled(s.paths.AutostartFile, true); err != nil {
					s.mu.Lock()
					s.cfg.OpenAtLogin = false
					s.mu.Unlock()
				}
			}
			_ = config.SaveAppConfig(s.paths.ConfigFile, s.Config())
		} else if s.Config().OpenAtLogin {
			// Refresh the executable path in case Keyclave was upgraded or moved
			// (e.g. a new versioned Linux AppImage or relocated macOS .app bundle).
			_ = autostart.Sync(s.paths.AutostartFile)
		}
	}

	if s.Config().ManageSSHConfig {
		_ = s.SyncSSHConfig()
	}
	s.notifyChanged()
	return nil
}

// Stop shuts down the control IPC socket and SSH agent cleanly.
func (s *Service) Stop() error {
	_ = s.ipcSrv.Stop()
	err := s.agentSrv.Stop()
	s.notifyChanged()
	return err
}

// Status returns a snapshot of current runtime status.
func (s *Service) Status() StatusSnapshot {
	cfg := s.Config()
	keys := s.registry.List()
	loaded := 0
	for _, k := range keys {
		if !k.Unloaded {
			loaded++
		}
	}
	return StatusSnapshot{
		Version:         Version,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		AgentRunning:    s.agentSrv.IsRunning(),
		SocketPath:      s.paths.AgentSocket,
		KeyCount:        len(keys),
		LoadedKeyCount:  loaded,
		HostCount:       len(s.Hosts()),
		CachedApprovals: s.policy.CachedCount(),
		ManagedSSH:      cfg.ManageSSHConfig,
	}
}

// LockAll clears all cached approval grants.
func (s *Service) LockAll() {
	s.policy.LockAll()
}

// Config returns a copy of current application preferences.
func (s *Service) Config() config.AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// RefreshAutostartState checks the OS login-item/autostart state and syncs it
// into the in-memory config copy.
func (s *Service) RefreshAutostartState() bool {
	if s.paths.AutostartFile == "" {
		return s.Config().OpenAtLogin
	}
	enabled := autostart.IsEnabled(s.paths.AutostartFile)
	s.mu.Lock()
	s.cfg.OpenAtLogin = enabled
	s.mu.Unlock()
	return enabled
}

// UpdateConfig persists updated preferences and synchronizes agent, autostart & ~/.ssh/config settings.
func (s *Service) UpdateConfig(cfg config.AppConfig) error {
	if cfg.PromptTimeoutSeconds <= 0 {
		cfg.PromptTimeoutSeconds = 30
	}

	s.mu.RLock()
	prev := s.cfg
	s.mu.RUnlock()

	if s.paths.AutostartFile != "" {
		currentlyEnabled := autostart.IsEnabled(s.paths.AutostartFile)
		if cfg.OpenAtLogin != prev.OpenAtLogin || cfg.OpenAtLogin != currentlyEnabled {
			if err := autostart.SetEnabled(s.paths.AutostartFile, cfg.OpenAtLogin); err != nil {
				return fmt.Errorf("update launch at login: %w", err)
			}
		}
	}

	if err := config.SaveAppConfig(s.paths.ConfigFile, cfg); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()

	s.verifier.SetTimeout(time.Duration(cfg.PromptTimeoutSeconds) * time.Second)
	s.agentSrv.SetAllowEphemeralSSHAdd(cfg.AllowEphemeralSSHAdd)

	if err := s.SyncSSHConfig(); err != nil {
		return err
	}
	s.notifyChanged()
	return nil
}

// BackendStatuses returns availability for all platform keystore backends.
func (s *Service) BackendStatuses(ctx context.Context) []keystore.BackendStatus {
	return s.registry.BackendStatuses(ctx)
}

// Keys returns all managed SSH keys.
func (s *Service) Keys() []config.KeyMetadata {
	return s.registry.List()
}

// GenerateKey creates a new managed SSH key and synchronizes ~/.ssh/config.
func (s *Service) GenerateKey(ctx context.Context, opts keystore.GenerateOptions) (*config.KeyMetadata, error) {
	if opts.Policy.Mode == "" {
		opts.Policy = s.Config().DefaultPolicy
	}
	meta, err := s.registry.Generate(ctx, opts)
	if err != nil {
		return nil, err
	}
	if s.Config().ManageSSHConfig {
		_ = s.SyncSSHConfig()
	}
	s.notifyChanged()
	return meta, nil
}

// ImportKeyFromFile imports an existing OpenSSH private key file and optionally shreds the source file.
func (s *Service) ImportKeyFromFile(ctx context.Context, filePath string, opts keystore.ImportOptions, deleteSource bool) (*config.KeyMetadata, error) {
	pemBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read private key file: %w", err)
	}
	defer memsec.Wipe(pemBytes)

	if opts.Policy.Mode == "" {
		opts.Policy = s.Config().DefaultPolicy
	}
	meta, err := s.registry.Import(ctx, pemBytes, opts)
	if err != nil {
		return nil, err
	}

	if deleteSource {
		_ = secureDeleteFile(filePath)
	}
	if s.Config().ManageSSHConfig {
		_ = s.SyncSSHConfig()
	}
	s.notifyChanged()
	return meta, nil
}

// UpdateKeyPolicy updates a key's approval policy and invalidates cached grants for that key.
func (s *Service) UpdateKeyPolicy(keyID string, pol config.ApprovalPolicy) (*config.KeyMetadata, error) {
	meta, err := s.registry.UpdatePolicy(keyID, pol)
	if err != nil {
		return nil, err
	}
	s.policy.InvalidateKey(keyID)
	s.notifyChanged()
	return meta, nil
}

// SetKeyLoaded loads or unloads a managed key in the running Keyclave agent.
func (s *Service) SetKeyLoaded(keyID string, loaded bool) (*config.KeyMetadata, error) {
	meta, err := s.registry.SetLoaded(keyID, loaded)
	if err != nil {
		return nil, err
	}
	if !loaded {
		s.policy.InvalidateKey(keyID)
	}
	s.notifyChanged()
	return meta, nil
}

// FixLocalKeyPermissions applies chmod 0600 to a local ~/.ssh private key safely.
func (s *Service) FixLocalKeyPermissions(path string) error {
	if err := sshconfig.FixKeyPermissions(path); err != nil {
		return err
	}
	s.notifyChanged()
	return nil
}

// DeleteLocalKey securely deletes a local ~/.ssh private key and its sibling .pub file if present.
func (s *Service) DeleteLocalKey(path string) error {
	if err := secureDeleteFile(path); err != nil {
		return err
	}
	_ = os.Remove(path + ".pub")
	s.notifyChanged()
	return nil
}

// ReadRawSSHConfig reads the raw contents of ~/.ssh/config.
func (s *Service) ReadRawSSHConfig() (string, error) {
	return s.sshMgr.ReadRawConfig()
}

// SaveRawSSHConfig validates and atomically writes raw ~/.ssh/config content.
func (s *Service) SaveRawSSHConfig(content string) error {
	if err := s.sshMgr.SaveRawConfig(content); err != nil {
		return err
	}
	s.notifyChanged()
	return nil
}

// DeleteKey deletes a key from its backend and updates ~/.ssh/config.
func (s *Service) DeleteKey(ctx context.Context, keyID string) error {
	if err := s.registry.Delete(ctx, keyID); err != nil {
		return err
	}
	s.policy.InvalidateKey(keyID)
	if s.Config().ManageSSHConfig {
		_ = s.SyncSSHConfig()
	}
	s.notifyChanged()
	return nil
}

// TestSign performs an end-to-end verification + signing self-test for a managed key.
func (s *Service) TestSign(ctx context.Context, keyID string) error {
	meta, ok := s.registry.Get(keyID)
	if !ok {
		return fmt.Errorf("key %s not found", keyID)
	}
	exe, _ := os.Executable()
	sc := auth.SignContext{
		Key: *meta,
		Caller: peer.CallerInfo{
			PID:        os.Getpid(),
			UID:        uint32(os.Getuid()),
			GID:        uint32(os.Getgid()),
			Executable: exe,
			Cmdline:    "keyclave test-sign",
		},
		Purpose:    "Self-Test Signature Verification",
		RequirePIN: meta.HasPIN,
	}

	eval, err := s.policy.Evaluate(ctx, sc)
	if eval != nil && eval.Result != nil {
		defer eval.Result.Release()
	}
	entry := audit.Entry{
		Timestamp:   time.Now().UTC(),
		KeyID:       meta.ID,
		KeyName:     meta.Name,
		Fingerprint: meta.Fingerprint,
		Backend:     string(meta.Backend),
		CallerPID:   sc.Caller.PID,
		CallerExe:   sc.Caller.Executable,
		CallerCmd:   sc.Caller.Cmdline,
		Purpose:     sc.Purpose,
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
		_ = s.audit.Record(entry)
		s.notifyChanged()
		if err != nil {
			return err
		}
		return auth.ErrDenied
	}

	signOpts := keystore.SignOptions{}
	if eval.Result != nil {
		signOpts.PIN = eval.Result.PIN
		signOpts.AuthCtx = eval.Result.AuthCtx
	}
	payload := []byte("keyclave-self-test-" + time.Now().UTC().Format(time.RFC3339Nano))
	sig, signErr := s.registry.Sign(ctx, keyID, payload, signOpts)
	if signErr != nil {
		entry.Decision = audit.DecisionError
		entry.Verifier = eval.Verifier
		entry.Detail = signErr.Error()
		_ = s.audit.Record(entry)
		s.notifyChanged()
		return signErr
	}

	pub, err := keystore.ParseAuthorizedPublicKey(meta.PublicKey)
	if err != nil {
		return err
	}
	if err := pub.Verify(payload, sig); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	entry.Decision = eval.Decision
	entry.Verifier = eval.Verifier
	_ = s.audit.Record(entry)
	s.notifyChanged()
	return nil
}

// Hosts returns a copy of all managed SSH host bindings.
func (s *Service) Hosts() []config.HostBinding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]config.HostBinding, len(s.hosts))
	copy(out, s.hosts)
	return out
}

// UpsertHost adds or updates a managed SSH host binding and syncs ~/.ssh/config.
func (s *Service) UpsertHost(b config.HostBinding) (*config.HostBinding, error) {
	b.HostPattern = strings.TrimSpace(b.HostPattern)
	if b.HostPattern == "" {
		return nil, errors.New("host pattern is required")
	}
	if b.KeyID == "" {
		return nil, errors.New("a managed key must be selected")
	}
	if _, ok := s.registry.Get(b.KeyID); !ok {
		return nil, fmt.Errorf("key %s not found", b.KeyID)
	}
	if b.ID == "" {
		b.ID = uuid.NewString()
	}

	s.mu.Lock()
	updated := false
	for i := range s.hosts {
		if s.hosts[i].ID == b.ID {
			s.hosts[i] = b
			updated = true
			break
		}
	}
	if !updated {
		s.hosts = append(s.hosts, b)
	}
	snapshot := append([]config.HostBinding{}, s.hosts...)
	s.mu.Unlock()

	if err := config.SaveHostBindings(s.paths.HostsFile, snapshot); err != nil {
		return nil, err
	}
	if s.Config().ManageSSHConfig {
		if err := s.SyncSSHConfig(); err != nil {
			return nil, err
		}
	}
	s.notifyChanged()
	return &b, nil
}

// DeleteHost removes a managed SSH host binding and syncs ~/.ssh/config.
func (s *Service) DeleteHost(hostID string) error {
	s.mu.Lock()
	idx := -1
	for i := range s.hosts {
		if s.hosts[i].ID == hostID {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return fmt.Errorf("host binding %s not found", hostID)
	}
	s.hosts = append(s.hosts[:idx], s.hosts[idx+1:]...)
	snapshot := append([]config.HostBinding{}, s.hosts...)
	s.mu.Unlock()

	if err := config.SaveHostBindings(s.paths.HostsFile, snapshot); err != nil {
		return err
	}
	if s.Config().ManageSSHConfig {
		if err := s.SyncSSHConfig(); err != nil {
			return err
		}
	}
	s.notifyChanged()
	return nil
}

// PreviewSSHConfig renders proposed ~/.ssh/config changes without writing.
func (s *Service) PreviewSSHConfig() (*sshconfig.PreviewResult, error) {
	return s.sshMgr.Preview(s.Keys(), s.Hosts(), s.Config())
}

// SyncSSHConfig exports public keys and updates ~/.ssh/keyclave/* and ~/.ssh/config.
func (s *Service) SyncSSHConfig() error {
	return s.sshMgr.Sync(s.Keys(), s.Hosts(), s.Config())
}

// InspectSSHConfig reads ~/.ssh/config and ~/.ssh/ read-only for diagnostics.
func (s *Service) InspectSSHConfig() (*sshconfig.InspectionReport, error) {
	return s.sshMgr.Inspect(s.Hosts())
}

// AuditRecent returns recent signing audit entries (newest first).
func (s *Service) AuditRecent(limit int) []audit.Entry {
	return s.audit.Recent(limit)
}

// ClearAudit empties the audit log.
func (s *Service) ClearAudit() error {
	err := s.audit.Clear()
	s.notifyChanged()
	return err
}

// SubscribeAudit subscribes to live signing audit entries.
func (s *Service) SubscribeAudit() (<-chan audit.Entry, func()) {
	return s.audit.Subscribe()
}

// Doctor collects comprehensive platform, backend, verifier, and ~/.ssh/config diagnostics.
func (s *Service) Doctor(ctx context.Context) (*DoctorReport, error) {
	sshRep, err := s.InspectSSHConfig()
	if err != nil {
		sshRep = &sshconfig.InspectionReport{Warnings: []string{err.Error()}}
	}
	return &DoctorReport{
		Version:        Version,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		OpenSSHVersion: detectOpenSSHVersion(),
		AgentRunning:   s.agentSrv.IsRunning(),
		SocketPath:     s.paths.AgentSocket,
		Backends:       s.registry.BackendStatuses(ctx),
		Verifiers:      s.verifier.Statuses(ctx),
		SSHConfig:      sshRep,
	}, nil
}

func (s *Service) handleRPC(_ context.Context, method string, _ json.RawMessage) (any, error) {
	switch method {
	case "status":
		return s.Status(), nil
	case "lock":
		s.LockAll()
		return map[string]bool{"locked": true}, nil
	case "focus":
		if s.onFocus != nil {
			s.onFocus()
		}
		return map[string]bool{"focused": true}, nil
	case "keys.list":
		return s.Keys(), nil
	case "audit.recent":
		return s.AuditRecent(50), nil
	case "sync":
		if err := s.SyncSSHConfig(); err != nil {
			return nil, err
		}
		return map[string]bool{"synced": true}, nil
	default:
		return nil, fmt.Errorf("unknown RPC method %q", method)
	}
}

func detectOpenSSHVersion() string {
	out, err := exec.Command("ssh", "-V").CombinedOutput()
	if err != nil {
		return "not found"
	}
	return strings.TrimSpace(string(out))
}

func secureDeleteFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		zeros := make([]byte, info.Size())
		_, _ = f.Write(zeros)
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Remove(path)
}
