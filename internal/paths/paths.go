package paths

import (
	"os"
	"path/filepath"
)

// Paths holds all filesystem locations used by Keyclave.
// Using a struct allows deterministic overrides in tests.
type Paths struct {
	HomeDir           string
	ConfigDir         string
	DataDir           string
	StateDir          string
	RuntimeDir        string
	AgentSocket       string
	ControlSocket     string
	SSHDir            string
	SSHConfig         string
	ManagedSSHDir     string
	ManagedHostsConf  string
	ManagedDefaultCfg string
	ManagedPubKeyDir  string
	BackupDir         string
	ConfigFile        string
	KeysDir           string
	KeyIndexFile      string
	HostsFile         string
	AuditLogFile      string
	AutostartFile     string
}

// Default returns platform-appropriate Paths for the current user.
func Default() (*Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return defaultForHome(home), nil
}

// NewFromBase creates an isolated Paths tree under baseDir (ideal for tests).
func NewFromBase(baseDir string) *Paths {
	sshDir := filepath.Join(baseDir, ".ssh")
	managedSSH := filepath.Join(sshDir, "keyclave")
	runtimeDir := filepath.Join(baseDir, "run")
	configDir := filepath.Join(baseDir, "config")
	dataDir := filepath.Join(baseDir, "data")
	stateDir := filepath.Join(baseDir, "state")

	return &Paths{
		HomeDir:           baseDir,
		ConfigDir:         configDir,
		DataDir:           dataDir,
		StateDir:          stateDir,
		RuntimeDir:        runtimeDir,
		AgentSocket:       filepath.Join(runtimeDir, "agent.sock"),
		ControlSocket:     filepath.Join(runtimeDir, "ctrl.sock"),
		SSHDir:            sshDir,
		SSHConfig:         filepath.Join(sshDir, "config"),
		ManagedSSHDir:     managedSSH,
		ManagedHostsConf:  filepath.Join(managedSSH, "hosts.conf"),
		ManagedDefaultCfg: filepath.Join(managedSSH, "default.conf"),
		ManagedPubKeyDir:  filepath.Join(managedSSH, "keys"),
		BackupDir:         filepath.Join(stateDir, "backups"),
		ConfigFile:        filepath.Join(configDir, "config.toml"),
		KeysDir:           filepath.Join(dataDir, "keys"),
		KeyIndexFile:      filepath.Join(dataDir, "keys", "index.json"),
		HostsFile:         filepath.Join(configDir, "hosts.json"),
		AuditLogFile:      filepath.Join(stateDir, "audit.jsonl"),
		AutostartFile:     filepath.Join(baseDir, "autostart", "keyclave.autostart"),
	}
}

// EnsureDirs creates all required directories with restrictive permissions (0700).
func (p *Paths) EnsureDirs() error {
	dirs := []string{
		p.ConfigDir,
		p.DataDir,
		p.StateDir,
		p.RuntimeDir,
		p.KeysDir,
		p.BackupDir,
		p.SSHDir,
		p.ManagedSSHDir,
		p.ManagedPubKeyDir,
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}
