//go:build linux

package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

func defaultForHome(home string) *Paths {
	configBase := os.Getenv("XDG_CONFIG_HOME")
	if configBase == "" {
		configBase = filepath.Join(home, ".config")
	}
	dataBase := os.Getenv("XDG_DATA_HOME")
	if dataBase == "" {
		dataBase = filepath.Join(home, ".local", "share")
	}
	stateBase := os.Getenv("XDG_STATE_HOME")
	if stateBase == "" {
		stateBase = filepath.Join(home, ".local", "state")
	}
	runtimeBase := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeBase == "" {
		runtimeBase = filepath.Join(os.TempDir(), fmt.Sprintf("keyclave-%d", os.Getuid()))
	}

	configDir := filepath.Join(configBase, "keyclave")
	dataDir := filepath.Join(dataBase, "keyclave")
	stateDir := filepath.Join(stateBase, "keyclave")
	runtimeDir := filepath.Join(runtimeBase, "keyclave")
	sshDir := filepath.Join(home, ".ssh")
	managedSSH := filepath.Join(sshDir, "keyclave")

	return &Paths{
		HomeDir:           home,
		ConfigDir:         configDir,
		DataDir:           dataDir,
		StateDir:          stateDir,
		RuntimeDir:        runtimeDir,
		AgentSocket:       filepath.Join(runtimeDir, "agent.sock"),
		ControlSocket:     filepath.Join(runtimeDir, "control.sock"),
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
		AutostartFile:     filepath.Join(configBase, "autostart", "keyclave.desktop"),
	}
}
