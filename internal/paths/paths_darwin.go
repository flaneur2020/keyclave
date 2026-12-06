//go:build darwin

package paths

import (
	"path/filepath"
)

func defaultForHome(home string) *Paths {
	appSupport := filepath.Join(home, "Library", "Application Support", "keyclave")
	logsDir := filepath.Join(home, "Library", "Logs", "keyclave")
	// Keep Unix socket path short to stay well under macOS 104-byte sun_path limit.
	runtimeDir := filepath.Join(home, ".keyclave")
	sshDir := filepath.Join(home, ".ssh")
	managedSSH := filepath.Join(sshDir, "keyclave")

	return &Paths{
		HomeDir:           home,
		ConfigDir:         appSupport,
		DataDir:           appSupport,
		StateDir:          logsDir,
		RuntimeDir:        runtimeDir,
		AgentSocket:       filepath.Join(runtimeDir, "agent.sock"),
		ControlSocket:     filepath.Join(runtimeDir, "ctrl.sock"),
		SSHDir:            sshDir,
		SSHConfig:         filepath.Join(sshDir, "config"),
		ManagedSSHDir:     managedSSH,
		ManagedHostsConf:  filepath.Join(managedSSH, "hosts.conf"),
		ManagedDefaultCfg: filepath.Join(managedSSH, "default.conf"),
		ManagedPubKeyDir:  filepath.Join(managedSSH, "keys"),
		BackupDir:         filepath.Join(appSupport, "backups"),
		ConfigFile:        filepath.Join(appSupport, "config.toml"),
		KeysDir:           filepath.Join(appSupport, "keys"),
		KeyIndexFile:      filepath.Join(appSupport, "keys", "index.json"),
		HostsFile:         filepath.Join(appSupport, "hosts.json"),
		AuditLogFile:      filepath.Join(logsDir, "audit.jsonl"),
		AutostartFile:     filepath.Join(home, "Library", "LaunchAgents", "io.keyclave.agent.plist"),
	}
}
