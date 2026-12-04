package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/paths"
)

const (
	hostsStartMarker   = "# >>> keyclave managed hosts (do not edit) >>>"
	hostsEndMarker     = "# <<< keyclave managed hosts <<<"
	defaultStartMarker = "# >>> keyclave managed default agent (do not edit) >>>"
	defaultEndMarker   = "# <<< keyclave managed default agent <<<"
)

// PreviewResult contains the exact files that Sync would write.
type PreviewResult struct {
	MainConfig   string
	HostsConf    string
	DefaultConf  string
	Changed      bool
	PubKeyFiles  []string
}

// InspectionReport summarizes existing ~/.ssh/config state, conflicts, and plaintext keys.
type InspectionReport struct {
	ConfigExists    bool             `json:"config_exists"`
	ManagedInstalled bool            `json:"managed_installed"`
	DiscoveredHosts []string         `json:"discovered_hosts"`
	Warnings        []string         `json:"warnings"`
	PlaintextKeys   []PlaintextKey   `json:"plaintext_keys"`
}

// PlaintextKey describes an existing private key file found in ~/.ssh/ eligible for inspection or migration.
type PlaintextKey struct {
	Path         string    `json:"path"`
	PubPath      string    `json:"pub_path,omitempty"`
	Name         string    `json:"name"`
	Encrypted    bool      `json:"encrypted"`
	Algorithm    string    `json:"algorithm,omitempty"`
	Fingerprint  string    `json:"fingerprint,omitempty"`
	PublicKey    string    `json:"public_key,omitempty"`
	Comment      string    `json:"comment,omitempty"`
	Mode         uint32    `json:"mode"`
	InsecurePerm bool      `json:"insecure_perm"`
	ModTime      time.Time `json:"mod_time"`
}

// Manager safely manages ~/.ssh/config via sentinel-bounded Include directives and
// exported public key files under ~/.ssh/keyclave/.
type Manager struct {
	paths *paths.Paths
}

// NewManager creates an SSHConfig Manager.
func NewManager(p *paths.Paths) *Manager {
	return &Manager{paths: p}
}

// FormatSSHPath renders an absolute path cleanly for OpenSSH config (quoting if spaces exist).
func FormatSSHPath(p string) string {
	if strings.ContainsAny(p, " \t") {
		return fmt.Sprintf(`"%s"`, p)
	}
	return p
}

// Preview computes the rendered managed config files without writing to disk.
func (m *Manager) Preview(keys []config.KeyMetadata, bindings []config.HostBinding, cfg config.AppConfig) (*PreviewResult, error) {
	existing, err := m.readMainConfig()
	if err != nil {
		return nil, err
	}

	hostsConf, pubFiles := m.renderHostsConf(keys, bindings)
	defaultConf := m.renderDefaultConf(cfg)
	newMain := m.buildMainConfig(existing, cfg)

	return &PreviewResult{
		MainConfig:  newMain,
		HostsConf:   hostsConf,
		DefaultConf: defaultConf,
		Changed:     newMain != existing,
		PubKeyFiles: pubFiles,
	}, nil
}

// Sync exports managed public keys, renders ~/.ssh/keyclave/{hosts.conf,default.conf},
// validates with `ssh -F <tmp> -G localhost`, backs up ~/.ssh/config, and applies atomically.
func (m *Manager) Sync(keys []config.KeyMetadata, bindings []config.HostBinding, cfg config.AppConfig) error {
	if err := m.paths.EnsureDirs(); err != nil {
		return fmt.Errorf("ensure keyclave directories: %w", err)
	}
	if err := refuseSymlink(m.paths.SSHConfig); err != nil {
		return err
	}

	// 1. Export public keys (and prune removed ones).
	if err := m.syncPublicKeys(keys); err != nil {
		return err
	}

	// 2. Write managed include files.
	hostsConf, _ := m.renderHostsConf(keys, bindings)
	defaultConf := m.renderDefaultConf(cfg)
	if err := config.AtomicWriteFile(m.paths.ManagedHostsConf, []byte(hostsConf), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", m.paths.ManagedHostsConf, err)
	}
	if err := config.AtomicWriteFile(m.paths.ManagedDefaultCfg, []byte(defaultConf), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", m.paths.ManagedDefaultCfg, err)
	}

	// 3. Render updated ~/.ssh/config.
	existing, err := m.readMainConfig()
	if err != nil {
		return err
	}
	var updated string
	if cfg.ManageSSHConfig {
		updated = m.buildMainConfig(existing, cfg)
	} else {
		updated = stripManagedBlocks(existing)
	}

	// 4. Validate syntax via OpenSSH (`ssh -F <tmp> -G localhost`) before committing.
	if err := m.validateWithOpenSSH(updated); err != nil {
		return fmt.Errorf("OpenSSH validation failed (refusing to modify ~/.ssh/config): %w", err)
	}

	// 5. Backup existing ~/.ssh/config if it exists and changed.
	if existing != "" && updated != existing {
		if err := m.backupMainConfig([]byte(existing)); err != nil {
			return fmt.Errorf("backup ~/.ssh/config: %w", err)
		}
	}

	// 6. Atomically commit ~/.ssh/config with 0600 permissions.
	if updated != existing || (cfg.ManageSSHConfig && existing == "") {
		if err := config.AtomicWriteFile(m.paths.SSHConfig, []byte(updated), 0o600); err != nil {
			return fmt.Errorf("write %s: %w", m.paths.SSHConfig, err)
		}
	}
	return nil
}

// RemoveManagedBlocks cleanly strips Keyclave's sentinel blocks from ~/.ssh/config.
func (m *Manager) RemoveManagedBlocks() error {
	existing, err := m.readMainConfig()
	if err != nil {
		return err
	}
	if existing == "" {
		return nil
	}
	cleaned := stripManagedBlocks(existing)
	if cleaned == existing {
		return nil
	}
	if err := m.backupMainConfig([]byte(existing)); err != nil {
		return err
	}
	return config.AtomicWriteFile(m.paths.SSHConfig, []byte(cleaned), 0o600)
}

func (m *Manager) syncPublicKeys(keys []config.KeyMetadata) error {
	wanted := make(map[string]bool, len(keys))
	for _, k := range keys {
		name := k.Slug + ".pub"
		wanted[name] = true
		p := filepath.Join(m.paths.ManagedPubKeyDir, name)
		content := strings.TrimSpace(k.PublicKey) + "\n"
		if err := config.AtomicWriteFile(p, []byte(content), 0o644); err != nil {
			return fmt.Errorf("export public key %s: %w", p, err)
		}
	}
	entries, err := os.ReadDir(m.paths.ManagedPubKeyDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".pub") && !wanted[e.Name()] {
				_ = os.Remove(filepath.Join(m.paths.ManagedPubKeyDir, e.Name()))
			}
		}
	}
	return nil
}

func (m *Manager) renderHostsConf(keys []config.KeyMetadata, bindings []config.HostBinding) (string, []string) {
	keyByID := make(map[string]config.KeyMetadata, len(keys))
	for _, k := range keys {
		keyByID[k.ID] = k
	}

	var b strings.Builder
	b.WriteString("# Managed by Keyclave — changes here will be overwritten.\n")

	var pubFiles []string
	for _, h := range bindings {
		if !h.Enabled || strings.TrimSpace(h.HostPattern) == "" {
			continue
		}
		k, ok := keyByID[h.KeyID]
		if !ok {
			continue
		}
		pubPath := filepath.Join(m.paths.ManagedPubKeyDir, k.Slug+".pub")
		pubFiles = append(pubFiles, pubPath)

		b.WriteString("\n")
		fmt.Fprintf(&b, "Host %s\n", strings.TrimSpace(h.HostPattern))
		if strings.TrimSpace(h.HostName) != "" {
			fmt.Fprintf(&b, "    HostName %s\n", strings.TrimSpace(h.HostName))
		}
		if strings.TrimSpace(h.User) != "" {
			fmt.Fprintf(&b, "    User %s\n", strings.TrimSpace(h.User))
		}
		if h.Port > 0 && h.Port != 22 {
			fmt.Fprintf(&b, "    Port %d\n", h.Port)
		}
		fmt.Fprintf(&b, "    IdentityAgent %s\n", FormatSSHPath(m.paths.AgentSocket))
		fmt.Fprintf(&b, "    IdentityFile %s\n", FormatSSHPath(pubPath))
		b.WriteString("    IdentitiesOnly yes\n")
		if h.ForwardAgent {
			b.WriteString("    ForwardAgent yes\n")
		}
	}
	return b.String(), pubFiles
}

func (m *Manager) renderDefaultConf(cfg config.AppConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by Keyclave — global fallback SSH agent.\n")
	if cfg.SetAsDefaultAgent {
		b.WriteString("Host *\n")
		fmt.Fprintf(&b, "    IdentityAgent %s\n", FormatSSHPath(m.paths.AgentSocket))
	}
	return b.String()
}

func (m *Manager) buildMainConfig(existing string, cfg config.AppConfig) string {
	userBody := strings.TrimSpace(stripManagedBlocks(existing))

	var out strings.Builder
	out.WriteString(hostsStartMarker + "\n")
	fmt.Fprintf(&out, "Include %s\n", FormatSSHPath(m.paths.ManagedHostsConf))
	out.WriteString(hostsEndMarker + "\n")

	if userBody != "" {
		out.WriteString("\n")
		out.WriteString(userBody)
		out.WriteString("\n")
	}

	if cfg.SetAsDefaultAgent {
		out.WriteString("\n")
		out.WriteString(defaultStartMarker + "\n")
		out.WriteString("Host *\n")
		fmt.Fprintf(&out, "    Include %s\n", FormatSSHPath(m.paths.ManagedDefaultCfg))
		out.WriteString(defaultEndMarker + "\n")
	}

	return out.String()
}

func stripManagedBlocks(content string) string {
	content = removeSentinelBlock(content, hostsStartMarker, hostsEndMarker)
	content = removeSentinelBlock(content, defaultStartMarker, defaultEndMarker)
	return strings.TrimLeft(content, "\n")
}

func removeSentinelBlock(content, startMarker, endMarker string) string {
	for {
		start := strings.Index(content, startMarker)
		if start < 0 {
			return content
		}
		end := strings.Index(content[start:], endMarker)
		if end < 0 {
			return content
		}
		endIdx := start + end + len(endMarker)
		if endIdx < len(content) && content[endIdx] == '\n' {
			endIdx++
		}
		before := content[:start]
		after := content[endIdx:]
		content = strings.TrimRight(before, "\n")
		if content != "" && after != "" {
			content += "\n\n" + strings.TrimLeft(after, "\n")
		} else {
			content += strings.TrimLeft(after, "\n")
		}
	}
}

func (m *Manager) readMainConfig() (string, error) {
	data, err := os.ReadFile(m.paths.SSHConfig)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

func (m *Manager) backupMainConfig(data []byte) error {
	name := fmt.Sprintf("ssh_config.%s", time.Now().UTC().Format("20060102T150405Z"))
	return config.AtomicWriteFile(filepath.Join(m.paths.BackupDir, name), data, 0o600)
}

func (m *Manager) validateWithOpenSSH(candidate string) error {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return nil // OpenSSH client not installed; skip binary validation.
	}
	tmp, err := os.CreateTemp(m.paths.StateDir, "sshconfig-check-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(candidate); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	var stderr bytes.Buffer
	cmd := exec.Command(sshBin, "-F", tmpPath, "-G", "localhost")
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

func refuseSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %s", path)
	}
	return nil
}

// Inspect reads ~/.ssh/config and ~/.ssh/ read-only to discover hosts, conflicts,
// and plaintext private keys eligible for secure migration.
func (m *Manager) Inspect(bindings []config.HostBinding) (*InspectionReport, error) {
	rep := &InspectionReport{}
	raw, err := m.readMainConfig()
	if err != nil {
		return nil, err
	}
	if raw != "" {
		rep.ConfigExists = true
	}
	rep.ManagedInstalled = strings.Contains(raw, hostsStartMarker)

	managedHosts := make(map[string]bool)
	for _, b := range bindings {
		if b.Enabled {
			for _, tok := range strings.Fields(b.HostPattern) {
				managedHosts[tok] = true
			}
		}
	}

	userPart := stripManagedBlocks(raw)
	seenHosts := make(map[string]bool)
	for _, line := range strings.Split(userPart, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		keyword := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		switch keyword {
		case "host":
			for _, pat := range fields[1:] {
				if pat != "*" && !seenHosts[pat] {
					seenHosts[pat] = true
					rep.DiscoveredHosts = append(rep.DiscoveredHosts, pat)
				}
				if managedHosts[pat] {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("Host %q also appears in your manual ~/.ssh/config (Keyclave's top Include takes precedence)", pat))
				}
			}
		case "identityagent":
			if !strings.Contains(val, "keyclave") {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("Existing IdentityAgent (%s) found in ~/.ssh/config", val))
			}
		case "usekeychain":
			if runtime.GOOS == "darwin" && strings.EqualFold(val, "yes") {
				rep.Warnings = append(rep.Warnings, "macOS 'UseKeychain yes' found in ~/.ssh/config; Keyclave manages keys via IdentityAgent instead")
			}
		case "addkeystoagent":
			if strings.EqualFold(val, "yes") {
				rep.Warnings = append(rep.Warnings, "'AddKeysToAgent yes' found in ~/.ssh/config (Keyclave blocks automatic ssh-add by default)")
			}
		}
	}

	rep.PlaintextKeys = scanPlaintextSSHKeys(m.paths.SSHDir)
	return rep, nil
}

// ReadRawConfig returns the current contents of ~/.ssh/config.
func (m *Manager) ReadRawConfig() (string, error) {
	return m.readMainConfig()
}

// SaveRawConfig validates raw ~/.ssh/config text with `ssh -F <tmp> -G localhost`,
// backs up the previous file, and writes atomically with mode 0600.
func (m *Manager) SaveRawConfig(content string) error {
	if err := m.paths.EnsureDirs(); err != nil {
		return err
	}
	if err := refuseSymlink(m.paths.SSHConfig); err != nil {
		return err
	}
	if err := m.validateWithOpenSSH(content); err != nil {
		return fmt.Errorf("OpenSSH validation failed: %w", err)
	}
	existing, err := m.readMainConfig()
	if err != nil {
		return err
	}
	if existing != "" && existing != content {
		if err := m.backupMainConfig([]byte(existing)); err != nil {
			return err
		}
	}
	return config.AtomicWriteFile(m.paths.SSHConfig, []byte(content), 0o600)
}

// FixKeyPermissions safely sets a regular non-symlink key file's permissions to 0600.
func FixKeyPermissions(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to chmod symlink %s", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to chmod non-regular file %s", path)
	}
	return os.Chmod(path, 0o600)
}

func scanPlaintextSSHKeys(sshDir string) []PlaintextKey {
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return nil
	}
	skip := map[string]bool{
		"config":          true,
		"known_hosts":     true,
		"known_hosts.old": true,
		"authorized_keys": true,
	}
	var found []PlaintextKey
	for _, e := range entries {
		if e.IsDir() || skip[e.Name()] || strings.HasSuffix(e.Name(), ".pub") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		full := filepath.Join(sshDir, e.Name())
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 64*1024 {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil || !bytes.Contains(data, []byte("PRIVATE KEY-----")) {
			continue
		}
		perm := uint32(info.Mode().Perm())
		pk := PlaintextKey{
			Path:         full,
			Name:         e.Name(),
			Mode:         perm,
			InsecurePerm: perm != 0o600,
			ModTime:      info.ModTime().UTC(),
		}
		// Prefer sibling .pub file for public key/comment without decrypting private material.
		pubCandidate := full + ".pub"
		if pubBytes, err := os.ReadFile(pubCandidate); err == nil {
			if pub, comment, _, _, err := ssh.ParseAuthorizedKey(pubBytes); err == nil {
				pk.PubPath = pubCandidate
				pk.Algorithm = pub.Type()
				pk.Fingerprint = ssh.FingerprintSHA256(pub)
				pk.PublicKey = strings.TrimSpace(string(pubBytes))
				pk.Comment = comment
			}
		}
		raw, parseErr := ssh.ParseRawPrivateKey(data)
		if parseErr != nil {
			var passErr *ssh.PassphraseMissingError
			if errors.As(parseErr, &passErr) {
				pk.Encrypted = true
			}
		} else if signer, err := ssh.NewSignerFromKey(raw); err == nil {
			if pk.Algorithm == "" {
				pk.Algorithm = signer.PublicKey().Type()
			}
			if pk.Fingerprint == "" {
				pk.Fingerprint = ssh.FingerprintSHA256(signer.PublicKey())
			}
			if pk.PublicKey == "" {
				pk.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
			}
		}
		found = append(found, pk)
	}
	slices.SortFunc(found, func(a, b PlaintextKey) int {
		return strings.Compare(a.Name, b.Name)
	})
	return found
}

// GitSigningCommands returns shell commands to configure Git SSH commit/tag signing for a key.
func GitSigningCommands(k config.KeyMetadata, socketPath string) []string {
	pub := strings.TrimSpace(k.PublicKey)
	return []string{
		fmt.Sprintf(`export SSH_AUTH_SOCK=%q`, socketPath),
		`git config --global gpg.format ssh`,
		fmt.Sprintf(`git config --global user.signingkey "key::%s"`, pub),
		`git config --global commit.gpgsign true`,
	}
}

// ApplyGitSigning configures global git SSH commit signing for the specified managed key.
func ApplyGitSigning(k config.KeyMetadata) error {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return errors.New("git binary not found in PATH")
	}
	pub := strings.TrimSpace(k.PublicKey)
	cmds := [][]string{
		{"config", "--global", "gpg.format", "ssh"},
		{"config", "--global", "user.signingkey", "key::" + pub},
		{"config", "--global", "commit.gpgsign", "true"},
	}
	for _, args := range cmds {
		if out, err := exec.Command(gitBin, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
