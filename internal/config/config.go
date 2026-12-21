package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/BurntSushi/toml"
)

// BackendType identifies the cryptographic storage backend for a managed key.
type BackendType string

const (
	BackendTPM2Native    BackendType = "tpm2"           // Linux: hardware ECDSA P-256 / RSA-2048
	BackendTPM2Sealed    BackendType = "tpm2-sealed"    // Linux: Ed25519 sealed to TPM SRK
	BackendSecretService BackendType = "secret-service" // Linux: GNOME Keyring / KWallet
	BackendSecureEnclave BackendType = "secure-enclave" // macOS: hardware ECDSA P-256
	BackendMacOSKeychain BackendType = "macos-keychain" // macOS: Data Protection / Login Keychain
	BackendMemory        BackendType = "memory"         // Testing only
)

// DisplayName returns a user-friendly label for a backend.
func (b BackendType) DisplayName() string {
	switch b {
	case BackendTPM2Native:
		return "TPM 2.0"
	case BackendTPM2Sealed:
		return "TPM 2.0 (Sealed)"
	case BackendSecretService:
		return "System Keyring"
	case BackendSecureEnclave:
		return "Secure Enclave"
	case BackendMacOSKeychain:
		return "macOS Keychain"
	case BackendMemory:
		return "In-Memory"
	default:
		return string(b)
	}
}

// IsHardware returns true if the key material is bound to hardware silicon.
func (b BackendType) IsHardware() bool {
	return b == BackendTPM2Native || b == BackendTPM2Sealed || b == BackendSecureEnclave
}

// ApprovalMode defines when user verification is required for a key.
type ApprovalMode string

const (
	ApprovalAlways     ApprovalMode = "always"
	ApprovalTTL        ApprovalMode = "ttl"
	ApprovalSession    ApprovalMode = "session"
	ApprovalNotifyOnly ApprovalMode = "notify-only"
	ApprovalNothing    ApprovalMode = "nothing"
)

// ApprovalPolicy controls identity verification behavior for a key.
type ApprovalPolicy struct {
	Mode       ApprovalMode `json:"mode" toml:"mode"`
	TTLSeconds int          `json:"ttl_seconds,omitempty" toml:"ttl_seconds,omitempty"`
}

// EffectiveTTL returns the cache TTL duration for ApprovalTTL mode.
func (p ApprovalPolicy) EffectiveTTL() time.Duration {
	if p.TTLSeconds <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(p.TTLSeconds) * time.Second
}

// KeyMetadata stores non-secret metadata for a managed SSH key.
type KeyMetadata struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Slug        string         `json:"slug"`
	Comment     string         `json:"comment"`
	Backend     BackendType    `json:"backend"`
	Algorithm   string         `json:"algorithm"`
	Fingerprint string         `json:"fingerprint"`
	PublicKey   string         `json:"public_key"`
	HasPIN      bool           `json:"has_pin,omitempty"`
	Unloaded    bool           `json:"unloaded,omitempty"`
	Policy      ApprovalPolicy `json:"policy"`
	CreatedAt   time.Time      `json:"created_at"`
	LastUsedAt  *time.Time     `json:"last_used_at,omitempty"`
}

// HostBinding maps an OpenSSH Host pattern to a managed key.
type HostBinding struct {
	ID           string `json:"id"`
	HostPattern  string `json:"host_pattern"`
	HostName     string `json:"hostname,omitempty"`
	User         string `json:"user,omitempty"`
	Port         int    `json:"port,omitempty"`
	KeyID        string `json:"key_id"`
	ForwardAgent bool   `json:"forward_agent,omitempty"`
	Enabled      bool   `json:"enabled"`
}

// AppConfig holds global application preferences stored in config.toml.
type AppConfig struct {
	DefaultBackend       BackendType    `toml:"default_backend"`
	DefaultPolicy        ApprovalPolicy `toml:"default_policy"`
	ManageSSHConfig      bool           `toml:"manage_ssh_config"`
	SetAsDefaultAgent    bool           `toml:"set_as_default_agent"`
	LockOnScreenLock     bool           `toml:"lock_on_screen_lock"`
	LockOnSleep          bool           `toml:"lock_on_sleep"`
	NotifyOnSign         bool           `toml:"notify_on_sign"`
	NotifyOnDenied       bool           `toml:"notify_on_denied"`
	AllowEphemeralSSHAdd bool           `toml:"allow_ephemeral_ssh_add"`
	PromptTimeoutSeconds int            `toml:"prompt_timeout_seconds"`
	OpenAtLogin          bool           `toml:"open_at_login"`
}

// DefaultAppConfig returns secure default preferences.
func DefaultAppConfig() AppConfig {
	return AppConfig{
		DefaultPolicy: ApprovalPolicy{
			Mode:       ApprovalAlways,
			TTLSeconds: 300,
		},
		ManageSSHConfig:      true,
		SetAsDefaultAgent:    true,
		LockOnScreenLock:     true,
		LockOnSleep:          true,
		NotifyOnSign:         true,
		NotifyOnDenied:       true,
		AllowEphemeralSSHAdd: false,
		PromptTimeoutSeconds: 30,
		OpenAtLogin:          true,
	}
}

// LoadAppConfig reads config.toml or returns DefaultAppConfig if missing.
func LoadAppConfig(path string) (AppConfig, error) {
	cfg := DefaultAppConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return cfg, err
	}
	if cfg.PromptTimeoutSeconds <= 0 {
		cfg.PromptTimeoutSeconds = 30
	}
	if cfg.DefaultPolicy.Mode == "" {
		cfg.DefaultPolicy.Mode = ApprovalAlways
	}
	return cfg, nil
}

// SaveAppConfig atomically writes config.toml with mode 0600.
func SaveAppConfig(path string, cfg AppConfig) error {
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(cfg); err != nil {
		return err
	}
	return AtomicWriteFile(path, buf.Bytes(), 0o600)
}

// LoadHostBindings reads hosts.json or returns an empty slice if missing.
func LoadHostBindings(path string) ([]HostBinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []HostBinding{}, nil
		}
		return nil, err
	}
	var bindings []HostBinding
	if err := json.Unmarshal(data, &bindings); err != nil {
		return nil, err
	}
	if bindings == nil {
		bindings = []HostBinding{}
	}
	return bindings, nil
}

// SaveHostBindings atomically writes hosts.json with mode 0600.
func SaveHostBindings(path string, bindings []HostBinding) error {
	if bindings == nil {
		bindings = []HostBinding{}
	}
	data, err := json.MarshalIndent(bindings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return AtomicWriteFile(path, data, 0o600)
}

// AtomicWriteFile writes data to a temporary file in the same directory, fsyncs,
// applies perm, and atomically renames it to path.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyclave-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
