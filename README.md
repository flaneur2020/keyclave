# SSHBuddy

**SSHBuddy** is a pure-Go (`CGO_ENABLED=0`) desktop application and OpenSSH agent for **Linux** and **macOS** built with [`github.com/egoist/mygo`](https://github.com/egoist/mygo).

It stores SSH private keys in hardware security modules (**TPM 2.0** on Linux, **Secure Enclave** on macOS) or OS keyrings (**Secret Service / KWallet** on Linux, **Keychain** on macOS), enforces OS-native identity verification popups whenever a key is used to sign, and automatically manages `~/.ssh/config` via non-destructive `Include` directives.

See [docs/design.md](docs/design.md) for the complete architecture and threat model.

---

## Features

- **Hardware-Backed Keys**:
  - **Linux**: TPM 2.0 non-exportable keys (`ECDSA P-256`, `RSA-2048` in `TSS2 PRIVATE KEY` format via `/dev/tpmrm0`) + optional TPM-sealed `Ed25519`.
  - **macOS**: Apple Secure Enclave non-exportable `ECDSA P-256` keys via `Security.framework` (`purego`, zero CGO).
- **OS Keyring Storage & Migration**:
  - **Linux**: FreeDesktop Secret Service (`GNOME Keyring`, `KWallet`, `KeePassXC`) over D-Bus.
  - **macOS**: Data Protection Keychain (with Login Keychain fallback for unsigned dev builds).
  - Import existing `~/.ssh/id_*` keys (optionally wiping the plaintext file afterward).
- **Native Identity Verification Popups**:
  - **Linux**: Polkit (`CheckAuthorization` -> desktop auth dialog with PAM / `fprintd` / `pam_u2f`), with automatic fallback to direct `fprintd` fingerprint D-Bus, in-app `mygo` modal (supports TPM PIN), and `pinentry`.
  - **macOS**: `LocalAuthentication` (`LAContext` -> Touch ID, Apple Watch, or macOS password).
  - Displays caller process (`SO_PEERCRED` / `LOCAL_PEERPID`), SSH username, Git `SSHSIG` intent, and prominent warnings for forwarded SSH agent requests (`session-bind@openssh.com`).
  - Per-key policies (`always`, `ttl`, `session`, `notify-only`) automatically cleared on screen lock or sleep.
- **Automatic `~/.ssh/config` Management**:
  - Keeps user config untouched by injecting minimal sentinel-bounded `Include` directives pointing to `~/.ssh/sshbuddy/{hosts.conf,default.conf}` and exported public keys `~/.ssh/sshbuddy/keys/*.pub` with `IdentitiesOnly yes`.
  - Validates every change with `ssh -F <tmp> -G localhost` before writing, creates timestamped backups, and detects conflicts.
- **Lightweight Native Desktop GUI (`egoist/mygo`)**:
  - GPU-rendered native UI (`mygo/ui`) with system tray / menu bar, signing activity audit log, diagnostics checklist, and Git SSH commit signing helper.

---

## Building

Requires Go 1.27+ (`CGO_ENABLED=0` — no C compiler required):

```bash
# Build for current OS/arch
make build

# Cross-compile for Linux (amd64/arm64) and macOS (arm64/amd64)
make build-all

# Run tests and cross-platform go vet
make test
make vet
```

---

## Quick Start

### Linux
1. Install the binary, desktop entry, and optional `systemd --user` service:
   ```bash
   make install-linux
   ```
2. Enable native Polkit authentication popups and non-root `/dev/tpmrm0` access:
   ```bash
   sudo make install-polkit
   sudo udevadm control --reload-rules && sudo udevadm trigger
   sudo usermod -aG tss "$USER"   # log out & back in to apply
   ```
3. Check system readiness:
   ```bash
   sshbuddy doctor
   ```
4. Launch the desktop app (or run headless via `sshbuddy agent`):
   ```bash
   sshbuddy
   ```

### macOS
1. Build and bundle `SSHBuddy.app`:
   ```bash
   make bundle-macos
   ```
2. For Secure Enclave & Data Protection Keychain support, sign the `.app` bundle with an Apple Development or Developer ID certificate using `packaging/macos/sshbuddy.entitlements`:
   ```bash
   codesign --force --sign "Developer ID Application: YOUR NAME" \
     --entitlements packaging/macos/sshbuddy.entitlements \
     dist/SSHBuddy.app
   ```
   *(Unsigned local builds automatically fall back to the macOS Login Keychain.)*

---

## CLI Commands

```text
sshbuddy                                # Launch desktop GUI & embedded SSH agent
sshbuddy agent                          # Run headless SSH agent daemon
sshbuddy doctor [--json]                # Check TPM/Secure Enclave, verifiers & ~/.ssh/config
sshbuddy status [--json]                # Show running agent status
sshbuddy lock                           # Immediately clear all cached approvals
sshbuddy keys list|generate|import|delete|test-sign
sshbuddy hosts list|add|remove|sync|preview
sshbuddy version
```
