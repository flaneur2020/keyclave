# Keyclave

**Keyclave** is a pure-Go (`CGO_ENABLED=0`) desktop application and OpenSSH agent for **Linux** and **macOS** built with [`github.com/egoist/mygo`](https://github.com/egoist/mygo).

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
  - Keeps user config untouched by injecting minimal sentinel-bounded `Include` directives pointing to `~/.ssh/keyclave/{hosts.conf,default.conf}` and exported public keys `~/.ssh/keyclave/keys/*.pub` with `IdentitiesOnly yes`.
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

# Re-render the app icon PNGs after editing internal/ui/appicon.svg
make icons

# Single-file Linux build (AppImage) for this machine's architecture
make appimage
```

`make appimage` downloads the pinned `appimagetool` and AppImage runtime
(`packaging/linux/appimage.sh` holds the versions and SHA-256 sums) into
`~/.cache/keyclave/appimage` on first use; set `APPIMAGETOOL` and
`APPIMAGE_RUNTIME` to build offline, or `APPIMAGE_GOARCH=arm64` to cross-build.

---

## Quick Start

### Linux
1. Install the binary, desktop entry, app icon (hicolor theme), and optional `systemd --user` service:
   ```bash
   make install-linux
   ```
   From a [release](https://github.com/flaneur2020/keyclave/releases) instead you can take either build:
   - `.AppImage` — one executable file that already holds the binary, the desktop entry and the icon (plus the Polkit policy, udev rule and systemd unit under `/usr/share/keyclave` inside it for a system-wide install). Run it with `chmod +x` + `./keyclave_<version>_linux_<arch>.AppImage`; desktop-integration tools such as Gear Lever install the entry and icon so launchers and the taskbar show them. Without FUSE, run it with `APPIMAGE_EXTRACT_AND_RUN=1`.
   - `.tar.gz` — unpack it and run the bundled `./install.sh`, which installs the same files under `~/.local`.

   Both need GTK 3 and WebKitGTK 4.1 from the system; neither bundles them. The desktop entry (`Icon=keyclave`, `StartupWMClass=keyclave`) plus the installed icon is what makes launchers, taskbars and alt-tab show the Keyclave icon.
2. Enable native Polkit authentication popups and non-root `/dev/tpmrm0` access:
   ```bash
   sudo make install-polkit
   sudo udevadm control --reload-rules && sudo udevadm trigger
   sudo usermod -aG tss "$USER"   # log out & back in to apply
   ```
3. Check system readiness:
   ```bash
   keyclave doctor
   ```
4. Launch the desktop app (or run headless via `keyclave agent`):
   ```bash
   keyclave
   ```

### macOS
1. Build and bundle `Keyclave.app`:
   ```bash
   make bundle-macos
   ```
2. For Secure Enclave & Data Protection Keychain support, sign the `.app` bundle with an Apple Development or Developer ID certificate using `packaging/macos/keyclave.entitlements`:
   ```bash
   codesign --force --sign "Developer ID Application: YOUR NAME" \
     --entitlements packaging/macos/keyclave.entitlements \
     dist/Keyclave.app
   ```
   *(Unsigned local builds automatically fall back to the macOS Login Keychain.)*

---

## CLI Commands

```text
keyclave                                # Launch desktop GUI & embedded SSH agent
keyclave agent                          # Run headless SSH agent daemon
keyclave doctor [--json]                # Check TPM/Secure Enclave, verifiers & ~/.ssh/config
keyclave status [--json]                # Show running agent status
keyclave lock                           # Immediately clear all cached approvals
keyclave keys list|generate|import|delete|test-sign
keyclave hosts list|add|remove|sync|preview
keyclave version
```
