# Keyclave — System Design Document

## 1. Overview & Goals

**Keyclave** is a lightweight, cross-platform desktop application and local SSH agent written in Go and powered by [`github.com/egoist/mygo`](https://github.com/egoist/mygo). It protects SSH private keys inside hardware security modules (**TPM 2.0** on Linux, **Secure Enclave** on macOS) or OS keyrings (**Secret Service / KWallet** on Linux, **Keychain** on macOS), enforces native OS user-presence verification popups whenever a key is used to sign, and automatically manages `~/.ssh/config` so standard SSH and Git tooling works seamlessly.

### Core Goals
1. **Hardware-First Key Protection**: Generate and use non-exportable SSH keys backed by TPM 2.0 (Linux) and Secure Enclave (macOS), with OS Keyring storage as a universal fallback (and for algorithms unsupported by hardware, such as Ed25519).
2. **Native Identity Verification on Sign**: Trigger OS-native authentication dialogs (Polkit/PAM/fingerprint on Linux; Touch ID/Apple Watch/password on macOS) displaying clear signing context (key, caller process, target username/purpose, agent forwarding status).
3. **Zero-Friction `~/.ssh/config` Automation**: Non-destructively manage `~/.ssh/config` via `Include` directives so `ssh`, `scp`, `sftp`, `git`, and IDEs automatically route to Keyclave with exact key selection (`IdentitiesOnly yes`).
4. **Lightweight Pure-Go Desktop GUI**: Built with Go and `egoist/mygo` (`CGO_ENABLED=0`), providing a fast tray/menu-bar app with key management, host binding, diagnostics, and signing audit logs.
5. **First-Class Linux & macOS Parity**: Clean platform abstractions via Go build tags (`linux`, `darwin`) respecting each OS's security model, directory conventions, and packaging requirements.

### Non-Goals (v1)
- Cloud key synchronization across machines (hardware-bound keys are intentionally non-exportable).
- Windows support (architecture leaves room for Windows Hello / CNG / Named Pipes in a future phase).
- Replacing full password managers or managing remote servers' `authorized_keys`.

---

## 2. High-Level Architecture

Keyclave ships as a **single Go binary** that combines the desktop GUI (`mygo`), system tray/menu-bar resident controller, and an OpenSSH-compatible SSH Agent.

```mermaid
flowchart TD
    subgraph Clients["SSH / Git Clients"]
        SSH["ssh / scp / rsync / IDE"]
        GIT["git commit -S (ssh-keygen -Y)"]
    end

    subgraph Config["~/.ssh/config Management"]
        USERCFG["~/.ssh/config (Include block)"]
        MANCFG["~/.ssh/keyclave/hosts.conf & default.conf"]
        PUBS["~/.ssh/keyclave/keys/*.pub"]
    end

    subgraph App["Keyclave Process (Go + egoist/mygo)"]
        GUI["mygo Native GUI & System Tray"]
        CTRL["Control RPC Server (control.sock)"]
        AGENT["OpenSSH Agent Server (agent.sock)"]
        INSPECT["Caller & Payload Inspector"]
        POLICY["Approval Policy Engine & Cache"]
        AUTH["OS Identity Verifier"]
        STORE["KeyStore Abstraction"]
        AUDIT["Signing Audit Log"]
    end

    subgraph Linux["Linux OS Services"]
        TPM["TPM 2.0 (/dev/tpmrm0)"]
        SS["Secret Service / KWallet (D-Bus)"]
        POLKIT["Polkit / PAM / fprintd"]
    end

    subgraph macOS["macOS OS Services"]
        SE["Secure Enclave (Security.framework)"]
        KC["Data Protection Keychain"]
        LA["LocalAuthentication (Touch ID / Watch)"]
    end

    SSH --> USERCFG
    USERCFG --> MANCFG
    MANCFG --> PUBS
    SSH -->|"Unix Socket (SSH Agent Protocol)"| AGENT
    GIT -->|"SSH_AUTH_SOCK"| AGENT

    AGENT --> INSPECT
    INSPECT --> POLICY
    POLICY --> AUTH
    POLICY --> AUDIT
    AGENT --> STORE

    GUI <--> CTRL
    CTRL <--> STORE
    CTRL <--> POLICY
    CTRL <--> MANCFG
    CTRL <--> AUDIT

    AUTH --> POLKIT
    AUTH --> LA
    STORE --> TPM
    STORE --> SS
    STORE --> SE
    STORE --> KC
```

### Process Model (Linux vs. macOS)
| Aspect | Linux | macOS |
| :--- | :--- | :--- |
| **Default Mode** | Desktop tray app (`keyclave`) hosting the SSH Agent in-process; optional headless daemon (`keyclave agent`) for `systemd --user` or minimal WMs. | Signed `Keyclave.app` menu-bar accessory (`mygo.ActivationPolicyAccessory`) hosting the SSH Agent in-process. |
| **Why In-Process on macOS?** | N/A | Secure Enclave & Data Protection Keychain require a signed `.app` bundle with `keychain-access-groups` entitlement, and `LAContext` prompts inherit the `.app`'s icon and display name. |
| **Single-Instance & IPC** | Second invocation connects to `control.sock` (verified via `SO_PEERCRED` UID check) to focus the window or query the running headless agent. | Second invocation activates the existing `.app` window via macOS single-instance handling / `control.sock` (`LOCAL_PEERCRED`). |
| **Autostart at Login** | `systemd --user` unit (`keyclave.service`) or `~/.config/autostart/keyclave.desktop`. | Login Item via `SMAppService` or `~/Library/LaunchAgents/io.keyclave.agent.plist`. |

---

## 3. Cryptographic Key Storage Backends (`internal/keystore`)

All backends implement a unified Go interface:

```go
type BackendType string

const (
    BackendTPM2Native    BackendType = "tpm2"           // Linux: hardware ECDSA P-256 / RSA-2048
    BackendTPM2Sealed    BackendType = "tpm2-sealed"    // Linux: Ed25519 sealed to TPM SRK
    BackendSecretService BackendType = "secret-service" // Linux: GNOME Keyring / KWallet
    BackendSecureEnclave BackendType = "secure-enclave" // macOS: hardware ECDSA P-256
    BackendMacOSKeychain BackendType = "macos-keychain" // macOS: Data Protection / Login Keychain
)

type KeyMetadata struct {
    ID          string            `json:"id"`
    Name        string            `json:"name"`
    Comment     string            `json:"comment"`
    Backend     BackendType       `json:"backend"`
    Algorithm   string            `json:"algorithm"`   // e.g. "ecdsa-sha2-nistp256", "ssh-ed25519"
    Fingerprint string            `json:"fingerprint"` // SHA256:...
    PublicKey   string            `json:"public_key"`  // OpenSSH authorized_keys format
    Policy      ApprovalPolicy    `json:"policy"`
    CreatedAt   time.Time         `json:"created_at"`
    LastUsedAt  *time.Time        `json:"last_used_at,omitempty"`
}

type KeyBackend interface {
    Type() BackendType
    Available(ctx context.Context) (bool, string) // availability + diagnostic reason if unavailable
    SupportedAlgorithms() []string
    Generate(ctx context.Context, opts GenerateOptions) (*KeyMetadata, error)
    Import(ctx context.Context, pemBytes []byte, opts ImportOptions) (*KeyMetadata, error)
    Delete(ctx context.Context, keyID string) error
    Sign(ctx context.Context, keyID string, data []byte, flags uint32, authCtx any) (*ssh.Signature, error)
}
```

### 3.1 Linux Backends

#### A. TPM 2.0 Hardware Keys (`tpm2`) — *Recommended Default on Linux*
- **Libraries**: Pure Go via `github.com/google/go-tpm` (`tpm2` transport over `/dev/tpmrm0`) and `github.com/foxboron/go-tpm-keyfiles` (standard ASN.1 `TSS2 PRIVATE KEY` PEM format, interoperable with `ssh-tpm-agent` and OpenSSL TPM2 provider).
- **How It Works**:
  - Keys are generated inside the TPM under the **Storage Root Key (SRK)** hierarchy.
  - The private scalar **never leaves the TPM silicon**. Only the TPM-encrypted key blob (`<id>.tpm`) is stored on disk in `~/.local/share/keyclave/keys/`.
  - Signing invokes `TPM2_Load` + `TPM2_Sign` inside the TPM chip.
- **Supported Algorithms**:
  - **ECDSA P-256 (`ecdsa-sha2-nistp256`)** — default; fast (~20–50 ms), universally supported by TPM 2.0 chips.
  - **RSA-2048 (`rsa-sha2-256` / `rsa-sha2-512`)** — compatibility fallback for legacy servers.
- **Optional TPM PIN (`userAuth`)**: Keys may optionally be protected with a short PIN enforced by the TPM's hardware dictionary-attack lockout (`TPM_PT_MAX_AUTH_FAIL`), preventing brute force even if the `.tpm` blob is stolen.
- **Device Permissions**: Uses `/dev/tpmrm0` (Linux kernel in-kernel resource manager). Diagnostics check whether the user belongs to the `tss` group (or has udev ACL access) and provide clear setup guidance if missing.

#### B. TPM-Sealed Ed25519 (`tpm2-sealed`) — *Optional Hybrid*
- Standard TPM 2.0 hardware does not natively sign Ed25519. For users requiring `ssh-ed25519` bound to hardware:
  - Generate an Ed25519 seed and seal it to the TPM SRK using `TPM2_Create` (keyed hash sealed data object).
  - On sign (after OS user verification), call `TPM2_Unseal` into `mlock()`'d memory (`unix.Mlock`), sign with `crypto/ed25519`, and immediately overwrite the buffer with zeros.
  - Tradeoff is clearly labeled in the UI: *hardware-bound at rest, briefly in locked host RAM during signing*.

#### C. System Keyring (`secret-service`) — *Universal Linux Fallback*
- **Protocol**: Direct pure-Go D-Bus implementation (`github.com/godbus/dbus/v5`) speaking the FreeDesktop **Secret Service API** (`org.freedesktop.secrets`) with DH-AES session encryption (`dh-ietf1024-sha256-aes128-cbc-pkcs7`).
- **Compatible Providers**: GNOME Keyring, KDE Wallet (KWallet 5/6 Secret Service interface), KeePassXC (when Secret Service integration is enabled).
- **Capabilities**: Supports `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `rsa-4096`, and importing existing plaintext `~/.ssh/id_*` keys.
- **Memory Handling**: Keys are fetched from the keyring on demand (never kept decrypted in long-lived heap memory), stored in `mlock()`'d buffers during signing, and zeroed immediately afterward.

### 3.2 macOS Backends

#### A. Secure Enclave (`secure-enclave`) — *Recommended Default on macOS*
- **Binding Strategy**: Uses `ebitengine/purego` (matching `mygo`'s zero-CGO architecture) to dynamically bind `Security.framework`, `CoreFoundation.framework`, and `LocalAuthentication.framework` (with Objective-C runtime messaging via `objc_msgSend` for `LAContext`).
- **Key Generation**: `SecKeyCreateRandomKey` with:
  - `kSecAttrTokenID`: `kSecAttrTokenIDSecureEnclave`
  - `kSecAttrKeyType`: `kSecAttrKeyTypeECSECPrimeRandom` (256-bit -> `ecdsa-sha2-nistp256`)
  - `kSecAttrIsPermanent`: `true`
  - `kSecUseDataProtectionKeychain`: `true`
  - `kSecAttrAccessControl`: `kSecAccessControlPrivateKeyUsage` combined with `kSecAccessControlUserPresence` (Touch ID / Apple Watch / macOS password fallback) or `kSecAccessControlBiometryCurrentSet` (strict biometrics).
- **Signing**: `SecKeyCreateSignature` (`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`) using an `LAContext` with a contextual prompt string. Converts the ASN.1 DER `(r, s)` output to OpenSSH wire format (`mpint r || mpint s`).
- **Code Signing & Entitlements Requirement**:
  - Secure Enclave & Data Protection Keychain require a properly code-signed `.app` bundle (Apple Development or Developer ID) with `keychain-access-groups` entitlement.
  - Unsigned local developer builds automatically detect missing entitlements (error `-34018` / `errSecMissingEntitlement`), surface a clear banner in Diagnostics, and fall back to Login Keychain mode.

#### B. macOS Keychain (`macos-keychain`) — *Ed25519 & Imported Keys*
- Stores encrypted private key material (Ed25519, RSA, imported keys) in the Data Protection Keychain (`SecItemAdd` / `SecItemCopyMatching`) guarded by `SecAccessControl` (`kSecAccessControlUserPresence`), ensuring Touch ID / Apple Watch / password verification before the key material is released for signing.
- Falls back to the legacy Login Keychain only on unsupported configurations (e.g., unsigned development builds).

---

## 4. User Identity Verification on Signing (`internal/auth`)

Whenever an SSH or Git client asks the agent to sign a challenge, Keyclave extracts rich caller context and enforces the key's approval policy using OS-native popups.

### 4.1 Signing & Verification Flow

```mermaid
sequenceDiagram
    autonumber
    participant Client as ssh / git
    participant Agent as Keyclave Agent
    participant Inspector as Caller & Payload Inspector
    participant Policy as Policy Engine
    participant Auth as OS Auth (Polkit / Touch ID)
    participant Store as KeyStore (TPM / Enclave / Keyring)

    Client->>Agent: SSH_AGENTC_SIGN_REQUEST(pubkey, data, flags)
    Agent->>Inspector: Inspect peer PID (SO_PEERCRED / LOCAL_PEERPID) & payload
    Inspector-->>Agent: SignContext{Key, CallerExe, Cmdline, User, Purpose, IsForwarded}
    Agent->>Policy: Evaluate(key.Policy, SignContext)

    alt Cached Approval Valid (and NOT Forwarded)
        Policy-->>Agent: AllowCached
    else Verification Required
        Policy->>Auth: RequestUserVerification(SignContext)
        Auth-->>User: Native OS Popup (Polkit/PAM/fprintd or Touch ID)
        User-->>Auth: Biometric / Password / Cancel
        Auth-->>Policy: Approved (with optional LAContext) / Denied
    end

    alt Approved
        Policy->>Store: Sign(keyID, data, flags, authCtx)
        Store-->>Agent: Signature
        Agent->>Agent: Write Audit Entry & Optional Notification
        Agent-->>Client: SSH_AGENT_SIGN_RESPONSE(sig)
    else Denied or Timed Out
        Agent->>Agent: Write Denied Audit Entry
        Agent-->>Client: SSH_AGENT_FAILURE
    end
```

### 4.2 Caller & Payload Context Extraction
To prevent blind "click-yes" fatigue, every prompt shows *what* is being authorized:
1. **Peer Process Identification**:
   - **Linux**: `unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)` -> verify `cred.Uid == os.Getuid()`, then inspect `/proc/<pid>/exe`, `/proc/<pid>/cmdline`, and parent process chain (e.g., `git -> ssh` or `code -> ssh`).
   - **macOS**: `getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED / LOCAL_PEERPID)` -> verify UID, then resolve executable path and arguments via `proc_pidpath` / `sysctl(KERN_PROCARGS2)`.
2. **SSH Payload Inspection**:
   - **SSH Auth (`SSH_MSG_USERAUTH_REQUEST`)**: Parses session ID, username (`root`, `deploy`, `git`), and service (`ssh-connection`).
   - **Git / SSHSIG (`SSHSIG` preamble)**: Detects OpenSSH signature format and extracts namespace (e.g., `git`) -> displays *"Git Commit/Tag Signing"*.
   - **Agent Forwarding Detection**: Implements OpenSSH's `session-bind@openssh.com` agent extension (`SSH_AGENTC_EXTENSION`). If the connection is bound to a forwarded remote session (`is_forwarding == true`), Keyclave flags the request with a prominent warning (**"Remote Forwarded Request"**) and bypasses any TTL approval cache.

### 4.3 OS-Native Verification Mechanisms

#### Linux (Prioritized Fallback Chain)
Linux desktop environments vary widely, so Keyclave uses a layered verifier chain:

1. **Primary — Polkit (`org.freedesktop.PolicyKit1`) over D-Bus**:
   - Package installs `/usr/share/polkit-1/actions/io.keyclave.policy` defining action `io.keyclave.sign` with `<allow_active>auth_self</allow_active>`.
   - Keyclave invokes `Authority.CheckAuthorization` with `AllowUserInteraction = 0x1` and formatted `polkit.message` details (key name, caller binary, username/purpose).
   - **Benefits**:
     - Renders the user's native desktop auth popup (`polkit-gnome`, `polkit-kde-agent`, `hyprpolkitagent`, Cinnamon, COSMIC, etc.).
     - Automatically inherits the user's PAM stack (`/etc/pam.d/polkit-1`), supporting **password**, **fingerprint (`pam_fprintd`)**, and **FIDO2 (`pam_u2f`)** with compositor-level security grab.
2. **Fallback 1 — Direct `fprintd` D-Bus + Focused `mygo` Confirmation Modal**:
   - Used when running as an unpackaged portable binary without `/usr/share/polkit-1/actions/io.keyclave.policy` installed (or when no Polkit agent is active).
   - If `net.reactivated.Fprint` reports an enrolled fingerprint reader, Keyclave opens a compact always-on-top `mygo` verification modal showing the signing context and simultaneously starts a `fprintd` verification session (`Claim` -> `VerifyStart`).
   - For TPM keys with a hardware PIN, the modal (or system `pinentry` via Assuan protocol) collects the PIN and passes it directly to TPM `userAuth`.
3. **Fallback 2 — `pinentry` / `SSH_ASKPASS`**:
   - Supports standard `pinentry-gnome3` / `pinentry-qt` / `pinentry-tty` when running in headless or terminal-only environments (`keyclave agent`).

#### macOS
1. **Primary — `LocalAuthentication.framework` (`LAContext`)**:
   - For Secure Enclave and Data Protection Keychain keys, Keyclave creates an `LAContext`, sets `localizedReason` to the rich signing context (e.g., `"Sign SSH login as 'git' using 'github-work' (requested by ssh)"`), and attaches it via `kSecUseAuthenticationContext` to `SecKeyCreateSignature` / `SecItemCopyMatching`.
   - macOS presents the native **Touch ID / Apple Watch / macOS Password** system dialog, and the Secure Enclave refuses to sign unless `LAContext` evaluation succeeds inside the OS trust boundary.
   - For TTL-cached policies (when permitted by the user), `LAContext.touchIDAuthenticationAllowableReuseDuration` (up to macOS's 5-minute hardware cap) or Keychain policy controls hardware reuse cleanly without undermining OS enforcement.

### 4.4 Per-Key Approval Policies & Auto-Lock
| Policy | Behavior | Recommended Use |
| :--- | :--- | :--- |
| `always` *(default)* | Prompt on every signing request. | Production servers, signing keys |
| `ttl` | Prompt once, then cache approval for a user-defined window (e.g., 5m, 15m, 1h). | Frequent `git push` / dev workflows |
| `session` | Prompt once per unlocked desktop session. | Low-risk local/staging hosts |
| `notify-only` | Sign immediately and emit an OS desktop notification (`mygo.NewNotification`). | Ephemeral CI/dev sandboxes only |

**Mandatory Security Invariants**:
- **Screen Lock / Sleep Invalidation**: All cached approvals are immediately purged on screen lock or system suspend:
  - Linux: D-Bus signals from `org.freedesktop.login1` (`PrepareForSleep`, `Lock`) and `org.freedesktop.ScreenSaver` (`ActiveChanged`).
  - macOS: `NSWorkspaceWillSleepNotification` and Distributed Notification `com.apple.screenIsLocked`.
- **Forwarding Override**: Forwarded agent requests (`session-bind`) **always** require interactive confirmation regardless of `ttl` or `session` policy.
- **Request Serialization & Timeout**: Concurrent signing requests are queued per-client (default 30s timeout) so multiple popups never race or fight for focus.

---

## 5. OpenSSH Agent & Git Signing Integration (`internal/agent`)

### 5.1 Agent Protocol Implementation
- Implements `golang.org/x/crypto/ssh/agent.ExtendedAgent`:
  - `List()`: Returns public keys from metadata cache **without** triggering auth popups (fast `ssh-add -l`).
  - `SignWithFlags(key, data, flags)`: Supports `rsa-sha2-256` and `rsa-sha2-512` (required by modern OpenSSH >= 8.8 where SHA-1 `ssh-rsa` is disabled).
  - `Extension(extensionType, contents)`: Handles `session-bind@openssh.com` to track forwarded sessions and host-bound constraints.
  - `Add` / `Remove` / `RemoveAll`: Rejected with `ErrUnsupported` by default to ensure all keys remain managed and audited through Keyclave (optional opt-in setting for ephemeral `ssh-add` compatibility).

### 5.2 Unix Socket Paths & the 104-Byte Limit
Unix domain socket paths (`sockaddr_un.sun_path`) are limited to **104 bytes on macOS** and **108 bytes on Linux**. Deep container paths can easily exceed this limit when usernames are long.
- **Linux**: `$XDG_RUNTIME_DIR/keyclave/agent.sock` (typically `/run/user/1000/keyclave/agent.sock`, ~32 bytes; directory mode `0700`, socket `0600`). Fallback: `/tmp/keyclave-$UID/agent.sock`.
- **macOS**: `~/.keyclave/agent.sock` (typically ~30 bytes; directory mode `0700`, socket `0600`).

### 5.3 Git Commit & Tag Signing
OpenSSH `ssh-keygen -Y sign` (invoked by Git when `gpg.format = ssh`) uses `SSH_AUTH_SOCK` rather than `~/.ssh/config`.
- Keyclave provides a one-click **"Configure Git SSH Signing"** helper in Key Details that outputs (or, with user consent, applies):
  ```bash
  git config --global gpg.format ssh
  git config --global user.signingkey "key::ecdsa-sha2-nistp256 AAAA..."
  ```
- Additionally, Keyclave offers optional shell/session integration to export `SSH_AUTH_SOCK` for non-`ssh` tools (`ssh-add`, `git`, `ssh-keygen`):
  - Linux: `~/.config/environment.d/90-keyclave.conf` (`SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/keyclave/agent.sock`).
  - macOS: `launchctl setenv SSH_AUTH_SOCK ~/.keyclave/agent.sock` via Login Item (opt-in so it does not clobber users who rely on another default agent).

---

## 6. Automatic `~/.ssh/config` Management (`internal/sshconfig`)

OpenSSH natively prioritizes `IdentityAgent` configured in `~/.ssh/config` over the `SSH_AUTH_SOCK` environment variable. Managing `~/.ssh/config` automatically makes `ssh`, `scp`, `git`, and VS Code Remote-SSH work immediately without shell profile hacks.

### 6.1 Non-Destructive `Include` Architecture
Keyclave **never** rewrites the user's hand-crafted host blocks. Instead, it maintains isolated generated files and injects minimal sentinel-bounded `Include` directives into `~/.ssh/config` (supported since OpenSSH 7.3, standard on all modern Linux and macOS releases).

#### Directory Layout under `~/.ssh/`
```text
~/.ssh/
├── config                          # User's config (only sentinel Include blocks touched)
└── keyclave/                       # mode 0700, fully owned by Keyclave
    ├── hosts.conf                  # mode 0600, per-host key bindings
    ├── default.conf                # mode 0600, global fallback IdentityAgent
    └── keys/                       # mode 0700
        ├── github-work.pub         # mode 0644, public key ONLY (for IdentityFile matching)
        └── prod-bastion.pub        # mode 0644
```

#### Generated `~/.ssh/keyclave/hosts.conf`
```sshconfig
# Managed by Keyclave — changes here will be overwritten.
Host github.com
    IdentityAgent ~/.keyclave/agent.sock
    IdentityFile ~/.ssh/keyclave/keys/github-work.pub
    IdentitiesOnly yes

Host prod-bastion *.prod.internal
    HostName 10.20.0.5
    User deploy
    IdentityAgent ~/.keyclave/agent.sock
    IdentityFile ~/.ssh/keyclave/keys/prod-bastion.pub
    IdentitiesOnly yes
```
*Why export `.pub` files + `IdentitiesOnly yes`?*
OpenSSH matches the public key in `IdentityFile` against the keys offered by `IdentityAgent`. This guarantees SSH offers **only** the assigned key for that host—preventing *"Too many authentication failures"* and avoiding unnecessary identity verification prompts for wrong keys.

#### Generated `~/.ssh/keyclave/default.conf`
```sshconfig
# Managed by Keyclave — global fallback agent.
Host *
    IdentityAgent /run/user/1000/keyclave/agent.sock
```

#### Safe Injection into `~/.ssh/config`
Because OpenSSH uses **first-match-wins** evaluation AND any `Include` placed after an open `Host <pattern>` block becomes scoped to that block, Keyclave places two minimal sentinel blocks:

```sshconfig
# >>> keyclave managed hosts (do not edit) >>>
Include ~/.ssh/keyclave/hosts.conf
# <<< keyclave managed hosts <<<

# ... user's existing ~/.ssh/config untouched ...

# >>> keyclave managed default agent (do not edit) >>>
Host *
    Include ~/.ssh/keyclave/default.conf
# <<< keyclave managed default agent <<<
```
- Placing `hosts.conf` at the top ensures explicit Keyclave host mappings take precedence over any catch-all `Host *` in the user's config.
- Prepending `Host *` before the bottom `Include` unconditionally resets any trailing `Host`/`Match` block in the user's config, while keeping the global `IdentityAgent` as a fallback so custom user-defined `Host` blocks with their own `IdentityAgent` (e.g., a YubiKey or work VPN agent) are respected!
- On **macOS**, Keyclave also detects legacy `UseKeychain yes` / `AddKeysToAgent yes` directives in `~/.ssh/config` and alerts the user if they conflict with an Keyclave-managed host.

### 6.2 Safety, Validation & Recovery
1. **Timestamped Backup**: Before modifying `~/.ssh/config` for the first time (and before any sentinel structure change), copy it to `<state-dir>/backups/ssh_config.<RFC3339>`.
2. **Pre-Commit Syntax Validation**: Write proposed config to a temp file and run `ssh -F <tmp> -G localhost` (plus test-parse each managed `Host` pattern) to verify OpenSSH accepts the syntax with exit code 0.
3. **Atomic Write & Strict Permissions**: Refuse symlinks (`O_NOFOLLOW`) on sensitive targets, `fsync` temp file, set `0600`, and atomically `rename`.
4. **Clean Uninstall / Toggle Off**: Removing Keyclave's blocks cleanly strips only the sentinel sections and leaves the user's original `~/.ssh/config` intact.
5. **Read-Only Conflict Diagnostics**: Parses `~/.ssh/config` read-only to surface actionable warnings in the GUI (e.g., duplicate `Host` entries, conflicting `IdentityAgent`, plaintext private keys in `~/.ssh/` eligible for import/migration).

---

## 7. GUI Design with `github.com/egoist/mygo` (`internal/ui`)

### 7.1 Choice of `mygo` Rendering Mode: Native GPU UI (`mygo/ui`)
`github.com/egoist/mygo` supports both a Web Frontend (`WKWebView` / `WebKitGTK`) and a pure-Go GPU-rendered Native UI (`github.com/egoist/mygo/ui`, using Metal on macOS and OpenGL on Linux).

**Decision**: Use **`mygo/ui` (Native GPU UI)** as the primary interface:
- **Zero WebKitGTK Friction on Linux**: Avoids distro-specific `WebKitGTK` version mismatches, Wayland/NVIDIA rendering bugs, and heavy browser-engine RAM usage (~150+ MB).
- **Instant Startup & Minimal Footprint**: Ideal for a background tray security utility (~15–30 MB resident RAM).
- **Pure Go (`CGO_ENABLED=0`)**: Single language and type system across backend and UI; clean cross-compilation.
- **Decoupled Service Layer**: All UI actions call a structured `AppService` controller (`Keys`, `Hosts`, `Audit`, `Settings`, `Diagnostics`) so a web frontend via `mygo.Bind(...)` remains trivial to add later if desired.

### 7.2 Desktop Integration (`mygo` APIs)
- **System Tray / Menu Bar (`mygo.NewTray` + `mygo.NewMenu`)**:
  - macOS: Monochrome template icon in menu bar (`ActivationPolicyAccessory`); Dock icon hidden unless the main window is open.
  - Linux: StatusNotifierItem / AppIndicator tray (uses `libayatana-appindicator3` where available; gracefully runs headless if no system tray exists).
  - Tray menu items:
    - Status header (`Agent Active · 3 keys · 1 cached`)
    - **Lock Now** (immediately clears all cached approvals)
    - **Copy Public Key ▶** (submenu listing keys)
    - **Recent Activity** (last 3 sign events with status badge)
    - **Open Keyclave...**
    - **Quit**
- **Native Notifications (`mygo.NewNotification`)**:
  - Triggered on `notify-only` / cached signings (configurable), denied signing requests, and blocked forwarded-agent attempts. Clicking a notification opens the Activity Log focused on that event.

### 7.3 Main Window Screens
1. **Keys** (Primary View):
   - Card/table list of keys showing name, backend badge (`TPM 2.0`, `Secure Enclave`, `GNOME Keyring`, `KWallet`, `Keychain`), algorithm, SHA256 fingerprint, approval policy pill, and last used time.
   - Actions: **+ New Key** (wizard recommending hardware backend), **Import Key** (imports `~/.ssh/id_*` into keyring/TPM-sealed with optional secure-delete of old plaintext key), **Copy Public Key**, **Test Sign** (verifies popup + hardware end-to-end), **Edit Policy**, **Delete**.
2. **SSH Hosts & Config**:
   - Lists Keyclave-managed host bindings and read-only discovered hosts from `~/.ssh/config`.
   - Form to bind a Host pattern (e.g., `github.com`, `*.prod.internal`) to a specific key, optional `HostName`/`User`/`Port`, and `IdentitiesOnly yes`.
   - Toggle for **"Use Keyclave as Default Global SSH Agent"**.
   - **Preview Diff** drawer showing exact `~/.ssh/config` and `~/.ssh/keyclave/*.conf` output before applying.
3. **Activity & Audit Log**:
   - Real-time scrollable log of signing attempts: timestamp, key, caller (`ssh` / `git` + PID), target user/purpose, forwarded badge, and result (`Approved`, `Cached`, `Denied`, `Timed Out`).
4. **Settings & System Health**:
   - **Diagnostics Checklist** with green/amber/red status and one-click fix hints:
     - Linux: `/dev/tpmrm0` access & `tss` group, Polkit policy installed, Polkit agent running, Secret Service available, `fprintd` available, OpenSSH version.
     - macOS: Secure Enclave hardware present, App code signature & Keychain entitlement status, Touch ID / Watch available, OpenSSH version.
   - Preferences: Launch at login, default approval policy, clear cache on screen lock/sleep, Git SSH signing helper, optional `SSH_AUTH_SOCK` export guide.

---

## 8. Cross-Platform Comparison Matrix

| Subsystem | Linux | macOS |
| :--- | :--- | :--- |
| **Hardware Keystore** | TPM 2.0 via `/dev/tpmrm0` (`google/go-tpm`, `TSS2 PRIVATE KEY`) | Secure Enclave via `Security.framework` (`purego`, `kSecAttrTokenIDSecureEnclave`) |
| **Software Keyring** | Secret Service D-Bus (`GNOME Keyring`, `KWallet`, `KeePassXC`) | Data Protection Keychain (`SecItem*` + `SecAccessControl`) |
| **Hardware Algorithms** | ECDSA P-256, RSA-2048 (+ TPM-sealed Ed25519) | ECDSA P-256 (Secure Enclave); Ed25519/RSA in Keychain |
| **Identity Popup** | Polkit (`CheckAuthorization` -> PAM / `fprintd` / password); fallback `fprintd`+`mygo` modal / `pinentry` | `LocalAuthentication` (`LAContext` -> Touch ID / Apple Watch / password) |
| **Caller Inspection** | `SO_PEERCRED` + `/proc/<pid>/{exe,cmdline}` | `LOCAL_PEERCRED` / `LOCAL_PEERPID` + `proc_pidpath` / `sysctl` |
| **Lock/Sleep Events** | D-Bus `login1` (`PrepareForSleep`, `Lock`) & `ScreenSaver` | `NSWorkspaceWillSleepNotification` & `com.apple.screenIsLocked` |
| **Agent Socket** | `$XDG_RUNTIME_DIR/keyclave/agent.sock` | `~/.keyclave/agent.sock` |
| **Config & Data Dirs** | `~/.config/keyclave/`, `~/.local/share/keyclave/`, `~/.local/state/keyclave/` | `~/Library/Application Support/keyclave/`, `~/Library/Logs/keyclave/` |
| **Autostart** | `systemd --user` service / XDG `.desktop` | `SMAppService` / `~/Library/LaunchAgents/` |
| **Packaging** | `.deb`, `.rpm`, Arch `PKGBUILD` (installs Polkit policy + `.desktop` + systemd unit) | Signed & notarized `.app` / `.dmg` with `keychain-access-groups` entitlement |

---

## 9. Security Model & Threat Analysis

| Threat | Mitigation |
| :--- | :--- |
| **Laptop disk / backup theft** | Tier-1 keys (TPM 2.0 / Secure Enclave) are cryptographically bound to hardware silicon and cannot be extracted or used on another machine. Tier-2 keys are encrypted by OS keyrings locked to user credentials. |
| **Silent signing by local malware (same UID)** | Every signing request triggers an out-of-band OS-native verification dialog (Polkit compositor-grabbed dialog or macOS Touch ID sheet) displaying the caller binary, PID, and SSH purpose. |
| **Malicious remote host abusing `ForwardAgent`** | `session-bind@openssh.com` detects forwarded signing requests, forces interactive confirmation regardless of TTL cache, and warns the user explicitly in the prompt. |
| **Cross-user socket access** | Socket directory is `0700`, socket is `0600`, and every accepted connection verifies peer UID == `os.Getuid()` via `SO_PEERCRED` / `LOCAL_PEERCRED`. |
| **Private key leakage via memory dump / swap** | Hardware keys never enter host RAM. Keyring and TPM-sealed keys are decrypted only for the duration of a single `Sign()` call into `mlock()`'d memory (`PR_SET_DUMPABLE=0` on Linux) and immediately zeroized. |
| **Corrupted `~/.ssh/config` or symlink attacks** | Isolated `Include` files, `O_NOFOLLOW`, `0600` permissions, pre-commit `ssh -G` validation, atomic writes, and automatic backups. |
| **Explicit Non-Threats** | Compromised `root` / kernel on the local host (root can intercept local sessions or display servers, though TPM/Secure Enclave hardware still prevents exfiltrating the raw private key for offline use). |

---

## 10. Storage Schemas & Repository Layout

### 10.1 On-Disk Application Data
- **Config (`config.toml`)**: Global preferences (default backend, default policy, TTL duration, auto-lock on sleep/lock, global `~/.ssh/config` default agent toggle, notifications).
- **Key Registry (`keys/index.json` + `<id>.tpm` / `<id>.pub`)**: Non-secret key metadata, backend references, approval policies.
- **Host Mappings (`hosts.json`)**: Source of truth rendered deterministically into `~/.ssh/keyclave/hosts.conf`.
- **Audit Log (`audit.jsonl`)**: Append-only structured JSON lines with size-based rotation (no sensitive payload material stored—only timestamp, key ID/fingerprint, caller exe/PID, purpose, forwarded flag, decision).

### 10.2 Proposed Go Repository Structure
```text
keyclave/
├── cmd/
│   └── keyclave/
│       └── main.go                 # CLI entrypoint: GUI (default), `agent`, `status`, `doctor`
├── internal/
│   ├── agent/                      # OpenSSH ExtendedAgent server, session-bind, SSHSIG parser
│   ├── peer/                       # Peer process inspection (peer_linux.go, peer_darwin.go)
│   ├── keystore/
│   │   ├── keystore.go             # Unified KeyBackend interface & registry
│   │   ├── tpm2_linux.go           # go-tpm + go-tpm-keyfiles (native + sealed Ed25519)
│   │   ├── secretservice_linux.go  # D-Bus org.freedesktop.secrets client
│   │   ├── seclave_darwin.go       # purego Security.framework Secure Enclave backend
│   │   └── keychain_darwin.go      # purego Data Protection / Login Keychain backend
│   ├── auth/
│   │   ├── verifier.go             # Verifier interface & request queue/timeout
│   │   ├── polkit_linux.go         # D-Bus Polkit CheckAuthorization
│   │   ├── fprintd_linux.go        # D-Bus net.reactivated.Fprint fallback
│   │   ├── pinentry_linux.go       # Assuan pinentry fallback
│   │   └── localauth_darwin.go     # purego LocalAuthentication LAContext
│   ├── policy/                     # Approval policy engine, TTL cache, sleep/lock watchers
│   ├── sshconfig/                  # Safe ~/.ssh/config Include manager, backups, ssh -G validator
│   ├── audit/                      # Structured signing audit log & live event hub
│   ├── ipc/                        # Local control.sock JSON-RPC for GUI <-> headless agent
│   ├── app/                        # Decoupled AppService orchestrating all subsystems
│   └── ui/                         # egoist/mygo native UI views, tray menu, notifications
├── packaging/
│   ├── linux/
│   │   ├── io.keyclave.policy      # Polkit action definition
│   │   ├── keyclave.service        # systemd --user service
│   │   └── keyclave.desktop        # Desktop entry
│   └── macos/
│       ├── Info.plist
│       ├── keyclave.entitlements   # keychain-access-groups
│       └── io.keyclave.agent.plist # LaunchAgent template
├── docs/
│   └── design.md
├── go.mod
└── go.sum
```

---

## 11. Implementation Roadmap

### Phase 1 — Core Agent, Keystores & Config Manager (Linux MVP)
- Implement `internal/agent` (`ExtendedAgent`, `SignWithFlags`, `session-bind`, `SSHSIG` parsing) and `internal/peer` (`SO_PEERCRED` + `/proc`).
- Implement Linux `tpm2` (`google/go-tpm` + `go-tpm-keyfiles`) and `secret-service` (`godbus`) backends.
- Implement `internal/sshconfig` with `Include` management, backups, `ssh -G` validation, and `.pub` key export.
- Implement CLI subcommands (`keyclave agent`, `keyclave doctor`) for end-to-end verification with real `ssh` and `git`.

### Phase 2 — Native Identity Verification & `mygo` GUI (Linux)
- Implement Linux Polkit D-Bus verifier + `io.keyclave.policy`, plus `fprintd` / `mygo` modal and `pinentry` fallbacks.
- Implement `internal/policy` (per-key policies, TTL cache, D-Bus `logind`/ScreenSaver lock invalidation).
- Build `egoist/mygo` Native UI (Keys, SSH Hosts & Config, Activity Log, Diagnostics) + system tray and desktop notifications.

### Phase 3 — macOS Support
- Implement `purego` bindings for `Security.framework`, `CoreFoundation.framework`, and `LocalAuthentication.framework`.
- Implement `seclave_darwin.go` (Secure Enclave ECDSA P-256 + `LAContext` Touch ID) and `keychain_darwin.go` (Data Protection Keychain for Ed25519/imported keys).
- Implement macOS peer inspection (`LOCAL_PEERPID`), screen-lock/sleep notifications, `ActivationPolicyAccessory` menu-bar UX, and signed `.app`/`.dmg` packaging via `mygo build`.

### Phase 4 — Polish & Distribution
- Key import & plaintext `~/.ssh/id_*` migration wizard.
- One-click Git SSH commit signing configuration.
- Linux distro packages (`.deb`, `.rpm`, Arch `PKGBUILD`) and signed macOS notarized releases with `mygo` auto-update support.
