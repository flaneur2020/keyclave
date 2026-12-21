package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/flaneur2020/keyclave/internal/app"
	"github.com/flaneur2020/keyclave/internal/autostart"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/ipc"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/paths"
	"github.com/flaneur2020/keyclave/internal/ui"
)

func main() {
	if len(os.Args) < 2 {
		if err := ui.RunDesktop(ui.DesktopOptions{}); err != nil {
			fatal(err)
		}
		return
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case autostart.LaunchArg:
		if err := ui.RunDesktop(ui.DesktopOptions{StartHidden: true}); err != nil {
			fatal(err)
		}
	case "gui":
		startHidden := false
		for _, a := range args {
			if a == autostart.LaunchArg {
				startHidden = true
			}
		}
		if err := ui.RunDesktop(ui.DesktopOptions{StartHidden: startHidden}); err != nil {
			fatal(err)
		}
	case "agent":
		if err := runAgent(args); err != nil {
			fatal(err)
		}
	case "doctor":
		if err := runDoctor(args); err != nil {
			fatal(err)
		}
	case "status":
		if err := runStatus(args); err != nil {
			fatal(err)
		}
	case "lock":
		if err := runLock(); err != nil {
			fatal(err)
		}
	case "keys":
		if err := runKeys(args); err != nil {
			fatal(err)
		}
	case "hosts":
		if err := runHosts(args); err != nil {
			fatal(err)
		}
	case "version", "-v", "--version":
		fmt.Printf("keyclave %s (%s/%s)\n", app.Version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`Keyclave — Hardware & Keyring SSH Key Manager with OS Identity Verification

Usage:
  keyclave [command] [flags]

Commands:
  (no args) / gui          Launch the Keyclave desktop GUI & tray app with embedded SSH agent
  agent                    Run Keyclave as a headless SSH agent daemon (ideal for systemd --user)
  doctor [--json]          Check TPM/Secure Enclave, keyrings, Polkit/Touch ID, and ~/.ssh/config health
  status [--json]          Show live status of the running Keyclave agent
  lock                     Immediately lock and clear all cached approval grants
  keys <subcommand>        Manage SSH keys (list, generate, import, delete, test-sign)
  hosts <subcommand>       Manage ~/.ssh/config host bindings (list, add, remove, sync, preview)
  version                  Print version and platform info
`)
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	syncCfg := fs.Bool("sync-ssh-config", true, "Sync ~/.ssh/config Include blocks on startup")
	_ = fs.Parse(args)

	svc, err := app.NewService(app.Options{SkipAutostartInit: true})
	if err != nil {
		return err
	}
	if !*syncCfg {
		cfg := svc.Config()
		cfg.ManageSSHConfig = false
		_ = svc.UpdateConfig(cfg)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := svc.Start(ctx); err != nil {
		return err
	}
	defer svc.Stop()

	fmt.Printf("Keyclave agent listening on %s\n", svc.Paths().AgentSocket)
	fmt.Printf("Export in shell for Git/ssh-add: export SSH_AUTH_SOCK=%q\n", svc.Paths().AgentSocket)

	<-ctx.Done()
	fmt.Println("\nShutting down Keyclave agent...")
	return nil
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output diagnostics as JSON")
	_ = fs.Parse(args)

	svc, err := app.NewService(app.Options{SkipAutostartInit: true})
	if err != nil {
		return err
	}
	rep, err := svc.Doctor(context.Background())
	if err != nil {
		return err
	}

	// Probe whether an agent is already active via control.sock.
	var live app.StatusSnapshot
	if err := ipc.Call(svc.Paths().ControlSocket, "status", nil, &live); err == nil {
		rep.AgentRunning = live.AgentRunning
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Printf("Keyclave Doctor — v%s (%s/%s)\n", rep.Version, rep.OS, rep.Arch)
	fmt.Printf("  OpenSSH:      %s\n", rep.OpenSSHVersion)
	fmt.Printf("  Agent Socket: %s (running: %v)\n\n", rep.SocketPath, rep.AgentRunning)

	fmt.Println("Keystore Backends:")
	for _, b := range rep.Backends {
		mark := "[FAIL]"
		if b.Available {
			mark = "[ OK ]"
		}
		fmt.Printf("  %s %-18s %s\n", mark, b.DisplayName, b.Detail)
	}

	fmt.Println("\nIdentity Verifiers:")
	for _, v := range rep.Verifiers {
		mark := "[ -- ]"
		if v.Available {
			mark = "[ OK ]"
		}
		fmt.Printf("  %s %-20s %s\n", mark, v.Name, v.Detail)
	}

	if rep.SSHConfig != nil {
		fmt.Println("\n~/.ssh/config Inspection:")
		fmt.Printf("  Config exists:      %v\n", rep.SSHConfig.ConfigExists)
		fmt.Printf("  Managed includes:   %v\n", rep.SSHConfig.ManagedInstalled)
		fmt.Printf("  Discovered hosts:   %d\n", len(rep.SSHConfig.DiscoveredHosts))
		fmt.Printf("  Plaintext ~/.ssh keys: %d\n", len(rep.SSHConfig.PlaintextKeys))
		for _, pk := range rep.SSHConfig.PlaintextKeys {
			fmt.Printf("    - %s (%s, encrypted=%v)\n", pk.Path, pk.Algorithm, pk.Encrypted)
		}
		for _, w := range rep.SSHConfig.Warnings {
			fmt.Printf("  [WARN] %s\n", w)
		}
	}
	return nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	p, err := paths.Default()
	if err != nil {
		return err
	}

	var st app.StatusSnapshot
	if err := ipc.Call(p.ControlSocket, "status", nil, &st); err != nil {
		svc, svcErr := app.NewService(app.Options{Paths: p})
		if svcErr != nil {
			return svcErr
		}
		st = svc.Status()
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	state := "stopped"
	if st.AgentRunning {
		state = "running"
	}
	fmt.Printf("Keyclave v%s (%s/%s)\n", st.Version, st.OS, st.Arch)
	fmt.Printf("  Agent:            %s\n", state)
	fmt.Printf("  Socket:           %s\n", st.SocketPath)
	fmt.Printf("  Managed Keys:     %d\n", st.KeyCount)
	fmt.Printf("  Managed Hosts:    %d\n", st.HostCount)
	fmt.Printf("  Cached Approvals: %d\n", st.CachedApprovals)
	fmt.Printf("  ~/.ssh/config:    managed=%v\n", st.ManagedSSH)
	return nil
}

func runLock() error {
	p, err := paths.Default()
	if err != nil {
		return err
	}
	var out map[string]bool
	if err := ipc.Call(p.ControlSocket, "lock", nil, &out); err != nil {
		return fmt.Errorf("failed to contact running keyclave instance at %s: %w", p.ControlSocket, err)
	}
	fmt.Println("Locked: all cached approvals cleared.")
	return nil
}

func runKeys(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: keyclave keys [list|generate|import|delete|test-sign]")
	}
	svc, err := app.NewService(app.Options{SkipAutostartInit: true})
	if err != nil {
		return err
	}

	switch args[0] {
	case "list":
		keys := svc.Keys()
		if len(keys) == 0 {
			fmt.Println("No managed keys.")
			return nil
		}
		for _, k := range keys {
			fmt.Printf("%-20s %-16s %-22s %-10s %s\n", k.Name, k.Backend, k.Algorithm, k.Policy.Mode, k.Fingerprint)
		}
		return nil

	case "generate":
		fs := flag.NewFlagSet("keys generate", flag.ExitOnError)
		name := fs.String("name", "", "Key name (required)")
		comment := fs.String("comment", "", "Public key comment")
		backend := fs.String("backend", "", "Backend (tpm2, tpm2-sealed, secret-service, secure-enclave, macos-keychain)")
		algo := fs.String("algo", "", "Algorithm (ecdsa-sha2-nistp256, ssh-ed25519, rsa-2048, rsa-4096)")
		policyMode := fs.String("policy", "always", "Approval policy (always, ttl, session, notify-only, nothing)")
		ttl := fs.Int("ttl", 300, "Cache TTL in seconds when policy=ttl")
		pin := fs.String("pin", "", "Optional TPM userAuth PIN")
		_ = fs.Parse(args[1:])

		meta, err := svc.GenerateKey(context.Background(), keystore.GenerateOptions{
			Name:      *name,
			Comment:   *comment,
			Backend:   config.BackendType(*backend),
			Algorithm: *algo,
			PIN:       []byte(*pin),
			Policy:    config.ApprovalPolicy{Mode: config.ApprovalMode(*policyMode), TTLSeconds: *ttl},
		})
		if err != nil {
			return err
		}
		fmt.Printf("Created key %s (%s, %s)\n", meta.Name, meta.Backend, meta.Fingerprint)
		fmt.Println(meta.PublicKey)
		return nil

	case "import":
		fs := flag.NewFlagSet("keys import", flag.ExitOnError)
		filePath := fs.String("file", "", "Path to existing private key file (required)")
		name := fs.String("name", "", "Key name (required)")
		backend := fs.String("backend", "", "Target backend (secret-service, tpm2-sealed, macos-keychain)")
		passphrase := fs.String("passphrase", "", "Passphrase if source key is encrypted")
		policyMode := fs.String("policy", "always", "Approval policy")
		deleteSrc := fs.Bool("delete-source", false, "Securely delete original private key file after import")
		_ = fs.Parse(args[1:])

		if *filePath == "" {
			return fmt.Errorf("--file is required")
		}
		meta, err := svc.ImportKeyFromFile(context.Background(), *filePath, keystore.ImportOptions{
			Name:       *name,
			Backend:    config.BackendType(*backend),
			Passphrase: []byte(*passphrase),
			Policy:     config.ApprovalPolicy{Mode: config.ApprovalMode(*policyMode), TTLSeconds: 300},
		}, *deleteSrc)
		if err != nil {
			return err
		}
		fmt.Printf("Imported key %s (%s, %s)\n", meta.Name, meta.Backend, meta.Fingerprint)
		return nil

	case "delete":
		if len(args) < 2 {
			return fmt.Errorf("usage: keyclave keys delete <name-or-id>")
		}
		id, err := resolveKeyID(svc, args[1])
		if err != nil {
			return err
		}
		if err := svc.DeleteKey(context.Background(), id); err != nil {
			return err
		}
		fmt.Printf("Deleted key %s\n", args[1])
		return nil

	case "test-sign":
		if len(args) < 2 {
			return fmt.Errorf("usage: keyclave keys test-sign <name-or-id>")
		}
		id, err := resolveKeyID(svc, args[1])
		if err != nil {
			return err
		}
		if err := svc.TestSign(context.Background(), id); err != nil {
			return err
		}
		fmt.Println("Signature verified successfully.")
		return nil

	default:
		return fmt.Errorf("unknown keys subcommand %q", args[0])
	}
}

func resolveKeyID(svc *app.Service, query string) (string, error) {
	for _, k := range svc.Keys() {
		if k.ID == query || k.Name == query || k.Slug == query {
			return k.ID, nil
		}
	}
	return "", fmt.Errorf("key %q not found", query)
}

func runHosts(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: keyclave hosts [list|add|remove|sync|preview]")
	}
	svc, err := app.NewService(app.Options{SkipAutostartInit: true})
	if err != nil {
		return err
	}

	switch args[0] {
	case "list":
		hosts := svc.Hosts()
		if len(hosts) == 0 {
			fmt.Println("No managed host bindings.")
			return nil
		}
		for _, h := range hosts {
			fmt.Printf("%-24s key=%-36s hostname=%-20s user=%s\n", h.HostPattern, h.KeyID, h.HostName, h.User)
		}
		return nil

	case "add":
		fs := flag.NewFlagSet("hosts add", flag.ExitOnError)
		pattern := fs.String("host", "", "OpenSSH Host pattern, e.g. github.com (required)")
		keyRef := fs.String("key", "", "Key name, slug, or ID (required)")
		hostName := fs.String("hostname", "", "Optional HostName")
		user := fs.String("user", "", "Optional SSH User")
		port := fs.Int("port", 22, "Optional SSH Port")
		forward := fs.Bool("forward-agent", false, "Enable ForwardAgent")
		_ = fs.Parse(args[1:])

		keyID, err := resolveKeyID(svc, *keyRef)
		if err != nil {
			return err
		}
		b, err := svc.UpsertHost(config.HostBinding{
			HostPattern:  *pattern,
			HostName:     *hostName,
			User:         *user,
			Port:         *port,
			KeyID:        keyID,
			ForwardAgent: *forward,
			Enabled:      true,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Saved host binding %s -> %s and synced ~/.ssh/config\n", b.HostPattern, *keyRef)
		return nil

	case "remove":
		if len(args) < 2 {
			return fmt.Errorf("usage: keyclave hosts remove <host-pattern-or-id>")
		}
		target := strings.TrimSpace(args[1])
		for _, h := range svc.Hosts() {
			if h.ID == target || h.HostPattern == target {
				if err := svc.DeleteHost(h.ID); err != nil {
					return err
				}
				fmt.Printf("Removed host binding %s\n", h.HostPattern)
				return nil
			}
		}
		return fmt.Errorf("host binding %q not found", target)

	case "sync":
		if err := svc.SyncSSHConfig(); err != nil {
			return err
		}
		fmt.Println("Synchronized ~/.ssh/config successfully.")
		return nil

	case "preview":
		prev, err := svc.PreviewSSHConfig()
		if err != nil {
			return err
		}
		fmt.Println("=== ~/.ssh/config ===")
		fmt.Print(prev.MainConfig)
		fmt.Println("\n=== ~/.ssh/keyclave/hosts.conf ===")
		fmt.Print(prev.HostsConf)
		fmt.Println("\n=== ~/.ssh/keyclave/default.conf ===")
		fmt.Print(prev.DefaultConf)
		return nil

	default:
		return fmt.Errorf("unknown hosts subcommand %q", args[0])
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "keyclave: %v\n", err)
	os.Exit(1)
}
