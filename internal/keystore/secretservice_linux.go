//go:build linux

package keystore

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/memsec"
)

const (
	ssServiceName    = "org.freedesktop.secrets"
	ssServicePath    = dbus.ObjectPath("/org/freedesktop/secrets")
	ssDefaultAlias   = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	ssLoginCollPath  = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	ssServiceIface   = "org.freedesktop.Secret.Service"
	ssCollIface      = "org.freedesktop.Secret.Collection"
	ssItemIface      = "org.freedesktop.Secret.Item"
	ssSessionIface   = "org.freedesktop.Secret.Session"
	ssPromptIface    = "org.freedesktop.Secret.Prompt"
	ssAppAttribute   = "keyclave"
	ssServiceTagAttr = "io.keyclave.keys"
)

type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// SecretServiceBackend stores SSH private keys in the Linux desktop keyring
// via FreeDesktop Secret Service D-Bus API (GNOME Keyring, KWallet, KeePassXC).
type SecretServiceBackend struct{}

// NewSecretServiceBackend creates a Secret Service keyring backend.
func NewSecretServiceBackend() *SecretServiceBackend {
	return &SecretServiceBackend{}
}

func (b *SecretServiceBackend) Type() config.BackendType { return config.BackendSecretService }

func (b *SecretServiceBackend) Available(_ context.Context) (bool, string) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return false, fmt.Sprintf("D-Bus session bus unavailable: %v", err)
	}
	var hasOwner bool
	err = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, ssServiceName).Store(&hasOwner)
	if err != nil || !hasOwner {
		return false, "org.freedesktop.secrets provider not running (start GNOME Keyring, KWallet, or KeePassXC Secret Service)"
	}
	return true, "FreeDesktop Secret Service available (org.freedesktop.secrets)"
}

func (b *SecretServiceBackend) SupportedAlgorithms() []string {
	return []string{AlgoEd25519, AlgoECDSAP256, AlgoECDSAP384, AlgoRSA4096}
}

func (b *SecretServiceBackend) SupportsImport() bool { return true }

func (b *SecretServiceBackend) Generate(ctx context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	signer, err := GenerateSoftwareKey(opts.Algorithm)
	if err != nil {
		return nil, false, err
	}
	return b.storeKey(ctx, keyID, signer, opts.Name, opts.Comment)
}

func (b *SecretServiceBackend) Import(ctx context.Context, keyID string, rawPrivateKey any, opts ImportOptions) (ssh.PublicKey, bool, error) {
	signer, ok := rawPrivateKey.(crypto.Signer)
	if !ok {
		return nil, false, fmt.Errorf("unsupported private key type %T", rawPrivateKey)
	}
	return b.storeKey(ctx, keyID, signer, opts.Name, opts.Comment)
}

func (b *SecretServiceBackend) storeKey(ctx context.Context, keyID string, signer crypto.Signer, name, comment string) (ssh.PublicKey, bool, error) {
	sshPub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, false, err
	}
	pemBytes, err := MarshalPrivateKeyPEM(signer, comment)
	if err != nil {
		return nil, false, err
	}
	defer memsec.Wipe(pemBytes)

	conn, sessionPath, closeSession, err := openSecretSession()
	if err != nil {
		return nil, false, err
	}
	defer closeSession()

	collPath, err := resolveAndUnlockCollection(ctx, conn)
	if err != nil {
		return nil, false, err
	}

	props := map[string]dbus.Variant{
		ssItemIface + ".Label": dbus.MakeVariant("Keyclave SSH Key: " + name),
		ssItemIface + ".Attributes": dbus.MakeVariant(map[string]string{
			"application": ssAppAttribute,
			"service":     ssServiceTagAttr,
			"key_id":      keyID,
		}),
	}
	secret := dbusSecret{
		Session:     sessionPath,
		Parameters:  []byte{},
		Value:       pemBytes,
		ContentType: "application/x-pem-file",
	}

	var itemPath, promptPath dbus.ObjectPath
	collObj := conn.Object(ssServiceName, collPath)
	if err := collObj.CallWithContext(ctx, ssCollIface+".CreateItem", 0, props, secret, true).Store(&itemPath, &promptPath); err != nil {
		return nil, false, fmt.Errorf("secret service CreateItem: %w", err)
	}
	if promptPath != "" && promptPath != "/" {
		if err := waitSecretPrompt(ctx, conn, promptPath); err != nil {
			return nil, false, err
		}
	}
	return sshPub, false, nil
}

func (b *SecretServiceBackend) Delete(ctx context.Context, keyID string) error {
	conn, _, closeSession, err := openSecretSession()
	if err != nil {
		return err
	}
	defer closeSession()

	items, err := searchSecretItems(ctx, conn, keyID)
	if err != nil {
		return err
	}
	for _, itemPath := range items {
		var promptPath dbus.ObjectPath
		if err := conn.Object(ssServiceName, itemPath).CallWithContext(ctx, ssItemIface+".Delete", 0).Store(&promptPath); err != nil {
			return fmt.Errorf("secret service Delete: %w", err)
		}
		if promptPath != "" && promptPath != "/" {
			if err := waitSecretPrompt(ctx, conn, promptPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *SecretServiceBackend) Sign(ctx context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	conn, sessionPath, closeSession, err := openSecretSession()
	if err != nil {
		return nil, err
	}
	defer closeSession()

	items, err := searchSecretItems(ctx, conn, keyID)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("key %s not found in system keyring", keyID)
	}
	itemPath := items[0]

	if err := unlockObjects(ctx, conn, []dbus.ObjectPath{itemPath}); err != nil {
		return nil, err
	}

	var sec dbusSecret
	if err := conn.Object(ssServiceName, itemPath).CallWithContext(ctx, ssItemIface+".GetSecret", 0, sessionPath).Store(&sec); err != nil {
		return nil, fmt.Errorf("secret service GetSecret: %w", err)
	}
	defer memsec.Wipe(sec.Value)

	return SignWithPEMBytes(sec.Value, data, opts.Flags)
}

func openSecretSession() (*dbus.Conn, dbus.ObjectPath, func(), error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, "", nil, fmt.Errorf("connect D-Bus session bus: %w", err)
	}
	var output dbus.Variant
	var sessionPath dbus.ObjectPath
	svc := conn.Object(ssServiceName, ssServicePath)
	if err := svc.Call(ssServiceIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &sessionPath); err != nil {
		return nil, "", nil, fmt.Errorf("secret service OpenSession: %w", err)
	}
	cleanup := func() {
		_ = conn.Object(ssServiceName, sessionPath).Call(ssSessionIface+".Close", 0).Err
	}
	return conn, sessionPath, cleanup, nil
}

func resolveAndUnlockCollection(ctx context.Context, conn *dbus.Conn) (dbus.ObjectPath, error) {
	svc := conn.Object(ssServiceName, ssServicePath)
	var collPath dbus.ObjectPath
	if err := svc.CallWithContext(ctx, ssServiceIface+".ReadAlias", 0, "default").Store(&collPath); err != nil || collPath == "" || collPath == "/" {
		collPath = ssLoginCollPath
	}
	if err := unlockObjects(ctx, conn, []dbus.ObjectPath{collPath}); err != nil {
		return "", err
	}
	return collPath, nil
}

func searchSecretItems(ctx context.Context, conn *dbus.Conn, keyID string) ([]dbus.ObjectPath, error) {
	attrs := map[string]string{
		"application": ssAppAttribute,
		"service":     ssServiceTagAttr,
		"key_id":      keyID,
	}
	var unlocked, locked []dbus.ObjectPath
	svc := conn.Object(ssServiceName, ssServicePath)
	if err := svc.CallWithContext(ctx, ssServiceIface+".SearchItems", 0, attrs).Store(&unlocked, &locked); err != nil {
		return nil, fmt.Errorf("secret service SearchItems: %w", err)
	}
	return append(unlocked, locked...), nil
}

func unlockObjects(ctx context.Context, conn *dbus.Conn, objects []dbus.ObjectPath) error {
	var unlocked []dbus.ObjectPath
	var promptPath dbus.ObjectPath
	svc := conn.Object(ssServiceName, ssServicePath)
	if err := svc.CallWithContext(ctx, ssServiceIface+".Unlock", 0, objects).Store(&unlocked, &promptPath); err != nil {
		return fmt.Errorf("secret service Unlock: %w", err)
	}
	if promptPath != "" && promptPath != "/" {
		return waitSecretPrompt(ctx, conn, promptPath)
	}
	return nil
}

func waitSecretPrompt(ctx context.Context, conn *dbus.Conn, promptPath dbus.ObjectPath) error {
	sigCh := make(chan *dbus.Signal, 4)
	conn.Signal(sigCh)
	defer conn.RemoveSignal(sigCh)

	rule := fmt.Sprintf("type='signal',interface='%s',member='Completed',path='%s'", ssPromptIface, promptPath)
	_ = conn.BusObject().Call("org.freedesktop.DBus.AddMatch", 0, rule).Err
	defer func() {
		_ = conn.BusObject().Call("org.freedesktop.DBus.RemoveMatch", 0, rule).Err
	}()

	if err := conn.Object(ssServiceName, promptPath).CallWithContext(ctx, ssPromptIface+".Prompt", 0, "").Err; err != nil {
		return fmt.Errorf("trigger secret service prompt: %w", err)
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	for {
		select {
		case <-timeoutCtx.Done():
			_ = conn.Object(ssServiceName, promptPath).Call(ssPromptIface+".Dismiss", 0).Err
			return timeoutCtx.Err()
		case sig := <-sigCh:
			if sig == nil || sig.Path != promptPath || sig.Name != ssPromptIface+".Completed" {
				continue
			}
			if len(sig.Body) >= 1 {
				if dismissed, ok := sig.Body[0].(bool); ok && dismissed {
					return errors.New("keyring unlock prompt dismissed by user")
				}
			}
			return nil
		}
	}
}
