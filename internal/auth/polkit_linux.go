//go:build linux

package auth

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/google/uuid"
)

const (
	polkitBusName     = "org.freedesktop.PolicyKit1"
	polkitObjPath     = dbus.ObjectPath("/org/freedesktop/PolicyKit1/Authority")
	polkitIface       = "org.freedesktop.PolicyKit1.Authority"
	polkitActionSign  = "io.sshbuddy.sign"
	polkitPolicyFile  = "/usr/share/polkit-1/actions/io.sshbuddy.policy"
	polkitFlagAllowUI = uint32(0x1)
)

type polkitSubject struct {
	Kind    string
	Details map[string]dbus.Variant
}

type polkitAuthResult struct {
	IsAuthorized bool
	IsChallenge  bool
	Details      map[string]string
}

// PolkitVerifier delegates interactive user authentication to the Linux desktop's
// native Polkit authentication agent (GNOME, KDE, Hyprland, Sway, Cinnamon, etc.),
// automatically inheriting PAM modules such as pam_fprintd and pam_u2f.
type PolkitVerifier struct{}

// NewPolkitVerifier creates a Linux Polkit verifier.
func NewPolkitVerifier() *PolkitVerifier {
	return &PolkitVerifier{}
}

func (p *PolkitVerifier) Name() string      { return "polkit" }
func (p *PolkitVerifier) SupportsPIN() bool { return false }

// PolicyInstalled reports whether /usr/share/polkit-1/actions/io.sshbuddy.policy exists.
func PolkitPolicyInstalled() bool {
	_, err := os.Stat(polkitPolicyFile)
	return err == nil
}

func (p *PolkitVerifier) Available(_ context.Context) (bool, string) {
	if !PolkitPolicyInstalled() {
		return false, fmt.Sprintf("Polkit policy not installed at %s (install packaging/linux/io.sshbuddy.policy for native OS auth popups)", polkitPolicyFile)
	}
	conn, err := dbus.SystemBus()
	if err != nil {
		return false, fmt.Sprintf("D-Bus system bus unavailable: %v", err)
	}
	var hasOwner bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, polkitBusName).Store(&hasOwner); err != nil || !hasOwner {
		return false, "Polkit daemon (org.freedesktop.PolicyKit1) is not running"
	}
	return true, "Polkit ready (native desktop auth popup with PAM/fprintd support)"
}

func (p *PolkitVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("connect system D-Bus for Polkit: %w", err)
	}

	startTime, err := readSelfStartTime()
	if err != nil {
		return nil, fmt.Errorf("read process start-time: %w", err)
	}

	subject := polkitSubject{
		Kind: "unix-process",
		Details: map[string]dbus.Variant{
			"pid":        dbus.MakeVariant(uint32(os.Getpid())),
			"start-time": dbus.MakeVariant(startTime),
			"uid":        dbus.MakeVariant(int32(os.Getuid())),
		},
	}

	details := map[string]string{
		"polkit.message": sc.PromptMessage(),
		"sshbuddy.key":   sc.Key.Name,
		"sshbuddy.pid":   strconv.Itoa(sc.Caller.PID),
	}

	cancelID := "sshbuddy-" + uuid.NewString()
	obj := conn.Object(polkitBusName, polkitObjPath)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = obj.Call(polkitIface+".CancelCheckAuthorization", 0, cancelID).Err
		case <-done:
		}
	}()

	var res polkitAuthResult
	call := obj.CallWithContext(
		ctx,
		polkitIface+".CheckAuthorization",
		0,
		subject,
		polkitActionSign,
		details,
		polkitFlagAllowUI,
		cancelID,
	)
	if err := call.Store(&res); err != nil {
		if ctx.Err() != nil {
			return nil, ErrTimedOut
		}
		return nil, fmt.Errorf("polkit CheckAuthorization: %w", err)
	}

	if res.IsAuthorized {
		return &Result{Approved: true, Verifier: p.Name()}, nil
	}
	if res.Details["polkit.dismissed"] == "true" {
		return &Result{Approved: false, Verifier: p.Name()}, ErrDenied
	}
	return &Result{Approved: false, Verifier: p.Name()}, ErrDenied
}

// readSelfStartTime extracts field 22 (starttime in clock ticks) from /proc/self/stat.
func readSelfStartTime() (uint64, error) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, err
	}
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+2 >= len(data) {
		return 0, fmt.Errorf("unexpected /proc/self/stat format")
	}
	fields := strings.Fields(string(data[idx+2:]))
	// After "(comm)", field 3 (state) is index 0; field 22 (starttime) is index 19.
	if len(fields) <= 19 {
		return 0, fmt.Errorf("short /proc/self/stat (%d fields)", len(fields))
	}
	return strconv.ParseUint(fields[19], 10, 64)
}
