//go:build linux

package auth

import (
	"context"
	"fmt"
	"os/user"

	"github.com/godbus/dbus/v5"
)

const (
	fprintBusName   = "net.reactivated.Fprint"
	fprintMgrPath   = dbus.ObjectPath("/net/reactivated/Fprint/Manager")
	fprintMgrIface  = "net.reactivated.Fprint.Manager"
	fprintDevIface  = "net.reactivated.Fprint.Device"
)

// FprintdVerifier uses Linux's fprintd D-Bus daemon directly to verify user fingerprint
// presence even when a root-installed Polkit policy file is not present.
type FprintdVerifier struct {
	OnPrompt func(sc SignContext, active bool)
}

// NewFprintdVerifier creates a direct fprintd D-Bus verifier.
func NewFprintdVerifier(onPrompt func(sc SignContext, active bool)) *FprintdVerifier {
	return &FprintdVerifier{OnPrompt: onPrompt}
}

func (f *FprintdVerifier) Name() string      { return "fprintd" }
func (f *FprintdVerifier) SupportsPIN() bool { return false }

func (f *FprintdVerifier) Available(_ context.Context) (bool, string) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return false, fmt.Sprintf("D-Bus system bus unavailable: %v", err)
	}
	var devPath dbus.ObjectPath
	if err := conn.Object(fprintBusName, fprintMgrPath).Call(fprintMgrIface+".GetDefaultDevice", 0).Store(&devPath); err != nil {
		return false, "no fingerprint reader available via fprintd"
	}
	u, err := user.Current()
	if err != nil {
		return false, "cannot determine current username for fprintd"
	}
	var fingers []string
	if err := conn.Object(fprintBusName, devPath).Call(fprintDevIface+".ListEnrolledFingers", 0, u.Username).Store(&fingers); err != nil || len(fingers) == 0 {
		return false, "fingerprint reader found but no fingers enrolled (run fprintd-enroll)"
	}
	return true, fmt.Sprintf("fprintd ready (%d enrolled finger(s))", len(fingers))
}

func (f *FprintdVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, err
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}

	var devPath dbus.ObjectPath
	if err := conn.Object(fprintBusName, fprintMgrPath).CallWithContext(ctx, fprintMgrIface+".GetDefaultDevice", 0).Store(&devPath); err != nil {
		return nil, err
	}
	dev := conn.Object(fprintBusName, devPath)

	if err := dev.CallWithContext(ctx, fprintDevIface+".Claim", 0, u.Username).Err; err != nil {
		return nil, fmt.Errorf("fprintd Claim: %w", err)
	}
	defer func() {
		_ = dev.Call(fprintDevIface+".Release", 0).Err
	}()

	sigCh := make(chan *dbus.Signal, 8)
	conn.Signal(sigCh)
	defer conn.RemoveSignal(sigCh)

	rule := fmt.Sprintf("type='signal',interface='%s',member='VerifyStatus',path='%s'", fprintDevIface, devPath)
	_ = conn.BusObject().Call("org.freedesktop.DBus.AddMatch", 0, rule).Err
	defer func() {
		_ = conn.BusObject().Call("org.freedesktop.DBus.RemoveMatch", 0, rule).Err
	}()

	if f.OnPrompt != nil {
		f.OnPrompt(sc, true)
		defer f.OnPrompt(sc, false)
	}

	if err := dev.CallWithContext(ctx, fprintDevIface+".VerifyStart", 0, "any").Err; err != nil {
		return nil, fmt.Errorf("fprintd VerifyStart: %w", err)
	}
	defer func() {
		_ = dev.Call(fprintDevIface+".VerifyStop", 0).Err
	}()

	for {
		select {
		case <-ctx.Done():
			return nil, ErrTimedOut
		case sig := <-sigCh:
			if sig == nil || sig.Path != devPath || sig.Name != fprintDevIface+".VerifyStatus" {
				continue
			}
			if len(sig.Body) < 2 {
				continue
			}
			status, _ := sig.Body[0].(string)
			done, _ := sig.Body[1].(bool)
			switch status {
			case "verify-match":
				return &Result{Approved: true, Verifier: f.Name()}, nil
			case "verify-no-match":
				if done {
					return &Result{Approved: false, Verifier: f.Name()}, ErrDenied
				}
			case "verify-disconnected", "verify-unknown-error":
				return nil, fmt.Errorf("fprintd status: %s", status)
			}
		}
	}
}
