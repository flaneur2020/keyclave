//go:build linux

package policy

import (
	"context"

	"github.com/godbus/dbus/v5"
)

// StartLockWatcher listens to systemd-logind PrepareForSleep / Lock signals and
// FreeDesktop ScreenSaver ActiveChanged signals on Linux, invoking onLock so cached
// approvals are cleared immediately even in headless `sshbuddy agent` mode.
func StartLockWatcher(ctx context.Context, onScreenLock, onSleep func()) {
	go watchSystemBus(ctx, onScreenLock, onSleep)
	go watchSessionBus(ctx, onScreenLock)
}

func watchSystemBus(ctx context.Context, onScreenLock, onSleep func()) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return
	}
	ch := make(chan *dbus.Signal, 16)
	conn.Signal(ch)
	defer conn.RemoveSignal(ch)

	rules := []string{
		"type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
		"type='signal',interface='org.freedesktop.login1.Session',member='Lock'",
	}
	for _, r := range rules {
		_ = conn.BusObject().Call("org.freedesktop.DBus.AddMatch", 0, r).Err
	}
	defer func() {
		for _, r := range rules {
			_ = conn.BusObject().Call("org.freedesktop.DBus.RemoveMatch", 0, r).Err
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-ch:
			if sig == nil {
				continue
			}
			switch sig.Name {
			case "org.freedesktop.login1.Manager.PrepareForSleep":
				if len(sig.Body) > 0 {
					if goingToSleep, ok := sig.Body[0].(bool); ok && goingToSleep && onSleep != nil {
						onSleep()
					}
				}
			case "org.freedesktop.login1.Session.Lock":
				if onScreenLock != nil {
					onScreenLock()
				}
			}
		}
	}
}

func watchSessionBus(ctx context.Context, onScreenLock func()) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return
	}
	ch := make(chan *dbus.Signal, 16)
	conn.Signal(ch)
	defer conn.RemoveSignal(ch)

	rules := []string{
		"type='signal',interface='org.freedesktop.ScreenSaver',member='ActiveChanged'",
		"type='signal',interface='org.gnome.ScreenSaver',member='ActiveChanged'",
	}
	for _, r := range rules {
		_ = conn.BusObject().Call("org.freedesktop.DBus.AddMatch", 0, r).Err
	}
	defer func() {
		for _, r := range rules {
			_ = conn.BusObject().Call("org.freedesktop.DBus.RemoveMatch", 0, r).Err
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-ch:
			if sig == nil || len(sig.Body) == 0 {
				continue
			}
			if active, ok := sig.Body[0].(bool); ok && active && onScreenLock != nil {
				onScreenLock()
			}
		}
	}
}
