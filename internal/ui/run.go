package ui

import (
	"context"
	"fmt"
	"runtime"
	"sync"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/flaneur2020/keyclave/internal/app"
	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
)

// DesktopOptions customizes desktop GUI startup behavior.
type DesktopOptions struct {
	// StartHidden starts the app minimized to the system tray / menu bar when a tray is available.
	StartHidden bool
}

// RunDesktop launches the full Keyclave mygo desktop app, system tray/menu bar,
// power lock/sleep watchers, desktop notifications, and embedded SSH agent.
func RunDesktop(opts DesktopOptions) error {
	mygo.App.SetName("Keyclave")
	mygo.App.SetVersion(app.Version)

	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}

	var (
		mu       sync.Mutex
		mainWin  *mygo.Window
		tray     *mygo.Tray
		quitting bool
		appUI    *AppUI
		svc      *app.Service
	)

	showWindow := func() {
		mygo.RunOnMain(func() {
			mu.Lock()
			w := mainWin
			mu.Unlock()
			if w != nil {
				w.Show()
				w.Focus()
			}
			mygo.App.Focus()
		})
	}

	invalidateWindow := func() {
		mu.Lock()
		w := mainWin
		mu.Unlock()
		if w != nil {
			w.Invalidate()
		}
	}

	modalVerifier := NewModalVerifier(func() {
		showWindow()
		invalidateWindow()
	})

	var err error
	svc, err = app.NewService(app.Options{
		GUIModal: modalVerifier,
		OnFprintPrompt: func(sc auth.SignContext, active bool) {
			if appUI == nil {
				return
			}
			if active {
				appUI.SetFprintBanner("Touch fingerprint sensor to sign with '" + sc.Key.Name + "' (" + sc.Purpose + ")")
				showWindow()
			} else {
				appUI.SetFprintBanner("")
			}
		},
		OnFocusGUI: showWindow,
	})
	if err != nil {
		return err
	}

	appUI = NewAppUI(svc, modalVerifier)
	appUI.SetInvalidateCallback(invalidateWindow)

	rebuildTrayMenu := func() {
		mu.Lock()
		t := tray
		mu.Unlock()
		if t == nil {
			return
		}
		st := svc.Status()
		keys := svc.Keys()

		statusLabel := fmt.Sprintf("Keyclave Active (%d keys)", st.KeyCount)
		if !st.AgentRunning {
			statusLabel = "Keyclave Agent Stopped"
		}

		copyItems := make([]*mygo.MenuItem, 0, len(keys))
		for _, k := range keys {
			pub := k.PublicKey
			name := k.Name
			copyItems = append(copyItems, &mygo.MenuItem{
				Label:    name,
				Subtitle: k.Backend.DisplayName(),
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
					mygo.Clipboard.WriteText(pub)
					mygo.NewNotification(mygo.NotificationOptions{
						Title:  "Keyclave",
						Body:   "Copied public key for " + name,
						Silent: true,
					}).Show()
				},
			})
		}
		if len(copyItems) == 0 {
			copyItems = append(copyItems, &mygo.MenuItem{Label: "No managed keys", Disabled: true})
		}

		items := []*mygo.MenuItem{
			{Label: statusLabel, Disabled: true},
			mygo.Separator(),
			{
				Label: "Open Keyclave",
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) { showWindow() },
			},
			{
				Label:   "Copy Public Key",
				Submenu: copyItems,
			},
			{
				Label:    fmt.Sprintf("Lock Cached Approvals (%d)", st.CachedApprovals),
				Disabled: st.CachedApprovals == 0,
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
					svc.LockAll()
				},
			},
			mygo.Separator(),
			{
				Label: "Quit Keyclave",
				Click: func(_ *mygo.MenuItem, _ *mygo.Window) {
					mu.Lock()
					quitting = true
					mu.Unlock()
					mygo.App.Quit()
				},
			},
		}
		t.SetMenu(mygo.NewMenu(items))
	}

	svc.OnChange(func() {
		invalidateWindow()
		mygo.RunOnMain(rebuildTrayMenu)
	})

	svc.SetEventCallback(func(e audit.Entry) {
		cfg := svc.Config()
		switch e.Decision {
		case audit.DecisionDenied, audit.DecisionTimedOut, audit.DecisionError:
			if cfg.NotifyOnDenied {
				mygo.NewNotification(mygo.NotificationOptions{
					Title:    "Keyclave — Signing Blocked",
					Subtitle: e.KeyName,
					Body:     fmt.Sprintf("%s (%s) by %s", e.Decision, e.Purpose, e.CallerExe),
				}).Show()
			}
		case audit.DecisionCached, audit.DecisionNotify:
			if cfg.NotifyOnSign {
				mygo.NewNotification(mygo.NotificationOptions{
					Title:    "Keyclave — Key Used",
					Subtitle: e.KeyName,
					Body:     fmt.Sprintf("Authorized %s for %s", e.Purpose, e.CallerExe),
					Silent:   true,
				}).Show()
			}
		}
	})

	agentCtx, agentCancel := context.WithCancel(context.Background())

	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		showWindow()
	})

	mygo.App.OnWillQuit(func(_ *mygo.QuitEvent) {
		modalVerifier.SetActive(false)
		agentCancel()
		_ = svc.Stop()
	})

	mygo.App.WhenReady(func() {
		if runtime.GOOS == "darwin" {
			mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
		}

		// Start embedded SSH agent and control IPC socket.
		if err := svc.Start(agentCtx); err != nil {
			appUI.postToast("Agent start warning: " + err.Error())
		}
		modalVerifier.SetActive(true)

		// Lock cached approvals on system screen lock or sleep.
		mygo.Power.OnLockScreen(func() {
			if svc.Config().LockOnScreenLock {
				svc.LockAll()
			}
		})
		mygo.Power.OnSuspend(func() {
			if svc.Config().LockOnSleep {
				svc.LockAll()
			}
		})

		// Create tray / menu bar icon. Linux panels do not tint tray pixmaps,
		// so they get the app icon, which carries its own background, instead
		// of the black template glyph macOS tints to match the menu bar.
		trayIcon, trayIsTemplate := TrayIconPNG(), true
		if runtime.GOOS == "linux" {
			trayIcon, trayIsTemplate = PanelIconPNG(), false
		}
		if t, err := mygo.NewTray(mygo.TrayOptions{
			ID:             "io.keyclave.tray",
			Icon:           trayIcon,
			IconIsTemplate: trayIsTemplate,
			ToolTip:        "Keyclave — Hardware SSH Key Manager",
		}); err == nil {
			mu.Lock()
			tray = t
			mu.Unlock()
			t.OnClick(func() { showWindow() })
			rebuildTrayMenu()
		}

		// Create main application window with integrated title bar and neutral Zinc background.
		mu.Lock()
		hasTray := tray != nil
		mu.Unlock()
		startHidden := (opts.StartHidden || mygo.App.WasOpenedAtLogin()) && hasTray

		winOpts := mygo.WindowOptions{
			Title:           "Keyclave",
			Width:           1080,
			Height:          680,
			MinWidth:        860,
			MinHeight:       540,
			Hidden:          startHidden,
			TitleBarStyle:   mygo.TitleBarHiddenInset,
			BackgroundColor: "light-dark(#FFFFFF, #09090B)",
			Content:         ui.View(appUI.View),
		}
		if runtime.GOOS == "darwin" {
			winOpts.TrafficLightPosition = &mygo.Point{X: 14, Y: 12}
		}

		w := mygo.NewWindow(winOpts)
		if runtime.GOOS == "linux" {
			// Title bar, taskbar and alt-tab icon, even when the binary is
			// started from a shell instead of the desktop entry.
			_ = w.SetIcon(AppIconPNG())
		}
		w.OnClose(func(e *mygo.CloseEvent) {
			mu.Lock()
			q := quitting
			hasTray := tray != nil
			mu.Unlock()
			if !q && hasTray {
				// Hide to tray while keeping the SSH agent running.
				e.PreventDefault()
				w.Hide()
			}
		})
		mu.Lock()
		mainWin = w
		mu.Unlock()

		appUI.RefreshDoctor()
	})

	return mygo.App.Run()
}
