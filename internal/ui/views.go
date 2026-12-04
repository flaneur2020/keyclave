package ui

import (
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/sshbuddy/sshbuddy/internal/app"
	"github.com/sshbuddy/sshbuddy/internal/audit"
	"github.com/sshbuddy/sshbuddy/internal/config"
	"github.com/sshbuddy/sshbuddy/internal/keystore"
	"github.com/sshbuddy/sshbuddy/internal/sshconfig"
)

// AppUI holds reactive presentation state for SSHBuddy's mygo/ui native interface.
// Its View method can be hosted in a live mygo.Window or tested headlessly with ui.NewTester.
type AppUI struct {
	svc   *app.Service
	modal *ModalVerifier

	// Navigation
	navSection string

	// Keys view state
	keySearch        string
	showGenModal     bool
	genName          string
	genComment       string
	genBackend       string
	genAlgorithm     string
	genPolicyMode    string
	genTTL           string
	genPIN           string
	genError         string

	showImportModal   bool
	importPath        string
	importName        string
	importBackend     string
	importPassphrase  string
	importPolicyMode  string
	importDeleteSrc   bool
	importError       string

	confirmDeleteOpen bool
	deleteTargetID    string
	deleteTargetName  string

	gitModalOpen bool
	gitTargetKey config.KeyMetadata

	// Hosts view state
	showHostModal   bool
	hostEditID      string
	hostPattern     string
	hostName        string
	hostUser        string
	hostPort        string
	hostKeyLabel    string
	hostForward     bool
	hostError       string
	showPreviewOpen bool
	previewMain     string
	previewHosts    string
	previewDefault  string

	// Verification modal state
	modalPIN       string
	fprintBannerMu sync.Mutex
	fprintBanner   string

	// Cached diagnostics
	doctorMu     sync.Mutex
	doctorReport *app.DoctorReport

	// Settings editable state
	settingsLoaded bool
	cfgDraft       config.AppConfig
	timeoutDraft   string

	// Background status message
	statusMu    sync.Mutex
	statusToast string
	onInvalidate func()
}

// NewAppUI constructs the native UI view model for svc.
func NewAppUI(svc *app.Service, modal *ModalVerifier) *AppUI {
	u := &AppUI{
		svc:              svc,
		modal:            modal,
		navSection:       "keys",
		genPolicyMode:    string(config.ApprovalAlways),
		genTTL:           "300",
		importPolicyMode: string(config.ApprovalAlways),
		hostPort:         "22",
	}
	u.RefreshDoctor()
	return u
}

// SetInvalidateCallback installs a callback used to request a frame redraw after async work.
func (u *AppUI) SetInvalidateCallback(fn func()) {
	u.onInvalidate = fn
}

// SetFprintBanner displays or clears a transient fingerprint prompt banner on Linux.
func (u *AppUI) SetFprintBanner(msg string) {
	u.fprintBannerMu.Lock()
	u.fprintBanner = msg
	u.fprintBannerMu.Unlock()
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

// RefreshDoctor refreshes system diagnostics asynchronously or synchronously.
func (u *AppUI) RefreshDoctor() {
	rep, err := u.svc.Doctor(context.Background())
	if err != nil {
		return
	}
	u.doctorMu.Lock()
	u.doctorReport = rep
	u.doctorMu.Unlock()
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

func (u *AppUI) getDoctor() *app.DoctorReport {
	u.doctorMu.Lock()
	defer u.doctorMu.Unlock()
	return u.doctorReport
}

func (u *AppUI) postToast(msg string) {
	u.statusMu.Lock()
	u.statusToast = msg
	u.statusMu.Unlock()
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

// View renders one frame of the SSHBuddy desktop application.
func (u *AppUI) View(c *ui.Context) {
	// Flush any pending toast from background goroutines.
	u.statusMu.Lock()
	pendingToast := u.statusToast
	u.statusToast = ""
	u.statusMu.Unlock()
	if pendingToast != "" {
		c.Toast(pendingToast)
	}

	th := c.Theme()
	status := u.svc.Status()

	ui.Row(c).Fill().Background(th.Background).Children(func() {
		// Left sidebar navigation
		ui.Column(c).Width(220).FillHeight().Background(th.Surface).BorderColor(th.Border).BorderWidth(0, 1, 0, 0).Padding(14).Gap(12).Children(func() {
			ui.Column(c).Gap(2).Children(func() {
				ui.Text(c, "SSHBuddy").FontSize(18).Bold()
				stateText := "Agent Stopped"
				stateColor := th.Danger
				if status.AgentRunning {
					stateText = fmt.Sprintf("Agent Active · %d keys", status.KeyCount)
					stateColor = th.Success
				}
				ui.Text(c, stateText).FontSize(12).TextColor(stateColor)
			})

			ui.Divider(c)

			ui.Sidebar(c, &u.navSection, func() {
				ui.SidebarItem(c, "keys", nil, "SSH Keys").Children(func() {
					ui.Badge(c, strconv.Itoa(status.KeyCount))
				})
				ui.SidebarItem(c, "hosts", nil, "SSH Hosts & Config").Children(func() {
					ui.Badge(c, strconv.Itoa(status.HostCount))
				})
				ui.SidebarItem(c, "activity", nil, "Signing Activity")
				ui.SidebarItem(c, "settings", nil, "Health & Settings")
			}).Grow(1)

			ui.Divider(c)

			// Quick status footer
			ui.Column(c).Gap(6).Children(func() {
				if status.CachedApprovals > 0 {
					if ui.Button(c, fmt.Sprintf("Lock %d Cached", status.CachedApprovals)).FillWidth().Clicked() {
						u.svc.LockAll()
						c.Toast("All cached key approvals locked")
					}
				} else {
					ui.Text(c, "No cached approvals").FontSize(11).TextColor(th.TextMuted)
				}
				ui.Text(c, fmt.Sprintf("v%s · %s/%s", status.Version, status.OS, status.Arch)).FontSize(11).TextColor(th.TextMuted)
			})
		})

		// Main content pane
		ui.Column(c).Grow(1).FillHeight().Padding(20).Gap(14).Children(func() {
			// Optional fprintd live banner
			u.fprintBannerMu.Lock()
			fpMsg := u.fprintBanner
			u.fprintBannerMu.Unlock()
			if fpMsg != "" {
				ui.Row(c).FillWidth().Padding(10, 14).Radius(8).Background(th.Accent).Children(func() {
					ui.Text(c, fpMsg).TextColor(th.AccentText).Bold()
				})
			}

			switch u.navSection {
			case "hosts":
				u.viewHosts(c)
			case "activity":
				u.viewActivity(c)
			case "settings":
				u.viewSettings(c)
			default:
				u.viewKeys(c)
			}
		})
	})

	// Modals
	u.renderGenerateModal(c)
	u.renderImportModal(c)
	u.renderHostModal(c)
	u.renderPreviewModal(c)
	u.renderGitModal(c)
	u.renderVerifyModal(c)

	// Delete key confirmation alert
	switch ui.AlertDialog(
		c,
		&u.confirmDeleteOpen,
		"Delete SSH Key?",
		fmt.Sprintf("Permanently remove '%s' from its hardware/keyring backend? Hardware-backed keys cannot be recovered.", u.deleteTargetName),
		"Cancel",
		"Delete Key",
	) {
	case 1:
		id := u.deleteTargetID
		if err := u.svc.DeleteKey(context.Background(), id); err != nil {
			c.Toast("Delete failed: " + err.Error())
		} else {
			c.Toast("Deleted key " + u.deleteTargetName)
		}
	}
}

func (u *AppUI) viewKeys(c *ui.Context) {
	th := c.Theme()

	// Header row
	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "Managed SSH Keys").FontSize(20).Bold()
			ui.Text(c, "Hardware-backed (TPM 2.0 / Secure Enclave) and OS keyring keys").FontSize(12).TextColor(th.TextMuted)
		})
		ui.Spacer(c)
		if ui.Button(c, "Import Key").Clicked() {
			u.openImportModal()
		}
		if ui.PrimaryButton(c, "New Key").Clicked() {
			u.openGenerateModal()
		}
	})

	ui.Row(c).FillWidth().Gap(8).Children(func() {
		ui.SearchField(c, &u.keySearch).Placeholder("Filter keys by name, algorithm, or fingerprint...").Grow(1)
	})

	keys := u.svc.Keys()
	query := strings.ToLower(strings.TrimSpace(u.keySearch))

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(10).Children(func() {
			shown := 0
			for _, k := range keys {
				if query != "" &&
					!strings.Contains(strings.ToLower(k.Name), query) &&
					!strings.Contains(strings.ToLower(k.Algorithm), query) &&
					!strings.Contains(strings.ToLower(k.Fingerprint), query) &&
					!strings.Contains(strings.ToLower(string(k.Backend)), query) {
					continue
				}
				shown++
				u.renderKeyCard(c, k)
			}
			if shown == 0 {
				ui.Column(c).FillWidth().Padding(32).Center().Gap(8).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
					if len(keys) == 0 {
						ui.Text(c, "No SSH keys yet").FontSize(16).Bold()
						ui.Text(c, "Create a TPM / Secure Enclave key or import an existing ~/.ssh/id_* key to get started.").TextColor(th.TextMuted)
					} else {
						ui.Text(c, "No matching keys").FontSize(15).Bold()
					}
				})
			}
		})
	})
}

func (u *AppUI) renderKeyCard(c *ui.Context, k config.KeyMetadata) {
	th := c.Theme()
	c.Key("key-card-" + k.ID)

	ui.Column(c).Key(k.ID).FillWidth().Padding(14).Gap(8).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
		// Top row: Name + Badges + Actions
		ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
			ui.Text(c, k.Name).FontSize(15).Bold()
			ui.Badge(c, k.Backend.DisplayName())
			ui.Badge(c, k.Algorithm)
			if k.HasPIN {
				ui.Badge(c, "TPM PIN")
			}
			ui.Spacer(c)

			if ui.Button(c, "Copy PubKey").Clicked() {
				c.WriteClipboard(k.PublicKey)
				c.Toast("Copied public key for " + k.Name)
			}
			if ui.Button(c, "Git Sign").Clicked() {
				u.gitTargetKey = k
				u.gitModalOpen = true
			}
			if ui.Button(c, "Test Sign").Clicked() {
				keyID := k.ID
				keyName := k.Name
				go func() {
					if err := u.svc.TestSign(context.Background(), keyID); err != nil {
						u.postToast("Test sign failed (" + keyName + "): " + err.Error())
					} else {
						u.postToast("Verified signature for " + keyName)
					}
				}()
			}
			if ui.Button(c, "Delete").Clicked() {
				u.deleteTargetID = k.ID
				u.deleteTargetName = k.Name
				u.confirmDeleteOpen = true
			}
		})

		// Metadata row
		lastUsed := "Never used"
		if k.LastUsedAt != nil {
			lastUsed = "Last used " + k.LastUsedAt.Local().Format("2006-01-02 15:04")
		}
		ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Text(c, k.Fingerprint).FontSize(12).TextColor(th.TextMuted)
			ui.Spacer(c)
			ui.Text(c, lastUsed).FontSize(11).TextColor(th.TextMuted)
		})

		// Inline policy selector row
		ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
			ui.Text(c, "Verification Policy:").FontSize(12).TextColor(th.TextMuted)
			modeStr := string(k.Policy.Mode)
			if modeStr == "" {
				modeStr = string(config.ApprovalAlways)
			}
			policyOpts := []string{
				string(config.ApprovalAlways),
				string(config.ApprovalTTL),
				string(config.ApprovalSession),
				string(config.ApprovalNotifyOnly),
			}
			if ui.Select(c, &modeStr, policyOpts).Width(150).Changed() {
				newPol := k.Policy
				newPol.Mode = config.ApprovalMode(modeStr)
				if newPol.TTLSeconds <= 0 {
					newPol.TTLSeconds = 300
				}
				if _, err := u.svc.UpdateKeyPolicy(k.ID, newPol); err != nil {
					c.Toast("Policy update failed: " + err.Error())
				} else {
					c.Toast(fmt.Sprintf("Updated policy for %s -> %s", k.Name, modeStr))
				}
			}
			if k.Policy.Mode == config.ApprovalTTL {
				ui.Text(c, fmt.Sprintf("(%dm cache, cleared on lock)", int(k.Policy.EffectiveTTL().Minutes()))).FontSize(11).TextColor(th.TextMuted)
			}
		})
	})
}

func (u *AppUI) viewHosts(c *ui.Context) {
	th := c.Theme()
	cfg := u.svc.Config()
	keys := u.svc.Keys()
	hosts := u.svc.Hosts()

	keyNames := make(map[string]string, len(keys))
	for _, k := range keys {
		keyNames[k.ID] = fmt.Sprintf("%s (%s)", k.Name, k.Backend.DisplayName())
	}

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "SSH Hosts & ~/.ssh/config").FontSize(20).Bold()
			ui.Text(c, "Automatically managed via Include directives without overwriting your config").FontSize(12).TextColor(th.TextMuted)
		})
		ui.Spacer(c)
		if ui.Button(c, "Preview Config").Clicked() {
			if prev, err := u.svc.PreviewSSHConfig(); err != nil {
				c.Toast("Preview error: " + err.Error())
			} else {
				u.previewMain = prev.MainConfig
				u.previewHosts = prev.HostsConf
				u.previewDefault = prev.DefaultConf
				u.showPreviewOpen = true
			}
		}
		if ui.Button(c, "Sync Now").Clicked() {
			if err := u.svc.SyncSSHConfig(); err != nil {
				c.Toast("Sync failed: " + err.Error())
			} else {
				c.Toast("Synchronized ~/.ssh/config")
			}
		}
		if ui.PrimaryButton(c, "Add Host").Clicked() {
			u.openHostModal(nil)
		}
	})

	// Global toggles bar
	ui.Row(c).FillWidth().Padding(12).Gap(20).Radius(8).Background(th.Surface).Border(1, th.Border).AlignItems(ui.Center).Children(func() {
		manage := cfg.ManageSSHConfig
		if ui.Checkbox(c, &manage, "Manage ~/.ssh/config Include blocks").Changed() {
			cfg.ManageSSHConfig = manage
			if err := u.svc.UpdateConfig(cfg); err != nil {
				c.Toast("Failed updating config: " + err.Error())
			}
		}
		defAgent := cfg.SetAsDefaultAgent
		if ui.Checkbox(c, &defAgent, "Set SSHBuddy as global fallback IdentityAgent (Host *)").Changed() {
			cfg.SetAsDefaultAgent = defAgent
			if err := u.svc.UpdateConfig(cfg); err != nil {
				c.Toast("Failed updating config: " + err.Error())
			}
		}
	})

	// Conflict / warnings banner from doctor inspection
	if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.Warnings) > 0 {
		ui.Column(c).FillWidth().Padding(10, 12).Gap(4).Radius(8).Background(th.Surface).Border(1, th.Warning).Children(func() {
			ui.Text(c, "SSH Config Notices").FontSize(12).Bold().TextColor(th.Warning)
			for _, w := range doc.SSHConfig.Warnings {
				ui.Text(c, "• "+w).FontSize(11).TextColor(th.TextMuted)
			}
		})
	}

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			if len(hosts) == 0 {
				ui.Column(c).FillWidth().Padding(28).Center().Gap(6).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
					ui.Text(c, "No host bindings configured").FontSize(15).Bold()
					ui.Text(c, "Bind hosts like github.com or *.prod.internal to a specific key with IdentitiesOnly yes.").TextColor(th.TextMuted)
				})
				return
			}

			for _, h := range hosts {
				binding := h
				ui.Row(c).Key(binding.ID).FillWidth().Padding(12).Gap(10).Radius(8).Background(th.Surface).Border(1, th.Border).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Gap(3).Grow(1).Children(func() {
						ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Text(c, binding.HostPattern).FontSize(14).Bold()
							if !binding.Enabled {
								ui.Badge(c, "Disabled")
							}
							if binding.ForwardAgent {
								ui.Badge(c, "ForwardAgent")
							}
						})
						details := []string{"Key: " + keyNames[binding.KeyID]}
						if binding.HostName != "" {
							details = append(details, "HostName: "+binding.HostName)
						}
						if binding.User != "" {
							details = append(details, "User: "+binding.User)
						}
						if binding.Port > 0 && binding.Port != 22 {
							details = append(details, fmt.Sprintf("Port: %d", binding.Port))
						}
						ui.Text(c, strings.Join(details, "  ·  ")).FontSize(12).TextColor(th.TextMuted)
					})

					if ui.Button(c, "Edit").Clicked() {
						u.openHostModal(&binding)
					}
					if ui.Button(c, "Remove").Clicked() {
						if err := u.svc.DeleteHost(binding.ID); err != nil {
							c.Toast("Remove failed: " + err.Error())
						} else {
							c.Toast("Removed host " + binding.HostPattern)
						}
					}
				})
			}
		})
	})
}

func (u *AppUI) viewActivity(c *ui.Context) {
	th := c.Theme()
	entries := u.svc.AuditRecent(100)

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "Signing Activity & Audit Log").FontSize(20).Bold()
			ui.Text(c, "Every SSH and Git signature attempt with caller process and decision").FontSize(12).TextColor(th.TextMuted)
		})
		ui.Spacer(c)
		if ui.Button(c, "Lock All Cached").Clicked() {
			u.svc.LockAll()
			c.Toast("Cleared all cached approvals")
		}
		if ui.Button(c, "Clear Log").Clicked() {
			if err := u.svc.ClearAudit(); err != nil {
				c.Toast("Clear failed: " + err.Error())
			}
		}
	})

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			if len(entries) == 0 {
				ui.Column(c).FillWidth().Padding(28).Center().Gap(6).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
					ui.Text(c, "No signing events recorded yet").FontSize(15).Bold()
					ui.Text(c, "Use ssh, git commit -S, or click Test Sign on any key to verify the signing flow.").TextColor(th.TextMuted)
				})
				return
			}
			for i, e := range entries {
				u.renderAuditRow(c, i, e)
			}
		})
	})
}

func (u *AppUI) renderAuditRow(c *ui.Context, idx int, e audit.Entry) {
	th := c.Theme()
	decColor := th.Success
	switch e.Decision {
	case audit.DecisionDenied, audit.DecisionTimedOut, audit.DecisionError:
		decColor = th.Danger
	case audit.DecisionCached, audit.DecisionNotify:
		decColor = th.Warning
	}

	ui.Column(c).Key(fmt.Sprintf("audit-%d-%d", idx, e.Timestamp.UnixNano())).FillWidth().Padding(10, 12).Gap(4).Radius(8).Background(th.Surface).Border(1, th.Border).Children(func() {
		ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
			ui.Text(c, strings.ToUpper(string(e.Decision))).FontSize(11).Bold().TextColor(decColor)
			ui.Text(c, e.KeyName).FontSize(13).Bold()
			ui.Badge(c, e.Purpose)
			if e.SSHUser != "" {
				ui.Badge(c, "user: "+e.SSHUser)
			}
			if e.IsForwarded {
				ui.Badge(c, "FORWARDED")
			}
			ui.Spacer(c)
			ui.Text(c, e.Timestamp.Local().Format("2006-01-02 15:04:05")).FontSize(11).TextColor(th.TextMuted)
		})

		sub := fmt.Sprintf("Caller: %s (PID %d)", e.CallerExe, e.CallerPID)
		if e.Verifier != "" {
			sub += "  ·  Verifier: " + e.Verifier
		}
		if e.Detail != "" {
			sub += "  ·  " + e.Detail
		}
		ui.Text(c, sub).FontSize(11).TextColor(th.TextMuted)
	})
}

func (u *AppUI) viewSettings(c *ui.Context) {
	th := c.Theme()
	if !u.settingsLoaded {
		u.cfgDraft = u.svc.Config()
		u.timeoutDraft = strconv.Itoa(u.cfgDraft.PromptTimeoutSeconds)
		u.settingsLoaded = true
	}

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "System Health & Preferences").FontSize(20).Bold()
			ui.Text(c, "Platform hardware keystores, OS identity verifiers, and agent security settings").FontSize(12).TextColor(th.TextMuted)
		})
		ui.Spacer(c)
		if ui.Button(c, "Re-run Diagnostics").Clicked() {
			u.RefreshDoctor()
			c.Toast("Diagnostics refreshed")
		}
	})

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			// System Diagnostics Card
			if doc := u.getDoctor(); doc != nil {
				ui.Column(c).FillWidth().Padding(14).Gap(8).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
					ui.Text(c, "Platform Diagnostics").FontSize(15).Bold()
					ui.Text(c, fmt.Sprintf("OS: %s/%s  ·  OpenSSH: %s", doc.OS, doc.Arch, doc.OpenSSHVersion)).FontSize(12).TextColor(th.TextMuted)
					ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
						ui.Text(c, "Agent Socket: "+doc.SocketPath).FontSize(12).TextColor(th.TextMuted)
						ui.Spacer(c)
						if ui.Button(c, "Copy SSH_AUTH_SOCK").Clicked() {
							c.WriteClipboard(fmt.Sprintf(`export SSH_AUTH_SOCK=%q`, doc.SocketPath))
							c.Toast("Copied export SSH_AUTH_SOCK command")
						}
					})

					ui.Divider(c)
					ui.Text(c, "Keystore Backends").FontSize(13).Bold()
					for _, b := range doc.Backends {
						col := th.Success
						tag := "READY"
						if !b.Available {
							col = th.Warning
							tag = "UNAVAILABLE"
						}
						ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Text(c, tag).FontSize(11).Bold().TextColor(col).Width(90)
							ui.Text(c, b.DisplayName).FontSize(12).Bold().Width(140)
							ui.Text(c, b.Detail).FontSize(12).TextColor(th.TextMuted).Grow(1)
						})
					}

					ui.Divider(c)
					ui.Text(c, "Identity Verifiers").FontSize(13).Bold()
					for _, v := range doc.Verifiers {
						col := th.Success
						tag := "READY"
						if !v.Available {
							col = th.TextMuted
							tag = "UNAVAILABLE"
						}
						ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Text(c, tag).FontSize(11).Bold().TextColor(col).Width(90)
							ui.Text(c, v.Name).FontSize(12).Bold().Width(140)
							ui.Text(c, v.Detail).FontSize(12).TextColor(th.TextMuted).Grow(1)
						})
					}
				})
			}

			// Preferences Card
			ui.Column(c).FillWidth().Padding(14).Gap(10).Radius(10).Background(th.Surface).Border(1, th.Border).Children(func() {
				ui.Text(c, "Security & Desktop Preferences").FontSize(15).Bold()

				ui.Checkbox(c, &u.cfgDraft.LockOnScreenLock, "Clear cached key approvals when screen locks")
				ui.Checkbox(c, &u.cfgDraft.LockOnSleep, "Clear cached key approvals when computer sleeps")
				ui.Checkbox(c, &u.cfgDraft.NotifyOnSign, "Show desktop notification on background/cached signings")
				ui.Checkbox(c, &u.cfgDraft.NotifyOnDenied, "Show desktop notification when a signing request is denied")
				ui.Checkbox(c, &u.cfgDraft.AllowEphemeralSSHAdd, "Allow external ssh-add into ephemeral memory (off by default)")

				ui.Row(c).AlignItems(ui.Center).Gap(10).Children(func() {
					ui.Text(c, "Verification prompt timeout (seconds):").FontSize(12)
					ui.TextInput(c, &u.timeoutDraft).Width(80)
				})

				ui.Row(c).Gap(10).Children(func() {
					if ui.PrimaryButton(c, "Save Preferences").Clicked() {
						if secs, err := strconv.Atoi(strings.TrimSpace(u.timeoutDraft)); err == nil && secs >= 5 && secs <= 300 {
							u.cfgDraft.PromptTimeoutSeconds = secs
						}
						if err := u.svc.UpdateConfig(u.cfgDraft); err != nil {
							c.Toast("Save failed: " + err.Error())
						} else {
							c.Toast("Preferences saved")
						}
					}
				})
			})
		})
	})
}

func (u *AppUI) openGenerateModal() {
	u.genName = ""
	u.genComment = ""
	u.genPIN = ""
	u.genError = ""
	u.genPolicyMode = string(u.svc.Config().DefaultPolicy.Mode)
	if u.genPolicyMode == "" {
		u.genPolicyMode = string(config.ApprovalAlways)
	}
	u.genTTL = strconv.Itoa(max(u.svc.Config().DefaultPolicy.TTLSeconds, 300))

	statuses := u.svc.BackendStatuses(context.Background())
	u.genBackend = ""
	u.genAlgorithm = ""
	for _, st := range statuses {
		if st.Available {
			u.genBackend = string(st.Type)
			if len(st.SupportedAlgorithms) > 0 {
				u.genAlgorithm = st.SupportedAlgorithms[0]
			}
			break
		}
	}
	u.showGenModal = true
}

func (u *AppUI) renderGenerateModal(c *ui.Context) {
	if !u.showGenModal {
		return
	}
	th := c.Theme()
	statuses := u.svc.BackendStatuses(context.Background())
	var backendOpts []string
	algsByBackend := make(map[string][]string)
	for _, st := range statuses {
		if st.Available {
			backendOpts = append(backendOpts, string(st.Type))
			algsByBackend[string(st.Type)] = st.SupportedAlgorithms
		}
	}
	algOpts := algsByBackend[u.genBackend]
	if len(algOpts) > 0 {
		found := false
		for _, a := range algOpts {
			if a == u.genAlgorithm {
				found = true
				break
			}
		}
		if !found {
			u.genAlgorithm = algOpts[0]
		}
	}

	ui.Modal(c, &u.showGenModal, func() {
		ui.Column(c).Width(460).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(1, th.Border).Children(func() {
			ui.Text(c, "Create New SSH Key").FontSize(17).Bold()

			ui.Field(c, "Key Name", func() {
				ui.TextInput(c, &u.genName).Placeholder("e.g. work-github or prod-bastion").FillWidth()
			})
			ui.Field(c, "Comment (optional)", func() {
				ui.TextInput(c, &u.genComment).Placeholder("user@host").FillWidth()
			})
			ui.Field(c, "Storage Backend", func() {
				if len(backendOpts) == 0 {
					ui.Text(c, "No available keystore backends found").TextColor(th.Danger)
				} else {
					ui.Select(c, &u.genBackend, backendOpts).FillWidth()
				}
			})
			if len(algOpts) > 0 {
				ui.Field(c, "Algorithm", func() {
					ui.Select(c, &u.genAlgorithm, algOpts).FillWidth()
				})
			}
			ui.Field(c, "Identity Verification Policy", func() {
				ui.Select(c, &u.genPolicyMode, []string{
					string(config.ApprovalAlways),
					string(config.ApprovalTTL),
					string(config.ApprovalSession),
					string(config.ApprovalNotifyOnly),
				}).FillWidth()
			})
			if u.genBackend == string(config.BackendTPM2Native) || u.genBackend == string(config.BackendTPM2Sealed) {
				ui.Field(c, "Optional TPM Hardware PIN", func() {
					ui.TextInput(c, &u.genPIN).Password().Placeholder("Leave empty for OS Polkit/biometric verification only").FillWidth()
				})
			}

			if u.genError != "" {
				ui.Text(c, u.genError).FontSize(12).TextColor(th.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.Button(c, "Cancel").Clicked() {
					u.showGenModal = false
				}
				if ui.PrimaryButton(c, "Generate Key").Disabled(len(backendOpts) == 0).Clicked() {
					ttl, _ := strconv.Atoi(strings.TrimSpace(u.genTTL))
					if ttl <= 0 {
						ttl = 300
					}
					var pin []byte
					if u.genPIN != "" {
						pin = []byte(u.genPIN)
					}
					meta, err := u.svc.GenerateKey(context.Background(), keystore.GenerateOptions{
						Name:      u.genName,
						Comment:   u.genComment,
						Backend:   config.BackendType(u.genBackend),
						Algorithm: u.genAlgorithm,
						PIN:       pin,
						Policy: config.ApprovalPolicy{
							Mode:       config.ApprovalMode(u.genPolicyMode),
							TTLSeconds: ttl,
						},
					})
					if err != nil {
						u.genError = err.Error()
					} else {
						u.showGenModal = false
						u.genPIN = ""
						c.Toast("Generated key " + meta.Name)
					}
				}
			})
		})
	})
}

func (u *AppUI) openImportModal() {
	u.importPath = ""
	u.importName = ""
	u.importPassphrase = ""
	u.importDeleteSrc = false
	u.importError = ""
	u.importPolicyMode = string(config.ApprovalAlways)
	u.importBackend = ""
	for _, st := range u.svc.BackendStatuses(context.Background()) {
		if st.Available && st.SupportsImport {
			u.importBackend = string(st.Type)
			break
		}
	}
	u.showImportModal = true
}

func (u *AppUI) renderImportModal(c *ui.Context) {
	if !u.showImportModal {
		return
	}
	th := c.Theme()
	var backendOpts []string
	for _, st := range u.svc.BackendStatuses(context.Background()) {
		if st.Available && st.SupportsImport {
			backendOpts = append(backendOpts, string(st.Type))
		}
	}

	ui.Modal(c, &u.showImportModal, func() {
		ui.Column(c).Width(480).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(1, th.Border).Children(func() {
			ui.Text(c, "Import Existing SSH Key").FontSize(17).Bold()

			// Quick pick discovered plaintext keys in ~/.ssh/
			if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.PlaintextKeys) > 0 {
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, "Discovered keys in ~/.ssh/:").FontSize(12).TextColor(th.TextMuted)
					ui.Row(c).Wrap().Gap(6).Children(func() {
						for _, pk := range doc.SSHConfig.PlaintextKeys {
							if ui.Button(c, pk.Name).Clicked() {
								u.importPath = pk.Path
								if u.importName == "" {
									u.importName = pk.Name
								}
							}
						}
					})
				})
			}

			ui.Field(c, "Private Key Path", func() {
				ui.TextInput(c, &u.importPath).Placeholder("~/.ssh/id_ed25519").FillWidth()
			})
			ui.Field(c, "Key Name", func() {
				ui.TextInput(c, &u.importName).Placeholder("e.g. legacy-work").FillWidth()
			})
			ui.Field(c, "Target Backend", func() {
				if len(backendOpts) == 0 {
					ui.Text(c, "No available backend supports key import").TextColor(th.Danger)
				} else {
					ui.Select(c, &u.importBackend, backendOpts).FillWidth()
				}
			})
			ui.Field(c, "Passphrase (if encrypted)", func() {
				ui.TextInput(c, &u.importPassphrase).Password().FillWidth()
			})
			ui.Checkbox(c, &u.importDeleteSrc, "Securely overwrite and delete original private key file after import")

			if u.importError != "" {
				ui.Text(c, u.importError).FontSize(12).TextColor(th.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.Button(c, "Cancel").Clicked() {
					u.showImportModal = false
				}
				if ui.PrimaryButton(c, "Import Key").Disabled(len(backendOpts) == 0).Clicked() {
					meta, err := u.svc.ImportKeyFromFile(
						context.Background(),
						strings.TrimSpace(u.importPath),
						keystore.ImportOptions{
							Name:       u.importName,
							Backend:    config.BackendType(u.importBackend),
							Passphrase: []byte(u.importPassphrase),
							Policy:     config.ApprovalPolicy{Mode: config.ApprovalMode(u.importPolicyMode), TTLSeconds: 300},
						},
						u.importDeleteSrc,
					)
					if err != nil {
						u.importError = err.Error()
					} else {
						u.showImportModal = false
						u.importPassphrase = ""
						u.RefreshDoctor()
						c.Toast("Imported key " + meta.Name)
					}
				}
			})
		})
	})
}

func (u *AppUI) openHostModal(existing *config.HostBinding) {
	keys := u.svc.Keys()
	u.hostError = ""
	if existing != nil {
		u.hostEditID = existing.ID
		u.hostPattern = existing.HostPattern
		u.hostName = existing.HostName
		u.hostUser = existing.User
		if existing.Port > 0 {
			u.hostPort = strconv.Itoa(existing.Port)
		} else {
			u.hostPort = "22"
		}
		u.hostForward = existing.ForwardAgent
		u.hostKeyLabel = ""
		for _, k := range keys {
			if k.ID == existing.KeyID {
				u.hostKeyLabel = keySelectLabel(k)
				break
			}
		}
	} else {
		u.hostEditID = ""
		u.hostPattern = ""
		u.hostName = ""
		u.hostUser = ""
		u.hostPort = "22"
		u.hostForward = false
		if len(keys) > 0 {
			u.hostKeyLabel = keySelectLabel(keys[0])
		} else {
			u.hostKeyLabel = ""
		}
	}
	u.showHostModal = true
}

func keySelectLabel(k config.KeyMetadata) string {
	return fmt.Sprintf("%s [%s]", k.Name, k.Slug)
}

func (u *AppUI) renderHostModal(c *ui.Context) {
	if !u.showHostModal {
		return
	}
	th := c.Theme()
	keys := u.svc.Keys()
	labelToID := make(map[string]string, len(keys))
	opts := make([]string, 0, len(keys))
	for _, k := range keys {
		lbl := keySelectLabel(k)
		opts = append(opts, lbl)
		labelToID[lbl] = k.ID
	}

	ui.Modal(c, &u.showHostModal, func() {
		ui.Column(c).Width(460).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(1, th.Border).Children(func() {
			title := "Add SSH Host Binding"
			if u.hostEditID != "" {
				title = "Edit SSH Host Binding"
			}
			ui.Text(c, title).FontSize(17).Bold()

			ui.Field(c, "Host Pattern", func() {
				ui.TextInput(c, &u.hostPattern).Placeholder("e.g. github.com or *.prod.internal").FillWidth()
			})
			ui.Field(c, "Managed Key", func() {
				if len(opts) == 0 {
					ui.Text(c, "Create an SSH key first").TextColor(th.Danger)
				} else {
					ui.Select(c, &u.hostKeyLabel, opts).FillWidth()
				}
			})
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				ui.Field(c, "HostName (optional)", func() {
					ui.TextInput(c, &u.hostName).Placeholder("10.0.0.5").FillWidth()
				}).Grow(1)
				ui.Field(c, "Port", func() {
					ui.TextInput(c, &u.hostPort).Width(70)
				})
			})
			ui.Field(c, "User (optional)", func() {
				ui.TextInput(c, &u.hostUser).Placeholder("git / deploy").FillWidth()
			})
			ui.Checkbox(c, &u.hostForward, "Enable ForwardAgent (SSHBuddy always prompts on forwarded signs)")

			if u.hostError != "" {
				ui.Text(c, u.hostError).FontSize(12).TextColor(th.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.Button(c, "Cancel").Clicked() {
					u.showHostModal = false
				}
				if ui.PrimaryButton(c, "Save Host").Disabled(len(opts) == 0).Clicked() {
					port, _ := strconv.Atoi(strings.TrimSpace(u.hostPort))
					_, err := u.svc.UpsertHost(config.HostBinding{
						ID:           u.hostEditID,
						HostPattern:  u.hostPattern,
						HostName:     u.hostName,
						User:         u.hostUser,
						Port:         port,
						KeyID:        labelToID[u.hostKeyLabel],
						ForwardAgent: u.hostForward,
						Enabled:      true,
					})
					if err != nil {
						u.hostError = err.Error()
					} else {
						u.showHostModal = false
						c.Toast("Saved host binding " + u.hostPattern)
					}
				}
			})
		})
	})
}

func (u *AppUI) renderPreviewModal(c *ui.Context) {
	if !u.showPreviewOpen {
		return
	}
	th := c.Theme()
	combined := fmt.Sprintf("=== ~/.ssh/config ===\n%s\n=== ~/.ssh/sshbuddy/hosts.conf ===\n%s\n=== ~/.ssh/sshbuddy/default.conf ===\n%s",
		u.previewMain, u.previewHosts, u.previewDefault)

	ui.Modal(c, &u.showPreviewOpen, func() {
		ui.Column(c).Width(620).Height(480).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(1, th.Border).Children(func() {
			ui.Text(c, "Managed ~/.ssh/config Preview").FontSize(17).Bold()
			ui.TextArea(c, &combined).ReadOnly(true).Grow(1).FillWidth()
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.PrimaryButton(c, "Close").Clicked() {
					u.showPreviewOpen = false
				}
			})
		})
	})
}

func (u *AppUI) renderGitModal(c *ui.Context) {
	if !u.gitModalOpen {
		return
	}
	th := c.Theme()
	cmds := strings.Join(sshconfig.GitSigningCommands(u.gitTargetKey, u.svc.Paths().AgentSocket), "\n")

	ui.Modal(c, &u.gitModalOpen, func() {
		ui.Column(c).Width(560).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(1, th.Border).Children(func() {
			ui.Text(c, "Git SSH Commit Signing — "+u.gitTargetKey.Name).FontSize(17).Bold()
			ui.Text(c, "Configure Git to sign commits and tags with this key through SSHBuddy:").FontSize(12).TextColor(th.TextMuted)
			ui.TextArea(c, &cmds).ReadOnly(true).Height(110).FillWidth()
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				if ui.Button(c, "Copy Commands").Clicked() {
					c.WriteClipboard(cmds)
					c.Toast("Copied Git SSH signing commands")
				}
				if ui.PrimaryButton(c, "Apply to Global Git Config").Clicked() {
					if err := sshconfig.ApplyGitSigning(u.gitTargetKey); err != nil {
						c.Toast("Git config failed: " + err.Error())
					} else {
						c.Toast("Configured global Git SSH signing")
						u.gitModalOpen = false
					}
				}
				ui.Spacer(c)
				if ui.Button(c, "Close").Clicked() {
					u.gitModalOpen = false
				}
			})
		})
	})
}

func (u *AppUI) renderVerifyModal(c *ui.Context) {
	if u.modal == nil {
		return
	}
	pending := u.modal.Current()
	if pending == nil {
		return
	}
	open := true
	th := c.Theme()
	sc := pending.SignContext

	ui.Modal(c, &open, func() {
		ui.Column(c).Width(460).Padding(20).Gap(12).Radius(12).Background(th.Background).Border(2, th.Accent).Children(func() {
			ui.Text(c, sc.PromptTitle()).FontSize(17).Bold()
			if sc.IsForwarded {
				ui.Row(c).FillWidth().Padding(8, 10).Radius(6).Background(th.Danger).Children(func() {
					ui.Text(c, "WARNING: Remote Forwarded SSH Agent Request").Bold().TextColor(th.AccentText)
				})
			}
			ui.Text(c, sc.PromptMessage()).FontSize(13)

			if sc.RequirePIN {
				ui.Field(c, "TPM Hardware PIN", func() {
					ui.TextInput(c, &u.modalPIN).Password().Placeholder("Enter TPM PIN").FillWidth()
				})
			}

			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.Button(c, "Deny").Clicked() {
					u.modalPIN = ""
					u.modal.Respond(false, "")
				}
				if ui.PrimaryButton(c, "Authorize Sign").Clicked() {
					pin := u.modalPIN
					u.modalPIN = ""
					u.modal.Respond(true, pin)
				}
			})
		})
	})
	if !open {
		u.modalPIN = ""
		u.modal.Respond(false, "")
	}
}

// Keep runtime & time referenced cleanly.
var (
	_ = runtime.GOOS
	_ = time.Second
)
