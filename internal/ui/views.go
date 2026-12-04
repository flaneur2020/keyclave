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

// AppUI holds reactive presentation state for SSHBuddy's modernized mygo/ui interface.
// Its View method can be hosted in a live mygo.Window or tested headlessly with ui.NewTester.
type AppUI struct {
	svc   *app.Service
	modal *ModalVerifier

	// Navigation & appearance
	navSection string
	themeMode  int // 0 = System, 1 = Light, 2 = Dark

	// Keys master-detail state
	keySearch     string
	selectedKeyID string

	showGenModal  bool
	genName       string
	genComment    string
	genBackend    string
	genAlgorithm  string
	genPolicyMode string
	genTTL        string
	genPIN        string
	genError      string

	showImportModal  bool
	importPath       string
	importName       string
	importBackend    string
	importPassphrase string
	importPolicyMode string
	importDeleteSrc  bool
	importError      string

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

	// Activity filter state: 0 = All, 1 = Approved, 2 = Cached, 3 = Blocked
	activityFilter int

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

	// Background status toast
	statusMu     sync.Mutex
	statusToast  string
	onInvalidate func()
}

// NewAppUI constructs the modernized native UI view model for svc.
func NewAppUI(svc *app.Service, modal *ModalVerifier) *AppUI {
	u := &AppUI{
		svc:              svc,
		modal:            modal,
		navSection:       "keys",
		themeMode:        0,
		genPolicyMode:    string(config.ApprovalAlways),
		genTTL:           "300",
		importPolicyMode: string(config.ApprovalAlways),
		hostPort:         "22",
	}
	u.RefreshDoctor()
	return u
}

// SetThemeMode sets the appearance override (0 = System, 1 = Light, 2 = Dark).
func (u *AppUI) SetThemeMode(mode int) {
	u.themeMode = mode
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

// RefreshDoctor refreshes system diagnostics.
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

func (u *AppUI) effectiveDark(c *ui.Context) bool {
	switch u.themeMode {
	case 1:
		return false
	case 2:
		return true
	default:
		return c.Theme().Dark
	}
}

// View renders one frame of the modernized SSHBuddy desktop application.
func (u *AppUI) View(c *ui.Context) {
	// Flush any pending toast from background goroutines.
	u.statusMu.Lock()
	pendingToast := u.statusToast
	u.statusToast = ""
	u.statusMu.Unlock()
	if pendingToast != "" {
		c.Toast(pendingToast)
	}

	dark := u.effectiveDark(c)
	customTheme := buildCustomTheme(dark)
	p := lightPalette()
	if dark {
		p = darkPalette()
	}

	ui.Themed(c, customTheme).Fill().Children(func() {
		u.renderShell(c, p)
		u.renderGenerateModal(c, p)
		u.renderImportModal(c, p)
		u.renderHostModal(c, p)
		u.renderPreviewModal(c, p)
		u.renderGitModal(c, p)
		u.renderVerifyModal(c, p)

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
				if u.selectedKeyID == id {
					u.selectedKeyID = ""
				}
				c.Toast("Deleted key " + u.deleteTargetName)
			}
		}
	})
}

func (u *AppUI) renderShell(c *ui.Context, p palette) {
	status := u.svc.Status()
	tb := c.TitleBar()
	sidebarTopPad := float32(18)
	if tb.Bottom > 0 {
		sidebarTopPad = tb.Bottom + 10
	}

	sidebarBg := p.Sidebar
	if c.Vibrancy() {
		sidebarBg = p.Sidebar.Alpha(0.62)
	}

	ui.Row(c).Fill().Background(p.Canvas).Children(func() {
		// Left Navigation Rail
		ui.Column(c).
			Width(240).
			FillHeight().
			Background(sidebarBg).
			BorderColor(p.Border).
			BorderWidth(0, 1, 0, 0).
			Padding(sidebarTopPad, 14, 14, 14).
			Gap(14).
			Children(func() {
				// Brand Header (acts as window drag region)
				ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).DragWindow().Children(func() {
					ui.Box(c).
						Width(34).
						Height(34).
						Radius(10).
						Gradient(p.Accent, p.AccentEnd, 135).
						Center().
						Shadow(0, 3, 10, 0, p.Accent.Alpha(0.35)).
						Children(func() {
							ui.Icon(c, iconShieldKey).FontSize(18).TextColor(p.AccentText)
						})
					ui.Column(c).Gap(1).Children(func() {
						ui.Text(c, "SSHBuddy").FontSize(16).FontWeight(700).TextColor(p.Text)
						ui.Text(c, "Hardware SSH Vault").FontSize(11).TextColor(p.TextMuted)
					})
				})

				// Live Agent Status Pill
				agentDotCol := p.Danger
				agentBg := p.DangerSoft
				agentLabel := "Agent Stopped"
				if status.AgentRunning {
					agentDotCol = p.Success
					agentBg = p.SuccessSoft
					agentLabel = "Agent Active"
				}
				ui.Row(c).
					FillWidth().
					Padding(8, 10).
					Gap(8).
					Radius(9).
					Background(agentBg).
					Border(1, agentDotCol.Alpha(0.28)).
					AlignItems(ui.Center).
					Children(func() {
						statusDot(c, agentDotCol, 8)
						ui.Column(c).Gap(1).Grow(1).Children(func() {
							ui.Text(c, agentLabel).FontSize(12).FontWeight(600).TextColor(agentDotCol)
							ui.Text(c, fmt.Sprintf("%d keys · %d hosts", status.KeyCount, status.HostCount)).FontSize(10).TextColor(p.TextSecondary)
						})
					})

				// Navigation items
				ui.Column(c).FillWidth().Gap(4).Grow(1).Children(func() {
					ui.Text(c, "WORKSPACE").FontSize(10).FontWeight(600).LetterSpacing(0.8).TextColor(p.TextMuted).Padding(4, 8, 2, 8)
					u.navItem(c, p, "keys", iconKey, "SSH Keys", strconv.Itoa(status.KeyCount))
					u.navItem(c, p, "hosts", iconServer, "SSH Hosts & Config", strconv.Itoa(status.HostCount))
					u.navItem(c, p, "activity", iconActivity, "Signing Activity", "")
					u.navItem(c, p, "settings", iconSettings, "Health & Settings", "")
				})

				// Lock cached approvals button
				if status.CachedApprovals > 0 {
					ui.ButtonBase(c).
						FillWidth().
						Padding(9, 12).
						Radius(9).
						Background(p.WarningSoft).
						Border(1, p.Warning.Alpha(0.35)).
						Cursor(ui.CursorPointer).
						OnClick(func() {
							u.svc.LockAll()
							c.Toast("Locked: cleared all cached approvals")
						}).
						Children(func() {
							ui.Row(c).FillWidth().Center().Gap(7).Children(func() {
								ui.Icon(c, iconLock).FontSize(13).TextColor(p.Warning)
								ui.Text(c, fmt.Sprintf("Lock %d Cached", status.CachedApprovals)).FontSize(12).FontWeight(600).TextColor(p.Warning)
							})
						})
				}

				ui.Divider(c)

				// Theme switcher + version
				ui.Column(c).FillWidth().Gap(8).Children(func() {
					ui.Segmented(c, &u.themeMode, "Auto", "Light", "Dark").FillEqually()
					ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
						ui.Text(c, fmt.Sprintf("v%s", status.Version)).FontSize(11).TextColor(p.TextMuted)
						ui.Spacer(c)
						ui.Text(c, fmt.Sprintf("%s/%s", status.OS, status.Arch)).FontSize(11).TextColor(p.TextMuted)
					})
				})
			})

		// Main Content Area
		contentTopPad := float32(18)
		if tb.Height > 0 && tb.Right > 0 {
			contentTopPad = tb.Height + 6
		}
		ui.Column(c).
			Grow(1).
			FillHeight().
			Padding(contentTopPad, 24, 20, 24).
			Gap(16).
			Children(func() {
				// Optional fprintd live banner
				u.fprintBannerMu.Lock()
				fpMsg := u.fprintBanner
				u.fprintBannerMu.Unlock()
				if fpMsg != "" {
					ui.Row(c).
						FillWidth().
						Padding(10, 14).
						Gap(10).
						Radius(10).
						Gradient(p.Accent, p.AccentEnd, 90).
						AlignItems(ui.Center).
						Children(func() {
							ui.Icon(c, iconFingerprint).FontSize(18).TextColor(p.AccentText)
							ui.Text(c, fpMsg).FontSize(13).FontWeight(600).TextColor(p.AccentText)
						})
				}

				switch u.navSection {
				case "hosts":
					u.viewHosts(c, p)
				case "activity":
					u.viewActivity(c, p)
				case "settings":
					u.viewSettings(c, p)
				default:
					u.viewKeys(c, p)
				}
			})
	})
}

func (u *AppUI) navItem(c *ui.Context, p palette, id string, icon *ui.SVG, label, count string) {
	selected := u.navSection == id
	bg := ui.Transparent
	fg := p.TextSecondary
	iconCol := p.TextMuted
	if selected {
		bg = p.AccentSoft
		fg = p.Accent
		iconCol = p.Accent
	}

	btn := ui.ButtonBase(c).
		Key("nav-" + id).
		FillWidth().
		Padding(9, 10).
		Radius(9).
		Background(bg).
		Cursor(ui.CursorPointer)
	if !selected && btn.Hovered() {
		btn.Background(p.CardHover.Alpha(0.6))
	}
	if btn.Clicked() {
		u.navSection = id
	}
	btn.Children(func() {
		ui.Row(c).FillWidth().Gap(9).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).FontSize(15).TextColor(iconCol)
			ui.Text(c, label).FontSize(13).FontWeight(func() int {
				if selected {
					return 600
				}
				return 500
			}()).TextColor(fg).Grow(1)
			if count != "" {
				badgeBg := p.Border.Alpha(0.6)
				badgeFg := p.TextSecondary
				if selected {
					badgeBg = p.Accent.Alpha(0.22)
					badgeFg = p.Accent
				}
				ui.Box(c).Padding(1, 7).Radius(999).Background(badgeBg).Children(func() {
					ui.Text(c, count).FontSize(11).FontWeight(600).TextColor(badgeFg)
				})
			}
		})
	})
}

func (u *AppUI) viewKeys(c *ui.Context, p palette) {
	keys := u.svc.Keys()
	hosts := u.svc.Hosts()
	status := u.svc.Status()
	recentAudit := u.svc.AuditRecent(50)

	hwCount := 0
	for _, k := range keys {
		if k.Backend.IsHardware() {
			hwCount++
		}
	}

	// Header row (draggable top bar)
	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).DragWindow().Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "Managed SSH Keys").FontSize(22).FontWeight(700).TextColor(p.Text)
			ui.Text(c, "Non-exportable hardware keys (TPM 2.0 / Secure Enclave) and OS keyring identities").FontSize(12).TextColor(p.TextSecondary)
		})
		ui.Spacer(c)
		if ui.Button(c, "Import Key").Clicked() {
			u.openImportModal()
		}
		if ui.PrimaryButton(c, "New Key").Clicked() {
			u.openGenerateModal()
		}
	})

	// Hero KPI Metrics Row
	ui.Row(c).FillWidth().Gap(12).Children(func() {
		metricTile(c, p, iconCpu, p.Success, p.SuccessSoft, "Hardware Protected", fmt.Sprintf("%d / %d", hwCount, len(keys)), "TPM / Enclave")
		metricTile(c, p, iconServer, p.Accent, p.AccentSoft, "Managed SSH Hosts", strconv.Itoa(len(hosts)), "~/.ssh/config")
		metricTile(c, p, iconActivity, p.Info, p.InfoSoft, "Recorded Signings", strconv.Itoa(len(recentAudit)), fmt.Sprintf("%d cached", status.CachedApprovals))
	})

	// Filter keys
	query := strings.ToLower(strings.TrimSpace(u.keySearch))
	filtered := make([]config.KeyMetadata, 0, len(keys))
	for _, k := range keys {
		if query != "" &&
			!strings.Contains(strings.ToLower(k.Name), query) &&
			!strings.Contains(strings.ToLower(k.Algorithm), query) &&
			!strings.Contains(strings.ToLower(k.Fingerprint), query) &&
			!strings.Contains(strings.ToLower(string(k.Backend)), query) {
			continue
		}
		filtered = append(filtered, k)
	}

	// Ensure a valid selected key when keys exist
	var selectedKey *config.KeyMetadata
	for i := range filtered {
		if filtered[i].ID == u.selectedKeyID {
			selectedKey = &filtered[i]
			break
		}
	}
	if selectedKey == nil && len(filtered) > 0 {
		selectedKey = &filtered[0]
		u.selectedKeyID = selectedKey.ID
	}

	// Empty vault state
	if len(keys) == 0 {
		cardBox(c, p).Grow(1).Padding(40).Center().Gap(12).Children(func() {
			ui.Box(c).Width(56).Height(56).Radius(16).Background(p.AccentSoft).Center().Children(func() {
				ui.Icon(c, iconShieldKey).FontSize(28).TextColor(p.Accent)
			})
			ui.Text(c, "Your Hardware SSH Vault is Empty").FontSize(17).FontWeight(700).TextColor(p.Text)
			ui.Text(c, "Generate a TPM 2.0 / Secure Enclave key or import an existing ~/.ssh/id_* key to protect it with OS verification popups.").FontSize(13).TextColor(p.TextSecondary)
			ui.Row(c).Gap(10).MarginTop(6).Children(func() {
				if ui.PrimaryButton(c, "Create First Key").Clicked() {
					u.openGenerateModal()
				}
				if ui.Button(c, "Import Existing Key").Clicked() {
					u.openImportModal()
				}
			})
		})
		return
	}

	// Master-Detail Split Layout
	ui.Row(c).FillWidth().Grow(1).Gap(14).Children(func() {
		// Left Master List (290px)
		ui.Column(c).Width(290).FillHeight().Gap(10).Children(func() {
			ui.SearchField(c, &u.keySearch).Placeholder("Search keys...").FillWidth()

			ui.Scroll(c).Grow(1).FillWidth().Children(func() {
				ui.Column(c).FillWidth().Gap(6).Children(func() {
					if len(filtered) == 0 {
						ui.Text(c, "No matching keys").FontSize(12).TextColor(p.TextMuted).Padding(12)
						return
					}
					for _, k := range filtered {
						u.renderKeyListItem(c, p, k, selectedKey != nil && selectedKey.ID == k.ID)
					}
				})
			})
		})

		// Right Inspector Detail Pane
		if selectedKey != nil {
			ui.Scroll(c).Grow(1).FillHeight().Children(func() {
				u.renderKeyInspector(c, p, *selectedKey, hosts)
			})
		}
	})
}

func (u *AppUI) renderKeyListItem(c *ui.Context, p palette, k config.KeyMetadata, selected bool) {
	bg := p.Card
	borderCol := p.Border
	if selected {
		bg = p.CardSelected
		borderCol = p.Accent.Alpha(0.65)
	}

	iconBg := p.AccentSoft
	iconCol := p.Accent
	keyIcon := iconKey
	if k.Backend.IsHardware() {
		iconBg = p.SuccessSoft
		iconCol = p.Success
		keyIcon = iconCpu
	}

	item := ui.ButtonBase(c).
		Key("key-row-" + k.ID).
		FillWidth().
		Padding(11, 12).
		Radius(10).
		Background(bg).
		Border(1, borderCol).
		Cursor(ui.CursorPointer)
	if !selected && item.Hovered() {
		item.Background(p.CardHover)
	}
	if item.Clicked() {
		u.selectedKeyID = k.ID
	}
	item.Children(func() {
		ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(32).Height(32).Radius(8).Background(iconBg).Center().Children(func() {
				ui.Icon(c, keyIcon).FontSize(15).TextColor(iconCol)
			})
			ui.Column(c).Gap(2).Grow(1).Children(func() {
				ui.Text(c, k.Name).FontSize(13).FontWeight(600).TextColor(p.Text)
				ui.Text(c, k.Backend.DisplayName()+" · "+shortAlgo(k.Algorithm)).FontSize(11).TextColor(p.TextMuted)
			})
			polCol := policyColor(p, k.Policy.Mode)
			statusDot(c, polCol, 7)
		})
	})
}

func (u *AppUI) renderKeyInspector(c *ui.Context, p palette, k config.KeyMetadata, hosts []config.HostBinding) {
	iconBg := p.AccentSoft
	iconCol := p.Accent
	keyIcon := iconKey
	if k.Backend.IsHardware() {
		iconBg = p.SuccessSoft
		iconCol = p.Success
		keyIcon = iconCpu
	}

	cardBox(c, p).Padding(20).Gap(16).Children(func() {
		// Inspector Header
		ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(46).Height(46).Radius(12).Background(iconBg).Center().Children(func() {
				ui.Icon(c, keyIcon).FontSize(22).TextColor(iconCol)
			})
			ui.Column(c).Gap(5).Grow(1).Children(func() {
				ui.Text(c, k.Name).FontSize(19).FontWeight(700).TextColor(p.Text)
				ui.Row(c).Gap(6).Wrap().AlignItems(ui.Center).Children(func() {
					if k.Backend.IsHardware() {
						pill(c, k.Backend.DisplayName(), p.Success, p.SuccessSoft, iconCpu)
					} else {
						pill(c, k.Backend.DisplayName(), p.Accent, p.AccentSoft, iconKey)
					}
					pill(c, k.Algorithm, p.Info, p.InfoSoft, nil)
					if k.HasPIN {
						pill(c, "TPM PIN", p.Warning, p.WarningSoft, iconLock)
					}
				})
			})
		})

		// Action Bar
		ui.Row(c).FillWidth().Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
			if ui.PrimaryButton(c, "Test Sign").Clicked() {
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
			if ui.Button(c, "Copy PubKey").Clicked() {
				c.WriteClipboard(k.PublicKey)
				c.Toast("Copied public key for " + k.Name)
			}
			if ui.Button(c, "Git Sign").Clicked() {
				u.gitTargetKey = k
				u.gitModalOpen = true
			}
			ui.Spacer(c)
			if ui.Button(c, "Delete").TextColor(p.Danger).Clicked() {
				u.deleteTargetID = k.ID
				u.deleteTargetName = k.Name
				u.confirmDeleteOpen = true
			}
		})

		ui.Divider(c)

		// Fingerprint & Public Key Box
		ui.Column(c).FillWidth().Gap(6).Children(func() {
			ui.Text(c, "FINGERPRINT & PUBLIC KEY").FontSize(10).FontWeight(700).LetterSpacing(0.8).TextColor(p.TextMuted)
			ui.Column(c).FillWidth().Padding(12).Gap(6).Radius(9).Background(p.CodeBg).Border(1, p.Border).Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
					ui.Text(c, k.Fingerprint).FontSize(12).Font("monospace").FontWeight(600).TextColor(p.Text).Grow(1)
					ui.ButtonBase(c).Padding(4, 8).Radius(6).Background(p.Card).Border(1, p.Border).Cursor(ui.CursorPointer).OnClick(func() {
						c.WriteClipboard(k.Fingerprint)
						c.Toast("Copied SHA-256 fingerprint")
					}).Children(func() {
						ui.Icon(c, iconCopy).FontSize(12).TextColor(p.TextSecondary)
					})
				})
				pubDisplay := k.PublicKey
				if len(pubDisplay) > 96 {
					pubDisplay = pubDisplay[:68] + " … " + pubDisplay[len(pubDisplay)-20:]
				}
				ui.Text(c, pubDisplay).FontSize(11).Font("monospace").TextColor(p.TextSecondary)
			})
		})

		// Verification Policy Section (Segmented control!)
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			ui.Text(c, "IDENTITY VERIFICATION POLICY").FontSize(10).FontWeight(700).LetterSpacing(0.8).TextColor(p.TextMuted)
			polIdx := policyModeToIndex(k.Policy.Mode)
			if ui.Segmented(c, &polIdx, "Always", "5m Cache", "Session", "Notify Only").FillEqually().Changed() {
				newPol := k.Policy
				newPol.Mode = indexToPolicyMode(polIdx)
				if newPol.TTLSeconds <= 0 {
					newPol.TTLSeconds = 300
				}
				if _, err := u.svc.UpdateKeyPolicy(k.ID, newPol); err != nil {
					c.Toast("Policy update failed: " + err.Error())
				} else {
					c.Toast(fmt.Sprintf("Updated policy for %s -> %s", k.Name, newPol.Mode))
				}
			}
			ui.Text(c, policyExplanation(k.Policy)).FontSize(11).TextColor(p.TextSecondary)
		})

		// Bound SSH Hosts Section
		var boundHosts []config.HostBinding
		for _, h := range hosts {
			if h.KeyID == k.ID {
				boundHosts = append(boundHosts, h)
			}
		}
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
				ui.Text(c, "BOUND ~/.ssh/config HOSTS").FontSize(10).FontWeight(700).LetterSpacing(0.8).TextColor(p.TextMuted)
				ui.Spacer(c)
				if ui.Button(c, "+ Bind Host").Clicked() {
					u.openHostModalForKey(k)
				}
			})
			if len(boundHosts) == 0 {
				ui.Text(c, "Not bound to any specific Host rule yet (still available via global fallback agent).").FontSize(12).TextColor(p.TextMuted)
			} else {
				ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
					for _, bh := range boundHosts {
						pill(c, bh.HostPattern, p.Accent, p.AccentSoft, iconServer)
					}
				})
			}
		})

		// Footer timestamps
		lastUsed := "Never used"
		if k.LastUsedAt != nil {
			lastUsed = "Last used " + k.LastUsedAt.Local().Format("2006-01-02 15:04")
		}
		ui.Row(c).FillWidth().Padding(8, 0, 0, 0).BorderColor(p.Border).BorderWidth(1, 0, 0, 0).Children(func() {
			ui.Text(c, "Created "+k.CreatedAt.Local().Format("2006-01-02")).FontSize(11).TextColor(p.TextMuted)
			ui.Spacer(c)
			ui.Text(c, lastUsed).FontSize(11).TextColor(p.TextMuted)
		})
	})
}

func (u *AppUI) viewHosts(c *ui.Context, p palette) {
	cfg := u.svc.Config()
	keys := u.svc.Keys()
	hosts := u.svc.Hosts()

	keyByID := make(map[string]config.KeyMetadata, len(keys))
	for _, k := range keys {
		keyByID[k.ID] = k
	}

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).DragWindow().Children(func() {
		ui.Column(c).Gap(2).Grow(1).Children(func() {
			ui.Text(c, "SSH Hosts & ~/.ssh/config").FontSize(22).FontWeight(700).TextColor(p.Text)
			ui.Text(c, "Safe Include-based config automation with IdentitiesOnly yes and pre-commit ssh -G checks").FontSize(12).TextColor(p.TextSecondary)
		})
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

	// Automation Switches Card
	cardBox(c, p).Padding(12, 16).Gap(4).Children(func() {
		manage := cfg.ManageSSHConfig
		if switchSettingRow(c, p, "Auto-manage ~/.ssh/config Include blocks", "Injects sentinel-bounded Include lines pointing to ~/.ssh/sshbuddy/ without modifying your manual rules", &manage) {
			cfg.ManageSSHConfig = manage
			if err := u.svc.UpdateConfig(cfg); err != nil {
				c.Toast("Failed updating config: " + err.Error())
			}
		}
		ui.Divider(c)
		defAgent := cfg.SetAsDefaultAgent
		if switchSettingRow(c, p, "Use SSHBuddy as global fallback IdentityAgent (Host *)", "Applies to hosts that do not explicitly specify another IdentityAgent", &defAgent) {
			cfg.SetAsDefaultAgent = defAgent
			if err := u.svc.UpdateConfig(cfg); err != nil {
				c.Toast("Failed updating config: " + err.Error())
			}
		}
	})

	// Warnings notice banner
	if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.Warnings) > 0 {
		ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(10).Background(p.WarningSoft).Border(1, p.Warning.Alpha(0.35)).Children(func() {
			ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconAlertTriangle).FontSize(14).TextColor(p.Warning)
				ui.Text(c, "SSH Config Notices").FontSize(12).FontWeight(700).TextColor(p.Warning)
			})
			for _, w := range doc.SSHConfig.Warnings {
				ui.Text(c, "• "+w).FontSize(11).TextColor(p.TextSecondary)
			}
		})
	}

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(10).Children(func() {
			if len(hosts) == 0 {
				cardBox(c, p).Padding(34).Center().Gap(8).Children(func() {
					ui.Box(c).Width(46).Height(46).Radius(12).Background(p.AccentSoft).Center().Children(func() {
						ui.Icon(c, iconServer).FontSize(22).TextColor(p.Accent)
					})
					ui.Text(c, "No host bindings configured").FontSize(15).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Bind hosts like github.com or *.prod.internal to a specific hardware key with IdentitiesOnly yes.").FontSize(12).TextColor(p.TextSecondary)
				})
			} else {
				for _, h := range hosts {
					binding := h
					k, hasKey := keyByID[binding.KeyID]
					cardBox(c, p).Key(binding.ID).Padding(14, 16).Children(func() {
						ui.Row(c).FillWidth().Gap(12).AlignItems(ui.Center).Children(func() {
							ui.Box(c).Width(36).Height(36).Radius(10).Background(p.AccentSoft).Center().Children(func() {
								ui.Icon(c, iconServer).FontSize(16).TextColor(p.Accent)
							})
							ui.Column(c).Gap(4).Grow(1).Children(func() {
								ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
									ui.Text(c, binding.HostPattern).FontSize(14).FontWeight(700).TextColor(p.Text)
									if hasKey {
										if k.Backend.IsHardware() {
											pill(c, k.Name, p.Success, p.SuccessSoft, iconCpu)
										} else {
											pill(c, k.Name, p.Accent, p.AccentSoft, iconKey)
										}
									}
									pill(c, "IdentitiesOnly", p.Info, p.InfoSoft, nil)
									if binding.ForwardAgent {
										pill(c, "ForwardAgent", p.Warning, p.WarningSoft, iconAlertTriangle)
									}
								})
								var meta []string
								if binding.User != "" {
									meta = append(meta, "User: "+binding.User)
								}
								if binding.HostName != "" {
									meta = append(meta, "HostName: "+binding.HostName)
								}
								if binding.Port > 0 && binding.Port != 22 {
									meta = append(meta, fmt.Sprintf("Port: %d", binding.Port))
								}
								if len(meta) > 0 {
									ui.Text(c, strings.Join(meta, "  ·  ")).FontSize(12).TextColor(p.TextSecondary)
								}
							})
							if ui.Button(c, "Edit").Clicked() {
								u.openHostModal(&binding)
							}
							if ui.Button(c, "Remove").TextColor(p.Danger).Clicked() {
								if err := u.svc.DeleteHost(binding.ID); err != nil {
									c.Toast("Remove failed: " + err.Error())
								} else {
									c.Toast("Removed host " + binding.HostPattern)
								}
							}
						})
					})
				}
			}

			// Plaintext key migration banner if discovered
			if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.PlaintextKeys) > 0 {
				cardBox(c, p).Padding(14, 16).Gap(8).Children(func() {
					ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
						ui.Icon(c, iconUpload).FontSize(15).TextColor(p.Accent)
						ui.Text(c, "Plaintext Keys Detected in ~/.ssh/").FontSize(13).FontWeight(700).TextColor(p.Text)
						ui.Spacer(c)
						ui.Text(c, "Migrate to OS Keyring / TPM-Sealed").FontSize(11).TextColor(p.TextMuted)
					})
					for _, pk := range doc.SSHConfig.PlaintextKeys {
						item := pk
						ui.Row(c).FillWidth().Padding(6, 10).Radius(8).Background(p.CodeBg).AlignItems(ui.Center).Gap(10).Children(func() {
							ui.Text(c, item.Name).FontSize(12).Font("monospace").FontWeight(600).TextColor(p.Text)
							if item.Algorithm != "" {
								ui.Text(c, item.Algorithm).FontSize(11).TextColor(p.TextMuted)
							}
							ui.Spacer(c)
							if ui.Button(c, "Migrate").Clicked() {
								u.openImportModal()
								u.importPath = item.Path
								u.importName = item.Name
							}
						})
					}
				})
			}
		})
	})
}

func (u *AppUI) viewActivity(c *ui.Context, p palette) {
	entries := u.svc.AuditRecent(100)

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).DragWindow().Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "Signing Activity & Audit Log").FontSize(22).FontWeight(700).TextColor(p.Text)
			ui.Text(c, "Real-time record of every SSH login, Git signature, caller process, and verification decision").FontSize(12).TextColor(p.TextSecondary)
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

	ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
		ui.Segmented(c, &u.activityFilter, "All Events", "Approved", "Cached", "Blocked")
	})

	filtered := make([]audit.Entry, 0, len(entries))
	for _, e := range entries {
		switch u.activityFilter {
		case 1:
			if e.Decision != audit.DecisionApproved {
				continue
			}
		case 2:
			if e.Decision != audit.DecisionCached && e.Decision != audit.DecisionNotify {
				continue
			}
		case 3:
			if e.Decision != audit.DecisionDenied && e.Decision != audit.DecisionTimedOut && e.Decision != audit.DecisionError {
				continue
			}
		}
		filtered = append(filtered, e)
	}

	ui.Scroll(c).Grow(1).FillWidth().Children(func() {
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			if len(filtered) == 0 {
				cardBox(c, p).Padding(34).Center().Gap(8).Children(func() {
					ui.Box(c).Width(46).Height(46).Radius(12).Background(p.InfoSoft).Center().Children(func() {
						ui.Icon(c, iconActivity).FontSize(22).TextColor(p.Info)
					})
					ui.Text(c, "No signing events to display").FontSize(15).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Run ssh, git commit -S, or click Test Sign on any key to verify identity popups end-to-end.").FontSize(12).TextColor(p.TextSecondary)
				})
				return
			}
			for i, e := range filtered {
				u.renderAuditCard(c, p, i, e)
			}
		})
	})
}

func (u *AppUI) renderAuditCard(c *ui.Context, p palette, idx int, e audit.Entry) {
	decFg := p.Success
	decBg := p.SuccessSoft
	decIcon := iconCheckCircle
	switch e.Decision {
	case audit.DecisionDenied, audit.DecisionTimedOut, audit.DecisionError:
		decFg = p.Danger
		decBg = p.DangerSoft
		decIcon = iconAlertTriangle
	case audit.DecisionCached, audit.DecisionNotify:
		decFg = p.Warning
		decBg = p.WarningSoft
		decIcon = iconLock
	}

	ui.Row(c).
		Key(fmt.Sprintf("audit-%d-%d", idx, e.Timestamp.UnixNano())).
		FillWidth().
		Radius(10).
		Background(p.Card).
		Border(1, p.Border).
		Clip().
		Children(func() {
			// Left colored status strip
			ui.Box(c).Width(4).FillHeight().Background(decFg)

			ui.Column(c).Grow(1).Padding(11, 14).Gap(5).Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Wrap().Children(func() {
					pill(c, strings.ToUpper(string(e.Decision)), decFg, decBg, decIcon)
					ui.Text(c, e.KeyName).FontSize(13).FontWeight(700).TextColor(p.Text)
					pill(c, e.Purpose, p.Info, p.InfoSoft, nil)
					if e.SSHUser != "" {
						pill(c, "user: "+e.SSHUser, p.Accent, p.AccentSoft, nil)
					}
					if e.IsForwarded {
						pill(c, "FORWARDED", p.Danger, p.DangerSoft, iconAlertTriangle)
					}
					ui.Spacer(c)
					ui.Text(c, e.Timestamp.Local().Format("2006-01-02 15:04:05")).FontSize(11).TextColor(p.TextMuted)
				})

				details := fmt.Sprintf("Caller: %s (PID %d)", e.CallerExe, e.CallerPID)
				if e.Verifier != "" {
					details += "  ·  Verifier: " + e.Verifier
				}
				if e.Detail != "" {
					details += "  ·  " + e.Detail
				}
				ui.Text(c, details).FontSize(11).TextColor(p.TextSecondary)
			})
		})
}

func (u *AppUI) viewSettings(c *ui.Context, p palette) {
	if !u.settingsLoaded {
		u.cfgDraft = u.svc.Config()
		u.timeoutDraft = strconv.Itoa(u.cfgDraft.PromptTimeoutSeconds)
		u.settingsLoaded = true
	}

	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).DragWindow().Children(func() {
		ui.Column(c).Gap(2).Children(func() {
			ui.Text(c, "Health & Settings").FontSize(22).FontWeight(700).TextColor(p.Text)
			ui.Text(c, "Hardware keystore readiness, OS identity verifiers, and agent security behavior").FontSize(12).TextColor(p.TextSecondary)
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
				cardBox(c, p).Padding(18).Gap(12).Children(func() {
					ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
						ui.Text(c, "Platform Diagnostics").FontSize(15).FontWeight(700).TextColor(p.Text)
						ui.Spacer(c)
						pill(c, fmt.Sprintf("%s/%s", doc.OS, doc.Arch), p.Accent, p.AccentSoft, nil)
					})
					ui.Text(c, "OpenSSH: "+doc.OpenSSHVersion).FontSize(12).TextColor(p.TextSecondary)

					// Socket box
					ui.Row(c).FillWidth().Padding(10, 12).Radius(9).Background(p.CodeBg).Border(1, p.Border).AlignItems(ui.Center).Gap(8).Children(func() {
						ui.Icon(c, iconTerminal).FontSize(14).TextColor(p.TextMuted)
						ui.Text(c, doc.SocketPath).FontSize(12).Font("monospace").TextColor(p.Text).Grow(1)
						if ui.Button(c, "Copy SSH_AUTH_SOCK").Clicked() {
							c.WriteClipboard(fmt.Sprintf(`export SSH_AUTH_SOCK=%q`, doc.SocketPath))
							c.Toast("Copied export SSH_AUTH_SOCK command")
						}
					})

					ui.Divider(c)
					ui.Text(c, "KEYSTORE BACKENDS").FontSize(10).FontWeight(700).LetterSpacing(0.8).TextColor(p.TextMuted)
					for _, b := range doc.Backends {
						u.diagRow(c, p, b.Available, b.DisplayName, b.Detail)
					}

					ui.Divider(c)
					ui.Text(c, "IDENTITY VERIFIERS").FontSize(10).FontWeight(700).LetterSpacing(0.8).TextColor(p.TextMuted)
					for _, v := range doc.Verifiers {
						u.diagRow(c, p, v.Available, v.Name, v.Detail)
					}
				})
			}

			// Preferences Card
			cardBox(c, p).Padding(18).Gap(6).Children(func() {
				ui.Text(c, "Security & Desktop Preferences").FontSize(15).FontWeight(700).TextColor(p.Text).MarginBottom(4)

				switchSettingRow(c, p, "Lock cached approvals on screen lock", "Immediately purges all TTL and session grants when the desktop locks", &u.cfgDraft.LockOnScreenLock)
				ui.Divider(c)
				switchSettingRow(c, p, "Lock cached approvals on sleep", "Purges cached approvals before system suspend", &u.cfgDraft.LockOnSleep)
				ui.Divider(c)
				switchSettingRow(c, p, "Notify on background/cached signings", "Shows a silent desktop notification whenever a cached or notify-only key signs", &u.cfgDraft.NotifyOnSign)
				ui.Divider(c)
				switchSettingRow(c, p, "Notify on blocked or denied signings", "Alerts immediately when a signing request is denied or times out", &u.cfgDraft.NotifyOnDenied)
				ui.Divider(c)
				switchSettingRow(c, p, "Allow external ssh-add into memory", "Off by default so all keys stay hardware/keyring managed", &u.cfgDraft.AllowEphemeralSSHAdd)
				ui.Divider(c)

				ui.Row(c).FillWidth().Padding(8, 0).AlignItems(ui.Center).Gap(10).Children(func() {
					ui.Column(c).Gap(2).Grow(1).Children(func() {
						ui.Text(c, "Verification prompt timeout (seconds)").FontSize(13).FontWeight(500).TextColor(p.Text)
						ui.Text(c, "Auto-deny signing requests if unanswered within this window (5–300s)").FontSize(11).TextColor(p.TextMuted)
					})
					ui.TextInput(c, &u.timeoutDraft).Width(76)
				})

				ui.Row(c).FillWidth().Padding(10, 0, 0, 0).Children(func() {
					ui.Spacer(c)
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

func (u *AppUI) diagRow(c *ui.Context, p palette, ok bool, name, detail string) {
	fg := p.Success
	bg := p.SuccessSoft
	tag := "Ready"
	ic := iconCheckCircle
	if !ok {
		fg = p.Warning
		bg = p.WarningSoft
		tag = "Unavailable"
		ic = iconAlertTriangle
	}
	ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Row(c).Width(108).AlignItems(ui.Center).Children(func() {
			pill(c, tag, fg, bg, ic)
		})
		ui.Text(c, name).FontSize(12).FontWeight(600).TextColor(p.Text).Width(145)
		ui.Text(c, detail).FontSize(12).TextColor(p.TextSecondary).Grow(1)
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

func (u *AppUI) renderGenerateModal(c *ui.Context, p palette) {
	if !u.showGenModal {
		return
	}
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
		ui.Column(c).Width(470).Padding(22).Gap(12).Radius(14).Background(p.Card).Border(1, p.BorderStrong).Shadow(0, 18, 40, 0, p.Shadow).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(34).Height(34).Radius(9).Background(p.AccentSoft).Center().Children(func() {
					ui.Icon(c, iconKey).FontSize(16).TextColor(p.Accent)
				})
				ui.Column(c).Gap(1).Children(func() {
					ui.Text(c, "Create New SSH Key").FontSize(17).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Stored securely in hardware silicon or your OS keyring").FontSize(11).TextColor(p.TextSecondary)
				})
			})

			ui.Field(c, "Key Name", func() {
				ui.TextInput(c, &u.genName).Placeholder("e.g. work-github or prod-bastion").FillWidth()
			})
			ui.Field(c, "Comment (optional)", func() {
				ui.TextInput(c, &u.genComment).Placeholder("user@host").FillWidth()
			})
			ui.Field(c, "Storage Backend", func() {
				if len(backendOpts) == 0 {
					ui.Text(c, "No available keystore backends found").TextColor(p.Danger)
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
				ui.Text(c, u.genError).FontSize(12).TextColor(p.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).MarginTop(4).Children(func() {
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
						u.selectedKeyID = meta.ID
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

func (u *AppUI) renderImportModal(c *ui.Context, p palette) {
	if !u.showImportModal {
		return
	}
	var backendOpts []string
	for _, st := range u.svc.BackendStatuses(context.Background()) {
		if st.Available && st.SupportsImport {
			backendOpts = append(backendOpts, string(st.Type))
		}
	}

	ui.Modal(c, &u.showImportModal, func() {
		ui.Column(c).Width(480).Padding(22).Gap(12).Radius(14).Background(p.Card).Border(1, p.BorderStrong).Shadow(0, 18, 40, 0, p.Shadow).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(34).Height(34).Radius(9).Background(p.InfoSoft).Center().Children(func() {
					ui.Icon(c, iconUpload).FontSize(16).TextColor(p.Info)
				})
				ui.Column(c).Gap(1).Children(func() {
					ui.Text(c, "Import Existing SSH Key").FontSize(17).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Migrate plaintext ~/.ssh/id_* files into secure storage").FontSize(11).TextColor(p.TextSecondary)
				})
			})

			if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.PlaintextKeys) > 0 {
				ui.Column(c).Gap(4).Children(func() {
					ui.Text(c, "Discovered keys in ~/.ssh/:").FontSize(11).TextColor(p.TextMuted)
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
					ui.Text(c, "No available backend supports key import").TextColor(p.Danger)
				} else {
					ui.Select(c, &u.importBackend, backendOpts).FillWidth()
				}
			})
			ui.Field(c, "Passphrase (if encrypted)", func() {
				ui.TextInput(c, &u.importPassphrase).Password().FillWidth()
			})
			switchSettingRow(c, p, "Shred original plaintext file after import", "Overwrites with zeros and removes the old disk key", &u.importDeleteSrc)

			if u.importError != "" {
				ui.Text(c, u.importError).FontSize(12).TextColor(p.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).MarginTop(4).Children(func() {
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
						u.selectedKeyID = meta.ID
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

func (u *AppUI) openHostModalForKey(k config.KeyMetadata) {
	u.openHostModal(nil)
	u.hostKeyLabel = keySelectLabel(k)
}

func keySelectLabel(k config.KeyMetadata) string {
	return fmt.Sprintf("%s [%s]", k.Name, k.Slug)
}

func (u *AppUI) renderHostModal(c *ui.Context, p palette) {
	if !u.showHostModal {
		return
	}
	keys := u.svc.Keys()
	labelToID := make(map[string]string, len(keys))
	opts := make([]string, 0, len(keys))
	for _, k := range keys {
		lbl := keySelectLabel(k)
		opts = append(opts, lbl)
		labelToID[lbl] = k.ID
	}

	ui.Modal(c, &u.showHostModal, func() {
		ui.Column(c).Width(470).Padding(22).Gap(12).Radius(14).Background(p.Card).Border(1, p.BorderStrong).Shadow(0, 18, 40, 0, p.Shadow).Children(func() {
			title := "Add SSH Host Binding"
			if u.hostEditID != "" {
				title = "Edit SSH Host Binding"
			}
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(34).Height(34).Radius(9).Background(p.AccentSoft).Center().Children(func() {
					ui.Icon(c, iconServer).FontSize(16).TextColor(p.Accent)
				})
				ui.Text(c, title).FontSize(17).FontWeight(700).TextColor(p.Text)
			})

			ui.Field(c, "Host Pattern", func() {
				ui.TextInput(c, &u.hostPattern).Placeholder("e.g. github.com or *.prod.internal").FillWidth()
			})
			ui.Field(c, "Managed Key", func() {
				if len(opts) == 0 {
					ui.Text(c, "Create an SSH key first").TextColor(p.Danger)
				} else {
					ui.Select(c, &u.hostKeyLabel, opts).FillWidth()
				}
			})
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				ui.Field(c, "HostName (optional)", func() {
					ui.TextInput(c, &u.hostName).Placeholder("10.0.0.5").FillWidth()
				}).Grow(1)
				ui.Field(c, "Port", func() {
					ui.TextInput(c, &u.hostPort).Width(74)
				})
			})
			ui.Field(c, "User (optional)", func() {
				ui.TextInput(c, &u.hostUser).Placeholder("git / deploy").FillWidth()
			})
			switchSettingRow(c, p, "Enable ForwardAgent", "SSHBuddy enforces interactive confirmation on all forwarded signing requests", &u.hostForward)

			if u.hostError != "" {
				ui.Text(c, u.hostError).FontSize(12).TextColor(p.Danger)
			}

			ui.Row(c).FillWidth().Gap(8).MarginTop(4).Children(func() {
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

func (u *AppUI) renderPreviewModal(c *ui.Context, p palette) {
	if !u.showPreviewOpen {
		return
	}
	combined := fmt.Sprintf("=== ~/.ssh/config ===\n%s\n=== ~/.ssh/sshbuddy/hosts.conf ===\n%s\n=== ~/.ssh/sshbuddy/default.conf ===\n%s",
		u.previewMain, u.previewHosts, u.previewDefault)

	ui.Modal(c, &u.showPreviewOpen, func() {
		ui.Column(c).Width(640).Height(500).Padding(22).Gap(12).Radius(14).Background(p.Card).Border(1, p.BorderStrong).Shadow(0, 18, 40, 0, p.Shadow).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconEye).FontSize(18).TextColor(p.Accent)
				ui.Text(c, "Managed ~/.ssh/config Preview").FontSize(17).FontWeight(700).TextColor(p.Text)
			})
			ui.TextArea(c, &combined).ReadOnly(true).Font("monospace").FontSize(12).Grow(1).FillWidth()
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Spacer(c)
				if ui.PrimaryButton(c, "Close").Clicked() {
					u.showPreviewOpen = false
				}
			})
		})
	})
}

func (u *AppUI) renderGitModal(c *ui.Context, p palette) {
	if !u.gitModalOpen {
		return
	}
	cmds := strings.Join(sshconfig.GitSigningCommands(u.gitTargetKey, u.svc.Paths().AgentSocket), "\n")

	ui.Modal(c, &u.gitModalOpen, func() {
		ui.Column(c).Width(560).Padding(22).Gap(12).Radius(14).Background(p.Card).Border(1, p.BorderStrong).Shadow(0, 18, 40, 0, p.Shadow).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(34).Height(34).Radius(9).Background(p.AccentSoft).Center().Children(func() {
					ui.Icon(c, iconGit).FontSize(17).TextColor(p.Accent)
				})
				ui.Column(c).Gap(1).Children(func() {
					ui.Text(c, "Git SSH Commit Signing").FontSize(17).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Key: "+u.gitTargetKey.Name).FontSize(11).TextColor(p.TextSecondary)
				})
			})
			ui.TextArea(c, &cmds).ReadOnly(true).Font("monospace").FontSize(12).Height(115).FillWidth()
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

func (u *AppUI) renderVerifyModal(c *ui.Context, p palette) {
	if u.modal == nil {
		return
	}
	pending := u.modal.Current()
	if pending == nil {
		return
	}
	open := true
	sc := pending.SignContext

	ui.Modal(c, &open, func() {
		ui.Column(c).Width(470).Padding(22).Gap(14).Radius(14).Background(p.Card).Border(2, p.Accent).Shadow(0, 20, 44, 0, p.Shadow).Children(func() {
			ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(42).Height(42).Radius(12).Gradient(p.Accent, p.AccentEnd, 135).Center().Children(func() {
					ui.Icon(c, iconFingerprint).FontSize(22).TextColor(p.AccentText)
				})
				ui.Column(c).Gap(2).Children(func() {
					ui.Text(c, sc.PromptTitle()).FontSize(17).FontWeight(700).TextColor(p.Text)
					ui.Text(c, "Confirm identity before signing with your private key").FontSize(11).TextColor(p.TextSecondary)
				})
			})

			if sc.IsForwarded {
				ui.Row(c).FillWidth().Padding(9, 12).Gap(8).Radius(9).Background(p.DangerSoft).Border(1, p.Danger.Alpha(0.5)).AlignItems(ui.Center).Children(func() {
					ui.Icon(c, iconAlertTriangle).FontSize(16).TextColor(p.Danger)
					ui.Text(c, "WARNING: Remote Forwarded SSH Agent Request").FontSize(12).FontWeight(700).TextColor(p.Danger)
				})
			}

			// Structured context box
			ui.Column(c).FillWidth().Padding(12).Gap(6).Radius(10).Background(p.CodeBg).Border(1, p.Border).Children(func() {
				u.kvLine(c, p, "Key", fmt.Sprintf("%s (%s)", sc.Key.Name, sc.Key.Backend.DisplayName()))
				u.kvLine(c, p, "Purpose", sc.Purpose)
				if sc.SSHUser != "" {
					u.kvLine(c, p, "SSH User", sc.SSHUser)
				}
				u.kvLine(c, p, "Caller", sc.Caller.DisplayName())
				if sc.Caller.Cmdline != "" {
					u.kvLine(c, p, "Command", sc.Caller.Cmdline)
				}
			})

			if sc.RequirePIN {
				ui.Field(c, "TPM Hardware PIN", func() {
					ui.TextInput(c, &u.modalPIN).Password().Placeholder("Enter TPM PIN").FillWidth()
				})
			}

			ui.Row(c).FillWidth().Justify(ui.End).Gap(8).Children(func() {
				if ui.Button(c, "Deny").TextColor(p.Danger).Clicked() {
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

func (u *AppUI) kvLine(c *ui.Context, p palette, k, v string) {
	ui.Row(c).FillWidth().Gap(8).Children(func() {
		ui.Text(c, k).FontSize(11).FontWeight(600).TextColor(p.TextMuted).Width(68)
		ui.Text(c, v).FontSize(12).TextColor(p.Text).Grow(1)
	})
}

func shortAlgo(algo string) string {
	switch algo {
	case "ecdsa-sha2-nistp256":
		return "ECDSA P-256"
	case "ecdsa-sha2-nistp384":
		return "ECDSA P-384"
	case "ssh-ed25519":
		return "Ed25519"
	case "ssh-rsa":
		return "RSA"
	default:
		return algo
	}
}

func policyColor(p palette, mode config.ApprovalMode) ui.Color {
	switch mode {
	case config.ApprovalAlways, "":
		return p.Success
	case config.ApprovalTTL:
		return p.Accent
	case config.ApprovalSession:
		return p.Info
	default:
		return p.Warning
	}
}

func policyModeToIndex(mode config.ApprovalMode) int {
	switch mode {
	case config.ApprovalTTL:
		return 1
	case config.ApprovalSession:
		return 2
	case config.ApprovalNotifyOnly:
		return 3
	default:
		return 0
	}
}

func indexToPolicyMode(i int) config.ApprovalMode {
	switch i {
	case 1:
		return config.ApprovalTTL
	case 2:
		return config.ApprovalSession
	case 3:
		return config.ApprovalNotifyOnly
	default:
		return config.ApprovalAlways
	}
}

func policyExplanation(pol config.ApprovalPolicy) string {
	switch pol.Mode {
	case config.ApprovalTTL:
		return fmt.Sprintf("Caches your approval for %d minutes (immediately cleared on screen lock/sleep). Forwarded SSH agents always prompt.", int(pol.EffectiveTTL().Minutes()))
	case config.ApprovalSession:
		return "Prompts once per unlocked desktop session (cleared on screen lock/sleep). Forwarded SSH agents always prompt."
	case config.ApprovalNotifyOnly:
		return "Signs local requests immediately with a desktop notification (lower security). Forwarded SSH agents still require interactive confirmation."
	default:
		return "Highest security: triggers your native OS verification popup (Polkit/fprintd or Touch ID) on every signing request."
	}
}

var (
	_ = runtime.GOOS
	_ = time.Second
)
