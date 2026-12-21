package ui

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/flaneur2020/keyclave/internal/app"
	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/sshconfig"
)

// AppUI holds presentation state for Keyclave's dense, utilitarian desktop workspace.
type AppUI struct {
	svc   *app.Service
	modal *ModalVerifier

	// Navigation & appearance
	activeTab string // "keys", "config", "activity", "preferences"
	darkMode  bool
	themeInit bool

	// Master-detail key selection
	// selectedKind: "managed" or "local"
	selectedKind string
	selectedRef  string // managed key ID or local file path
	keySearch    string
	searchHandle ui.Handle

	// Loading / transient error state
	loadingMu   sync.Mutex
	isLoading   bool
	bannerError string

	// Generate Key Modal
	showGenModal   bool
	genName        string
	genComment     string
	genBackend     string
	genAlgorithm   string
	genPolicyMode  string
	genTTL         string
	genPIN         string
	genPINConfirm  string
	genAutoLoad    bool
	genError       string

	// Import Key Modal
	showImportModal  bool
	importPath       string
	importName       string
	importBackend    string
	importPassphrase string
	importPolicyMode string
	importDeleteSrc  bool
	importError      string

	// Typed-name Delete Confirmation Modal
	showDeleteModal  bool
	deleteKind       string // "managed" or "local"
	deleteRef        string
	deleteTargetName string
	deleteConfirmTxt string
	deleteError      string

	// Git Signing Modal
	showGitModal bool
	gitTargetKey config.KeyMetadata

	// SSH Config Tab state
	configMode      int // 0 = Structured, 1 = Raw Config
	rawConfigText   string
	rawConfigLoaded bool
	rawConfigDirty  bool
	rawConfigErr    string
	showHostsConf   bool
	hostsConfText   string

	showHostModal bool
	hostEditID    string
	hostPattern   string
	hostName      string
	hostUser      string
	hostPort      string
	hostKeyLabel  string
	hostForward   bool
	hostError     string

	// Activity filter: 0 = All, 1 = Approved, 2 = Cached, 3 = Blocked
	activityFilter int

	// Verification modal state
	modalPIN       string
	fprintBannerMu sync.Mutex
	fprintBanner   string

	// Cached diagnostics
	doctorMu     sync.Mutex
	doctorReport *app.DoctorReport

	// Preferences draft
	settingsLoaded bool
	cfgDraft       config.AppConfig
	timeoutDraft   string

	// Async toast
	statusMu     sync.Mutex
	statusToast  string
	onInvalidate func()
}

// NewAppUI constructs the redesigned developer utility UI view model.
func NewAppUI(svc *app.Service, modal *ModalVerifier) *AppUI {
	u := &AppUI{
		svc:              svc,
		modal:            modal,
		activeTab:        "keys",
		darkMode:         true,
		themeInit:        true,
		genPolicyMode:    string(config.ApprovalAlways),
		genTTL:           "300",
		genAutoLoad:      true,
		importPolicyMode: string(config.ApprovalAlways),
		hostPort:         "22",
	}
	u.RefreshDoctor()
	return u
}

// SetDarkMode switches between dark (default) and light Zinc monochrome themes.
func (u *AppUI) SetDarkMode(dark bool) {
	u.darkMode = dark
	u.themeInit = true
}

// SetInvalidateCallback installs a callback used to request a frame redraw after async work.
func (u *AppUI) SetInvalidateCallback(fn func()) {
	u.onInvalidate = fn
}

// SetFprintBanner displays or clears a transient fingerprint prompt notice on Linux.
func (u *AppUI) SetFprintBanner(msg string) {
	u.fprintBannerMu.Lock()
	u.fprintBanner = msg
	u.fprintBannerMu.Unlock()
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

// RefreshDoctor refreshes filesystem, backend, verifier, and ~/.ssh/config diagnostics.
func (u *AppUI) RefreshDoctor() {
	u.loadingMu.Lock()
	u.isLoading = true
	u.loadingMu.Unlock()

	rep, err := u.svc.Doctor(context.Background())

	u.loadingMu.Lock()
	u.isLoading = false
	if err != nil {
		u.bannerError = "Diagnostics failed: " + err.Error()
	}
	u.loadingMu.Unlock()

	if err == nil {
		u.doctorMu.Lock()
		u.doctorReport = rep
		u.doctorMu.Unlock()
	}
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

func (u *AppUI) setError(msg string) {
	u.loadingMu.Lock()
	u.bannerError = msg
	u.loadingMu.Unlock()
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

// View renders one frame of the Keyclave developer desktop utility.
func (u *AppUI) View(c *ui.Context) {
	u.statusMu.Lock()
	pendingToast := u.statusToast
	u.statusToast = ""
	u.statusMu.Unlock()
	if pendingToast != "" {
		c.Toast(pendingToast)
	}

	if !u.themeInit {
		u.darkMode = c.Theme().Dark
		u.themeInit = true
	}

	// Keyboard shortcuts: Cmd/Ctrl+K focuses search, Esc closes modals.
	c.OnWindowShortcut(ui.Cmd, ui.KeyK, func() {
		u.activeTab = "keys"
		c.Resolve(u.searchHandle).Focus()
	})
	c.OnWindowShortcut(0, ui.KeyEscape, func() {
		if u.showDeleteModal {
			u.showDeleteModal = false
		} else if u.showGenModal {
			u.showGenModal = false
		} else if u.showImportModal {
			u.showImportModal = false
		} else if u.showHostModal {
			u.showHostModal = false
		} else if u.showGitModal {
			u.showGitModal = false
		} else if u.showHostsConf {
			u.showHostsConf = false
		}
	})

	th := buildZincTheme(u.darkMode)
	p := lightPalette()
	if u.darkMode {
		p = darkPalette()
	}

	ui.Themed(c, th).Fill().Children(func() {
		ui.Column(c).Fill().Background(p.Canvas).Children(func() {
			u.renderTopStatusBar(c, p)
			u.renderErrorAndFprintBanners(c, p)

			ui.Box(c).FillWidth().Grow(1).Children(func() {
				switch u.activeTab {
				case "config":
					u.viewSSHConfig(c, p)
				case "activity":
					u.viewActivity(c, p)
				case "preferences":
					u.viewPreferences(c, p)
				default:
					u.viewKeysSplit(c, p)
				}
			})
		})

		u.renderGenerateModal(c, p)
		u.renderImportModal(c, p)
		u.renderDeleteModal(c, p)
		u.renderHostModal(c, p)
		u.renderGitModal(c, p)
		u.renderHostsConfModal(c, p)
		u.renderVerifyModal(c, p)
	})
}

func (u *AppUI) renderTopStatusBar(c *ui.Context, p palette) {
	status := u.svc.Status()
	tb := c.TitleBar()
	leftPad := float32(12)
	if tb.Left > 0 {
		leftPad = tb.Left + 8
	}
	rightPad := float32(12)
	if tb.Right > 0 {
		rightPad = tb.Right + 8
	}
	barHeight := float32(38)
	if tb.Height > barHeight {
		barHeight = tb.Height
	}

	u.loadingMu.Lock()
	loading := u.isLoading
	u.loadingMu.Unlock()

	ui.Row(c).
		FillWidth().
		Height(barHeight).
		Padding(0, rightPad, 0, leftPad).
		Background(p.Surface).
		BorderColor(p.Border).
		BorderWidth(0, 0, 1, 0).
		AlignItems(ui.Center).
		Gap(10).
		DragWindow().
		Children(func() {
			// Compact brand mark + workspace tabs
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconShield).FontSize(14).TextColor(p.Text)
				ui.Text(c, "Keyclave").FontSize(12.5).FontWeight(600).TextColor(p.Text)
			})

			vHairline(c, p, 16)

			ui.Row(c).FillHeight().Gap(2).AlignItems(ui.Center).Children(func() {
				u.topTab(c, p, "keys", "Keys")
				u.topTab(c, p, "config", "SSH Config")
				u.topTab(c, p, "activity", "Activity")
				u.topTab(c, p, "preferences", "Preferences")
			})

			ui.Spacer(c)

			// Right status readout: ~/.ssh path · agent status · utility icons
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				if loading {
					ui.Spinner(c).Width(13).Height(13)
				}

				// ~/.ssh directory indicator
				ui.Row(c).Gap(5).AlignItems(ui.Center).Children(func() {
					ui.Icon(c, iconFolder).FontSize(12).TextColor(p.TextSubtle)
					ui.Text(c, shortenHome(u.svc.Paths().SSHDir, u.svc.Paths().HomeDir)).
						Font(monoFontFamily).FontSize(11).TextColor(p.TextMuted)
				})

				vHairline(c, p, 14)

				// Agent status readout
				if status.AgentRunning {
					ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
						dot(c, p.Success, 7)
						ui.Textf(c, "ssh-agent · %d loaded", status.LoadedKeyCount).
							FontSize(11.5).FontFeatures("tnum").TextColor(p.TextMuted)
					})
				} else {
					btn := ui.ButtonBase(c).
						Key("topbar-start-agent").
						Padding(2, 7).
						Radius(4).
						Background(p.DangerSubtle).
						Border(1, p.Danger.Alpha(0.4)).
						Cursor(ui.CursorPointer)
					if btn.Clicked() {
						if err := u.svc.Start(context.Background()); err != nil {
							u.setError("Failed to start ssh-agent: " + err.Error())
						} else {
							u.setError("")
							c.Toast("Keyclave agent started")
						}
					}
					btn.Children(func() {
						ui.Row(c).Gap(5).AlignItems(ui.Center).Children(func() {
							dot(c, p.Danger, 7)
							ui.Text(c, "ssh-agent stopped · Start").FontSize(11).FontWeight(500).TextColor(p.Danger)
						})
					})
				}

				if status.CachedApprovals > 0 {
					vHairline(c, p, 14)
					iconButton(c, p, "topbar-lock", iconLock, fmt.Sprintf("Lock %d cached approval(s)", status.CachedApprovals), p.Warning, func() {
						u.svc.LockAll()
						c.Toast("Cleared all cached approvals")
					})
				}

				vHairline(c, p, 14)

				themeIcon := iconSun
				themeTip := "Switch to light theme"
				if !u.darkMode {
					themeIcon = iconMoon
					themeTip = "Switch to dark theme"
				}
				iconButton(c, p, "topbar-theme", themeIcon, themeTip, p.TextMuted, func() {
					u.darkMode = !u.darkMode
				})

				iconButton(c, p, "topbar-refresh", iconRefresh, "Refresh keys, agent & ~/.ssh/config", p.TextMuted, func() {
					u.RefreshDoctor()
					u.rawConfigLoaded = false
					u.settingsLoaded = false
					c.Toast("Refreshed")
				})
			})
		})
}

func (u *AppUI) topTab(c *ui.Context, p palette, id, label string) {
	active := u.activeTab == id
	fg := p.TextMuted
	if active {
		fg = p.Text
	}
	btn := ui.ButtonBase(c).
		Key("tab-" + id).
		FillHeight().
		Padding(0, 10).
		Cursor(ui.CursorPointer)
	if !active && btn.Hovered() {
		fg = p.Text
	}
	if active {
		btn.BorderColor(p.Accent).BorderWidth(0, 0, 2, 0)
	}
	if btn.Clicked() {
		u.activeTab = id
		if id == "config" && !u.rawConfigLoaded {
			u.loadRawConfig()
		}
		if id == "preferences" {
			u.settingsLoaded = false
		}
	}
	btn.Children(func() {
		ui.Box(c).FillHeight().Center().Children(func() {
			ui.Text(c, label).FontSize(12.5).FontWeight(func() int {
				if active {
					return 600
				}
				return 500
			}()).TextColor(fg)
		})
	})
}

func (u *AppUI) renderErrorAndFprintBanners(c *ui.Context, p palette) {
	u.fprintBannerMu.Lock()
	fpMsg := u.fprintBanner
	u.fprintBannerMu.Unlock()
	if fpMsg != "" {
		ui.Row(c).
			FillWidth().
			Padding(7, 14).
			Gap(8).
			Background(p.Accent).
			AlignItems(ui.Center).
			Children(func() {
				ui.Icon(c, iconFingerprint).FontSize(14).TextColor(p.AccentText)
				ui.Text(c, fpMsg).FontSize(12).FontWeight(500).TextColor(p.AccentText)
			})
	}

	u.loadingMu.Lock()
	errMsg := u.bannerError
	u.loadingMu.Unlock()
	if errMsg != "" {
		ui.Row(c).
			FillWidth().
			Padding(7, 14).
			Gap(8).
			Background(p.DangerSubtle).
			BorderColor(p.Danger.Alpha(0.35)).
			BorderWidth(0, 0, 1, 0).
			AlignItems(ui.Center).
			Children(func() {
				ui.Icon(c, iconAlertTriangle).FontSize(14).TextColor(p.Danger)
				ui.Text(c, errMsg).FontSize(12).TextColor(p.Danger).Grow(1)
				if flatButton(c, p, "dismiss-err", nil, "Dismiss", false, false, false) {
					u.setError("")
				}
			})
	}
}

// --- TAB 1: MASTER-DETAIL KEYS WORKSPACE ---

func (u *AppUI) viewKeysSplit(c *ui.Context, p palette) {
	managed := u.svc.Keys()
	var localKeys []sshconfig.PlaintextKey
	if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil {
		localKeys = doc.SSHConfig.PlaintextKeys
	}
	hosts := u.svc.Hosts()

	query := strings.ToLower(strings.TrimSpace(u.keySearch))
	filtManaged := make([]config.KeyMetadata, 0, len(managed))
	for _, k := range managed {
		if query != "" &&
			!strings.Contains(strings.ToLower(k.Name), query) &&
			!strings.Contains(strings.ToLower(k.Algorithm), query) &&
			!strings.Contains(strings.ToLower(k.Fingerprint), query) &&
			!strings.Contains(strings.ToLower(string(k.Backend)), query) {
			continue
		}
		filtManaged = append(filtManaged, k)
	}
	filtLocal := make([]sshconfig.PlaintextKey, 0, len(localKeys))
	for _, lk := range localKeys {
		if query != "" &&
			!strings.Contains(strings.ToLower(lk.Name), query) &&
			!strings.Contains(strings.ToLower(lk.Algorithm), query) &&
			!strings.Contains(strings.ToLower(lk.Fingerprint), query) {
			continue
		}
		filtLocal = append(filtLocal, lk)
	}

	// Keep selection valid
	var selManaged *config.KeyMetadata
	var selLocal *sshconfig.PlaintextKey
	if u.selectedKind == "managed" {
		for i := range filtManaged {
			if filtManaged[i].ID == u.selectedRef {
				selManaged = &filtManaged[i]
				break
			}
		}
	} else if u.selectedKind == "local" {
		for i := range filtLocal {
			if filtLocal[i].Path == u.selectedRef {
				selLocal = &filtLocal[i]
				break
			}
		}
	}
	if selManaged == nil && selLocal == nil {
		if len(filtManaged) > 0 {
			selManaged = &filtManaged[0]
			u.selectedKind = "managed"
			u.selectedRef = selManaged.ID
		} else if len(filtLocal) > 0 {
			selLocal = &filtLocal[0]
			u.selectedKind = "local"
			u.selectedRef = selLocal.Path
		}
	}

	ui.Row(c).Fill().Children(func() {
		// Left Master List Pane (288px, flat subtle surface, 1px right border)
		ui.Column(c).
			Width(288).
			FillHeight().
			Background(p.Surface).
			BorderColor(p.Border).
			BorderWidth(0, 1, 0, 0).
			Children(func() {
				// Search + New Key toolbar
				ui.Row(c).
					FillWidth().
					Padding(10).
					Gap(6).
					BorderColor(p.Border).
					BorderWidth(0, 0, 1, 0).
					AlignItems(ui.Center).
					Children(func() {
						ui.SearchField(c, &u.keySearch).Bind(&u.searchHandle).Placeholder("Filter keys...").Grow(1)
						if flatButton(c, p, "btn-new-key", iconPlus, "New Key", true, false, false) {
							u.openGenerateModal()
						}
						iconButton(c, p, "btn-import-key", iconUpload, "Import existing key file", p.TextMuted, func() {
							u.openImportModal()
						})
					})

				// Scrollable key list
				ui.Scroll(c).Grow(1).FillWidth().Children(func() {
					ui.Column(c).FillWidth().Padding(6).Gap(2).Children(func() {
						if len(managed) == 0 && len(localKeys) == 0 {
							ui.Column(c).FillWidth().Padding(24, 14).Gap(10).Center().Children(func() {
								ui.Icon(c, iconKey).FontSize(20).TextColor(p.TextSubtle)
								ui.Text(c, "No SSH keys found").FontSize(13).FontWeight(600).TextColor(p.Text)
								ui.Text(c, "Create a TPM / Secure Enclave or Keyring key to get started.").FontSize(11.5).TextColor(p.TextMuted)
								if flatButton(c, p, "empty-gen-btn", iconPlus, "Generate your first SSH key", true, false, false) {
									u.openGenerateModal()
								}
							})
							return
						}

						if len(filtManaged) == 0 && len(filtLocal) == 0 {
							ui.Text(c, "No keys match your filter.").FontSize(12).TextColor(p.TextMuted).Padding(14, 10)
							return
						}

						if len(filtManaged) > 0 {
							ui.Row(c).FillWidth().Padding(6, 8, 4, 8).AlignItems(ui.Center).Children(func() {
								ui.Text(c, "Vault keys").FontSize(11).FontWeight(600).TextColor(p.TextSubtle)
								ui.Spacer(c)
								ui.Textf(c, "%d", len(filtManaged)).FontSize(11).FontFeatures("tnum").TextColor(p.TextSubtle)
							})
							for _, k := range filtManaged {
								u.renderManagedKeyRow(c, p, k, selManaged != nil && selManaged.ID == k.ID)
							}
						}

						if len(filtLocal) > 0 {
							if len(filtManaged) > 0 {
								ui.Box(c).FillWidth().Padding(6, 4).Children(func() { hairline(c, p) })
							}
							ui.Row(c).FillWidth().Padding(6, 8, 4, 8).AlignItems(ui.Center).Children(func() {
								ui.Text(c, "Local ~/.ssh").FontSize(11).FontWeight(600).TextColor(p.TextSubtle)
								ui.Spacer(c)
								ui.Textf(c, "%d", len(filtLocal)).FontSize(11).FontFeatures("tnum").TextColor(p.TextSubtle)
							})
							for _, lk := range filtLocal {
								u.renderLocalKeyRow(c, p, lk, selLocal != nil && selLocal.Path == lk.Path)
							}
						}
					})
				})
			})

		// Right Inspector Pane (flat canvas, zero nested cards, 1px horizontal dividers)
		ui.Scroll(c).Grow(1).FillHeight().Children(func() {
			if selManaged != nil {
				u.renderManagedInspector(c, p, *selManaged, hosts)
			} else if selLocal != nil {
				u.renderLocalInspector(c, p, *selLocal)
			} else {
				ui.Column(c).Fill().Center().Padding(40).Gap(8).Children(func() {
					ui.Text(c, "Select a key to inspect").FontSize(14).FontWeight(500).TextColor(p.TextMuted)
					ui.Text(c, "Inspect fingerprints, permissions, ssh-agent state, and host bindings.").FontSize(12).TextColor(p.TextSubtle)
				})
			}
		})
	})
}

func (u *AppUI) renderManagedKeyRow(c *ui.Context, p palette, k config.KeyMetadata, selected bool) {
	bg := ui.Transparent
	if selected {
		bg = p.SurfaceHover
	}
	row := ui.ButtonBase(c).
		Key("mkey-" + k.ID).
		FillWidth().
		Padding(8, 9).
		Radius(4).
		Background(bg).
		Cursor(ui.CursorPointer)
	if !selected && row.Hovered() {
		row.Background(p.SurfaceHover.Alpha(0.55))
	}
	if row.Clicked() {
		u.selectedKind = "managed"
		u.selectedRef = k.ID
	}
	row.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			// Loaded-in-agent status dot
			if !k.Unloaded {
				dot(c, p.Success, 7)
			} else {
				hollowDot(c, p.TextSubtle, 7)
			}

			ui.Column(c).Gap(2).Grow(1).Children(func() {
				ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
					ui.Text(c, k.Name).FontSize(12.5).FontWeight(func() int {
						if selected {
							return 600
						}
						return 500
					}()).TextColor(p.Text).Grow(1)
					algoBadge(c, p, k.Algorithm)
				})
				sub := k.Backend.DisplayName()
				if k.Unloaded {
					sub += " · unloaded"
				}
				ui.Text(c, sub).FontSize(11).TextColor(p.TextSubtle)
			})
		})
	})
}

func (u *AppUI) renderLocalKeyRow(c *ui.Context, p palette, lk sshconfig.PlaintextKey, selected bool) {
	bg := ui.Transparent
	if selected {
		bg = p.SurfaceHover
	}
	row := ui.ButtonBase(c).
		Key("lkey-" + lk.Path).
		FillWidth().
		Padding(8, 9).
		Radius(4).
		Background(bg).
		Cursor(ui.CursorPointer)
	if !selected && row.Hovered() {
		row.Background(p.SurfaceHover.Alpha(0.55))
	}
	if row.Clicked() {
		u.selectedKind = "local"
		u.selectedRef = lk.Path
	}
	row.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			if lk.InsecurePerm {
				ui.Icon(c, iconAlertTriangle).FontSize(13).TextColor(p.Warning)
			} else {
				hollowDot(c, p.TextSubtle, 7)
			}
			ui.Column(c).Gap(2).Grow(1).Children(func() {
				ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
					ui.Text(c, lk.Name).FontSize(12.5).FontWeight(func() int {
						if selected {
							return 600
						}
						return 500
					}()).TextColor(p.Text).Grow(1)
					algoBadge(c, p, lk.Algorithm)
				})
				sub := fmt.Sprintf("mode %04o", lk.Mode)
				if lk.InsecurePerm {
					sub += " · insecure"
				}
				ui.Text(c, sub).Font(monoFontFamily).FontSize(10.5).FontFeatures("tnum").TextColor(func() ui.Color {
					if lk.InsecurePerm {
						return p.Warning
					}
					return p.TextSubtle
				}())
			})
		})
	})
}

func (u *AppUI) renderManagedInspector(c *ui.Context, p palette, k config.KeyMetadata, hosts []config.HostBinding) {
	pubFile := filepath.Join(u.svc.Paths().ManagedPubKeyDir, k.Slug+".pub")
	privDisplay := "OS Keyring (" + k.Backend.DisplayName() + ")"
	switch k.Backend {
	case config.BackendTPM2Native:
		privDisplay = shortenHome(filepath.Join(u.svc.Paths().KeysDir, k.ID+".tpm"), u.svc.Paths().HomeDir) + " (TPM 2.0 SRK bound)"
	case config.BackendTPM2Sealed:
		privDisplay = shortenHome(filepath.Join(u.svc.Paths().KeysDir, k.ID+".tpm.sealed"), u.svc.Paths().HomeDir) + " (TPM 2.0 sealed)"
	case config.BackendSecureEnclave:
		privDisplay = "Apple Secure Enclave (non-exportable hardware)"
	}

	ui.Column(c).FillWidth().Padding(16, 22).Gap(13).Children(func() {
		// Inspector Header
		ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
			ui.Column(c).Gap(3).Grow(1).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, k.Name).FontSize(16).FontWeight(600).TextColor(p.Text)
					algoBadge(c, p, k.Algorithm)
					if k.HasPIN {
						ui.Text(c, "TPM PIN").Font(monoFontFamily).FontSize(10.5).TextColor(p.Warning)
					}
				})
				ui.Text(c, k.Backend.DisplayName()).FontSize(12).TextColor(p.TextMuted)
			})

			if flatButton(c, p, "insp-copy-pub", iconCopy, "Copy Public Key", false, false, false) {
				c.WriteClipboard(k.PublicKey)
				c.Toast("Copied public key for " + k.Name)
			}
			if flatButton(c, p, "insp-test-sign", iconFingerprint, "Test Sign", true, false, k.Unloaded) {
				keyID := k.ID
				keyName := k.Name
				go func() {
					if err := u.svc.TestSign(context.Background(), keyID); err != nil {
						u.postToast("Test sign failed (" + keyName + "): " + err.Error())
					} else {
						u.postToast("Signature verified for " + keyName)
					}
				}()
			}
			iconButton(c, p, "insp-git-sign", iconGit, "Configure Git SSH commit signing", p.TextMuted, func() {
				u.gitTargetKey = k
				u.showGitModal = true
			})
			iconButton(c, p, "insp-delete", iconTrash, "Delete key", p.Danger, func() {
				u.openDeleteModal("managed", k.ID, k.Name)
			})
		})

		hairline(c, p)

		// Metadata 2-column table
		lastUsed := "Never"
		if k.LastUsedAt != nil {
			lastUsed = k.LastUsedAt.Local().Format("2006-01-02 15:04:05")
		}
		ui.Column(c).FillWidth().Gap(6).Children(func() {
			u.metaRow(c, p, "Storage", privDisplay, true)
			u.metaRow(c, p, "Public file", shortenHome(pubFile, u.svc.Paths().HomeDir), true)
			u.metaRow(c, p, "Permissions", "0600 (managed)", true)
			if k.Comment != "" {
				u.metaRow(c, p, "Comment", k.Comment, false)
			}
			u.metaRow(c, p, "Created", k.CreatedAt.Local().Format("2006-01-02 15:04"), true)
			u.metaRow(c, p, "Last used", lastUsed, true)
		})

		hairline(c, p)

		// Fingerprint & Public Key block
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
				ui.Text(c, "Fingerprint & public key").FontSize(13).FontWeight(600).TextColor(p.Text)
				ui.Spacer(c)
				iconButton(c, p, "copy-fp", iconCopy, "Copy SHA-256 fingerprint", p.TextMuted, func() {
					c.WriteClipboard(k.Fingerprint)
					c.Toast("Copied SHA-256 fingerprint")
				})
			})
			ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(6).Background(p.Surface).Border(1, p.Border).Children(func() {
				ui.Text(c, k.Fingerprint).Font(monoFontFamily).FontSize(12).FontWeight(500).TextColor(p.Text)
				ui.Text(c, k.PublicKey).Font(monoFontFamily).FontSize(11).TextColor(p.TextMuted)
			})
		})

		hairline(c, p)

		// SSH Agent & Identity Verification section
		ui.Column(c).FillWidth().Gap(12).Children(func() {
			ui.Text(c, "SSH agent & verification").FontSize(13).FontWeight(600).TextColor(p.Text)

			// Load / Unload ssh-agent toggle
			loaded := !k.Unloaded
			ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
				ui.Text(c, "Agent state").FontSize(12).TextColor(p.TextMuted).Width(116)
				if loaded {
					dot(c, p.Success, 7)
					ui.Text(c, "Loaded in Keyclave agent").FontSize(12.5).TextColor(p.Text).Grow(1)
				} else {
					hollowDot(c, p.TextSubtle, 7)
					ui.Text(c, "Unloaded (hidden from ssh-agent)").FontSize(12.5).TextColor(p.TextMuted).Grow(1)
				}
				if ui.Switch(c, &loaded).Changed() {
					if _, err := u.svc.SetKeyLoaded(k.ID, loaded); err != nil {
						u.setError("Agent toggle failed: " + err.Error())
					} else if loaded {
						c.Toast("Loaded " + k.Name + " into ssh-agent")
					} else {
						c.Toast("Unloaded " + k.Name + " from ssh-agent")
					}
				}
			})

			// Verification policy segmented control
			ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
				ui.Text(c, "Verify policy").FontSize(12).TextColor(p.TextMuted).Width(116)
				ui.Column(c).Grow(1).Gap(5).Children(func() {
					polIdx := policyModeToIndex(k.Policy.Mode)
					ui.Row(c).Children(func() {
						if segmentedControl(c, p, &polIdx, "Always", "5m TTL", "Session", "Notify", "Nothing").Changed() {
							newPol := k.Policy
							newPol.Mode = indexToPolicyMode(polIdx)
							if newPol.TTLSeconds <= 0 {
								newPol.TTLSeconds = 300
							}
							if _, err := u.svc.UpdateKeyPolicy(k.ID, newPol); err != nil {
								u.setError("Policy update failed: " + err.Error())
							} else {
								c.Toast(fmt.Sprintf("Policy for %s set to %s", k.Name, newPol.Mode))
							}
						}
					})
					ui.Text(c, policyExplanation(k.Policy)).FontSize(11.5).TextColor(p.TextMuted)
				})
			})

			// Bound ~/.ssh/config hosts
			var bound []config.HostBinding
			for _, h := range hosts {
				if h.KeyID == k.ID {
					bound = append(bound, h)
				}
			}
			ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
				ui.Text(c, "Bound hosts").FontSize(12).TextColor(p.TextMuted).Width(116)
				ui.Row(c).Grow(1).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
					if len(bound) == 0 {
						ui.Text(c, "None (available via global fallback agent)").FontSize(12).TextColor(p.TextSubtle)
					} else {
						for _, bh := range bound {
							ui.Box(c).Padding(2, 6).Radius(4).Background(p.Surface).Border(1, p.Border).Children(func() {
								ui.Text(c, bh.HostPattern).Font(monoFontFamily).FontSize(11.5).TextColor(p.Text)
							})
						}
					}
				})
				if flatButton(c, p, "insp-bind-host", iconPlus, "Bind Host", false, false, false) {
					u.openHostModalForKey(k)
				}
			})
		})
	})
}

func (u *AppUI) renderLocalInspector(c *ui.Context, p palette, lk sshconfig.PlaintextKey) {
	ui.Column(c).FillWidth().Padding(16, 22).Gap(13).Children(func() {
		// Header
		ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
			ui.Column(c).Gap(3).Grow(1).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, lk.Name).FontSize(16).FontWeight(600).TextColor(p.Text)
					algoBadge(c, p, lk.Algorithm)
					if lk.Encrypted {
						ui.Text(c, "encrypted").Font(monoFontFamily).FontSize(10.5).TextColor(p.TextMuted)
					} else {
						ui.Text(c, "unencrypted on disk").Font(monoFontFamily).FontSize(10.5).TextColor(p.Warning)
					}
				})
				ui.Text(c, "Local ~/.ssh key file (not yet managed by Keyclave vault)").FontSize(12).TextColor(p.TextMuted)
			})

			if lk.PublicKey != "" {
				if flatButton(c, p, "local-copy-pub", iconCopy, "Copy Public Key", false, false, false) {
					c.WriteClipboard(lk.PublicKey)
					c.Toast("Copied public key for " + lk.Name)
				}
			}
			if flatButton(c, p, "local-migrate", iconUpload, "Migrate to Vault", true, false, false) {
				u.openImportModal()
				u.importPath = lk.Path
				u.importName = lk.Name
			}
			iconButton(c, p, "local-delete", iconTrash, "Delete key pair", p.Danger, func() {
				u.openDeleteModal("local", lk.Path, lk.Name)
			})
		})

		// Insecure permissions actionable warning
		if lk.InsecurePerm {
			ui.Row(c).
				FillWidth().
				Padding(10, 12).
				Gap(10).
				Radius(6).
				Background(p.WarningSubtle).
				Border(1, p.Warning.Alpha(0.45)).
				AlignItems(ui.Center).
				Children(func() {
					ui.Icon(c, iconAlertTriangle).FontSize(15).TextColor(p.Warning)
					ui.Column(c).Gap(2).Grow(1).Children(func() {
						ui.Textf(c, "Insecure private key permissions (%04o)", lk.Mode).FontSize(12.5).FontWeight(600).FontFeatures("tnum").TextColor(p.Warning)
						ui.Text(c, "OpenSSH rejects private keys readable by group or others. Set mode to 0600.").FontSize(11.5).TextColor(p.TextMuted)
					})
					if flatButton(c, p, "fix-chmod-600", nil, "Fix (chmod 600)", false, false, false) {
						if err := u.svc.FixLocalKeyPermissions(lk.Path); err != nil {
							u.setError("chmod 600 failed: " + err.Error())
						} else {
							u.RefreshDoctor()
							c.Toast("Fixed permissions to 0600 for " + lk.Name)
						}
					}
				})
		}

		hairline(c, p)

		// Metadata table (never displays raw private key contents)
		pubPath := lk.PubPath
		if pubPath == "" {
			pubPath = "Not found"
		} else {
			pubPath = shortenHome(pubPath, u.svc.Paths().HomeDir)
		}
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			u.metaRow(c, p, "Private file", shortenHome(lk.Path, u.svc.Paths().HomeDir), true)
			u.metaRow(c, p, "Public file", pubPath, true)
			ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
				ui.Text(c, "Permissions").FontSize(12).TextColor(p.TextMuted).Width(116)
				permColor := p.Success
				if lk.InsecurePerm {
					permColor = p.Warning
				}
				ui.Textf(c, "%04o", lk.Mode).Font(monoFontFamily).FontSize(12).FontFeatures("tnum").TextColor(permColor)
			})
			if lk.Comment != "" {
				u.metaRow(c, p, "Comment", lk.Comment, false)
			}
			u.metaRow(c, p, "Modified", lk.ModTime.Local().Format("2006-01-02 15:04"), true)
		})

		if lk.Fingerprint != "" || lk.PublicKey != "" {
			hairline(c, p)
			ui.Column(c).FillWidth().Gap(8).Children(func() {
				ui.Text(c, "Fingerprint & public key").FontSize(13).FontWeight(600).TextColor(p.Text)
				ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(6).Background(p.Surface).Border(1, p.Border).Children(func() {
					if lk.Fingerprint != "" {
						ui.Text(c, lk.Fingerprint).Font(monoFontFamily).FontSize(12).FontWeight(500).TextColor(p.Text)
					}
					if lk.PublicKey != "" {
						ui.Text(c, lk.PublicKey).Font(monoFontFamily).FontSize(11).TextColor(p.TextMuted)
					}
				})
			})
		}
	})
}

func (u *AppUI) metaRow(c *ui.Context, p palette, label, val string, mono bool) {
	ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
		ui.Text(c, label).FontSize(12).TextColor(p.TextMuted).Width(116)
		t := ui.Text(c, val).FontSize(12).TextColor(p.Text).Grow(1)
		if mono {
			t.Font(monoFontFamily).FontFeatures("tnum")
		}
	})
}

// --- TAB 2: SSH CONFIG (~/.ssh/config) ---

func (u *AppUI) loadRawConfig() {
	raw, err := u.svc.ReadRawSSHConfig()
	if err != nil {
		u.rawConfigErr = err.Error()
		return
	}
	u.rawConfigText = raw
	u.rawConfigLoaded = true
	u.rawConfigDirty = false
	u.rawConfigErr = ""
}

func (u *AppUI) viewSSHConfig(c *ui.Context, p palette) {
	cfg := u.svc.Config()
	keys := u.svc.Keys()
	hosts := u.svc.Hosts()

	keyByID := make(map[string]config.KeyMetadata, len(keys))
	for _, k := range keys {
		keyByID[k.ID] = k
	}

	ui.Column(c).Fill().Children(func() {
		// Sub-toolbar
		ui.Row(c).
			FillWidth().
			Padding(10, 16).
			Gap(12).
			Background(p.Surface).
			BorderColor(p.Border).
			BorderWidth(0, 0, 1, 0).
			AlignItems(ui.Center).
			Children(func() {
				if segmentedControl(c, p, &u.configMode, "Structured", "Raw ~/.ssh/config").Changed() {
					if u.configMode == 1 {
						u.loadRawConfig()
					}
				}

				vHairline(c, p, 18)

				manage := cfg.ManageSSHConfig
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					if ui.Switch(c, &manage).Changed() {
						cfg.ManageSSHConfig = manage
						if err := u.svc.UpdateConfig(cfg); err != nil {
							u.setError("Config update failed: " + err.Error())
						} else {
							u.loadRawConfig()
						}
					}
					ui.Text(c, "Auto-manage Include").FontSize(12).TextColor(p.TextMuted)
				})

				defAgent := cfg.SetAsDefaultAgent
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					if ui.Switch(c, &defAgent).Changed() {
						cfg.SetAsDefaultAgent = defAgent
						if err := u.svc.UpdateConfig(cfg); err != nil {
							u.setError("Config update failed: " + err.Error())
						} else {
							u.loadRawConfig()
						}
					}
					ui.Text(c, "Default Host *").FontSize(12).TextColor(p.TextMuted)
				})

				ui.Spacer(c)

				if flatButton(c, p, "cfg-preview-inc", iconTerminal, "hosts.conf", false, false, false) {
					if prev, err := u.svc.PreviewSSHConfig(); err == nil {
						u.hostsConfText = prev.HostsConf + "\n" + prev.DefaultConf
						u.showHostsConf = true
					}
				}
				if flatButton(c, p, "cfg-sync", iconRefresh, "Sync", false, false, false) {
					if err := u.svc.SyncSSHConfig(); err != nil {
						u.setError("Sync failed: " + err.Error())
					} else {
						u.loadRawConfig()
						c.Toast("Synchronized ~/.ssh/config")
					}
				}
				if flatButton(c, p, "cfg-add-host", iconPlus, "Add Host", true, false, false) {
					u.openHostModal(nil)
				}
			})

		// Warnings bar if any conflicts detected
		if doc := u.getDoctor(); doc != nil && doc.SSHConfig != nil && len(doc.SSHConfig.Warnings) > 0 {
			ui.Row(c).
				FillWidth().
				Padding(7, 16).
				Gap(8).
				Background(p.WarningSubtle).
				BorderColor(p.Warning.Alpha(0.35)).
				BorderWidth(0, 0, 1, 0).
				AlignItems(ui.Center).
				Children(func() {
					ui.Icon(c, iconAlertTriangle).FontSize(13).TextColor(p.Warning)
					ui.Text(c, strings.Join(doc.SSHConfig.Warnings, "  ·  ")).FontSize(11.5).TextColor(p.Warning).Grow(1)
				})
		}

		if u.configMode == 1 {
			// Raw ~/.ssh/config editor with OpenSSH pre-commit validation
			if !u.rawConfigLoaded {
				u.loadRawConfig()
			}
			ui.Column(c).FillWidth().Grow(1).Padding(16).Gap(10).Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
					ui.Text(c, shortenHome(u.svc.Paths().SSHConfig, u.svc.Paths().HomeDir)).Font(monoFontFamily).FontSize(12).TextColor(p.TextMuted)
					ui.Spacer(c)
					ui.Text(c, "Validated with ssh -G and backed up before saving").FontSize(11.5).TextColor(p.TextSubtle)
				})
				if ui.TextArea(c, &u.rawConfigText).Font(monoFontFamily).FontSize(12).Grow(1).FillWidth().Changed() {
					u.rawConfigDirty = true
				}
				if u.rawConfigErr != "" {
					ui.Text(c, u.rawConfigErr).FontSize(12).TextColor(p.Danger)
				}
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					ui.Box(c).Grow(1)
					if flatButton(c, p, "raw-revert", nil, "Revert", false, false, !u.rawConfigDirty) {
						u.loadRawConfig()
					}
					if flatButton(c, p, "raw-save", nil, "Validate & Save", true, false, !u.rawConfigDirty) {
						if err := u.svc.SaveRawSSHConfig(u.rawConfigText); err != nil {
							u.rawConfigErr = err.Error()
						} else {
							u.rawConfigDirty = false
							u.rawConfigErr = ""
							u.RefreshDoctor()
							c.Toast("Validated and saved ~/.ssh/config")
						}
					}
				})
			})
			return
		}

		// Structured Flat Table
		ui.Column(c).FillWidth().Grow(1).Children(func() {
			// Table header
			ui.Row(c).
				FillWidth().
				Padding(8, 16).
				Gap(12).
				Background(p.Surface).
				BorderColor(p.Border).
				BorderWidth(0, 0, 1, 0).
				Children(func() {
					ui.Text(c, "Host").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(180)
					ui.Text(c, "HostName").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(170)
					ui.Text(c, "User").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(100)
					ui.Text(c, "Port").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(54)
					ui.Text(c, "Identity key").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Grow(1)
					ui.Text(c, "").Width(64)
				})

			ui.Scroll(c).Grow(1).FillWidth().Children(func() {
				ui.Column(c).FillWidth().Children(func() {
					if len(hosts) == 0 {
						ui.Column(c).FillWidth().Padding(40).Center().Gap(8).Children(func() {
							ui.Text(c, "No managed Host entries").FontSize(13.5).FontWeight(600).TextColor(p.Text)
							ui.Text(c, "Map host patterns (e.g. github.com, *.prod.internal) to managed keys with IdentitiesOnly yes.").FontSize(12).TextColor(p.TextMuted)
						})
						return
					}
					for _, h := range hosts {
						binding := h
						k, hasKey := keyByID[binding.KeyID]
						row := ui.Row(c).
							Key("hrow-" + binding.ID).
							FillWidth().
							Padding(9, 16).
							Gap(12).
							BorderColor(p.Border).
							BorderWidth(0, 0, 1, 0).
							AlignItems(ui.Center)
						if row.Hovered() {
							row.Background(p.Surface)
						}
						row.Children(func() {
							ui.Row(c).Width(180).Gap(6).AlignItems(ui.Center).Children(func() {
								ui.Text(c, binding.HostPattern).Font(monoFontFamily).FontSize(12).FontWeight(500).TextColor(p.Text)
								if binding.ForwardAgent {
									ui.Text(c, "fwd").Font(monoFontFamily).FontSize(10).TextColor(p.Warning)
								}
							})
							hn := binding.HostName
							if hn == "" {
								hn = "—"
							}
							ui.Text(c, hn).Font(monoFontFamily).FontSize(12).TextColor(p.TextMuted).Width(170)
							usr := binding.User
							if usr == "" {
								usr = "—"
							}
							ui.Text(c, usr).Font(monoFontFamily).FontSize(12).TextColor(p.TextMuted).Width(100)
							port := "22"
							if binding.Port > 0 {
								port = strconv.Itoa(binding.Port)
							}
							ui.Text(c, port).Font(monoFontFamily).FontSize(12).FontFeatures("tnum").TextColor(p.TextMuted).Width(54)

							keyLabel := "Missing key"
							if hasKey {
								keyLabel = fmt.Sprintf("%s (%s)", k.Name, k.Backend.DisplayName())
							}
							ui.Text(c, keyLabel).FontSize(12).TextColor(p.Text).Grow(1)

							ui.Row(c).Width(64).Justify(ui.End).Gap(4).Children(func() {
								iconButton(c, p, "edit-h-"+binding.ID, iconEdit, "Edit host", p.TextMuted, func() {
									u.openHostModal(&binding)
								})
								iconButton(c, p, "del-h-"+binding.ID, iconTrash, "Remove host", p.Danger, func() {
									if err := u.svc.DeleteHost(binding.ID); err != nil {
										u.setError("Remove failed: " + err.Error())
									} else {
										c.Toast("Removed host " + binding.HostPattern)
									}
								})
							})
						})
					}
				})
			})
		})
	})
}

// --- TAB 3: SIGNING ACTIVITY TABLE ---

func (u *AppUI) viewActivity(c *ui.Context, p palette) {
	entries := u.svc.AuditRecent(150)

	ui.Column(c).Fill().Children(func() {
		ui.Row(c).
			FillWidth().
			Padding(10, 16).
			Gap(10).
			Background(p.Surface).
			BorderColor(p.Border).
			BorderWidth(0, 0, 1, 0).
			AlignItems(ui.Center).
			Children(func() {
				segmentedControl(c, p, &u.activityFilter, "All", "Approved", "Cached", "Blocked")
				ui.Spacer(c)
				if flatButton(c, p, "act-lock", iconLock, "Lock Cache", false, false, false) {
					u.svc.LockAll()
					c.Toast("Cleared all cached approvals")
				}
				if flatButton(c, p, "act-clear", iconTrash, "Clear", false, false, len(entries) == 0) {
					if err := u.svc.ClearAudit(); err != nil {
						u.setError("Clear log failed: " + err.Error())
					}
				}
			})

		// Table header
		ui.Row(c).
			FillWidth().
			Padding(8, 16).
			Gap(12).
			Background(p.Surface).
			BorderColor(p.Border).
			BorderWidth(0, 0, 1, 0).
			Children(func() {
				ui.Text(c, "Time").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(135)
				ui.Text(c, "Decision").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(92)
				ui.Text(c, "Key").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(140)
				ui.Text(c, "Purpose").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(185)
				ui.Text(c, "Caller").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Grow(1)
				ui.Text(c, "Verifier").FontSize(11.5).FontWeight(600).TextColor(p.TextMuted).Width(120)
			})

		filtered := make([]audit.Entry, 0, len(entries))
		for _, e := range entries {
			switch u.activityFilter {
			case 1:
				if e.Decision != audit.DecisionApproved {
					continue
				}
			case 2:
				if e.Decision != audit.DecisionCached && e.Decision != audit.DecisionNotify && e.Decision != audit.DecisionNothing {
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
			ui.Column(c).FillWidth().Children(func() {
				if len(filtered) == 0 {
					ui.Column(c).FillWidth().Padding(40).Center().Gap(6).Children(func() {
						ui.Text(c, "No signing events").FontSize(13.5).FontWeight(600).TextColor(p.Text)
						ui.Text(c, "Sign via ssh, git commit -S, or Test Sign to populate the audit log.").FontSize(12).TextColor(p.TextMuted)
					})
					return
				}
				for i, e := range filtered {
					decColor := p.Success
					switch e.Decision {
					case audit.DecisionDenied, audit.DecisionTimedOut, audit.DecisionError:
						decColor = p.Danger
					case audit.DecisionCached, audit.DecisionNotify, audit.DecisionNothing:
						decColor = p.Warning
					}
					purpose := e.Purpose
					if e.SSHUser != "" {
						purpose += " (" + e.SSHUser + ")"
					}
					if e.IsForwarded {
						purpose = "[fwd] " + purpose
					}
					caller := fmt.Sprintf("%s (%d)", filepath.Base(e.CallerExe), e.CallerPID)
					verifier := e.Verifier
					if verifier == "" {
						verifier = "—"
					}

					ui.Row(c).
						Key(fmt.Sprintf("aud-%d-%d", i, e.Timestamp.UnixNano())).
						FillWidth().
						Padding(8, 16).
						Gap(12).
						BorderColor(p.Border).
						BorderWidth(0, 0, 1, 0).
						AlignItems(ui.Center).
						Children(func() {
							ui.Text(c, e.Timestamp.Local().Format("2006-01-02 15:04:05")).Font(monoFontFamily).FontSize(11.5).FontFeatures("tnum").TextColor(p.TextMuted).Width(135)
							ui.Row(c).Width(92).Gap(5).AlignItems(ui.Center).Children(func() {
								dot(c, decColor, 6)
								ui.Text(c, string(e.Decision)).FontSize(12).FontWeight(500).TextColor(decColor)
							})
							ui.Text(c, e.KeyName).Font(monoFontFamily).FontSize(12).TextColor(p.Text).Width(140)
							ui.Text(c, purpose).FontSize(12).TextColor(func() ui.Color {
								if e.IsForwarded {
									return p.Danger
								}
								return p.Text
							}()).Width(185)
							ui.Text(c, caller).Font(monoFontFamily).FontSize(11.5).FontFeatures("tnum").TextColor(p.TextMuted).Grow(1)
							ui.Text(c, verifier).Font(monoFontFamily).FontSize(11.5).TextColor(p.TextSubtle).Width(120)
						})
				}
			})
		})
	})
}

// --- TAB 4: PREFERENCES & DIAGNOSTICS ---

func (u *AppUI) viewPreferences(c *ui.Context, p palette) {
	if !u.settingsLoaded {
		u.svc.RefreshAutostartState()
		u.cfgDraft = u.svc.Config()
		u.timeoutDraft = strconv.Itoa(u.cfgDraft.PromptTimeoutSeconds)
		u.settingsLoaded = true
	}

	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Padding(16, 22).Gap(14).Children(func() {
			// Preferences
			ui.Column(c).FillWidth().Gap(10).Children(func() {
				ui.Text(c, "Preferences").FontSize(15).FontWeight(600).TextColor(p.Text)
				changed := false
				if u.prefSwitchRow(c, p, "Launch at login", "Automatically start Keyclave in the background when you log in", &u.cfgDraft.OpenAtLogin) {
					changed = true
				}
				if u.prefSwitchRow(c, p, "Lock cached approvals on screen lock", "Purge TTL and session grants immediately when the screen locks", &u.cfgDraft.LockOnScreenLock) {
					changed = true
				}
				if u.prefSwitchRow(c, p, "Lock cached approvals on sleep", "Purge cached grants before system suspend", &u.cfgDraft.LockOnSleep) {
					changed = true
				}
				if u.prefSwitchRow(c, p, "Notify on cached / background signings", "Send a silent OS notification when a cached key signs", &u.cfgDraft.NotifyOnSign) {
					changed = true
				}
				if u.prefSwitchRow(c, p, "Notify on denied or timed-out signings", "Alert whenever a signing request is blocked", &u.cfgDraft.NotifyOnDenied) {
					changed = true
				}
				if u.prefSwitchRow(c, p, "Allow ephemeral ssh-add keys in memory", "Disabled by default so all keys remain hardware or keyring backed", &u.cfgDraft.AllowEphemeralSSHAdd) {
					changed = true
				}
				if changed {
					u.savePreferences()
				}

				timeoutSecs, timeoutErr := strconv.Atoi(strings.TrimSpace(u.timeoutDraft))
				timeoutValid := timeoutErr == nil && timeoutSecs >= 5 && timeoutSecs <= 300
				hintColor := p.TextMuted
				if !timeoutValid {
					hintColor = p.Warning
				}
				ui.Row(c).FillWidth().Padding(4, 0).AlignItems(ui.Center).Gap(10).Children(func() {
					ui.Column(c).Gap(2).Grow(1).Children(func() {
						ui.Text(c, "Verification timeout (seconds)").FontSize(12.5).FontWeight(500).TextColor(p.Text)
						ui.Text(c, "Deny signing requests left unanswered after this interval (5–300s)").FontSize(11.5).TextColor(hintColor)
					})
					timeoutIn := ui.TextInput(c, &u.timeoutDraft).Label("Verification timeout (seconds)").Font(monoFontFamily).FontFeatures("tnum").Width(72)
					if timeoutIn.Changed() || timeoutIn.Submitted() {
						if secs, err := strconv.Atoi(strings.TrimSpace(u.timeoutDraft)); err == nil && secs >= 5 && secs <= 300 {
							if secs != u.cfgDraft.PromptTimeoutSeconds {
								u.cfgDraft.PromptTimeoutSeconds = secs
								u.savePreferences()
							}
						} else if timeoutIn.Submitted() {
							u.timeoutDraft = strconv.Itoa(u.svc.Config().PromptTimeoutSeconds)
						}
					}
				})
			})

			// Platform Diagnostics
			if doc := u.getDoctor(); doc != nil {
				hairline(c, p)

				ui.Column(c).FillWidth().Gap(10).Children(func() {
					ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
						ui.Text(c, "Platform diagnostics").FontSize(15).FontWeight(600).TextColor(p.Text)
						ui.Spacer(c)
						ui.Textf(c, "v%s · %s/%s", doc.Version, doc.OS, doc.Arch).Font(monoFontFamily).FontSize(11.5).TextColor(p.TextMuted)
					})
					u.metaRow(c, p, "OpenSSH", doc.OpenSSHVersion, true)
					ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(10).Children(func() {
						ui.Text(c, "Agent socket").FontSize(12).TextColor(p.TextMuted).Width(116)
						ui.Text(c, doc.SocketPath).Font(monoFontFamily).FontSize(12).TextColor(p.Text).Grow(1)
						if flatButton(c, p, "copy-sock", iconCopy, "Copy SSH_AUTH_SOCK", false, false, false) {
							c.WriteClipboard(fmt.Sprintf(`export SSH_AUTH_SOCK=%q`, doc.SocketPath))
							c.Toast("Copied export SSH_AUTH_SOCK")
						}
					})
				})

				hairline(c, p)

				ui.Column(c).FillWidth().Gap(8).Children(func() {
					ui.Text(c, "Keystore backends").FontSize(13).FontWeight(600).TextColor(p.Text)
					for _, b := range doc.Backends {
						u.diagLine(c, p, b.Available, b.DisplayName, b.Detail)
					}
				})

				hairline(c, p)

				ui.Column(c).FillWidth().Gap(8).Children(func() {
					ui.Text(c, "Identity verifiers").FontSize(13).FontWeight(600).TextColor(p.Text)
					for _, v := range doc.Verifiers {
						u.diagLine(c, p, v.Available, v.Name, v.Detail)
					}
				})
			}
		})
	})
}

func (u *AppUI) diagLine(c *ui.Context, p palette, ok bool, name, detail string) {
	col := p.Success
	status := "ready"
	if !ok {
		col = p.Warning
		status = "unavailable"
	}
	ui.Row(c).FillWidth().Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Row(c).Width(94).Gap(6).AlignItems(ui.Center).Children(func() {
			dot(c, col, 6)
			ui.Text(c, status).Font(monoFontFamily).FontSize(11).TextColor(col)
		})
		ui.Text(c, name).FontSize(12.5).FontWeight(500).TextColor(p.Text).Width(150)
		ui.Text(c, detail).FontSize(12).TextColor(p.TextMuted).Grow(1)
	})
}

func (u *AppUI) savePreferences() {
	if err := u.svc.UpdateConfig(u.cfgDraft); err != nil {
		u.setError("Save preferences failed: " + err.Error())
		u.cfgDraft = u.svc.Config()
		return
	}
	u.setError("")
	u.cfgDraft = u.svc.Config()
}

func (u *AppUI) prefSwitchRow(c *ui.Context, p palette, title, desc string, val *bool) bool {
	changed := false
	ui.Row(c).FillWidth().Padding(4, 0).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Column(c).Gap(2).Grow(1).Children(func() {
			ui.Text(c, title).FontSize(12.5).FontWeight(500).TextColor(p.Text)
			ui.Text(c, desc).FontSize(11.5).TextColor(p.TextMuted)
		})
		if ui.Switch(c, val).Label(title).Changed() {
			changed = true
		}
	})
	return changed
}

// --- MODALS (Flat, 1px bordered, Radius(6), Esc-dismissible) ---

func (u *AppUI) openGenerateModal() {
	u.genName = ""
	u.genComment = ""
	u.genPIN = ""
	u.genPINConfirm = ""
	u.genAutoLoad = true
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
		ui.Column(c).Width(440).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, p.BorderStrong).Children(func() {
			ui.Text(c, "Generate new SSH key").FontSize(15).FontWeight(600).TextColor(p.Text)
			hairline(c, p)

			ui.Field(c, "Key name", func() {
				ui.TextInput(c, &u.genName).Placeholder("work-github").FillWidth()
			})
			ui.Field(c, "Comment / email", func() {
				ui.TextInput(c, &u.genComment).Placeholder("you@company.com").FillWidth()
			})
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				ui.Field(c, "Storage backend", func() {
					if len(backendOpts) == 0 {
						ui.Text(c, "None available").TextColor(p.Danger)
					} else {
						ui.Select(c, &u.genBackend, backendOpts).FillWidth()
					}
				}).Grow(1)
				if len(algOpts) > 0 {
					ui.Field(c, "Algorithm", func() {
						ui.Select(c, &u.genAlgorithm, algOpts).FillWidth()
					}).Grow(1)
				}
			})
			ui.Field(c, "Identity verification policy", func() {
				ui.Select(c, &u.genPolicyMode, []string{
					string(config.ApprovalAlways),
					string(config.ApprovalTTL),
					string(config.ApprovalSession),
					string(config.ApprovalNotifyOnly),
					string(config.ApprovalNothing),
				}).FillWidth()
			})
			if u.genBackend == string(config.BackendTPM2Native) || u.genBackend == string(config.BackendTPM2Sealed) {
				ui.Row(c).FillWidth().Gap(10).Children(func() {
					ui.Field(c, "TPM PIN (optional)", func() {
						ui.TextInput(c, &u.genPIN).Password().FillWidth()
					}).Grow(1)
					ui.Field(c, "Confirm PIN", func() {
						ui.TextInput(c, &u.genPINConfirm).Password().FillWidth()
					}).Grow(1)
				})
			}
			u.prefSwitchRow(c, p, "Auto-load in ssh-agent", "Expose this key in Keyclave's ssh-agent immediately", &u.genAutoLoad)

			if u.genError != "" {
				ui.Text(c, u.genError).FontSize(12).TextColor(p.Danger)
			}

			hairline(c, p)
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "gen-cancel", nil, "Cancel", false, false, false) {
					u.showGenModal = false
				}
				if flatButton(c, p, "gen-submit", nil, "Generate Key", true, false, len(backendOpts) == 0) {
					if u.genPIN != u.genPINConfirm {
						u.genError = "PIN and confirmation do not match"
						return
					}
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
						if !u.genAutoLoad {
							_, _ = u.svc.SetKeyLoaded(meta.ID, false)
						}
						u.selectedKind = "managed"
						u.selectedRef = meta.ID
						u.showGenModal = false
						u.genPIN = ""
						u.genPINConfirm = ""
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
		ui.Column(c).Width(440).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, p.BorderStrong).Children(func() {
			ui.Text(c, "Import existing SSH key").FontSize(15).FontWeight(600).TextColor(p.Text)
			hairline(c, p)

			ui.Field(c, "Private key file path", func() {
				ui.TextInput(c, &u.importPath).Font(monoFontFamily).Placeholder("~/.ssh/id_ed25519").FillWidth()
			})
			ui.Field(c, "Key name", func() {
				ui.TextInput(c, &u.importName).Placeholder("legacy-work").FillWidth()
			})
			ui.Field(c, "Target backend", func() {
				if len(backendOpts) == 0 {
					ui.Text(c, "No available backend supports import").TextColor(p.Danger)
				} else {
					ui.Select(c, &u.importBackend, backendOpts).FillWidth()
				}
			})
			ui.Field(c, "Passphrase (if encrypted)", func() {
				ui.TextInput(c, &u.importPassphrase).Password().FillWidth()
			})
			u.prefSwitchRow(c, p, "Shred original file after import", "Overwrite with zeros and delete the disk key", &u.importDeleteSrc)

			if u.importError != "" {
				ui.Text(c, u.importError).FontSize(12).TextColor(p.Danger)
			}

			hairline(c, p)
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "imp-cancel", nil, "Cancel", false, false, false) {
					u.showImportModal = false
				}
				if flatButton(c, p, "imp-submit", nil, "Import Key", true, false, len(backendOpts) == 0) {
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
						u.selectedKind = "managed"
						u.selectedRef = meta.ID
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

func (u *AppUI) openDeleteModal(kind, ref, name string) {
	u.deleteKind = kind
	u.deleteRef = ref
	u.deleteTargetName = name
	u.deleteConfirmTxt = ""
	u.deleteError = ""
	u.showDeleteModal = true
}

func (u *AppUI) renderDeleteModal(c *ui.Context, p palette) {
	if !u.showDeleteModal {
		return
	}
	matches := strings.TrimSpace(u.deleteConfirmTxt) == u.deleteTargetName

	ui.Modal(c, &u.showDeleteModal, func() {
		ui.Column(c).Width(420).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, p.Danger.Alpha(0.6)).Children(func() {
			ui.Text(c, "Delete SSH key permanently").FontSize(15).FontWeight(600).TextColor(p.Danger)
			ui.Textf(c, "This action cannot be undone. Type %q to confirm permanent deletion.", u.deleteTargetName).FontSize(12).TextColor(p.TextMuted)

			ui.TextInput(c, &u.deleteConfirmTxt).Font(monoFontFamily).Placeholder(u.deleteTargetName).FillWidth()

			if u.deleteError != "" {
				ui.Text(c, u.deleteError).FontSize(12).TextColor(p.Danger)
			}

			hairline(c, p)
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "del-cancel", nil, "Cancel", false, false, false) {
					u.showDeleteModal = false
				}
				if flatButton(c, p, "del-confirm", iconTrash, "Delete permanently", false, true, !matches) {
					var err error
					if u.deleteKind == "managed" {
						err = u.svc.DeleteKey(context.Background(), u.deleteRef)
					} else {
						err = u.svc.DeleteLocalKey(u.deleteRef)
					}
					if err != nil {
						u.deleteError = err.Error()
					} else {
						if u.selectedRef == u.deleteRef {
							u.selectedRef = ""
							u.selectedKind = ""
						}
						u.showDeleteModal = false
						u.RefreshDoctor()
						c.Toast("Deleted " + u.deleteTargetName)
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
		ui.Column(c).Width(440).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, p.BorderStrong).Children(func() {
			title := "Add SSH host binding"
			if u.hostEditID != "" {
				title = "Edit SSH host binding"
			}
			ui.Text(c, title).FontSize(15).FontWeight(600).TextColor(p.Text)
			hairline(c, p)

			ui.Field(c, "Host pattern", func() {
				ui.TextInput(c, &u.hostPattern).Font(monoFontFamily).Placeholder("github.com or *.prod.internal").FillWidth()
			})
			ui.Field(c, "Identity key", func() {
				if len(opts) == 0 {
					ui.Text(c, "Create a managed key first").TextColor(p.Danger)
				} else {
					ui.Select(c, &u.hostKeyLabel, opts).FillWidth()
				}
			})
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				ui.Field(c, "HostName (optional)", func() {
					ui.TextInput(c, &u.hostName).Font(monoFontFamily).Placeholder("10.0.0.5").FillWidth()
				}).Grow(1)
				ui.Field(c, "Port", func() {
					ui.TextInput(c, &u.hostPort).Font(monoFontFamily).FontFeatures("tnum").Width(72)
				})
			})
			ui.Field(c, "User (optional)", func() {
				ui.TextInput(c, &u.hostUser).Font(monoFontFamily).Placeholder("git / deploy").FillWidth()
			})
			u.prefSwitchRow(c, p, "Enable ForwardAgent", "Forwarded signing requests always prompt interactively", &u.hostForward)

			if u.hostError != "" {
				ui.Text(c, u.hostError).FontSize(12).TextColor(p.Danger)
			}

			hairline(c, p)
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "host-cancel", nil, "Cancel", false, false, false) {
					u.showHostModal = false
				}
				if flatButton(c, p, "host-save", nil, "Save Host", true, false, len(opts) == 0) {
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
						u.rawConfigLoaded = false
						c.Toast("Saved host " + u.hostPattern)
					}
				}
			})
		})
	})
}

func (u *AppUI) renderHostsConfModal(c *ui.Context, p palette) {
	if !u.showHostsConf {
		return
	}
	ui.Modal(c, &u.showHostsConf, func() {
		ui.Column(c).Width(580).Height(420).Padding(18).Gap(10).Radius(6).Background(p.Canvas).Border(1, p.BorderStrong).Children(func() {
			ui.Text(c, "Managed ~/.ssh/keyclave/hosts.conf").Font(monoFontFamily).FontSize(13).FontWeight(600).TextColor(p.Text)
			ui.TextArea(c, &u.hostsConfText).ReadOnly(true).Font(monoFontFamily).FontSize(11.5).Grow(1).FillWidth()
			ui.Row(c).FillWidth().Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "hconf-close", nil, "Close", true, false, false) {
					u.showHostsConf = false
				}
			})
		})
	})
}

func (u *AppUI) renderGitModal(c *ui.Context, p palette) {
	if !u.showGitModal {
		return
	}
	cmds := strings.Join(sshconfig.GitSigningCommands(u.gitTargetKey, u.svc.Paths().AgentSocket), "\n")
	ui.Modal(c, &u.showGitModal, func() {
		ui.Column(c).Width(540).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, p.BorderStrong).Children(func() {
			ui.Text(c, "Git SSH commit signing — "+u.gitTargetKey.Name).FontSize(14).FontWeight(600).TextColor(p.Text)
			ui.TextArea(c, &cmds).ReadOnly(true).Font(monoFontFamily).FontSize(11.5).Height(105).FillWidth()
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				if flatButton(c, p, "git-copy", iconCopy, "Copy Commands", false, false, false) {
					c.WriteClipboard(cmds)
					c.Toast("Copied Git SSH signing commands")
				}
				if flatButton(c, p, "git-apply", nil, "Apply to Global Git Config", true, false, false) {
					if err := sshconfig.ApplyGitSigning(u.gitTargetKey); err != nil {
						u.setError("Git config failed: " + err.Error())
					} else {
						u.showGitModal = false
						c.Toast("Configured global Git SSH signing")
					}
				}
				ui.Spacer(c)
				if flatButton(c, p, "git-close", nil, "Close", false, false, false) {
					u.showGitModal = false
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

	borderCol := p.BorderStrong
	if sc.IsForwarded {
		borderCol = p.Danger
	}

	ui.Modal(c, &open, func() {
		ui.Column(c).Width(450).Padding(18).Gap(12).Radius(6).Background(p.Canvas).Border(1, borderCol).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconFingerprint).FontSize(16).TextColor(p.Accent)
				ui.Text(c, sc.PromptTitle()).FontSize(15).FontWeight(600).TextColor(p.Text)
			})

			if sc.IsForwarded {
				ui.Row(c).FillWidth().Padding(8, 10).Gap(8).Radius(4).Background(p.DangerSubtle).Border(1, p.Danger.Alpha(0.45)).AlignItems(ui.Center).Children(func() {
					ui.Icon(c, iconAlertTriangle).FontSize(14).TextColor(p.Danger)
					ui.Text(c, "Remote forwarded SSH agent request").FontSize(12).FontWeight(600).TextColor(p.Danger)
				})
			}

			ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(6).Background(p.Surface).Border(1, p.Border).Children(func() {
				u.metaRow(c, p, "Key", fmt.Sprintf("%s (%s)", sc.Key.Name, sc.Key.Backend.DisplayName()), false)
				u.metaRow(c, p, "Purpose", sc.Purpose, false)
				if sc.SSHUser != "" {
					u.metaRow(c, p, "SSH user", sc.SSHUser, true)
				}
				u.metaRow(c, p, "Caller", sc.Caller.DisplayName(), true)
				if sc.Caller.Cmdline != "" {
					u.metaRow(c, p, "Command", sc.Caller.Cmdline, true)
				}
			})

			if sc.RequirePIN {
				ui.Field(c, "TPM hardware PIN", func() {
					ui.TextInput(c, &u.modalPIN).Password().Placeholder("Enter TPM PIN").FillWidth()
				})
			}

			hairline(c, p)
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				if flatButton(c, p, "ver-deny", nil, "Deny", false, true, false) {
					u.modalPIN = ""
					u.modal.Respond(false, "")
				}
				if flatButton(c, p, "ver-ok", nil, "Authorize Sign", true, false, false) {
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

func shortenHome(p, home string) string {
	if home != "" && strings.HasPrefix(p, home) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

func policyModeToIndex(mode config.ApprovalMode) int {
	switch mode {
	case config.ApprovalTTL:
		return 1
	case config.ApprovalSession:
		return 2
	case config.ApprovalNotifyOnly:
		return 3
	case config.ApprovalNothing:
		return 4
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
	case 4:
		return config.ApprovalNothing
	default:
		return config.ApprovalAlways
	}
}

func policyExplanation(pol config.ApprovalPolicy) string {
	switch pol.Mode {
	case config.ApprovalTTL:
		return fmt.Sprintf("Caches verification for %d minutes (cleared on screen lock/sleep). Forwarded agents always prompt.", int(pol.EffectiveTTL().Minutes()))
	case config.ApprovalSession:
		return "Prompts once per unlocked desktop session. Forwarded agents always prompt."
	case config.ApprovalNotifyOnly:
		return "Signs local requests with a notification. Forwarded agents still prompt interactively."
	case config.ApprovalNothing:
		return "Signs local requests silently without verification or notification. Forwarded agents still prompt interactively."
	default:
		return "Triggers native OS verification (Polkit/fprintd or Touch ID) on every signing request."
	}
}

var (
	_ = runtime.GOOS
	_ = time.Second
)
