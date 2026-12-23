package autostart

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	// LaunchArg is passed to Keyclave when started automatically at user login
	// so the desktop app starts quietly in the system tray / menu bar.
	LaunchArg = "--autostart"

	// LaunchAgentLabel is the macOS launchd job label for Keyclave.
	LaunchAgentLabel = "io.keyclave.agent"
)

// SetEnabled installs or removes the platform-specific login autostart entry at path.
func SetEnabled(path string, enabled bool) error {
	if path == "" {
		return errors.New("autostart path is empty")
	}
	if !enabled {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := resolveExecutable()
	if err != nil {
		return err
	}
	return enableAt(path, exe)
}

// IsEnabled reports whether Keyclave is currently configured to launch at login.
func IsEnabled(path string) bool {
	if path == "" {
		return false
	}
	return isEnabledAt(path)
}

// Sync refreshes an existing enabled autostart entry so its executable path
// stays up to date after upgrades or moves (for example, versioned AppImages
// or relocated macOS .app bundles). If autostart is disabled, Sync is a no-op.
func Sync(path string) error {
	if path == "" || !IsEnabled(path) {
		return nil
	}
	exe, err := resolveExecutable()
	if err != nil {
		return err
	}
	want := renderEntry(exe)
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, want) {
		return nil
	}
	return writeFileAtomic(path, want, 0o644)
}

// RenderDesktopEntry generates a FreeDesktop XDG autostart .desktop entry for Linux.
func RenderDesktopEntry(execPath string) string {
	return "[Desktop Entry]\n" +
		"Type=Application\n" +
		"Name=Keyclave\n" +
		"GenericName=SSH Key Manager\n" +
		"Comment=Manage TPM and Keyring SSH private keys with OS identity verification\n" +
		"Exec=" + escapeDesktopExecArg(execPath) + " " + LaunchArg + "\n" +
		"Icon=keyclave\n" +
		"Terminal=false\n" +
		"Categories=Utility;Security;Development;\n" +
		"StartupNotify=false\n" +
		"StartupWMClass=keyclave\n" +
		"X-GNOME-Autostart-enabled=true\n"
}

// IsDesktopEntryEnabled inspects an XDG autostart .desktop file's contents and
// returns false if the desktop environment has disabled it.
func IsDesktopEntryEnabled(data []byte) bool {
	if len(bytes.TrimSpace(data)) == 0 {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch strings.TrimSpace(line) {
		case "Hidden=true", "X-GNOME-Autostart-enabled=false":
			return false
		}
	}
	return true
}

// RenderLaunchAgentPlist generates a macOS LaunchAgent property list that starts
// Keyclave when the user logs into a graphical Aqua session.
func RenderLaunchAgentPlist(execPath string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + escapeXML(LaunchAgentLabel) + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + escapeXML(execPath) + `</string>
    <string>` + escapeXML(LaunchArg) + `</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
</dict>
</plist>
`
}

// IsLaunchAgentEnabled inspects a macOS LaunchAgent plist's contents and returns
// false if it is empty or explicitly disabled.
func IsLaunchAgentEnabled(data []byte) bool {
	if len(bytes.TrimSpace(data)) == 0 {
		return false
	}
	// Parse simple plist key/value booleans so Disabled=true or RunAtLoad=false are respected.
	dec := xml.NewDecoder(bytes.NewReader(data))
	var currentKey string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "key":
			var key string
			if err := dec.DecodeElement(&key, &se); err == nil {
				currentKey = strings.TrimSpace(key)
			}
		case "true":
			if currentKey == "Disabled" {
				return false
			}
			currentKey = ""
		case "false":
			if currentKey == "RunAtLoad" {
				return false
			}
			currentKey = ""
		default:
			if se.Name.Local != "plist" && se.Name.Local != "dict" {
				currentKey = ""
			}
		}
	}
	return true
}

// ResolveAppImageExecutable returns appImage if exe is running from inside the
// mounted appDir of an AppImage, otherwise returns exe unchanged.
func ResolveAppImageExecutable(exe, appImage, appDir string) string {
	if !filepath.IsAbs(appImage) || !filepath.IsAbs(appDir) {
		return exe
	}
	st, err := os.Stat(appImage)
	if err != nil || !st.Mode().IsRegular() {
		return exe
	}
	dir := appDir
	if realDir, err := filepath.EvalSymlinks(appDir); err == nil {
		dir = realDir
	}
	rel, err := filepath.Rel(dir, exe)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return exe
	}
	return appImage
}

// escapeDesktopExecArg quotes and escapes a path for the XDG Desktop Entry Exec key.
func escapeDesktopExecArg(arg string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range arg {
		switch r {
		case '"', '`', '$':
			b.WriteString(`\\`)
			b.WriteRune(r)
		case '\\':
			b.WriteString(`\\\\`)
		case '%':
			b.WriteString("%%")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyclave-autostart-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
