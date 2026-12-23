package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetEnabledAndIsEnabled(t *testing.T) {
	target := filepath.Join(t.TempDir(), "autostart", "keyclave.entry")

	if IsEnabled(target) {
		t.Fatalf("expected autostart disabled when file does not exist")
	}

	if err := SetEnabled(target, true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if !IsEnabled(target) {
		t.Fatalf("expected autostart enabled after SetEnabled(true)")
	}

	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(data), LaunchArg) {
		t.Fatalf("expected autostart entry to pass %q, got:\n%s", LaunchArg, string(data))
	}

	if err := SetEnabled(target, false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if IsEnabled(target) {
		t.Fatalf("expected autostart disabled after SetEnabled(false)")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected autostart file removed, stat err = %v", err)
	}

	// Disabling again when already absent is a no-op.
	if err := SetEnabled(target, false); err != nil {
		t.Fatalf("second SetEnabled(false): %v", err)
	}
}

func TestSyncRefreshesStaleExecutableAndRespectsDisabled(t *testing.T) {
	target := filepath.Join(t.TempDir(), "autostart", "keyclave.entry")

	// Sync on missing file must not enable autostart.
	if err := Sync(target); err != nil {
		t.Fatalf("Sync missing: %v", err)
	}
	if IsEnabled(target) {
		t.Fatalf("expected Sync on missing file to leave autostart disabled")
	}

	// Write a stale autostart entry pointing to an old versioned binary.
	stale := renderEntry("/nonexistent/keyclave_0.5.0_linux_amd64.AppImage")
	if err := writeFileAtomic(target, stale, 0o644); err != nil {
		t.Fatalf("write stale entry: %v", err)
	}
	if err := Sync(target); err != nil {
		t.Fatalf("Sync stale: %v", err)
	}
	updated, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile updated: %v", err)
	}
	if strings.Contains(string(updated), "keyclave_0.5.0") {
		t.Fatalf("expected Sync to replace stale executable path, still got:\n%s", string(updated))
	}
	if !strings.Contains(string(updated), LaunchArg) {
		t.Fatalf("expected updated entry to preserve %q, got:\n%s", LaunchArg, string(updated))
	}
}

func TestRenderAndParseDesktopEntry(t *testing.T) {
	entry := RenderDesktopEntry(`/home/alice/my apps/keyclave $100%`)
	if !IsDesktopEntryEnabled([]byte(entry)) {
		t.Fatalf("expected rendered desktop entry to be enabled")
	}
	wantExec := `Exec="/home/alice/my apps/keyclave \\$100%%" --autostart`
	if !strings.Contains(entry, wantExec) {
		t.Fatalf("expected %q in entry, got:\n%s", wantExec, entry)
	}

	if IsDesktopEntryEnabled([]byte(entry + "Hidden=true\n")) {
		t.Fatalf("expected Hidden=true desktop entry to report disabled")
	}
	if IsDesktopEntryEnabled([]byte(strings.ReplaceAll(entry, "X-GNOME-Autostart-enabled=true", "X-GNOME-Autostart-enabled=false"))) {
		t.Fatalf("expected X-GNOME-Autostart-enabled=false desktop entry to report disabled")
	}
	if IsDesktopEntryEnabled(nil) {
		t.Fatalf("expected empty desktop entry to report disabled")
	}
}

func TestRenderAndParseLaunchAgentPlist(t *testing.T) {
	plist := RenderLaunchAgentPlist(`/Applications/Keyclave & Co.app/Contents/MacOS/keyclave`)
	if !IsLaunchAgentEnabled([]byte(plist)) {
		t.Fatalf("expected rendered plist to be enabled")
	}
	if !strings.Contains(plist, "<string>io.keyclave.agent</string>") {
		t.Fatalf("missing label in plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>/Applications/Keyclave &amp; Co.app/Contents/MacOS/keyclave</string>") {
		t.Fatalf("expected XML-escaped executable in plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>--autostart</string>") {
		t.Fatalf("expected --autostart arg in plist:\n%s", plist)
	}

	disabledPlist := strings.Replace(plist, "<key>RunAtLoad</key>\n  <true/>", "<key>RunAtLoad</key>\n  <false/>", 1)
	if IsLaunchAgentEnabled([]byte(disabledPlist)) {
		t.Fatalf("expected RunAtLoad=false plist to report disabled")
	}
	explicitDisabled := strings.Replace(plist, "</dict>", "  <key>Disabled</key>\n  <true/>\n</dict>", 1)
	if IsLaunchAgentEnabled([]byte(explicitDisabled)) {
		t.Fatalf("expected Disabled=true plist to report disabled")
	}
	if IsLaunchAgentEnabled(nil) {
		t.Fatalf("expected empty plist to report disabled")
	}
}

func TestResolveAppImageExecutable(t *testing.T) {
	dir := t.TempDir()
	appDir := filepath.Join(dir, "mount")
	innerExe := filepath.Join(appDir, "usr", "bin", "keyclave")
	if err := os.MkdirAll(filepath.Dir(innerExe), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(innerExe, []byte("bin"), 0o755); err != nil {
		t.Fatalf("WriteFile innerExe: %v", err)
	}
	appImage := filepath.Join(dir, "Keyclave.AppImage")
	if err := os.WriteFile(appImage, []byte("appimage"), 0o755); err != nil {
		t.Fatalf("WriteFile appImage: %v", err)
	}

	if got := ResolveAppImageExecutable(innerExe, appImage, appDir); got != appImage {
		t.Fatalf("got %q, want %q", got, appImage)
	}

	// Unrelated executable outside APPDIR must not inherit another app's APPIMAGE.
	otherExe := filepath.Join(dir, "other", "keyclave")
	if got := ResolveAppImageExecutable(otherExe, appImage, appDir); got != otherExe {
		t.Fatalf("got %q, want %q", got, otherExe)
	}
}
