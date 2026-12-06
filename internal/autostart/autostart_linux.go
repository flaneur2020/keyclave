//go:build linux

package autostart

import (
	"os"
	"path/filepath"
)

func resolveExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return ResolveAppImageExecutable(exe, os.Getenv("APPIMAGE"), os.Getenv("APPDIR")), nil
}

func enableAt(path, execPath string) error {
	return writeFileAtomic(path, []byte(RenderDesktopEntry(execPath)), 0o644)
}

func isEnabledAt(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return IsDesktopEntryEnabled(data)
}
