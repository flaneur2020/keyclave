//go:build darwin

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
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return filepath.Clean(exe), nil
}

func renderEntry(execPath string) []byte {
	return []byte(RenderLaunchAgentPlist(execPath))
}

func enableAt(path, execPath string) error {
	return writeFileAtomic(path, renderEntry(execPath), 0o644)
}

func isEnabledAt(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return IsLaunchAgentEnabled(data)
}
