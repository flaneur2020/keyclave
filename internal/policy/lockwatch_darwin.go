//go:build darwin

package policy

import "context"

// StartLockWatcher is a no-op in headless mode on macOS because the GUI runtime
// attaches directly to mygo.Power.OnLockScreen and mygo.Power.OnSuspend.
func StartLockWatcher(_ context.Context, _, _ func()) {}
