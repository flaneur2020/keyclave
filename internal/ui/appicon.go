package ui

import (
	"bytes"
	_ "embed"
	"image"
	"image/png"
	"sync"

	mygoui "github.com/egoist/mygo/ui"
)

// appIcon.svg is the Keyclave app icon (same artwork as site/favicon.svg).
// tools/icon renders it to the PNGs shipped in packaging/linux/icons.
//
//go:embed appicon.svg
var appIconSVG []byte

// appIcon renders the app icon at size pixels, in its own colors.
func appIcon(size int) *image.RGBA {
	return mygoui.MustParseSVG(appIconSVG).Image(size, size, nil)
}

// encodePNG encodes img, for the icons mygo takes as PNG bytes.
func encodePNG(img image.Image) []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

var (
	appIconOnce sync.Once
	appIconPNG  []byte
)

// AppIconPNG returns the Keyclave app icon as a 256×256 PNG, in its own
// colors. Linux window managers show it in the title bar and taskbar
// (gtk_window_set_icon → _NET_WM_ICON) while a window is open; the desktop
// entry's Icon= names the same artwork installed in the hicolor theme.
func AppIconPNG() []byte {
	appIconOnce.Do(func() {
		appIconPNG = encodePNG(appIcon(256))
	})
	return appIconPNG
}
