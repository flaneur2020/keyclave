package ui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"sync"
)

var (
	iconOnce sync.Once
	iconPNG  []byte
)

// TrayIconPNG returns a crisp 32x32 monochrome PNG shield-with-key icon, the
// template icon of the macOS menu bar, which tints it to match the bar it
// sits in.
func TrayIconPNG() []byte {
	iconOnce.Do(func() {
		const size = 32
		img := image.NewNRGBA(image.Rect(0, 0, size, size))
		ink := color.NRGBA{R: 0, G: 0, B: 0, A: 255}

		set := func(x, y int) {
			if x >= 0 && x < size && y >= 0 && y < size {
				img.SetNRGBA(x, y, ink)
			}
		}

		// Shield outline: top bar y=4, sides x=6..25 down to y=17, tapering to bottom tip (15..16, 28).
		for x := 6; x <= 25; x++ {
			set(x, 4)
			set(x, 5)
		}
		for y := 4; y <= 17; y++ {
			set(6, y)
			set(7, y)
			set(24, y)
			set(25, y)
		}
		for step := 0; step <= 10; step++ {
			y := 18 + step
			left := 6 + (step*9)/10
			right := 25 - (step*9)/10
			set(left, y)
			set(left+1, y)
			set(right, y)
			set(right-1, y)
		}

		// Key head ring centered at (15.5, 12.5), radius ~3.5
		for y := 8; y <= 17; y++ {
			for x := 11; x <= 20; x++ {
				dx := float64(x) - 15.5
				dy := float64(y) - 12.5
				d2 := dx*dx + dy*dy
				if d2 >= 4.0 && d2 <= 13.5 {
					set(x, y)
				}
			}
		}
		// Key shaft down to y=23 + teeth
		for y := 16; y <= 23; y++ {
			set(15, y)
			set(16, y)
		}
		for x := 17; x <= 19; x++ {
			set(x, 19)
			set(x, 22)
		}

		var buf bytes.Buffer
		_ = png.Encode(&buf, img)
		iconPNG = buf.Bytes()
	})
	return iconPNG
}

var (
	panelIconOnce sync.Once
	panelIconPNG  []byte
)

// PanelIconPNG returns the 32x32 PNG of the status/tray icon on Linux panels.
//
// It is the app icon rather than TrayIconPNG's black glyph because nothing
// tints a tray pixmap on Linux: GNOME's top bar draws it as given, and mygo
// only whitens a template icon when the desktop's portal reports a dark color
// scheme, which leaves a black icon on a dark bar whenever the portal reports
// light (or is not answering yet at startup). An icon with its own background
// and a light glyph reads on light and dark panels alike.
func PanelIconPNG() []byte {
	panelIconOnce.Do(func() {
		panelIconPNG = encodePNG(appIcon(32))
	})
	return panelIconPNG
}
