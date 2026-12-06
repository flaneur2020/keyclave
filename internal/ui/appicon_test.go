package ui

import (
	"bytes"
	"image/png"
	"testing"
)

func TestAppIconPNG(t *testing.T) {
	data := AppIconPNG()
	if len(data) == 0 {
		t.Fatal("AppIconPNG returned no data")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("AppIconPNG: decode: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("AppIconPNG is %dx%d, want 256x256", b.Dx(), b.Dy())
	}
	// The artwork is a dark rounded square with a light shield, so the
	// center must not be transparent like the corners.
	_, _, _, centerAlpha := img.At(128, 128).RGBA()
	if centerAlpha == 0 {
		t.Fatal("AppIconPNG center pixel is transparent")
	}
}

// TestPanelIconPNG checks the Linux panel icon carries both a light glyph and
// its own dark background: a panel draws the pixmap as given, so an icon of
// one tone disappears on the panels of the other.
func TestPanelIconPNG(t *testing.T) {
	data := PanelIconPNG()
	if len(data) == 0 {
		t.Fatal("PanelIconPNG returned no data")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("PanelIconPNG: decode: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 32 || b.Dy() != 32 {
		t.Fatalf("PanelIconPNG is %dx%d, want 32x32", b.Dx(), b.Dy())
	}

	light, dark := 0, 0
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			r, g, b, a := img.At(x, y).RGBA()
			if a < 0x8000 {
				continue
			}
			lum := (299*int(r>>8) + 587*int(g>>8) + 114*int(b>>8)) / 1000
			switch {
			case lum > 160:
				light++
			case lum < 80:
				dark++
			}
		}
	}
	if light < 30 {
		t.Errorf("PanelIconPNG has %d light pixels, too few to show on a dark panel", light)
	}
	if dark < 30 {
		t.Errorf("PanelIconPNG has %d dark pixels, too few to show on a light panel", dark)
	}
}
