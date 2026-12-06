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
