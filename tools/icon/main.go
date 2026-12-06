// Command icon renders the Keyclave app icon to the PNG sizes that Linux
// desktops (hicolor icon theme) and the mygo window icon need.
//
// The source of truth is internal/ui/appicon.svg, which the program embeds
// too (internal/ui/appicon.go). Run `make icons` after editing it.
package main

import (
	"flag"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
)

func main() {
	src := flag.String("src", "internal/ui/appicon.svg", "SVG to render")
	out := flag.String("out", "packaging/linux/icons", "output directory")
	sizes := flag.String("sizes", "16,24,32,48,64,128,256,512", "comma separated square sizes")
	flag.Parse()

	svgData, err := os.ReadFile(*src)
	if err != nil {
		fatal(err)
	}
	icon := ui.MustParseSVG(svgData)

	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatal(err)
	}
	for _, field := range strings.Split(*sizes, ",") {
		size, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || size <= 0 {
			fatal(fmt.Errorf("bad size %q", field))
		}
		path := filepath.Join(*out, fmt.Sprintf("keyclave-%dx%d.png", size, size))
		f, err := os.Create(path)
		if err != nil {
			fatal(err)
		}
		if err := png.Encode(f, icon.Image(size, size, nil)); err != nil {
			f.Close()
			fatal(err)
		}
		if err := f.Close(); err != nil {
			fatal(err)
		}
		fmt.Println("wrote", path)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "icon:", err)
	os.Exit(1)
}
