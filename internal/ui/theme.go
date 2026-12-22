package ui

import (
	mygoui "github.com/egoist/mygo/ui"
)

const (
	monoFontFamily = "JetBrains Mono, IBM Plex Mono, ui-monospace, monospace"
)

// palette defines the Zinc neutral monochrome system + single Cobalt accent.
// No slate-blue AI tints, no purple gradients, no heavy drop shadows.
type palette struct {
	Dark          bool
	Canvas        mygoui.Color // #09090B dark / #FFFFFF light
	Surface       mygoui.Color // #111113 dark / #F4F4F5 light
	SurfaceHover  mygoui.Color // #18181B dark / #E4E4E7 light
	Border        mygoui.Color // #27272A dark / #E4E4E7 light
	BorderStrong  mygoui.Color // #3F3F46 dark / #D4D4D8 light
	Text          mygoui.Color // #FAFAFA dark / #09090B light
	TextMuted     mygoui.Color // #A1A1AA dark / #52525B light
	TextSubtle    mygoui.Color // #71717A dark / #71717A light
	Accent        mygoui.Color // #2563EB (Cobalt)
	AccentHover   mygoui.Color // #3B82F6 dark / #1D4ED8 light
	AccentText    mygoui.Color // #FFFFFF
	Success       mygoui.Color // #10B981 (Emerald)
	Warning       mygoui.Color // #F59E0B (Amber)
	Danger        mygoui.Color // #EF4444 (Red)
	WarningSubtle mygoui.Color
	DangerSubtle  mygoui.Color
}

func darkPalette() palette {
	return palette{
		Dark:          true,
		Canvas:        mygoui.Hex("#09090B"),
		Surface:       mygoui.Hex("#111113"),
		SurfaceHover:  mygoui.Hex("#18181B"),
		Border:        mygoui.Hex("#27272A"),
		BorderStrong:  mygoui.Hex("#3F3F46"),
		Text:          mygoui.Hex("#FAFAFA"),
		TextMuted:     mygoui.Hex("#A1A1AA"),
		TextSubtle:    mygoui.Hex("#71717A"),
		Accent:        mygoui.Hex("#2563EB"),
		AccentHover:   mygoui.Hex("#3B82F6"),
		AccentText:    mygoui.Hex("#FFFFFF"),
		Success:       mygoui.Hex("#10B981"),
		Warning:       mygoui.Hex("#F59E0B"),
		Danger:        mygoui.Hex("#EF4444"),
		WarningSubtle: mygoui.RGBA(245, 158, 11, 0.10),
		DangerSubtle:  mygoui.RGBA(239, 68, 68, 0.10),
	}
}

func lightPalette() palette {
	return palette{
		Dark:          false,
		Canvas:        mygoui.Hex("#FFFFFF"),
		Surface:       mygoui.Hex("#F4F4F5"),
		SurfaceHover:  mygoui.Hex("#E4E4E7"),
		Border:        mygoui.Hex("#E4E4E7"),
		BorderStrong:  mygoui.Hex("#D4D4D8"),
		Text:          mygoui.Hex("#09090B"),
		TextMuted:     mygoui.Hex("#52525B"),
		TextSubtle:    mygoui.Hex("#71717A"),
		Accent:        mygoui.Hex("#2563EB"),
		AccentHover:   mygoui.Hex("#1D4ED8"),
		AccentText:    mygoui.Hex("#FFFFFF"),
		Success:       mygoui.Hex("#059669"),
		Warning:       mygoui.Hex("#D97706"),
		Danger:        mygoui.Hex("#DC2626"),
		WarningSubtle: mygoui.RGBA(217, 119, 6, 0.08),
		DangerSubtle:  mygoui.RGBA(220, 38, 38, 0.08),
	}
}

func buildZincTheme(dark bool) *mygoui.Theme {
	var base *mygoui.Theme
	var p palette
	if dark {
		base = mygoui.DarkTheme()
		p = darkPalette()
	} else {
		base = mygoui.LightTheme()
		p = lightPalette()
	}
	cp := *base
	cp.Background = p.Canvas
	cp.Surface = p.Surface
	cp.SurfaceHover = p.SurfaceHover
	cp.SurfacePressed = p.SurfaceHover
	cp.Border = p.Border
	cp.Text = p.Text
	cp.TextMuted = p.TextMuted
	cp.Accent = p.Accent
	cp.AccentHover = p.AccentHover
	cp.AccentPressed = p.AccentHover
	cp.AccentText = p.AccentText
	cp.Focus = p.Accent
	cp.FocusRingWidth = 1.5
	cp.Success = p.Success
	cp.Warning = p.Warning
	cp.Danger = p.Danger
	cp.Radius = 4
	cp.Spacing = 3.5
	cp.FontSize = 12.5
	return &cp
}

func hairline(c *mygoui.Context, p palette) {
	mygoui.Box(c).FillWidth().Height(1).Background(p.Border)
}

func vHairline(c *mygoui.Context, p palette, h float32) {
	mygoui.Box(c).Width(1).Height(h).Background(p.Border)
}

func dot(c *mygoui.Context, col mygoui.Color, size float32) {
	mygoui.Box(c).Width(size).Height(size).Radius(999).Background(col)
}

func hollowDot(c *mygoui.Context, borderCol mygoui.Color, size float32) {
	mygoui.Box(c).Width(size).Height(size).Radius(999).Border(1.5, borderCol)
}

// algoBadge renders a crisp, compact 4px-radius monospace algorithm tag.
func algoBadge(c *mygoui.Context, p palette, algo string) {
	mygoui.Box(c).Padding(1, 5).Radius(4).Background(p.Canvas).Border(1, p.Border).Children(func() {
		mygoui.Text(c, compactAlgoLabel(algo)).Font(monoFontFamily).FontSize(10).FontWeight(500).FontFeatures("tnum").TextColor(p.TextMuted)
	})
}

// iconButton renders a compact 26x26 icon-only button with a native hover tooltip.
func iconButton(c *mygoui.Context, p palette, key string, icon *mygoui.SVG, tip string, fg mygoui.Color, onClick func()) {
	btn := mygoui.ButtonBase(c).
		Key(key).
		Width(26).
		Height(26).
		Radius(4).
		Center().
		Cursor(mygoui.CursorPointer)
	if btn.Hovered() {
		btn.Background(p.SurfaceHover)
	}
	if btn.Clicked() && onClick != nil {
		onClick()
	}
	btn.Children(func() {
		mygoui.Icon(c, icon).FontSize(14).TextColor(fg)
	})
	if tip != "" {
		mygoui.TooltipBase(c, btn, func(t mygoui.Element) {
			t.Padding(4, 8).Radius(4).Background(p.SurfaceHover).Border(1, p.BorderStrong).Children(func() {
				mygoui.Text(c, tip).FontSize(11).TextColor(p.Text)
			})
		})
	}
}

// segmentedControl renders a monochrome Zinc segmented selector with a subtle,
// readable contrast step for the active option in both dark and light themes.
func segmentedControl(c *mygoui.Context, p palette, selected *int, labels ...string) mygoui.Element {
	parts := mygoui.SegmentedBase(c, selected, len(labels))
	g := parts.Track.
		AlignItems(mygoui.Stretch).
		Padding(2).
		Gap(2).
		Radius(4).
		Background(p.Surface).
		Border(1, p.Border)
	activeBg := p.Canvas
	if p.Dark {
		activeBg = mygoui.Hex("#26262B")
	}
	g.Children(func() {
		for i, label := range labels {
			active := i == *selected
			s := parts.Segment(i).
				Padding(4, 10).
				Radius(3).
				Center().
				Cursor(mygoui.CursorPointer)
			fg := p.TextMuted
			weight := 400
			if active {
				s.Background(activeBg)
				if !p.Dark {
					s.Border(1, p.Border)
				}
				fg = p.Text
				weight = 500
			} else if s.Hovered() {
				s.Background(p.SurfaceHover)
				fg = p.Text
			}
			s.Children(func() {
				mygoui.Text(c, label).SingleLine().FontSize(12).FontWeight(weight).TextColor(fg)
			})
		}
	})
	return g
}

// flatButton renders a clean utilitarian 4px-radius button with optional leading icon.
func flatButton(c *mygoui.Context, p palette, key string, icon *mygoui.SVG, label string, primary bool, danger bool, disabled bool) bool {
	bg := p.Surface
	hoverBg := p.SurfaceHover
	fg := p.Text
	border := p.Border
	if primary {
		bg = p.Accent
		hoverBg = p.AccentHover
		fg = p.AccentText
		border = p.Accent
	} else if danger {
		bg = p.Canvas
		hoverBg = p.DangerSubtle
		fg = p.Danger
		border = p.Danger.Alpha(0.45)
	}
	btn := mygoui.ButtonBase(c).
		Key(key).
		Padding(5, 10).
		Radius(4).
		Background(bg).
		Border(1, border).
		Disabled(disabled).
		Cursor(mygoui.CursorPointer)
	if !disabled && btn.Hovered() {
		btn.Background(hoverBg)
	}
	btn.Children(func() {
		mygoui.Row(c).Gap(6).AlignItems(mygoui.Center).Children(func() {
			if icon != nil {
				mygoui.Icon(c, icon).FontSize(13).TextColor(fg)
			}
			mygoui.Text(c, label).FontSize(12).FontWeight(500).TextColor(fg)
		})
	})
	return btn.Clicked()
}

func compactAlgoLabel(algo string) string {
	switch algo {
	case "ssh-ed25519":
		return "ED25519"
	case "ecdsa-sha2-nistp256":
		return "ECDSA-256"
	case "ecdsa-sha2-nistp384":
		return "ECDSA-384"
	case "ssh-rsa", "rsa-2048":
		return "RSA-2048"
	case "rsa-4096":
		return "RSA-4096"
	case "":
		return "KEY"
	default:
		return algo
	}
}
