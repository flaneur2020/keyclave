package ui

import (
	mygoui "github.com/egoist/mygo/ui"
)

// palette defines the curated modern color tokens for SSHBuddy in dark & light modes.
type palette struct {
	Dark          bool
	Canvas        mygoui.Color
	Sidebar       mygoui.Color
	Card          mygoui.Color
	CardHover     mygoui.Color
	CardSelected  mygoui.Color
	CodeBg        mygoui.Color
	Border        mygoui.Color
	BorderStrong  mygoui.Color
	Text          mygoui.Color
	TextSecondary mygoui.Color
	TextMuted     mygoui.Color
	Accent        mygoui.Color
	AccentEnd     mygoui.Color
	AccentSoft    mygoui.Color
	AccentText    mygoui.Color
	Success       mygoui.Color
	SuccessSoft   mygoui.Color
	Warning       mygoui.Color
	WarningSoft   mygoui.Color
	Danger        mygoui.Color
	DangerSoft    mygoui.Color
	Info          mygoui.Color
	InfoSoft      mygoui.Color
	Shadow        mygoui.Color
}

func darkPalette() palette {
	return palette{
		Dark:          true,
		Canvas:        mygoui.Hex("#0B0F19"),
		Sidebar:       mygoui.Hex("#101625"),
		Card:          mygoui.Hex("#141C2E"),
		CardHover:     mygoui.Hex("#192339"),
		CardSelected:  mygoui.RGBA(99, 102, 241, 0.14),
		CodeBg:        mygoui.Hex("#0C1220"),
		Border:        mygoui.Hex("#202C44"),
		BorderStrong:  mygoui.Hex("#334569"),
		Text:          mygoui.Hex("#F1F5F9"),
		TextSecondary: mygoui.Hex("#94A3B8"),
		TextMuted:     mygoui.Hex("#64748B"),
		Accent:        mygoui.Hex("#6366F1"),
		AccentEnd:     mygoui.Hex("#8B5CF6"),
		AccentSoft:    mygoui.RGBA(99, 102, 241, 0.16),
		AccentText:    mygoui.Hex("#FFFFFF"),
		Success:       mygoui.Hex("#34D399"),
		SuccessSoft:   mygoui.RGBA(16, 185, 129, 0.14),
		Warning:       mygoui.Hex("#FBBF24"),
		WarningSoft:   mygoui.RGBA(245, 158, 11, 0.14),
		Danger:        mygoui.Hex("#FB7185"),
		DangerSoft:    mygoui.RGBA(244, 63, 94, 0.14),
		Info:          mygoui.Hex("#38BDF8"),
		InfoSoft:      mygoui.RGBA(56, 189, 248, 0.14),
		Shadow:        mygoui.RGBA(0, 0, 0, 0.35),
	}
}

func lightPalette() palette {
	return palette{
		Dark:          false,
		Canvas:        mygoui.Hex("#F4F6FB"),
		Sidebar:       mygoui.Hex("#EBEEF6"),
		Card:          mygoui.Hex("#FFFFFF"),
		CardHover:     mygoui.Hex("#F8FAFC"),
		CardSelected:  mygoui.RGBA(79, 70, 229, 0.09),
		CodeBg:        mygoui.Hex("#F1F5F9"),
		Border:        mygoui.Hex("#E2E8F0"),
		BorderStrong:  mygoui.Hex("#CBD5E1"),
		Text:          mygoui.Hex("#0F172A"),
		TextSecondary: mygoui.Hex("#475569"),
		TextMuted:     mygoui.Hex("#64748B"),
		Accent:        mygoui.Hex("#4F46E5"),
		AccentEnd:     mygoui.Hex("#7C3AED"),
		AccentSoft:    mygoui.RGBA(79, 70, 229, 0.10),
		AccentText:    mygoui.Hex("#FFFFFF"),
		Success:       mygoui.Hex("#059669"),
		SuccessSoft:   mygoui.RGBA(5, 150, 105, 0.11),
		Warning:       mygoui.Hex("#D97706"),
		WarningSoft:   mygoui.RGBA(217, 119, 6, 0.12),
		Danger:        mygoui.Hex("#E11D48"),
		DangerSoft:    mygoui.RGBA(225, 29, 72, 0.10),
		Info:          mygoui.Hex("#0284C7"),
		InfoSoft:      mygoui.RGBA(2, 132, 199, 0.11),
		Shadow:        mygoui.RGBA(15, 23, 42, 0.06),
	}
}

func buildCustomTheme(dark bool) *mygoui.Theme {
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
	cp.Surface = p.Card
	cp.SurfaceHover = p.CardHover
	if dark {
		cp.SurfacePressed = mygoui.Hex("#24314A")
	} else {
		cp.SurfacePressed = mygoui.Hex("#E2E8F0")
	}
	cp.Border = p.Border
	cp.Text = p.Text
	cp.TextMuted = p.TextSecondary
	cp.Accent = p.Accent
	cp.AccentHover = p.AccentEnd
	cp.AccentText = p.AccentText
	cp.Success = p.Success
	cp.Warning = p.Warning
	cp.Danger = p.Danger
	cp.Radius = 8
	return &cp
}

func pill(c *mygoui.Context, label string, fg, bg mygoui.Color, icon *mygoui.SVG) {
	mygoui.Row(c).Padding(3, 9).Gap(5).Radius(999).Background(bg).AlignItems(mygoui.Center).Children(func() {
		if icon != nil {
			mygoui.Icon(c, icon).FontSize(11).TextColor(fg)
		}
		mygoui.Text(c, label).FontSize(11).FontWeight(600).TextColor(fg)
	})
}

func statusDot(c *mygoui.Context, col mygoui.Color, size float32) {
	mygoui.Box(c).Width(size).Height(size).Radius(999).Background(col)
}

func cardBox(c *mygoui.Context, p palette) mygoui.Element {
	el := mygoui.Column(c).FillWidth().Radius(12).Background(p.Card).Border(1, p.Border)
	if !p.Dark {
		el = el.Shadow(0, 2, 10, 0, p.Shadow)
	}
	return el
}

func metricTile(c *mygoui.Context, p palette, icon *mygoui.SVG, accent, soft mygoui.Color, label, value, sub string) {
	el := mygoui.Row(c).Grow(1).Padding(14, 16).Gap(12).Radius(12).Background(p.Card).Border(1, p.Border).AlignItems(mygoui.Center)
	if !p.Dark {
		el = el.Shadow(0, 2, 8, 0, p.Shadow)
	}
	el.Children(func() {
		mygoui.Box(c).Width(36).Height(36).Radius(10).Background(soft).Center().Children(func() {
			mygoui.Icon(c, icon).FontSize(17).TextColor(accent)
		})
		mygoui.Column(c).Gap(2).Grow(1).Children(func() {
			mygoui.Text(c, label).FontSize(11).FontWeight(500).TextColor(p.TextSecondary)
			mygoui.Row(c).Gap(6).AlignItems(mygoui.Baseline).Children(func() {
				mygoui.Text(c, value).FontSize(19).FontWeight(700).TextColor(p.Text)
				if sub != "" {
					mygoui.Text(c, sub).FontSize(11).TextColor(p.TextMuted)
				}
			})
		})
	})
}

func switchSettingRow(c *mygoui.Context, p palette, title, desc string, val *bool) bool {
	changed := false
	mygoui.Row(c).FillWidth().Padding(8, 0).Gap(14).AlignItems(mygoui.Center).Children(func() {
		mygoui.Column(c).Gap(2).Grow(1).Children(func() {
			mygoui.Text(c, title).FontSize(13).FontWeight(500).TextColor(p.Text)
			if desc != "" {
				mygoui.Text(c, desc).FontSize(11).TextColor(p.TextMuted)
			}
		})
		if mygoui.Switch(c, val).Changed() {
			changed = true
		}
	})
	return changed
}
