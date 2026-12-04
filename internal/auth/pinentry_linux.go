//go:build linux

package auth

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
)

var pinentryCandidates = []string{
	"pinentry-gnome3",
	"pinentry-qt",
	"pinentry-gtk-2",
	"pinentry",
	"pinentry-curses",
	"pinentry-tty",
}

// PinentryVerifier invokes a desktop or terminal pinentry binary via the Assuan protocol.
// It supports both simple identity confirmation and TPM PIN collection.
type PinentryVerifier struct {
	Binary string
}

// NewPinentryVerifier constructs a PinentryVerifier with auto-discovery.
func NewPinentryVerifier() *PinentryVerifier {
	return &PinentryVerifier{}
}

func (p *PinentryVerifier) Name() string      { return "pinentry" }
func (p *PinentryVerifier) SupportsPIN() bool { return true }

func (p *PinentryVerifier) resolveBinary() (string, error) {
	if p.Binary != "" {
		return exec.LookPath(p.Binary)
	}
	for _, cand := range pinentryCandidates {
		if path, err := exec.LookPath(cand); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no pinentry binary found in PATH (%s)", strings.Join(pinentryCandidates, ", "))
}

func (p *PinentryVerifier) Available(_ context.Context) (bool, string) {
	bin, err := p.resolveBinary()
	if err != nil {
		return false, err.Error()
	}
	return true, fmt.Sprintf("pinentry ready (%s)", bin)
}

func (p *PinentryVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	bin, err := p.resolveBinary()
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, bin)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", bin, err)
	}
	defer func() {
		_, _ = stdin.Write([]byte("BYE\n"))
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	reader := bufio.NewReader(stdout)
	sendCmd := func(line string) (string, error) {
		if _, err := fmt.Fprintf(stdin, "%s\n", line); err != nil {
			return "", err
		}
		var dataLines []string
		for {
			resp, err := reader.ReadString('\n')
			if err != nil {
				return "", err
			}
			resp = strings.TrimRight(resp, "\r\n")
			switch {
			case strings.HasPrefix(resp, "OK"):
				return strings.Join(dataLines, ""), nil
			case strings.HasPrefix(resp, "D "):
				dataLines = append(dataLines, resp[2:])
			case strings.HasPrefix(resp, "ERR"):
				if strings.Contains(resp, "83886179") || strings.Contains(strings.ToLower(resp), "cancel") {
					return "", ErrDenied
				}
				return "", fmt.Errorf("pinentry error: %s", resp)
			case strings.HasPrefix(resp, "#") || strings.HasPrefix(resp, "S "):
				continue
			}
		}
	}

	// Read greeting line ("OK Pleased to meet you").
	if greeting, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(greeting, "OK") {
		return nil, fmt.Errorf("unexpected pinentry greeting: %q (%v)", greeting, err)
	}

	_, _ = sendCmd("SETTITLE " + assuanEscape(sc.PromptTitle()))
	_, _ = sendCmd("SETDESC " + assuanEscape(sc.PromptMessage()))
	_, _ = sendCmd("SETOK Authorize")
	_, _ = sendCmd("SETCANCEL Deny")

	if sc.RequirePIN {
		_, _ = sendCmd("SETPROMPT TPM PIN:")
		rawPIN, err := sendCmd("GETPIN")
		if err != nil {
			if ctx.Err() != nil {
				return nil, ErrTimedOut
			}
			return nil, err
		}
		unescaped, err := url.PathUnescape(rawPIN)
		if err != nil {
			unescaped = rawPIN
		}
		return &Result{
			Approved: true,
			Verifier: p.Name(),
			PIN:      []byte(unescaped),
		}, nil
	}

	if _, err := sendCmd("CONFIRM"); err != nil {
		if ctx.Err() != nil {
			return nil, ErrTimedOut
		}
		return nil, err
	}
	return &Result{Approved: true, Verifier: p.Name()}, nil
}

func assuanEscape(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}
