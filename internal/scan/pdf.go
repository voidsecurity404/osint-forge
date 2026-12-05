package scan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// ErrNoPDFBrowser means no Chromium-family browser is installed (Firefox has
// no headless print-to-PDF).
var ErrNoPDFBrowser = errors.New("для PDF нужен Chromium/Chrome — установите его или откройте HTML-отчёт и выберите «Печать → Сохранить как PDF»")

// PrintPDF renders a self-contained HTML document to PDF with headless
// Chromium. The HTML is our own report (no network fetches needed), so
// JavaScript and network access are not required.
func PrintPDF(ctx context.Context, html []byte) ([]byte, error) {
	var bin string
	for _, b := range chromeBinaries {
		if p, err := exec.LookPath(b); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		return nil, ErrNoPDFBrowser
	}
	dir, err := os.MkdirTemp("", "osint-forge-pdf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	in := filepath.Join(dir, "report.html")
	out := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(in, html, 0o600); err != nil {
		return nil, err
	}
	args := []string{"--headless=new", "--disable-gpu", "--disable-dev-shm-usage",
		"--user-data-dir=" + filepath.Join(dir, "profile"),
		"--no-pdf-header-footer", "--print-to-pdf=" + out}
	if os.Geteuid() == 0 || os.Getenv("OSINT_FORGE_CHROME_NO_SANDBOX") == "1" {
		args = append(args, "--no-sandbox")
	}
	args = append(args, "file://"+in)
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	if outp, err := cmd.CombinedOutput(); err != nil {
		if b, rerr := os.ReadFile(out); rerr == nil && len(b) > 0 {
			return b, nil // Chromium sometimes exits non-zero after writing the file
		}
		return nil, errors.New("Chromium не смог создать PDF: " + lastLine(string(outp), err))
	}
	return os.ReadFile(out)
}

func lastLine(s string, err error) string {
	for i := len(s) - 1; i > 0; i-- {
		if s[i] == '\n' && i < len(s)-1 {
			return s[i+1:]
		}
	}
	if s != "" {
		return s
	}
	return err.Error()
}
