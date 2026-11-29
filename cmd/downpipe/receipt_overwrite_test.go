package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/downpipes-io/downpipe/internal/format"
)

// A RECEIPT WAS WRITTEN WORLD-READABLE AND OVER WHATEVER ALREADY SAT AT ITS PATH.
//
// emitReceipt wrote with os.WriteFile and 0644: it truncated an existing file, followed a symlink,
// and left the receipt readable by every local user. These tests drive the real commands over an
// archive that fails an integrity check per record.

func receiptCommands() []struct {
	name string
	verb []string
} {
	return []struct {
		name string
		verb []string
	}{
		{"verify --deep", []string{"verify", "--deep"}},
		{"restore --apply to a discard sink", []string{"restore", "--sink", "discard", "--apply"}},
	}
}

func receiptArgs(verb []string, dir, runID, idPath, signerPath, receipt string) []string {
	return append(append([]string{}, verb...),
		"--archive", dir, "--run", runID, "--identity", idPath, "--signer", signerPath,
		"--acknowledge-no-rollback-pin", "--receipt", receipt)
}

func TestAReceiptIsCreatedOwnerOnly(t *testing.T) {
	silenceOutput(t)
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not meaningful on windows")
	}
	dir, runID, idPath, signerPath := alteredArchive(t)
	for _, c := range receiptCommands() {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "r.json")
			_ = captureStderr(t, func() { _ = run(receiptArgs(c.verb, dir, runID, idPath, signerPath, p)) })
			st, err := os.Stat(p)
			if err != nil {
				t.Fatalf("receipt not written: %v", err)
			}
			if got := st.Mode().Perm(); got != 0o600 {
				t.Errorf("receipt mode = %o, want 600", got)
			}
		})
	}
}

func TestAReceiptNeverOverwritesAnExistingPath(t *testing.T) {
	silenceOutput(t)
	dir, runID, idPath, signerPath := alteredArchive(t)
	for _, c := range receiptCommands() {
		t.Run(c.name+" existing file", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "r.json")
			if err := os.WriteFile(p, []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			var code int
			_ = captureStderr(t, func() { code = run(receiptArgs(c.verb, dir, runID, idPath, signerPath, p)) })
			if code != format.ExitUsage {
				t.Errorf("%s over an existing receipt path exited %d, want %d", c.name, code, format.ExitUsage)
			}
			if b, _ := os.ReadFile(p); string(b) != "keep me" {
				t.Errorf("%s changed an existing file: %q", c.name, b)
			}
		})
		t.Run(c.name+" symlink", func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "target")
			if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(d, "link.json")
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			var code int
			_ = captureStderr(t, func() { code = run(receiptArgs(c.verb, dir, runID, idPath, signerPath, link)) })
			if code != format.ExitUsage {
				t.Errorf("%s over a symlinked receipt path exited %d, want %d", c.name, code, format.ExitUsage)
			}
			if b, _ := os.ReadFile(target); string(b) != "keep me" {
				t.Errorf("%s wrote through a symlink: %q", c.name, b)
			}
		})
	}
}

// A refusal on the receipt path must come before the restore writes anything.
func TestARefusedReceiptPathWritesNoRestoredFiles(t *testing.T) {
	silenceOutput(t)
	dir, runID, idPath, signerPath := alteredArchive(t)
	out := filepath.Join(t.TempDir(), "out")
	p := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(p, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	var code int
	_ = captureStderr(t, func() {
		code = run(receiptArgs([]string{"restore", "--sink", "file", "--out", out, "--apply"}, dir, runID, idPath, signerPath, p))
	})
	if code != format.ExitUsage {
		t.Errorf("restore over an existing receipt path exited %d, want %d", code, format.ExitUsage)
	}
	if ents, _ := os.ReadDir(out); len(ents) != 0 {
		t.Errorf("restore wrote %d entries into %s before refusing the receipt path", len(ents), out)
	}
}
