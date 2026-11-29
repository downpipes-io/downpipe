package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/downpipes-io/downpipe/internal/format"
)

// A RECEIPT THAT COULD NOT BE WRITTEN REPLACED THE VERDICT.
//
// emitReceipt returned the bare os.WriteFile error. verify and restore returned it before their
// own coded exit, so a deep verify that found an altered segment exited 1 (an unclassified I/O
// failure) instead of the integrity code, and the one signal the caller needed was lost.

func TestAReceiptThatCannotBeWrittenKeepsTheIntegrityExit(t *testing.T) {
	silenceOutput(t)
	dir, runID, idPath, signerPath := alteredArchive(t)
	for _, c := range receiptCommands() {
		t.Run(c.name, func(t *testing.T) {
			bad := filepath.Join(t.TempDir(), "no-such-dir", "r.json")
			var code int
			stderr := captureStderr(t, func() { code = run(receiptArgs(c.verb, dir, runID, idPath, signerPath, bad)) })
			if code != format.ExitUnverified {
				t.Errorf("%s with an unwritable receipt exited %d, want the integrity code %d", c.name, code, format.ExitUnverified)
			}
			if !strings.Contains(stderr, "receipt") || !strings.Contains(stderr, "not written") {
				t.Errorf("%s did not report the receipt failure separately on stderr:\n%s", c.name, stderr)
			}
		})
	}
}
