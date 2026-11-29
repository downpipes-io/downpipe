package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// README.md states the toolchain behaviour as current behaviour, with no calendar date.
func TestReadmeToolchainClaimCarriesNoDate(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	if regexp.MustCompile(`Driven on \d{4}-\d{2}-\d{2}`).MatchString(readme) {
		t.Fatal("README.md states the toolchain check with a calendar date")
	}
	if !strings.Contains(readme, "`GOTOOLCHAIN=auto` exits 1") {
		t.Fatal("README.md does not state the GOTOOLCHAIN=auto result")
	}
}

// VERIFY.md says the provenance check needs only the archive and the provenance file.
func TestVerifyStatesProvenanceNeedsNoSourceCommit(t *testing.T) {
	verify := readRepoFile(t, "VERIFY.md")
	if !strings.Contains(verify, "does not need the source commit") {
		t.Fatal("VERIFY.md does not say the provenance check needs no source commit")
	}
	if !strings.Contains(verify, "passes with only the archive and\n`downpipe.intoto.jsonl`") {
		t.Fatal("VERIFY.md does not say what the provenance check needs")
	}
}

// VERIFY.md checks the archive's own line of the checksum file. The ignore-missing option skips a
// listed file that is absent, so it can pass without checking the archive.
func TestVerifyChecksumStepChecksOnlyTheArchiveLine(t *testing.T) {
	verify := readRepoFile(t, "VERIFY.md")
	if strings.Contains(verify, "sha256sum --check --ignore-missing") {
		t.Fatal("VERIFY.md advises the ignore-missing option")
	}
	if !strings.Contains(verify, "grep ' downpipe_X.Y.Z_linux_amd64.tar.gz$' checksums.txt | shasum -a 256 -c -") {
		t.Fatal("VERIFY.md does not check the archive's own line of checksums.txt")
	}
}

// README.md states which macOS binary is signed. The arm64 binary is signed ad hoc, the amd64 binary
// is not signed, and neither is notarised.
func TestReadmeMacOSSigningIsPerArchitecture(t *testing.T) {
	readme := strings.Join(strings.Fields(readRepoFile(t, "README.md")), " ")
	want := "the Apple silicon (arm64) binary is signed ad hoc and the Intel (amd64) binary is not signed. Neither is notarised by Apple."
	if !strings.Contains(readme, want) {
		t.Fatal("README.md does not state the macOS signing of each binary")
	}
	if strings.Contains(readme, "the release binaries are signed ad hoc") {
		t.Fatal("README.md says every release binary is signed ad hoc")
	}
	if !strings.Contains(readme, "xattr -d com.apple.quarantine ./downpipe") {
		t.Fatal("README.md does not give the quarantine step")
	}
}
