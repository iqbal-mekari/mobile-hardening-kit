package engines

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"debug/elf"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

func TestSelectAOTInputAuthenticatesInspectedNormalImage(t *testing.T) {
	root := t.TempDir()
	imagePath := filepath.Join(root, "lib", "libapp.so")
	if err := os.MkdirAll(filepath.Dir(imagePath), 0700); err != nil {
		t.Fatal(err)
	}
	original := minimalAOTELF()
	if err := os.WriteFile(imagePath, original, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(original)
	metadata := ingest.File{Path: "lib/libapp.so", Size: int64(len(original)), SHA256: hex.EncodeToString(digest[:])}
	selected, err := selectAOTInput("arm64", "", root, []ingest.File{metadata}, nil, nil)
	if err != nil || selected != imagePath {
		t.Fatalf("matching inspected image = %q, %v", selected, err)
	}

	modified := append([]byte(nil), original...)
	modified[48] ^= 1 // alter a valid ELF header field without changing its architecture
	if err := os.WriteFile(imagePath, modified, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = selectAOTInput("arm64", "", root, []ingest.File{metadata}, nil, nil)
	if err == nil {
		t.Fatal("accepted a valid ELF image whose bytes no longer match inspection metadata")
	}
	var unsupported *model.UnsupportedInputError
	if errors.As(err, &unsupported) {
		t.Fatalf("modified inspected image became a capability refusal instead of an integrity error: %v", err)
	}
}

func minimalAOTELF() []byte {
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	b[16], b[17] = byte(elf.ET_DYN), byte(elf.ET_DYN>>8)
	b[18], b[19] = byte(elf.EM_AARCH64), byte(elf.EM_AARCH64>>8)
	b[20] = byte(elf.EV_CURRENT)
	b[52], b[53] = 64, 0
	return b
}
