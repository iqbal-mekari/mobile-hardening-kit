package engines

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/toolchain"
)

func TestAOTopsyMetadataWithoutRequiredProductFilesIsNotComplete(t *testing.T) {
	_, runErr := runAOTopsyProductFixture(t, false)
	if runErr == nil {
		t.Fatal("metadata-only output claimed complete AOT reconstruction")
	}
}

func TestAOTopsyEmptyRequiredProductFilesRepresentZeroProducts(t *testing.T) {
	result, runErr := runAOTopsyProductFixture(t, true)
	if runErr != nil {
		t.Fatalf("valid empty required JSONL products rejected: %v", runErr)
	}
	if len(result.Strings) != 0 {
		t.Fatalf("empty product files reported reconstructed strings: %#v", result.Strings)
	}
}

func runAOTopsyProductFixture(t *testing.T, createProductFiles bool) (Result, error) {
	t.Helper()
	root := t.TempDir()
	input := filepath.Join(root, "libapp.so")
	if err := os.WriteFile(input, aotSnapshotELFWithSupportedHeader(), 0600); err != nil {
		t.Fatal(err)
	}
	tool, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(Config{
		Tools: map[string]string{"aotopsy": tool},
		Pins: map[string]toolchain.Pin{"aotopsy": {
			Kind: "source", Version: "fixture", Revision: "01011df108eaf5a0c1757cf5842115f9fb8b6303", SHA256: hex.EncodeToString(make([]byte, 32)),
		}},
		Runner: func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
			if err := os.WriteFile(filepath.Join(spec.Dir, "dart_meta.json"), []byte(`{"dart_version":"3.13.0"}`), 0600); err != nil {
				return jobs.ProcessResult{}, err
			}
			if createProductFiles {
				for _, name := range []string{"functions.jsonl", "call_edges.jsonl"} {
					if err := os.WriteFile(filepath.Join(spec.Dir, name), nil, 0600); err != nil {
						return jobs.ProcessResult{}, err
					}
				}
			}
			return jobs.ProcessResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine.Run(context.Background(), Request{
		JobID: "job-1", Artifact: model.Artifact{Identity: model.ArtifactIdentity{Platform: model.Android}},
		InputPath: input, ExtractedDir: root, OutputDir: filepath.Join(root, "outputs", "job-1"), Backend: "aotopsy", ABI: "arm64",
	})
}

func aotSnapshotELFWithSupportedHeader() []byte {
	const (
		dataOffset  = 0x100
		dataVA      = 0x1000
		symOffset   = 0x220
		namesOffset = 0x250
		shOffset    = 0x300
		shstrOffset = 0x280
	)
	b := make([]byte, 0x500)
	copy(b, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	binary.LittleEndian.PutUint16(b[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(b[18:20], uint16(elf.EM_AARCH64))
	binary.LittleEndian.PutUint32(b[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(b[32:40], 64)
	binary.LittleEndian.PutUint64(b[40:48], shOffset)
	binary.LittleEndian.PutUint16(b[52:54], 64)
	binary.LittleEndian.PutUint16(b[54:56], 56)
	binary.LittleEndian.PutUint16(b[56:58], 1)
	binary.LittleEndian.PutUint16(b[58:60], 64)
	binary.LittleEndian.PutUint16(b[60:62], 5)
	binary.LittleEndian.PutUint16(b[62:64], 4)

	ph := b[64 : 64+56]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(ph[8:16], dataOffset)
	binary.LittleEndian.PutUint64(ph[16:24], dataVA)
	binary.LittleEndian.PutUint64(ph[32:40], 0x80)
	binary.LittleEndian.PutUint64(ph[40:48], 0x80)
	binary.LittleEndian.PutUint64(ph[48:56], 0x1000)

	header := b[dataOffset : dataOffset+0x80]
	copy(header[0:4], []byte{0xf5, 0xf5, 0xdc, 0xdc})
	binary.LittleEndian.PutUint64(header[4:12], 0x80)
	binary.LittleEndian.PutUint64(header[12:20], 2)
	copy(header[0x14:0x34], "0451907c2eaa8467e848c0067bfe8ed4")
	copy(header[0x34:], []byte("product\x00"))

	copy(b[namesOffset:], []byte("\x00_kDartSnapshotData\x00"))
	binary.LittleEndian.PutUint32(b[symOffset+24:symOffset+28], 1)
	b[symOffset+28] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT)
	binary.LittleEndian.PutUint16(b[symOffset+30:symOffset+32], 1)
	binary.LittleEndian.PutUint64(b[symOffset+32:symOffset+40], dataVA)
	binary.LittleEndian.PutUint64(b[symOffset+40:symOffset+48], 0x80)

	section := func(index int, name, kind uint32, flags, addr, offset, size, link, info, align, entsize uint64) {
		off := shOffset + index*64
		binary.LittleEndian.PutUint32(b[off:off+4], name)
		binary.LittleEndian.PutUint32(b[off+4:off+8], kind)
		binary.LittleEndian.PutUint64(b[off+8:off+16], flags)
		binary.LittleEndian.PutUint64(b[off+16:off+24], addr)
		binary.LittleEndian.PutUint64(b[off+24:off+32], offset)
		binary.LittleEndian.PutUint64(b[off+32:off+40], size)
		binary.LittleEndian.PutUint32(b[off+40:off+44], uint32(link))
		binary.LittleEndian.PutUint32(b[off+44:off+48], uint32(info))
		binary.LittleEndian.PutUint64(b[off+48:off+56], align)
		binary.LittleEndian.PutUint64(b[off+56:off+64], entsize)
	}
	section(1, 1, uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC), dataVA, dataOffset, 0x80, 0, 0, 8, 0)
	section(2, 7, uint32(elf.SHT_SYMTAB), 0, 0, symOffset, 48, 3, 1, 8, 24)
	section(3, 15, uint32(elf.SHT_STRTAB), 0, 0, namesOffset, 20, 0, 0, 1, 0)
	copy(b[shstrOffset:], []byte("\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00"))
	section(4, 23, uint32(elf.SHT_STRTAB), 0, 0, shstrOffset, 33, 0, 0, 1, 0)
	return b
}
