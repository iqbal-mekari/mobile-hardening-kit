package ingest

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fuzzInputLimit = 64 << 10

func FuzzValidateZipMembers(f *testing.F) {
	for _, name := range []string{"../escape", "/absolute", "C:/drive/file", "a\\..\\b", "./Payload/App.app/Info.plist", "Payload/App.app/Info.plist\x00", "Payload/App.app/Info.plist"} {
		f.Add(name, "")
	}
	f.Add("Payload/App.app/Info.plist", "payload/app.app/INFO.PLIST")
	f.Add("Payload/App.app/link", "symlink")

	f.Fuzz(func(t *testing.T, name, second string) {
		if len(name) > fuzzInputLimit || len(second) > fuzzInputLimit {
			t.Skip()
		}
		files := []*zip.File{{FileHeader: zip.FileHeader{Name: name}}}
		if second != "" {
			files = append(files, &zip.File{FileHeader: zip.FileHeader{Name: second}})
		}
		members, err := validateZip(files)
		if err != nil {
			return
		}
		seen := make(map[string]struct{}, len(members))
		for _, m := range members {
			p := m.name
			if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || filepath.IsAbs(p) ||
				len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
				t.Fatalf("accepted non-canonical member path %q", p)
			}
			for _, part := range strings.Split(p, "/") {
				if part == "" || part == "." || part == ".." {
					t.Fatalf("accepted unsafe path component in %q", p)
				}
			}
			if m.stored != "" && !strings.HasPrefix(p, "res/") {
				t.Fatalf("stored %q under another name", p)
			}
			key := strings.ToLower(m.diskPath())
			if _, ok := seen[key]; ok {
				t.Fatalf("accepted case-fold duplicate %q", p)
			}
			seen[key] = struct{}{}
		}
	})
}

func minimalBinaryPlist() []byte {
	b := make([]byte, 8+1+1+1+32)
	copy(b, "bplist00")
	b[8] = 0xd0 // empty dictionary object
	b[9] = 8    // object offset
	b[10+6] = 1 // offset integer size
	b[10+7] = 1 // object reference size
	binary.BigEndian.PutUint64(b[10+8:10+16], 1)
	binary.BigEndian.PutUint64(b[10+16:10+24], 0)
	binary.BigEndian.PutUint64(b[10+24:10+32], 9)
	return b
}

func FuzzIOSPlistDecode(f *testing.F) {
	f.Add([]byte("not plist"))
	f.Add([]byte("bplist00"))
	validBinary := minimalBinaryPlist()
	f.Add(validBinary)
	oversizedObjectTable := append([]byte(nil), validBinary...)
	binary.BigEndian.PutUint64(oversizedObjectTable[len(oversizedObjectTable)-24:len(oversizedObjectTable)-16], ^uint64(0))
	f.Add(oversizedObjectTable)
	truncatedObjectTable := append([]byte(nil), validBinary...)
	binary.BigEndian.PutUint64(truncatedObjectTable[len(truncatedObjectTable)-8:], ^uint64(0))
	f.Add(truncatedObjectTable)
	f.Add([]byte("<?xml version=\"1.0\"?><plist><dict/></plist>"))
	f.Add([]byte("<?xml version=\"1.0\"?><plist><dict><key>CFBundleIdentifier</key><string>org.example.app</string><key>CFBundleExecutable</key><string>Runner</string></dict></plist>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzInputLimit {
			t.Skip()
		}
		var got Inspection
		err := decodeIOS(&got, data)
		if err == nil {
			if got.Identity.AppID == "" || got.IOS == nil || got.IOS.BundleID != got.Identity.AppID || got.IOS.Executable == "" {
				t.Fatalf("accepted plist without complete consistent identity: %+v", got)
			}
		}
	})
}

func FuzzMachOContainerBounds(f *testing.F) {
	f.Add([]byte{0xcf, 0xfa, 0xed, 0xfe})
	unknownCPU := make([]byte, 32)
	copy(unknownCPU, []byte{0xcf, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(unknownCPU[4:8], 0x30303030)
	f.Add(unknownCPU)
	f.Add([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1})
	fatCount := make([]byte, 8)
	copy(fatCount, []byte{0xca, 0xfe, 0xba, 0xbe})
	binary.BigEndian.PutUint32(fatCount[4:], machMaxFatArchitectures+1)
	f.Add(fatCount)
	f.Add([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1, 0, 0, 0, 12})
	thinCount := make([]byte, 32)
	copy(thinCount, []byte{0xcf, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(thinCount[16:], machMaxLoadCommands+1)
	f.Add(thinCount)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzInputLimit {
			t.Skip()
		}
		preflightErr := validateMachOContainer(data)
		_, productionErr := inspectMachO("fuzz", data)
		if preflightErr != nil {
			if productionErr == nil {
				t.Fatal("Mach-O inspection accepted input rejected by bounds preflight")
			}
			return
		}
		referenceErr := referenceMachOInspectionError(data)
		if (referenceErr == nil) != (productionErr == nil) {
			t.Fatalf("inspection/reference acceptance differs: production=%v reference=%v", productionErr, referenceErr)
		}
	})
}
func referenceMachOInspectionError(data []byte) error {
	fat := len(data) >= 4 && (bytes.Equal(data[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) ||
		bytes.Equal(data[:4], []byte{0xbe, 0xba, 0xfe, 0xca}) ||
		bytes.Equal(data[:4], []byte{0xca, 0xfe, 0xba, 0xbf}) ||
		bytes.Equal(data[:4], []byte{0xbf, 0xba, 0xfe, 0xca}))
	if fat {
		ff, err := macho.NewFatFile(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer ff.Close()
		for _, arch := range ff.Arches {
			if _, err = canonicalMachOArchitecture(arch.Cpu, arch.SubCpu); err != nil {
				return err
			}
			if err = inspectEncryption(arch.File, uint64(arch.Size), &CodeImage{}); err != nil {
				return err
			}
		}
		return nil
	}
	file, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err = canonicalMachOArchitecture(file.Cpu, file.SubCpu); err != nil {
		return err
	}
	return inspectEncryption(file, uint64(len(data)), &CodeImage{})
}

func TestMachODysymtabIndirectSymbolBounds(t *testing.T) {
	makeMachO := func(offset, count uint32) []byte {
		data := make([]byte, 32+80)
		copy(data, []byte{0xcf, 0xfa, 0xed, 0xfe})
		binary.LittleEndian.PutUint32(data[16:20], 1)
		binary.LittleEndian.PutUint32(data[20:24], 80)
		binary.LittleEndian.PutUint32(data[32:36], 0xb) // LC_DYSYMTAB
		binary.LittleEndian.PutUint32(data[36:40], 80)
		binary.LittleEndian.PutUint32(data[32+56:32+60], offset)
		binary.LittleEndian.PutUint32(data[32+60:32+64], count)
		return data
	}
	if err := validateMachOContainer(makeMachO(104, 2)); err != nil {
		t.Fatalf("valid bounded indirect-symbol table rejected: %v", err)
	}
	if err := validateMachOContainer(makeMachO(108, 2)); err == nil {
		t.Fatal("accepted indirect-symbol count extending beyond file")
	}
}

func FuzzArchiveSymlinkMode(f *testing.F) {
	f.Add("link", "target")
	f.Add("ordinary", "")
	f.Fuzz(func(t *testing.T, name, target string) {
		if len(name) > fuzzInputLimit || len(target) > fuzzInputLimit {
			t.Skip()
		}
		h := zip.FileHeader{Name: name}
		if target != "" {
			h.SetMode(os.ModeSymlink | 0777)
		}
		_, err := validateZip([]*zip.File{{FileHeader: h}})
		if target != "" && err == nil {
			t.Fatalf("accepted symlink archive member %q", name)
		}
	})
}
