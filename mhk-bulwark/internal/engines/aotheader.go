package engines

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
)

type aotHeader struct {
	Hash      string
	Kind      int64
	BuildMode string
}

// readAOTHeader reads the snapshot hash and build mode from a Dart snapshot
// data symbol in the actual ELF file; it does not infer from binary layout.
func readAOTHeader(path string) (aotHeader, error) {
	var h aotHeader
	ef, err := elf.Open(path)
	if err != nil {
		return h, errors.New("AOT input is not a supported ELF image")
	}
	defer ef.Close()
	syms, err := ef.Symbols()
	var value uint64
	if err == nil {
		value = findSnapshotDataSymbol(syms)
	}
	if value == 0 {
		dyn, dynErr := ef.DynamicSymbols()
		if dynErr == nil {
			value = findSnapshotDataSymbol(dyn)
		}
	}
	if value == 0 {
		return h, errors.New("AOT snapshot data symbol unavailable")
	}
	var off uint64
	found := false
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD && value >= p.Vaddr && value-p.Vaddr < p.Filesz {
			off = p.Off + (value - p.Vaddr)
			found = true
			break
		}
	}
	if !found || off > uint64(^uint64(0)>>1) {
		return h, errors.New("AOT snapshot data is not file-backed")
	}
	f, err := os.Open(path)
	if err != nil {
		return h, errors.New("AOT input unavailable")
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || off > uint64(stat.Size()) || uint64(stat.Size())-off < 0x35 {
		return h, errors.New("AOT snapshot header is truncated")
	}
	var buf [256]byte
	available := uint64(len(buf))
	if available > uint64(stat.Size())-off {
		available = uint64(stat.Size()) - off
	}
	n, readErr := f.ReadAt(buf[:available], int64(off))
	if n < 0x35 || (readErr != nil && readErr != io.EOF) {
		return h, errors.New("AOT snapshot header is truncated")
	}
	if string(buf[:4]) != "\xf5\xf5\xdc\xdc" {
		return h, errors.New("unsupported AOT snapshot header")
	}
	length := binary.LittleEndian.Uint64(buf[4:12])
	if length < 0x31 || length > uint64(stat.Size())-off-4 {
		return h, errors.New("invalid AOT snapshot length")
	}
	hash := string(buf[0x14:0x34])
	for _, c := range hash {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return h, errors.New("invalid AOT snapshot hash")
		}
	}
	h.Hash = hash
	h.Kind = int64(binary.LittleEndian.Uint64(buf[12:20]))
	end := 0x34
	for end < n && buf[end] != 0 {
		end++
	}
	if end == n {
		return h, errors.New("invalid AOT snapshot features")
	}
	features := strings.Fields(string(buf[0x34:end]))
	if len(features) == 0 || (features[0] != "product" && features[0] != "release" && features[0] != "debug") {
		return h, errors.New("unsupported AOT snapshot build mode")
	}
	h.BuildMode = features[0]
	return h, nil
}
func findSnapshotDataSymbol(syms []elf.Symbol) uint64 {
	for _, s := range syms {
		if s.Name == "_kDartIsolateSnapshotData" || s.Name == "_kDartSnapshotData" {
			return s.Value
		}
	}
	return 0
}
