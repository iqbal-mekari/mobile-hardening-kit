package ingest

import (
	"encoding/binary"
	"strings"
	"testing"
)

func thinMachOHeader(commandCount, commandBytes uint32) []byte {
	b := make([]byte, 32)
	copy(b, []byte{0xcf, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(b[16:20], commandCount)
	binary.LittleEndian.PutUint32(b[20:24], commandBytes)
	return b
}

func segmentRelocationMachO(is64 bool, relocationOffset, relocationCount uint32) []byte {
	commandSize := 56 + 68
	if is64 {
		commandSize = 72 + 80
	}
	commands := make([]byte, commandSize)
	if is64 {
		binary.LittleEndian.PutUint32(commands[0:4], 0x19)
	} else {
		binary.LittleEndian.PutUint32(commands[0:4], 0x1)
	}
	binary.LittleEndian.PutUint32(commands[4:8], uint32(commandSize))
	sectionCountOffset, sectionOffset := 48, 56
	sectionRelocationOffset, sectionRelocationCount := 48, 52
	if is64 {
		sectionCountOffset, sectionOffset = 64, 72
		sectionRelocationOffset, sectionRelocationCount = 56, 60
	}
	binary.LittleEndian.PutUint32(commands[sectionCountOffset:sectionCountOffset+4], 1)
	binary.LittleEndian.PutUint32(commands[sectionOffset+sectionRelocationOffset:sectionOffset+sectionRelocationOffset+4], relocationOffset)
	binary.LittleEndian.PutUint32(commands[sectionOffset+sectionRelocationCount:sectionOffset+sectionRelocationCount+4], relocationCount)
	b := append(thinMachOHeader(1, uint32(commandSize)), commands...)
	return append(b, make([]byte, 8)...)
}

func TestMachORelocationRangesAndCounts(t *testing.T) {
	for _, tc := range []struct {
		name          string
		is64          bool
		validOffset   uint32
		invalidOffset uint32
	}{
		{name: "segment32", validOffset: 156, invalidOffset: 157},
		{name: "segment64", is64: true, validOffset: 184, invalidOffset: 185},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateMachOContainer(segmentRelocationMachO(tc.is64, tc.validOffset, 1)); err != nil {
				t.Fatalf("valid relocation range rejected: %v", err)
			}
			if err := validateMachOContainer(segmentRelocationMachO(tc.is64, ^uint32(0), 0)); err != nil {
				t.Fatalf("zero relocation count with unused out-of-range offset rejected: %v", err)
			}
			if err := validateMachOContainer(segmentRelocationMachO(tc.is64, tc.invalidOffset, 1)); err == nil {
				t.Fatal("accepted relocation range extending beyond file")
			}
			if err := validateMachOContainer(segmentRelocationMachO(tc.is64, 0, ^uint32(0))); err == nil {
				t.Fatal("accepted relocation count extending beyond file")
			}
		})
	}
}

func TestMachORejectsDuplicateSymbolTableCommands(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command uint32
		size    uint32
	}{
		{name: "symtab", command: 0x2, size: 24},
		{name: "dysymtab", command: 0xb, size: 80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands := make([]byte, tc.size*2)
			for i := uint32(0); i < 2; i++ {
				off := i * tc.size
				binary.LittleEndian.PutUint32(commands[off:off+4], tc.command)
				binary.LittleEndian.PutUint32(commands[off+4:off+8], tc.size)
			}
			b := append(thinMachOHeader(2, uint32(len(commands))), commands...)
			if err := validateMachOContainer(b); err == nil {
				t.Fatal("accepted duplicate singleton symbol-table command")
			}
		})
	}
}
func symbolMachO(name string, symbolCount uint32) []byte {
	const commandSize = 24
	symbolOffset := uint32(32 + commandSize)
	stringOffset := symbolOffset + symbolCount*16
	commands := make([]byte, commandSize)
	binary.LittleEndian.PutUint32(commands[0:4], 0x2)
	binary.LittleEndian.PutUint32(commands[4:8], commandSize)
	binary.LittleEndian.PutUint32(commands[8:12], symbolOffset)
	binary.LittleEndian.PutUint32(commands[12:16], symbolCount)
	binary.LittleEndian.PutUint32(commands[16:20], stringOffset)
	binary.LittleEndian.PutUint32(commands[20:24], uint32(len(name)+2))
	b := append(thinMachOHeader(1, commandSize), commands...)
	for i := uint32(0); i < symbolCount; i++ {
		entry := make([]byte, 16)
		binary.LittleEndian.PutUint32(entry[:4], 1)
		b = append(b, entry...)
	}
	b = append(b, 0)
	b = append(b, name...)
	return append(b, 0)
}

func indirectSymbolMachO(count uint32) []byte {
	const commandSize = 80
	offset := uint32(32 + commandSize)
	command := make([]byte, commandSize)
	binary.LittleEndian.PutUint32(command[0:4], 0xb)
	binary.LittleEndian.PutUint32(command[4:8], commandSize)
	binary.LittleEndian.PutUint32(command[56:60], offset)
	binary.LittleEndian.PutUint32(command[60:64], count)
	b := append(thinMachOHeader(1, commandSize), command...)
	return append(b, make([]byte, int(count)*4)...)
}

func fatMachO(slices ...[]byte) []byte {
	tableEnd := 8 + 20*len(slices)
	out := make([]byte, tableEnd)
	copy(out, []byte{0xca, 0xfe, 0xba, 0xbe})
	binary.BigEndian.PutUint32(out[4:8], uint32(len(slices)))
	for i, slice := range slices {
		arch := 8 + i*20
		binary.BigEndian.PutUint32(out[arch:arch+4], 0x01000007)
		binary.BigEndian.PutUint32(out[arch+8:arch+12], uint32(len(out)))
		binary.BigEndian.PutUint32(out[arch+12:arch+16], uint32(len(slice)))
		out = append(out, slice...)
	}
	return out
}

func testBoundsBudget(symbols, indirectSymbols, relocations, names, tables uint64) *machBoundsBudget {
	return &machBoundsBudget{
		maxSymbols: symbols, maxIndirectSymbols: indirectSymbols, maxRelocations: relocations,
		maxSymbolNameBytes: names, maxParserTableBytes: tables,
	}
}

func TestMachORepeatedSymbolNamesRespectDecodedByteBudget(t *testing.T) {
	name := strings.Repeat("n", 1<<16)
	data := symbolMachO(name, 1025)
	if len(data) > 100<<10 {
		t.Fatalf("fixture unexpectedly large: %d bytes", len(data))
	}
	if err := validateMachOContainer(data); err == nil {
		t.Fatal("accepted repeated symbol names exceeding decoded-name budget")
	}
}

func TestMachOResourceBudgetsAggregateAcrossFatSlices(t *testing.T) {
	symbolSlice := symbolMachO("x", 1)
	indirectSlice := indirectSymbolMachO(1)
	relocationSlice := segmentRelocationMachO(false, 156, 1)
	tests := []struct {
		name   string
		slice  []byte
		budget func() *machBoundsBudget
	}{
		{"symbol-count", symbolSlice, func() *machBoundsBudget { return testBoundsBudget(1, 10, 10, 100, 1<<20) }},
		{"indirect-symbol-count", indirectSlice, func() *machBoundsBudget { return testBoundsBudget(10, 1, 10, 100, 1<<20) }},
		{"relocation-count", relocationSlice, func() *machBoundsBudget { return testBoundsBudget(10, 10, 1, 100, 1<<20) }},
		{"symbol-name-bytes", symbolSlice, func() *machBoundsBudget { return testBoundsBudget(10, 10, 10, 1, 1<<20) }},
		{"parser-table-bytes", symbolSlice, func() *machBoundsBudget { return testBoundsBudget(10, 10, 10, 100, 60) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateMachOContainerWithBudget(tc.slice, tc.budget()); err != nil {
				t.Fatalf("single bounded slice rejected: %v", err)
			}
			if err := validateMachOContainerWithBudget(fatMachO(tc.slice, tc.slice), tc.budget()); err == nil {
				t.Fatal("accepted aggregate resource use exceeding shared fat-slice budget")
			}
		})
	}
}

func TestMachOSymbolNameTerminatorValidation(t *testing.T) {
	if err := validateMachOContainer(symbolMachO("", 1)); err != nil {
		t.Fatalf("accepted zero-length terminated symbol name rejected: %v", err)
	}
	unterminated := symbolMachO("x", 1)
	unterminated[len(unterminated)-1] = 'x'
	if err := validateMachOContainer(unterminated); err != nil {
		t.Fatalf("stdlib-compatible unterminated suffix rejected: %v", err)
	}
	if err := validateMachOContainerWithBudget(unterminated, testBoundsBudget(10, 10, 10, 0, 1<<20)); err == nil {
		t.Fatal("accepted unterminated symbol name exceeding remaining decoded-byte budget")
	}
}
