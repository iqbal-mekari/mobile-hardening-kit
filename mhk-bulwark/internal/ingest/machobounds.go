package ingest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	machMaxFatArchitectures = 128
	machMaxLoadCommands     = 65536
	machMaxSymbols          = 1_000_000
	machMaxIndirectSymbols  = 1_000_000
	machMaxRelocations      = 1_000_000
	machMaxSymbolNameBytes  = 64 << 20
	machMaxParserTableBytes = 64 << 20
)

type machBoundsBudget struct {
	maxSymbols, maxIndirectSymbols, maxRelocations uint64
	maxSymbolNameBytes, maxParserTableBytes        uint64
	symbols, indirectSymbols, relocations          uint64
	symbolNameBytes, parserTableBytes              uint64
}

func defaultMachBoundsBudget() *machBoundsBudget {
	return &machBoundsBudget{
		maxSymbols: machMaxSymbols, maxIndirectSymbols: machMaxIndirectSymbols,
		maxRelocations: machMaxRelocations, maxSymbolNameBytes: machMaxSymbolNameBytes,
		maxParserTableBytes: machMaxParserTableBytes,
	}
}

func (budget *machBoundsBudget) addParserTableBytes(size uint64) error {
	if size > budget.maxParserTableBytes-budget.parserTableBytes {
		return errors.New("Mach-O parser table bytes exceed limit")
	}
	budget.parserTableBytes += size
	return nil
}

// validateMachOContainer bounds untrusted counts and offsets before debug/macho
// allocates load-command and section slices.
func validateMachOContainer(b []byte) error {
	return validateMachOContainerWithBudget(b, defaultMachBoundsBudget())
}

func validateMachOContainerWithBudget(b []byte, budget *machBoundsBudget) error {
	if len(b) < 4 {
		return errors.New("truncated Mach-O magic")
	}
	var fatOrder binary.ByteOrder
	fat64 := false
	switch {
	case bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbe}):
		fatOrder = binary.BigEndian
	case bytes.Equal(b[:4], []byte{0xbe, 0xba, 0xfe, 0xca}):
		fatOrder = binary.LittleEndian
	case bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbf}):
		fatOrder = binary.BigEndian
		fat64 = true
	case bytes.Equal(b[:4], []byte{0xbf, 0xba, 0xfe, 0xca}):
		fatOrder = binary.LittleEndian
		fat64 = true
	default:
		return validateThinMachO(b, budget)
	}
	if len(b) < 8 {
		return errors.New("truncated fat Mach-O header")
	}
	count := fatOrder.Uint32(b[4:8])
	if count == 0 || count > machMaxFatArchitectures {
		return errors.New("invalid fat Mach-O architecture count")
	}
	entrySize := uint64(20)
	if fat64 {
		entrySize = 32
	}
	tableEnd := uint64(8) + uint64(count)*entrySize
	if tableEnd > uint64(len(b)) {
		return errors.New("fat Mach-O architecture table out of bounds")
	}
	var ranges [][2]uint64
	for n := uint32(0); n < count; n++ {
		off := uint64(8) + uint64(n)*entrySize
		var start, size uint64
		if fat64 {
			start = fatOrder.Uint64(b[off+8 : off+16])
			size = fatOrder.Uint64(b[off+16 : off+24])
		} else {
			start = uint64(fatOrder.Uint32(b[off+8 : off+12]))
			size = uint64(fatOrder.Uint32(b[off+12 : off+16]))
		}
		if size == 0 || start < tableEnd || start > uint64(len(b)) || size > uint64(len(b))-start {
			return errors.New("fat Mach-O slice outside file")
		}
		end := start + size
		for _, r := range ranges {
			if start < r[1] && r[0] < end {
				return errors.New("overlapping fat Mach-O slices")
			}
		}
		ranges = append(ranges, [2]uint64{start, end})
		if err := validateThinMachO(b[start:end], budget); err != nil {
			return fmt.Errorf("invalid fat Mach-O slice: %w", err)
		}
	}
	return nil
}
func (budget *machBoundsBudget) addRelocations(offset, count, total uint64) error {
	if count == 0 {
		return nil
	}
	if count > budget.maxRelocations-budget.relocations {
		return errors.New("Mach-O relocation count exceeds limit")
	}
	if !rangeOK(offset, count*8, total) {
		return errors.New("Mach-O relocation table outside file")
	}
	if err := budget.addParserTableBytes(count * 8); err != nil {
		return err
	}
	budget.relocations += count
	return nil
}
func (budget *machBoundsBudget) addIndirectSymbolCount(count uint64) error {
	if count > budget.maxIndirectSymbols-budget.indirectSymbols {
		return errors.New("Mach-O indirect symbol count exceeds limit")
	}
	budget.indirectSymbols += count
	return nil
}

func (budget *machBoundsBudget) addSymbols(b []byte, order binary.ByteOrder, symoff, nsyms, stroff, strsize, entry uint64) error {
	if nsyms > budget.maxSymbols-budget.symbols {
		return errors.New("Mach-O symbol count exceeds limit")
	}
	if !rangeOK(symoff, nsyms*entry, uint64(len(b))) || !rangeOK(stroff, strsize, uint64(len(b))) {
		return errors.New("Mach-O symbol table outside file")
	}
	if err := budget.addParserTableBytes(nsyms*entry + strsize); err != nil {
		return err
	}
	stringsTable := b[stroff : stroff+strsize]
	for i := uint64(0); i < nsyms; i++ {
		symbol := b[symoff+i*entry : symoff+(i+1)*entry]
		stringIndex := uint64(order.Uint32(symbol[:4]))
		if stringIndex >= strsize {
			return errors.New("Mach-O symbol string index outside table")
		}
		remaining := budget.maxSymbolNameBytes - budget.symbolNameBytes
		available := strsize - stringIndex
		scanLimit := remaining + 1
		if scanLimit > available {
			scanLimit = available
		}
		nameLength := bytes.IndexByte(stringsTable[stringIndex:stringIndex+scanLimit], 0)
		if nameLength < 0 {
			if scanLimit < available || available > remaining {
				return errors.New("Mach-O symbol names exceed limit")
			}
			nameLength = int(available)
		} else if uint64(nameLength) > remaining {
			return errors.New("Mach-O symbol names exceed limit")
		}
		budget.symbolNameBytes += uint64(nameLength)
	}
	budget.symbols += nsyms
	return nil
}
func validateThinMachO(b []byte, budget *machBoundsBudget) error {
	if len(b) < 4 {
		return errors.New("truncated Mach-O header")
	}
	var order binary.ByteOrder
	is64 := false
	switch {
	case bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xce}):
		order = binary.BigEndian
	case bytes.Equal(b[:4], []byte{0xce, 0xfa, 0xed, 0xfe}):
		order = binary.LittleEndian
	case bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}):
		order = binary.BigEndian
		is64 = true
	case bytes.Equal(b[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}):
		order = binary.LittleEndian
		is64 = true
	default:
		return errors.New("invalid Mach-O magic")
	}
	headerSize := uint64(28)
	if is64 {
		headerSize = 32
	}
	if uint64(len(b)) < headerSize {
		return errors.New("truncated Mach-O header")
	}
	ncmd := order.Uint32(b[16:20])
	sizeofcmds := uint64(order.Uint32(b[20:24]))
	if ncmd > machMaxLoadCommands || sizeofcmds > uint64(len(b))-headerSize {
		return errors.New("Mach-O load-command table out of bounds")
	}
	if err := budget.addParserTableBytes(sizeofcmds); err != nil {
		return err
	}
	limit := headerSize + sizeofcmds
	pos := headerSize
	hasSymtab, hasDysymtab := false, false
	for n := uint32(0); n < ncmd; n++ {
		if pos+8 > limit {
			return errors.New("truncated Mach-O load command")
		}
		cmd := order.Uint32(b[pos : pos+4])
		size := uint64(order.Uint32(b[pos+4 : pos+8]))
		if size < 8 || size > limit-pos {
			return errors.New("invalid Mach-O load-command size")
		}
		c := b[pos : pos+size]
		switch cmd & 0x7fffffff {
		case 0x2: // LC_SYMTAB
			if hasSymtab {
				return errors.New("duplicate Mach-O symbol table command")
			}
			hasSymtab = true
			if size < 24 {
				return errors.New("truncated Mach-O symbol table command")
			}
			symoff, nsyms, stroff, strsize := uint64(order.Uint32(c[8:12])), uint64(order.Uint32(c[12:16])), uint64(order.Uint32(c[16:20])), uint64(order.Uint32(c[20:24]))
			entry := uint64(12)
			if is64 {
				entry = 16
			}
			if err := budget.addSymbols(b, order, symoff, nsyms, stroff, strsize, entry); err != nil {
				return err
			}
		case 0xb: // LC_DYSYMTAB
			if hasDysymtab {
				return errors.New("duplicate Mach-O dynamic symbol table command")
			}
			hasDysymtab = true
			if size < 80 {
				return errors.New("truncated Mach-O dynamic symbol table command")
			}
			off, n := uint64(order.Uint32(c[56:60])), uint64(order.Uint32(c[60:64]))
			if err := budget.addIndirectSymbolCount(n); err != nil {
				return err
			}
			if !rangeOK(off, n*4, uint64(len(b))) {
				return errors.New("Mach-O indirect symbol table outside file")
			}
			if err := budget.addParserTableBytes(n * 4); err != nil {
				return err
			}
		case 0x1: // LC_SEGMENT
			if size < 56 {
				return errors.New("truncated Mach-O segment command")
			}
			off, filesize := uint64(order.Uint32(c[32:36])), uint64(order.Uint32(c[36:40]))
			sections := uint64(order.Uint32(c[48:52]))
			if sections > (size-56)/68 || !rangeOK(off, filesize, uint64(len(b))) {
				return errors.New("Mach-O segment bounds invalid")
			}
			for i := uint64(0); i < sections; i++ {
				section := c[56+i*68 : 56+(i+1)*68]
				reloff := uint64(order.Uint32(section[48:52]))
				nreloc := uint64(order.Uint32(section[52:56]))
				if err := budget.addRelocations(reloff, nreloc, uint64(len(b))); err != nil {
					return err
				}
			}
		case 0x19: // LC_SEGMENT_64
			if size < 72 {
				return errors.New("truncated Mach-O 64-bit segment command")
			}
			off, filesize := order.Uint64(c[40:48]), order.Uint64(c[48:56])
			sections := uint64(order.Uint32(c[64:68]))
			if sections > (size-72)/80 || !rangeOK(off, filesize, uint64(len(b))) {
				return errors.New("Mach-O 64-bit segment bounds invalid")
			}
			for i := uint64(0); i < sections; i++ {
				section := c[72+i*80 : 72+(i+1)*80]
				reloff := uint64(order.Uint32(section[56:60]))
				nreloc := uint64(order.Uint32(section[60:64]))
				if err := budget.addRelocations(reloff, nreloc, uint64(len(b))); err != nil {
					return err
				}
			}
		case 0x1d, 0x26, 0x29, 0x2b, 0x2e, 0x33, 0x34:
			if size < 16 {
				return errors.New("truncated Mach-O linkedit data command")
			}
			off, length := uint64(order.Uint32(c[8:12])), uint64(order.Uint32(c[12:16]))
			if !rangeOK(off, length, uint64(len(b))) {
				return errors.New("Mach-O linkedit data outside file")
			}
		}
		pos += size
	}
	if pos != limit {
		return errors.New("Mach-O load-command byte count mismatch")
	}
	return nil
}
func rangeOK(off, length, total uint64) bool { return off <= total && length <= total-off }
