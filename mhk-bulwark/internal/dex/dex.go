// Package dex reads the identifier tables and code units of Dalvik executables.
// Input is untrusted: every offset is checked, and one work budget per file
// bounds the cost of tables that alias the same bytes many times.
package dex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize   = 0x70
	maxTableRefs = 1 << 16
	maxTypeName  = 4096
)

var (
	ErrMalformed   = errors.New("malformed DEX")
	ErrUnsupported = errors.New("unsupported DEX version")
	ErrBudget      = errors.New("DEX work budget exceeded")
)

type table struct{ off, count uint32 }

// File is a parsed DEX header with bounds-checked tables. It is not safe for
// concurrent use because reads share the work budget.
type File struct {
	data    []byte
	strings table
	methods table
	classes table
	types   []string
	work    int64
}

// Class is one class the DEX defines, as opposed to merely references.
type Class struct {
	Descriptor string
	dataOff    uint32
}

// Method is one method_ids entry.
type Method struct {
	Class string
	Name  string
}

// Parse validates the header and tables and resolves all type descriptors.
func Parse(data []byte) (*File, error) {
	if len(data) < headerSize || string(data[:4]) != "dex\n" || data[7] != 0 {
		return nil, ErrMalformed
	}
	switch string(data[4:7]) {
	case "035", "036", "037", "038", "039", "040":
	default:
		return nil, ErrUnsupported
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(data[off:]) }
	if u32(40) != 0x12345678 {
		return nil, ErrMalformed
	}
	size := u32(32)
	if size < headerSize || uint64(size) > uint64(len(data)) {
		return nil, fmt.Errorf("%w: truncated file", ErrMalformed)
	}
	data = data[:size]
	f := &File{data: data, work: 32*int64(len(data)) + 1<<20}
	types := table{off: u32(68), count: u32(64)}
	f.strings = table{off: u32(60), count: u32(56)}
	f.methods = table{off: u32(92), count: u32(88)}
	f.classes = table{off: u32(100), count: u32(96)}
	if !f.fits(f.strings, 4) || !f.fits(types, 4) || !f.fits(f.methods, 8) || !f.fits(f.classes, 32) {
		return nil, fmt.Errorf("%w: table out of bounds", ErrMalformed)
	}
	if types.count > maxTableRefs || f.methods.count > maxTableRefs || f.classes.count > maxTableRefs {
		return nil, fmt.Errorf("%w: table too large", ErrMalformed)
	}
	f.types = make([]string, types.count)
	for i := range f.types {
		name, err := f.String(u32(int(types.off) + i*4))
		if err != nil {
			return nil, err
		}
		if len(name) > maxTypeName {
			return nil, fmt.Errorf("%w: type descriptor too long", ErrMalformed)
		}
		f.types[i] = string(name)
	}
	return f, nil
}

func (f *File) fits(t table, entry uint64) bool {
	return t.count == 0 || uint64(t.off)+uint64(t.count)*entry <= uint64(len(f.data))
}

func (f *File) spend(n int) error {
	f.work -= int64(n) + 1
	if f.work < 0 {
		return ErrBudget
	}
	return nil
}

func (f *File) u16(off uint32) uint16 { return binary.LittleEndian.Uint16(f.data[off:]) }
func (f *File) u32(off uint32) uint32 { return binary.LittleEndian.Uint32(f.data[off:]) }

func (f *File) uleb(off uint64) (uint32, uint64, error) {
	var value uint32
	for i := 0; i < 5; i++ {
		if off >= uint64(len(f.data)) {
			return 0, 0, ErrMalformed
		}
		b := f.data[off]
		off++
		value |= uint32(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return value, off, nil
		}
	}
	return 0, 0, ErrMalformed
}

func (f *File) NumStrings() uint32 { return f.strings.count }
func (f *File) NumMethods() uint32 { return f.methods.count }
func (f *File) NumClasses() uint32 { return f.classes.count }

// String returns the raw modified UTF-8 bytes of a string_ids entry. The slice
// aliases the input.
func (f *File) String(i uint32) ([]byte, error) {
	if i >= f.strings.count {
		return nil, fmt.Errorf("%w: string index", ErrMalformed)
	}
	_, start, err := f.uleb(uint64(f.u32(f.strings.off + i*4)))
	if err != nil {
		return nil, err
	}
	n := bytes.IndexByte(f.data[start:], 0)
	if n < 0 {
		return nil, fmt.Errorf("%w: unterminated string", ErrMalformed)
	}
	if err := f.spend(n); err != nil {
		return nil, err
	}
	return f.data[start : start+uint64(n)], nil
}

// Method resolves a method_ids entry.
func (f *File) Method(i uint32) (Method, error) {
	if i >= f.methods.count {
		return Method{}, fmt.Errorf("%w: method index", ErrMalformed)
	}
	off := f.methods.off + i*8
	class := f.u16(off)
	if int(class) >= len(f.types) {
		return Method{}, fmt.Errorf("%w: method class", ErrMalformed)
	}
	name, err := f.String(f.u32(off + 4))
	if err != nil {
		return Method{}, err
	}
	return Method{Class: f.types[class], Name: string(name)}, nil
}

// Class resolves a class_defs entry.
func (f *File) Class(i uint32) (Class, error) {
	if i >= f.classes.count {
		return Class{}, fmt.Errorf("%w: class index", ErrMalformed)
	}
	off := f.classes.off + i*32
	idx := f.u32(off)
	if uint64(idx) >= uint64(len(f.types)) {
		return Class{}, fmt.Errorf("%w: class type", ErrMalformed)
	}
	return Class{Descriptor: f.types[idx], dataOff: f.u32(off + 24)}, nil
}

// EachCode calls visit with the code units of every method body in c. The first
// error stops the walk.
func (f *File) EachCode(c Class, visit func(Code) error) error {
	if c.dataOff == 0 {
		return nil
	}
	off := uint64(c.dataOff)
	next := func() (uint32, error) {
		v, n, err := f.uleb(off)
		if err != nil {
			return 0, err
		}
		off = n
		return v, f.spend(0)
	}
	var counts [4]uint32
	for i := range counts {
		v, err := next()
		if err != nil {
			return err
		}
		counts[i] = v
	}
	for n := uint64(counts[0]) + uint64(counts[1]); n > 0; n-- {
		for range 2 {
			if _, err := next(); err != nil {
				return err
			}
		}
	}
	for n := uint64(counts[2]) + uint64(counts[3]); n > 0; n-- {
		var codeOff uint32
		for range 3 {
			v, err := next()
			if err != nil {
				return err
			}
			codeOff = v
		}
		if codeOff == 0 {
			continue
		}
		code, err := f.code(codeOff)
		if err != nil {
			return err
		}
		if err := visit(code); err != nil {
			return err
		}
	}
	return nil
}

func (f *File) code(off uint32) (Code, error) {
	start := uint64(off) + 16
	if start > uint64(len(f.data)) {
		return nil, fmt.Errorf("%w: code item", ErrMalformed)
	}
	size := uint64(f.u32(off+12)) * 2
	if start+size > uint64(len(f.data)) {
		return nil, fmt.Errorf("%w: code item", ErrMalformed)
	}
	if err := f.spend(int(size)); err != nil {
		return nil, err
	}
	return Code(f.data[start : start+size]), nil
}
