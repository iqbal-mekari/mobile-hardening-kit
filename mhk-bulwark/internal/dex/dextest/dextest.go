// Package dextest assembles small synthetic DEX files for tests. The output has
// the tables that package dex reads and is not loadable by Android.
package dextest

import "encoding/binary"

type Class struct {
	Descriptor string
	// Methods holds one instruction list per method body.
	Methods [][]Op
}

type File struct {
	Classes []Class
	Strings []string
}

// Op emits code units once string and method indexes can be assigned.
type Op func(*assembler) []uint16

func Raw(units ...uint16) Op { return func(*assembler) []uint16 { return units } }

func ReturnVoid() Op { return Raw(0x000e) }

func Const16(register uint8, value int16) Op {
	return Raw(0x13|uint16(register)<<8, uint16(value))
}

func ConstString(register uint8, value string) Op {
	return func(a *assembler) []uint16 {
		return []uint16{0x1a | uint16(register)<<8, uint16(a.str(value))}
	}
}

// Invoke emits invoke-virtual with up to four registers.
func Invoke(class, name string, registers ...uint8) Op {
	return func(a *assembler) []uint16 {
		var args uint16
		for i, r := range registers {
			args |= uint16(r&0xf) << (4 * i)
		}
		return []uint16{0x6e | uint16(len(registers))<<12, uint16(a.method(class, name)), args}
	}
}

// InvokeRange emits invoke-virtual/range.
func InvokeRange(class, name string, first uint16, count uint8) Op {
	return func(a *assembler) []uint16 {
		return []uint16{0x74 | uint16(count)<<8, uint16(a.method(class, name)), first}
	}
}

type assembler struct {
	strings []string
	index   map[string]int
	types   []int
	typeIDs map[string]int
	methods [][2]int
	calls   map[string]int
}

func (a *assembler) str(s string) int {
	if i, ok := a.index[s]; ok {
		return i
	}
	a.index[s] = len(a.strings)
	a.strings = append(a.strings, s)
	return a.index[s]
}

func (a *assembler) typ(s string) int {
	if i, ok := a.typeIDs[s]; ok {
		return i
	}
	a.typeIDs[s] = len(a.types)
	a.types = append(a.types, a.str(s))
	return a.typeIDs[s]
}

func (a *assembler) method(class, name string) int {
	key := class + name
	if i, ok := a.calls[key]; ok {
		return i
	}
	a.calls[key] = len(a.methods)
	a.methods = append(a.methods, [2]int{a.typ(class), a.str(name)})
	return a.calls[key]
}

func uleb(b []byte, v uint32) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func Build(f File) []byte {
	a := &assembler{index: map[string]int{}, typeIDs: map[string]int{}, calls: map[string]int{}}
	for _, s := range f.Strings {
		a.str(s)
	}
	bodies := make([][][]uint16, len(f.Classes))
	for i, c := range f.Classes {
		a.typ(c.Descriptor)
		for _, ops := range c.Methods {
			var units []uint16
			for _, op := range ops {
				units = append(units, op(a)...)
			}
			bodies[i] = append(bodies[i], units)
		}
	}
	le := binary.LittleEndian
	stringIDs := 0x70
	typeIDs := stringIDs + 4*len(a.strings)
	methodIDs := typeIDs + 4*len(a.types)
	classDefs := methodIDs + 8*len(a.methods)
	b := make([]byte, classDefs+32*len(f.Classes))
	copy(b, "dex\n035\x00")
	le.PutUint32(b[36:], 0x70)
	le.PutUint32(b[40:], 0x12345678)
	for i, v := range []int{len(a.strings), stringIDs, len(a.types), typeIDs, 0, 0, 0, 0, len(a.methods), methodIDs, len(f.Classes), classDefs} {
		le.PutUint32(b[56+4*i:], uint32(v))
	}
	for i, s := range a.strings {
		le.PutUint32(b[stringIDs+4*i:], uint32(len(b)))
		b = append(append(uleb(b, uint32(len(s))), s...), 0)
	}
	for i, t := range a.types {
		le.PutUint32(b[typeIDs+4*i:], uint32(t))
	}
	for i, m := range a.methods {
		le.PutUint16(b[methodIDs+8*i:], uint16(m[0]))
		le.PutUint32(b[methodIDs+8*i+4:], uint32(m[1]))
	}
	for i, c := range f.Classes {
		var offsets []int
		for _, units := range bodies[i] {
			for len(b)%4 != 0 {
				b = append(b, 0)
			}
			offsets = append(offsets, len(b))
			b = append(b, make([]byte, 12)...)
			b = le.AppendUint32(b, uint32(len(units)))
			for _, u := range units {
				b = le.AppendUint16(b, u)
			}
		}
		def := classDefs + 32*i
		le.PutUint32(b[def:], uint32(a.typeIDs[c.Descriptor]))
		le.PutUint32(b[def+24:], uint32(len(b)))
		b = uleb(uleb(uleb(uleb(b, 0), 0), uint32(len(offsets))), 0)
		for _, off := range offsets {
			b = uleb(uleb(uleb(b, 0), 1), uint32(off))
		}
	}
	le.PutUint32(b[32:], uint32(len(b)))
	return b
}
