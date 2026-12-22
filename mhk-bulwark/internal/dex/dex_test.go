package dex_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/dex"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/dex/dextest"
)

func sample() []byte {
	return dextest.Build(dextest.File{
		Strings: []string{"marker"},
		Classes: []dextest.Class{
			{Descriptor: "Lcom/example/A;", Methods: [][]dextest.Op{
				{dextest.ConstString(1, "loaded"), dextest.Invoke("Lcom/example/Missing;", "call", 0, 1), dextest.ReturnVoid()},
				{dextest.ReturnVoid()},
			}},
			{Descriptor: "Lcom/example/B;"},
		},
	})
}

// walk visits everything the package exposes and returns the first error.
func walk(data []byte) error {
	f, err := dex.Parse(data)
	if err != nil {
		return err
	}
	for i := uint32(0); i < f.NumStrings(); i++ {
		if _, err := f.String(i); err != nil {
			return err
		}
	}
	for i := uint32(0); i < f.NumMethods(); i++ {
		if _, err := f.Method(i); err != nil {
			return err
		}
	}
	for i := uint32(0); i < f.NumClasses(); i++ {
		c, err := f.Class(i)
		if err != nil {
			return err
		}
		err = f.EachCode(c, func(code dex.Code) error {
			for at := 0; at < code.Len(); {
				width, err := code.Width(at)
				if err != nil {
					return err
				}
				if width <= 0 || at+width > code.Len() {
					panic("instruction width outside the method")
				}
				at += width
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func TestParseSeparatesDefinedAndReferencedClasses(t *testing.T) {
	f, err := dex.Parse(sample())
	if err != nil {
		t.Fatal(err)
	}
	var defined []string
	bodies := 0
	for i := uint32(0); i < f.NumClasses(); i++ {
		c, err := f.Class(i)
		if err != nil {
			t.Fatal(err)
		}
		defined = append(defined, c.Descriptor)
		if err := f.EachCode(c, func(dex.Code) error { bodies++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if len(defined) != 2 || defined[0] != "Lcom/example/A;" || defined[1] != "Lcom/example/B;" || bodies != 2 {
		t.Fatalf("defined = %q, bodies = %d", defined, bodies)
	}
	m, err := f.Method(0)
	if err != nil || f.NumMethods() != 1 || m != (dex.Method{Class: "Lcom/example/Missing;", Name: "call"}) {
		t.Fatalf("method = %+v, %v", m, err)
	}
	if err := walk(sample()); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedInputIsRejected(t *testing.T) {
	put32 := func(off int, v uint32) func([]byte) []byte {
		return func(b []byte) []byte { binary.LittleEndian.PutUint32(b[off:], v); return b }
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"empty":                  func([]byte) []byte { return nil },
		"truncated header":       func(b []byte) []byte { return b[:0x6f] },
		"truncated body":         func(b []byte) []byte { return b[:len(b)-1] },
		"bad magic":              func(b []byte) []byte { b[0] = 'x'; return b },
		"container version":      func(b []byte) []byte { copy(b[4:], "041"); return b },
		"big endian":             put32(40, 0x78563412),
		"file size beyond input": put32(32, 0xffffffff),
		"huge string table":      put32(56, 0xffffffff),
		"string table offset":    put32(60, 0xfffffffc),
		"huge method table":      put32(88, 0x20000000),
		"huge class table":       put32(96, 0x08000000),
		"string data offset":     put32(0x70, 0xffffffff),
		"unterminated string": func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[0x70:], uint32(len(b)-1))
			b[len(b)-1] = 1
			return b
		},
		"unused opcode": func([]byte) []byte {
			return dextest.Build(dextest.File{Classes: []dextest.Class{{Descriptor: "LA;", Methods: [][]dextest.Op{{dextest.Raw(0x0073)}}}}})
		},
		"instruction past end": func([]byte) []byte {
			return dextest.Build(dextest.File{Classes: []dextest.Class{{Descriptor: "LA;", Methods: [][]dextest.Op{{dextest.Raw(0x006e)}}}}})
		},
		"payload past end": func([]byte) []byte {
			return dextest.Build(dextest.File{Classes: []dextest.Class{{Descriptor: "LA;", Methods: [][]dextest.Op{{dextest.Raw(0x0300, 0xffff, 0xffff, 0xffff)}}}}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := walk(mutate(sample())); err == nil {
				t.Fatal("malformed DEX was accepted")
			}
		})
	}
}

func TestAliasedTablesExhaustTheWorkBudget(t *testing.T) {
	long := make([]byte, 1<<16)
	for i := range long {
		long[i] = 'a'
	}
	var file dextest.File
	file.Strings = append(file.Strings, string(long))
	for i := range 2000 {
		file.Strings = append(file.Strings, string(rune('a'+i%26))+string(long[:i%7])+string(rune(0x100+i)))
	}
	b := dextest.Build(file)
	first := binary.LittleEndian.Uint32(b[0x70:])
	for i := range len(file.Strings) {
		binary.LittleEndian.PutUint32(b[0x70+4*i:], first)
	}
	if err := walk(b); !errors.Is(err, dex.ErrBudget) {
		t.Fatalf("error = %v, want the work budget", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample())
	f.Add(sample()[:0x80])
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		_ = walk(data)
	})
}
