package axml

import (
	"encoding/binary"
	"slices"
)

// FilePaths returns the distinct string values of a resource ID across every
// configuration in a resources.arsc table. For file resources these are paths
// inside the APK. Values that are not strings are skipped.
func FilePaths(table []byte, id uint32) ([]string, error) {
	doc, _, err := nextChunk(table)
	if err != nil || doc.kind != chunkTable {
		return nil, ErrMalformed
	}
	var pool *stringPool
	var out []string
	for rest := doc.data[doc.header:]; len(rest) > 0; {
		var c chunk
		if c, rest, err = nextChunk(rest); err != nil {
			return nil, err
		}
		switch {
		case c.kind == chunkStringPool && pool == nil:
			if pool, err = parsePool(c); err != nil {
				return nil, err
			}
		case c.kind == chunkPackage:
			if len(c.data) < 12 {
				return nil, ErrMalformed
			}
			if binary.LittleEndian.Uint32(c.data[8:]) != id>>24 {
				continue
			}
			for body := c.data[c.header:]; len(body) > 0; {
				var t chunk
				if t, body, err = nextChunk(body); err != nil {
					return nil, err
				}
				if t.kind != chunkType {
					continue
				}
				index, ok, err := typeValue(t, uint8(id>>16), uint16(id))
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
				path, err := pool.get(index)
				if err != nil {
					return nil, err
				}
				if !slices.Contains(out, path) {
					out = append(out, path)
				}
			}
		}
	}
	return out, nil
}

// typeValue returns the string pool index of one entry in a ResTable_type.
func typeValue(c chunk, typeID uint8, entry uint16) (uint32, bool, error) {
	le := binary.LittleEndian
	if c.header < 20 {
		return 0, false, ErrMalformed
	}
	if c.data[8] != typeID {
		return 0, false, nil
	}
	flags, count, entries := c.data[9], uint64(le.Uint32(c.data[12:])), uint64(le.Uint32(c.data[16:]))
	width := uint64(4)
	sparse, short := flags&0x01 != 0, flags&0x02 != 0 && flags&0x01 == 0
	if short {
		width = 2
	}
	offsets := c.data[c.header:]
	if count*width > uint64(len(offsets)) {
		return 0, false, ErrMalformed
	}
	off, found := uint64(0), false
	switch {
	case sparse:
		for i := uint64(0); i < count; i++ {
			if le.Uint16(offsets[i*4:]) == entry {
				off, found = uint64(le.Uint16(offsets[i*4+2:]))*4, true
				break
			}
		}
	case uint64(entry) >= count:
	case short:
		if v := le.Uint16(offsets[uint64(entry)*2:]); v != 0xffff {
			off, found = uint64(v)*4, true
		}
	default:
		if v := le.Uint32(offsets[uint64(entry)*4:]); v != 0xffffffff {
			off, found = uint64(v), true
		}
	}
	if !found {
		return 0, false, nil
	}
	at := entries + off
	if at+8 > uint64(len(c.data)) {
		return 0, false, ErrMalformed
	}
	e := c.data[at:]
	entryFlags := le.Uint16(e[2:])
	if entryFlags&0x0008 != 0 { // compact entry: the value is inline
		return le.Uint32(e[4:]), entryFlags>>8 == valueString, nil
	}
	if entryFlags&0x0001 != 0 { // complex entry
		return 0, false, nil
	}
	size := uint64(le.Uint16(e))
	if size+8 > uint64(len(e)) {
		return 0, false, ErrMalformed
	}
	return le.Uint32(e[size+4:]), e[size+3] == valueString, nil
}
