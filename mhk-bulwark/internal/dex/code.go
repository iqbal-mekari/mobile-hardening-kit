package dex

import (
	"encoding/binary"
	"fmt"
)

// Code is the little-endian code unit array of one method.
type Code []byte

func (c Code) Len() int          { return len(c) / 2 }
func (c Code) Unit(i int) uint16 { return binary.LittleEndian.Uint16(c[i*2:]) }

// widths holds the size in code units of each opcode in the Dalvik bytecode
// specification; zero marks an unused opcode.
var widths = func() (w [256]uint8) {
	set := func(from, to int, n uint8) {
		for i := from; i <= to; i++ {
			w[i] = n
		}
	}
	set(0x00, 0x12, 1)
	w[0x02], w[0x05], w[0x08] = 2, 2, 2
	w[0x03], w[0x06], w[0x09] = 3, 3, 3
	w[0x13], w[0x14], w[0x15] = 2, 3, 2
	w[0x16], w[0x17], w[0x18], w[0x19] = 2, 3, 5, 2
	w[0x1a], w[0x1b], w[0x1c] = 2, 3, 2
	set(0x1d, 0x1e, 1)
	set(0x1f, 0x20, 2)
	w[0x21] = 1
	set(0x22, 0x23, 2)
	set(0x24, 0x26, 3)
	set(0x27, 0x28, 1)
	w[0x29] = 2
	set(0x2a, 0x2c, 3)
	set(0x2d, 0x3d, 2)
	set(0x44, 0x6d, 2)
	set(0x6e, 0x72, 3)
	set(0x74, 0x78, 3)
	set(0x7b, 0x8f, 1)
	set(0x90, 0xaf, 2)
	set(0xb0, 0xcf, 1)
	set(0xd0, 0xe2, 2)
	set(0xfa, 0xfb, 4)
	set(0xfc, 0xfd, 3)
	set(0xfe, 0xff, 2)
	return w
}()

// Width returns the size of the instruction or data payload at unit i.
func (c Code) Width(i int) (int, error) {
	left := c.Len() - i
	if left <= 0 {
		return 0, fmt.Errorf("%w: instruction offset", ErrMalformed)
	}
	unit := c.Unit(i)
	width := uint64(widths[unit&0xff])
	if unit == 0x0100 || unit == 0x0200 || unit == 0x0300 {
		if left < 2 {
			return 0, fmt.Errorf("%w: payload", ErrMalformed)
		}
		size := uint64(c.Unit(i + 1))
		switch unit {
		case 0x0100:
			width = size*2 + 4
		case 0x0200:
			width = size*4 + 2
		default:
			if left < 4 {
				return 0, fmt.Errorf("%w: payload", ErrMalformed)
			}
			elements := uint64(c.Unit(i+2)) | uint64(c.Unit(i+3))<<16
			width = (size*elements+1)/2 + 4
		}
	}
	if width == 0 || width > uint64(left) {
		return 0, fmt.Errorf("%w: instruction", ErrMalformed)
	}
	return int(width), nil
}
