// Package axml decodes compiled Android XML and looks up file resources in
// resources.arsc. Input is untrusted: chunks are bounds-checked and the tree
// size, depth and decoded text are capped.
package axml

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	chunkStringPool = 0x0001
	chunkTable      = 0x0002
	chunkXML        = 0x0003
	chunkStartElem  = 0x0102
	chunkEndElem    = 0x0103
	chunkText       = 0x0104
	chunkPackage    = 0x0200
	chunkType       = 0x0201

	valueReference = 0x01
	valueString    = 0x03
	valueIntDec    = 0x10
	valueIntBool   = 0x12

	noString = 0xffffffff
	maxDepth = 64
	maxNodes = 100000
	maxText  = 16 << 20
	maxNode  = 64 << 10

	androidNamespace = "http://schemas.android.com/apk/res/android"
)

var ErrMalformed = errors.New("malformed compiled Android XML")

// Node is one element. Attrs holds the attributes without a namespace and
// AndroidAttrs those of the Android namespace; any others are dropped. As on
// the platform, the first of two attributes with the same name counts.
type Node struct {
	Name         string
	Attrs        map[string]string
	AndroidAttrs map[string]string
	Text         string
	Children     []*Node
}

func (n *Node) setAttr(namespace, name, value string) {
	attrs := &n.Attrs
	switch namespace {
	case "":
	case androidNamespace:
		attrs = &n.AndroidAttrs
	default:
		return
	}
	if *attrs == nil {
		*attrs = map[string]string{}
	}
	if _, duplicate := (*attrs)[name]; !duplicate {
		(*attrs)[name] = value
	}
}

type builder struct {
	root   *Node
	stack  []*Node
	nodes  int
	closed bool
}

func (b *builder) start(n *Node) error {
	b.nodes++
	if b.closed || len(b.stack) >= maxDepth || b.nodes > maxNodes {
		return ErrMalformed
	}
	if b.root == nil {
		b.root = n
	} else {
		parent := b.stack[len(b.stack)-1]
		parent.Children = append(parent.Children, n)
	}
	b.stack = append(b.stack, n)
	return nil
}

func (b *builder) end() error {
	if len(b.stack) == 0 {
		return ErrMalformed
	}
	b.stack = b.stack[:len(b.stack)-1]
	b.closed = len(b.stack) == 0
	return nil
}

func (b *builder) text(s string) error {
	if len(b.stack) == 0 {
		return nil
	}
	n := b.stack[len(b.stack)-1]
	if len(n.Text)+len(s) > maxNode {
		return ErrMalformed
	}
	n.Text += s
	return nil
}

func (b *builder) finish() (*Node, error) {
	if !b.closed {
		return nil, ErrMalformed
	}
	return b.root, nil
}

// Parse decodes compiled XML, or plain XML text when the input is not compiled.
func Parse(data []byte) (*Node, error) {
	if len(data) >= 4 && binary.LittleEndian.Uint16(data) == chunkXML {
		return parseBinary(data)
	}
	return parseText(data)
}

func parseText(data []byte) (*Node, error) {
	var b builder
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return b.finish()
		}
		if err != nil {
			return nil, ErrMalformed
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &Node{Name: t.Name.Local}
			for _, a := range t.Attr {
				n.setAttr(a.Name.Space, a.Name.Local, a.Value)
			}
			err = b.start(n)
		case xml.EndElement:
			err = b.end()
		case xml.CharData:
			err = b.text(string(t))
		}
		if err != nil {
			return nil, err
		}
	}
}

type chunk struct {
	kind   uint16
	header uint16
	data   []byte
}

func nextChunk(data []byte) (chunk, []byte, error) {
	if len(data) < 8 {
		return chunk{}, nil, ErrMalformed
	}
	c := chunk{kind: binary.LittleEndian.Uint16(data), header: binary.LittleEndian.Uint16(data[2:])}
	size := binary.LittleEndian.Uint32(data[4:])
	if c.header < 8 || uint64(size) < uint64(c.header) || uint64(size) > uint64(len(data)) {
		return chunk{}, nil, ErrMalformed
	}
	c.data = data[:size]
	return c, data[size:], nil
}

type stringPool struct {
	offsets []byte
	strings []byte
	count   uint32
	utf8    bool
	budget  int
}

func parsePool(c chunk) (*stringPool, error) {
	if c.header < 28 {
		return nil, ErrMalformed
	}
	le := binary.LittleEndian
	count, flags, start := le.Uint32(c.data[8:]), le.Uint32(c.data[16:]), le.Uint32(c.data[20:])
	if uint64(c.header)+uint64(count)*4 > uint64(len(c.data)) || uint64(start) > uint64(len(c.data)) {
		return nil, ErrMalformed
	}
	return &stringPool{
		offsets: c.data[c.header:], strings: c.data[start:], count: count,
		utf8: flags&0x100 != 0, budget: maxText,
	}, nil
}

func (p *stringPool) get(i uint32) (string, error) {
	if p == nil || i >= p.count {
		return "", ErrMalformed
	}
	off := binary.LittleEndian.Uint32(p.offsets[i*4:])
	if uint64(off) > uint64(len(p.strings)) {
		return "", ErrMalformed
	}
	b := p.strings[off:]
	if p.utf8 {
		var n int
		for range 2 { // UTF-16 length, then byte length
			if len(b) < 2 {
				return "", ErrMalformed
			}
			n, b = int(b[0]), b[1:]
			if n&0x80 != 0 {
				n, b = (n&0x7f)<<8|int(b[0]), b[1:]
			}
		}
		if n > len(b) || !p.spend(n) {
			return "", ErrMalformed
		}
		return string(b[:n]), nil
	}
	if len(b) < 2 {
		return "", ErrMalformed
	}
	n := int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	if n&0x8000 != 0 {
		if len(b) < 2 {
			return "", ErrMalformed
		}
		n, b = (n&0x7fff)<<16|int(binary.LittleEndian.Uint16(b)), b[2:]
	}
	if n > len(b)/2 || !p.spend(n*2) {
		return "", ErrMalformed
	}
	units := make([]uint16, n)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(units)), nil
}

func (p *stringPool) spend(n int) bool {
	p.budget -= n + 1
	return p.budget >= 0
}

func parseBinary(data []byte) (*Node, error) {
	doc, _, err := nextChunk(data)
	if err != nil {
		return nil, err
	}
	var b builder
	var pool *stringPool
	for rest := doc.data[doc.header:]; len(rest) > 0; {
		var c chunk
		if c, rest, err = nextChunk(rest); err != nil {
			return nil, err
		}
		switch c.kind {
		case chunkStringPool:
			if pool == nil {
				pool, err = parsePool(c)
			}
		case chunkStartElem:
			var n *Node
			if n, err = parseElement(c, pool); err == nil {
				err = b.start(n)
			}
		case chunkEndElem:
			err = b.end()
		case chunkText:
			body := c.data[c.header:]
			if len(body) < 4 {
				return nil, ErrMalformed
			}
			var s string
			if s, err = pool.get(binary.LittleEndian.Uint32(body)); err == nil {
				err = b.text(s)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return b.finish()
}

func parseElement(c chunk, pool *stringPool) (*Node, error) {
	body := c.data[c.header:]
	if len(body) < 20 {
		return nil, ErrMalformed
	}
	le := binary.LittleEndian
	name, err := pool.get(le.Uint32(body[4:]))
	if err != nil {
		return nil, err
	}
	start, size, count := int(le.Uint16(body[8:])), int(le.Uint16(body[10:])), int(le.Uint16(body[12:]))
	if size < 20 || start+size*count > len(body) {
		return nil, ErrMalformed
	}
	n := &Node{Name: name}
	for i := range count {
		a := body[start+i*size:]
		key, err := pool.get(le.Uint32(a[4:]))
		if err != nil {
			return nil, err
		}
		namespace, value := "", ""
		if ns := le.Uint32(a); ns != noString {
			if namespace, err = pool.get(ns); err != nil {
				return nil, err
			}
		}
		raw, kind, bits := le.Uint32(a[8:]), a[15], le.Uint32(a[16:])
		switch {
		case kind == valueString:
			value, err = pool.get(bits)
		case kind == valueIntBool:
			value = strconv.FormatBool(bits != 0)
		case kind == valueReference:
			value = "@0x" + strings.ToLower(strconv.FormatUint(uint64(bits), 16))
		case raw != noString:
			value, err = pool.get(raw)
		case kind == valueIntDec:
			value = strconv.Itoa(int(int32(bits)))
		default:
			value = "0x" + strconv.FormatUint(uint64(bits), 16)
		}
		if err != nil {
			return nil, err
		}
		n.setAttr(namespace, key, value)
	}
	return n, nil
}
