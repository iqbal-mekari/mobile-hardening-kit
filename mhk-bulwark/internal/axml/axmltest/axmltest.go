// Package axmltest encodes compiled Android XML and resource tables for tests.
package axmltest

import (
	"encoding/binary"
	"slices"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml"
)

var le = binary.LittleEndian

const none = 0xffffffff

func chunk(kind, header uint16, body []byte) []byte {
	b := le.AppendUint16(nil, kind)
	b = le.AppendUint16(b, header)
	b = le.AppendUint32(b, uint32(8+len(body)))
	return append(b, body...)
}

type pool struct{ values []string }

func (p *pool) add(s string) uint32 {
	if i := slices.Index(p.values, s); i >= 0 {
		return uint32(i)
	}
	p.values = append(p.values, s)
	return uint32(len(p.values) - 1)
}

func (p *pool) encode(utf8 bool) []byte {
	var offsets, data []byte
	for _, s := range p.values {
		offsets = le.AppendUint32(offsets, uint32(len(data)))
		if utf8 {
			for range 2 {
				if len(s) > 0x7f {
					data = append(data, byte(len(s)>>8)|0x80)
				}
				data = append(data, byte(len(s)))
			}
			data = append(append(data, s...), 0)
			continue
		}
		data = le.AppendUint16(data, uint16(len(s)))
		for _, r := range []byte(s) {
			data = le.AppendUint16(data, uint16(r))
		}
		data = le.AppendUint16(data, 0)
	}
	flags := uint32(0)
	if utf8 {
		flags = 0x100
	}
	var b []byte
	for _, v := range []uint32{uint32(len(p.values)), 0, flags, uint32(28 + len(offsets)), 0} {
		b = le.AppendUint32(b, v)
	}
	return chunk(0x0001, 28, append(append(b, offsets...), data...))
}

// XML compiles a tree. ASCII strings only; attribute values "true" and "false"
// are stored as typed booleans.
func XML(root *axml.Node, utf8 bool) []byte {
	var p pool
	var body []byte
	var visit func(*axml.Node)
	visit = func(n *axml.Node) {
		start := le.AppendUint32(nil, 1)
		start = le.AppendUint32(start, none)
		start = le.AppendUint32(start, none)
		start = le.AppendUint32(start, p.add(n.Name))
		for _, v := range []uint16{20, 20, uint16(len(n.Attrs) + len(n.AndroidAttrs)), 0, 0, 0} {
			start = le.AppendUint16(start, v)
		}
		attribute := func(ns uint32, key, value string) {
			raw, kind, bits := uint32(none), uint32(0x12), uint32(0)
			switch value {
			case "true":
				bits = none
			case "false":
			default:
				raw, kind = p.add(value), 0x03
				bits = raw
			}
			for _, v := range []uint32{ns, p.add(key), raw, 8 | kind<<24, bits} {
				start = le.AppendUint32(start, v)
			}
		}
		for key, value := range n.Attrs {
			attribute(none, key, value)
		}
		for key, value := range n.AndroidAttrs {
			attribute(p.add("http://schemas.android.com/apk/res/android"), key, value)
		}
		body = append(body, chunk(0x0102, 16, append(le.AppendUint32(nil, 1), start[4:]...))...)
		if n.Text != "" {
			var text []byte
			for _, v := range []uint32{1, none, p.add(n.Text), 8, 0} {
				text = le.AppendUint32(text, v)
			}
			body = append(body, chunk(0x0104, 16, text)...)
		}
		for _, c := range n.Children {
			visit(c)
		}
		var end []byte
		for _, v := range []uint32{1, none, none, p.add(n.Name)} {
			end = le.AppendUint32(end, v)
		}
		body = append(body, chunk(0x0103, 16, end)...)
	}
	visit(root)
	return chunk(0x0003, 8, append(p.encode(utf8), body...))
}

func field(number uint64, body []byte) []byte {
	return append(binary.AppendUvarint(binary.AppendUvarint(nil, number<<3|2), uint64(len(body))), body...)
}

// ProtoXML encodes a tree the way app bundles store it.
func ProtoXML(root *axml.Node) []byte {
	element := field(3, []byte(root.Name))
	attribute := func(namespace, name, value string) {
		body := append(field(2, []byte(name)), field(3, []byte(value))...)
		if namespace != "" {
			body = append(field(1, []byte(namespace)), body...)
		}
		element = append(element, field(4, body)...)
	}
	for name, value := range root.Attrs {
		attribute("", name, value)
	}
	for name, value := range root.AndroidAttrs {
		attribute("http://schemas.android.com/apk/res/android", name, value)
	}
	if root.Text != "" {
		element = append(element, field(5, field(2, []byte(root.Text)))...)
	}
	for _, c := range root.Children {
		element = append(element, field(5, ProtoXML(c))...)
	}
	return field(1, element)
}

// ProtoTable builds a resources.pb that maps an xml resource to each path in
// its own configuration. The path "@" stands for a reference.
func ProtoTable(name string, paths ...string) []byte {
	entry := field(2, []byte(name))
	for _, path := range paths {
		item := field(5, append(field(1, []byte(path)), 0x10, 3))
		if path == "@" {
			item = field(1, field(3, []byte("xml/other")))
		}
		entry = append(entry, field(6, append(field(1, nil), field(2, field(4, item))...))...)
	}
	return field(2, field(3, append(field(2, []byte("xml")), field(3, entry)...)))
}

// Entry layouts that Table can write.
const (
	Dense = iota
	Offset16
	Sparse
	Compact
)

// Table builds a resources.arsc that maps id to each path in its own
// configuration. The path "@" stands for a reference to another resource.
func Table(id uint32, layout int, paths ...string) []byte {
	var p pool
	var types []byte
	entry := uint16(id)
	for _, path := range paths {
		value, kind := p.add(path), byte(0x03)
		if path == "@" {
			value, kind = id+1, 0x01
		}
		var offsets, data []byte
		flags, count := byte(0), uint32(entry)+1
		switch layout {
		case Sparse:
			flags, count = 0x01, 1
			offsets = le.AppendUint16(le.AppendUint16(nil, entry), 0)
		case Offset16:
			flags = 0x02
			for range entry {
				offsets = le.AppendUint16(offsets, 0xffff)
			}
			offsets = le.AppendUint16(offsets, 0)
		default:
			for range entry {
				offsets = le.AppendUint32(offsets, none)
			}
			offsets = le.AppendUint32(offsets, 0)
		}
		if layout == Compact {
			data = le.AppendUint16(le.AppendUint16(nil, 0), 0x0008|uint16(kind)<<8)
			data = le.AppendUint32(data, value)
		} else {
			data = le.AppendUint32(le.AppendUint16(le.AppendUint16(nil, 8), 0), 0)
			data = le.AppendUint32(append(data, 8, 0, 0, kind), value)
		}
		body := []byte{byte(id >> 16), flags, 0, 0}
		body = le.AppendUint32(body, count)
		body = le.AppendUint32(body, uint32(20+len(offsets)))
		types = append(types, chunk(0x0201, 20, append(append(body, offsets...), data...))...)
	}
	pkg := append(le.AppendUint32(nil, id>>24), make([]byte, 276)...)
	table := append(le.AppendUint32(nil, 1), p.encode(true)...)
	return chunk(0x0002, 12, append(table, chunk(0x0200, 288, append(pkg, types...))...))
}
