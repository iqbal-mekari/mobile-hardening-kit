package axml_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/axml/axmltest"
)

func tree() *axml.Node {
	return &axml.Node{Name: "root", AndroidAttrs: map[string]string{"label": "android"}, Children: []*axml.Node{
		{Name: "item", Attrs: map[string]string{"enabled": "true", "off": "false", "label": strings.Repeat("x", 200)}, Text: "value"},
	}}
}

func TestParseCompiledXML(t *testing.T) {
	for name, utf8 := range map[string]bool{"utf8": true, "utf16": false} {
		t.Run(name, func(t *testing.T) {
			got, err := axml.Parse(axmltest.XML(tree(), utf8))
			if err != nil || !reflect.DeepEqual(got, tree()) {
				t.Fatalf("tree = %+v, %v", got, err)
			}
		})
	}
}

func TestParseProtoXML(t *testing.T) {
	doc := axmltest.ProtoXML(tree())
	got, err := axml.ParseProto(doc)
	if err != nil || !reflect.DeepEqual(got, tree()) {
		t.Fatalf("tree = %+v, %v", got, err)
	}
	for n := range doc {
		if _, err := axml.ParseProto(doc[:n]); err == nil {
			t.Fatalf("accepted XML truncated to %d bytes", n)
		}
	}
	deep := &axml.Node{Name: "a"}
	for range 64 {
		deep = &axml.Node{Name: "a", Children: []*axml.Node{deep}}
	}
	if _, err := axml.ParseProto(axmltest.ProtoXML(deep)); err == nil {
		t.Fatal("accepted a tree over the depth limit")
	}
}

func TestProtoFilePaths(t *testing.T) {
	got, unresolved, err := axml.ProtoFilePaths(axmltest.ProtoTable("net", "res/a.xml", "res/b.xml", "res/a.xml"), "xml", "net")
	if err != nil || unresolved || !reflect.DeepEqual(got, []string{"res/a.xml", "res/b.xml"}) {
		t.Fatalf("paths = %q, %v, %v", got, unresolved, err)
	}
	if got, unresolved, err = axml.ProtoFilePaths(axmltest.ProtoTable("net", "res/a.xml", "@"), "xml", "net"); err != nil || !unresolved || len(got) != 1 {
		t.Fatalf("reference gave %q, %v, %v", got, unresolved, err)
	}
	if got, unresolved, err = axml.ProtoFilePaths(axmltest.ProtoTable("net", "res/a.xml"), "xml", "other"); err != nil || unresolved || len(got) != 0 {
		t.Fatalf("other name gave %q, %v, %v", got, unresolved, err)
	}
}

func TestAttributesKeepNamespacesApart(t *testing.T) {
	got, err := axml.Parse([]byte(`<a xmlns:android="http://schemas.android.com/apk/res/android" xmlns:x="http://example.com/x" x:v="foreign" v="own" android:v="platform"/>`))
	if err != nil || got.Attrs["v"] != "own" || got.AndroidAttrs["v"] != "platform" {
		t.Fatalf("node = %+v, %v", got, err)
	}
}

func TestFilePathsLimitsDistinctPaths(t *testing.T) {
	var paths []string
	for i := range 33 {
		paths = append(paths, fmt.Sprintf("res/%d.xml", i))
	}
	if got, _, err := axml.FilePaths(axmltest.Table(0x7f150003, axmltest.Dense, paths[:32]...), 0x7f150003); err != nil || len(got) != 32 {
		t.Fatalf("32 paths = %d, %v", len(got), err)
	}
	if _, _, err := axml.FilePaths(axmltest.Table(0x7f150003, axmltest.Dense, paths...), 0x7f150003); err == nil {
		t.Fatal("accepted 33 paths")
	}
}

func TestParsePlainXML(t *testing.T) {
	got, err := axml.Parse([]byte(`<root><item a="b">text</item></root>`))
	if err != nil || len(got.Children) != 1 || got.Children[0].Attrs["a"] != "b" || got.Children[0].Text != "text" {
		t.Fatalf("tree = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "text", "<a>", "<a></b>", strings.Repeat("<a>", 100) + strings.Repeat("</a>", 100)} {
		if _, err := axml.Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted %.20q", bad)
		}
	}
}

func TestFilePathsReadsEveryEntryLayout(t *testing.T) {
	for _, layout := range []int{axmltest.Dense, axmltest.Offset16, axmltest.Sparse, axmltest.Compact} {
		table := axmltest.Table(0x7f150003, layout, "res/a.xml", "res/b.xml", "res/a.xml")
		got, unresolved, err := axml.FilePaths(table, 0x7f150003)
		if err != nil || unresolved || !reflect.DeepEqual(got, []string{"res/a.xml", "res/b.xml"}) {
			t.Fatalf("layout %d: paths = %q, %v", layout, got, err)
		}
		for _, other := range []uint32{0x7f150002, 0x7f150004, 0x7f140003, 0x01150003} {
			if got, unresolved, err := axml.FilePaths(table, other); err != nil || unresolved || len(got) != 0 {
				t.Fatalf("layout %d: %#x resolved to %q, %v", layout, other, got, err)
			}
		}
		got, unresolved, err = axml.FilePaths(axmltest.Table(0x7f150003, layout, "res/a.xml", "@"), 0x7f150003)
		if err != nil || !unresolved || !reflect.DeepEqual(got, []string{"res/a.xml"}) {
			t.Fatalf("layout %d: reference gave %q, %v, %v", layout, got, unresolved, err)
		}
	}
}

func TestTruncatedInputIsRejected(t *testing.T) {
	doc, table := axmltest.XML(tree(), true), axmltest.Table(0x7f150003, axmltest.Dense, "res/a.xml")
	for n := range doc {
		if _, err := axml.Parse(doc[:n]); err == nil {
			t.Fatalf("accepted XML truncated to %d bytes", n)
		}
	}
	for n := range table {
		if _, _, err := axml.FilePaths(table[:n], 0x7f150003); err == nil {
			t.Fatalf("accepted table truncated to %d bytes", n)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(axmltest.XML(tree(), true))
	f.Add(axmltest.XML(tree(), false))
	f.Add([]byte("<a/>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		if n, err := axml.Parse(data); err == nil && n == nil {
			t.Fatal("no tree and no error")
		}
	})
}

func FuzzProto(f *testing.F) {
	f.Add(axmltest.ProtoXML(tree()))
	f.Add(axmltest.ProtoTable("net", "res/a.xml", "@"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		if n, err := axml.ParseProto(data); err == nil && n == nil {
			t.Fatal("no tree and no error")
		}
		_, _, _ = axml.ProtoFilePaths(data, "xml", "net")
	})
}

func FuzzFilePaths(f *testing.F) {
	for _, layout := range []int{axmltest.Dense, axmltest.Offset16, axmltest.Sparse, axmltest.Compact} {
		f.Add(axmltest.Table(0x7f150003, layout, "res/a.xml"), uint32(0x7f150003))
	}
	f.Fuzz(func(t *testing.T, data []byte, id uint32) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		_, _, _ = axml.FilePaths(data, id)
	})
}
