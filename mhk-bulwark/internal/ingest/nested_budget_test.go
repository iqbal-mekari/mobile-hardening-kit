package ingest

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/jobs"
)

func nestedZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func nestedMembers(t *testing.T, data []byte) []member {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	members, err := validateZip(zr.File)
	if err != nil {
		t.Fatal(err)
	}
	return members
}

func TestNestedArchiveBudgetsAggregateAcrossBranches(t *testing.T) {
	for _, tc := range []struct{ name string }{{"bytes"}, {"files"}} {
		t.Run(tc.name, func(t *testing.T) {
			leafA := nestedZipBytes(t, map[string][]byte{"a": []byte("aa"), "b": []byte("bb")})
			leafB := nestedZipBytes(t, map[string][]byte{"c": []byte("cc"), "d": []byte("dd")})
			branchA := nestedZipBytes(t, map[string][]byte{"leaf.zip": leafA})
			branchB := nestedZipBytes(t, map[string][]byte{"leaf.zip": leafB})
			root := nestedMembers(t, nestedZipBytes(t, map[string][]byte{"one.zip": branchA, "two.zip": branchB}))
			var byteLimit int64
			for _, m := range root {
				byteLimit += m.size
			}
			fileLimit := 4
			if tc.name == "files" {
				byteLimit = MaxExpandedBytes
			} else {
				fileLimit = MaxFiles
			}
			for _, branch := range root {
				b, err := readMember(branch, MaxMemberBytes)
				if err != nil {
					t.Fatal(err)
				}
				if err := validateNestedArchivesWithLimits(nestedMembers(t, b), 2, fileLimit, byteLimit); err != nil {
					t.Fatalf("single branch should fit injected %s limit: %v", tc.name, err)
				}
			}
			if err := validateNestedArchivesWithLimits(root, 1, fileLimit, byteLimit); err == nil {
				t.Fatalf("aggregate branches exceeded injected %s limit but validation succeeded", tc.name)
			}
		})
	}
}

func TestNestedArchiveDirectoryEntriesCountTowardBudget(t *testing.T) {
	branchA := nestedZipBytes(t, map[string][]byte{"one/": nil, "two/": nil})
	branchB := nestedZipBytes(t, map[string][]byte{"three/": nil, "four/": nil})
	root := nestedMembers(t, nestedZipBytes(t, map[string][]byte{"a.zip": branchA, "b.zip": branchB}))
	if err := validateNestedArchivesWithLimits(root, 1, 6, MaxExpandedBytes); err != nil {
		t.Fatalf("archive exactly at directory-inclusive file limit rejected: %v", err)
	}
	if err := validateNestedArchivesWithLimits(root, 1, 5, MaxExpandedBytes); err == nil {
		t.Fatal("nested directory entries exceeded injected file limit but validation succeeded")
	}
}

func TestNestedArchiveDepthBoundary(t *testing.T) {
	leaf := nestedZipBytes(t, map[string][]byte{"payload": []byte("ok")})
	atLimit := leaf
	for n := 0; n < MaxDepth-1; n++ {
		atLimit = nestedZipBytes(t, map[string][]byte{"next.zip": atLimit})
	}
	if err := validateNestedArchives(nestedMembers(t, atLimit), 1); err != nil {
		t.Fatalf("archive at maximum allowed positive depth rejected: %v", err)
	}
	tooDeep := nestedZipBytes(t, map[string][]byte{"next.zip": atLimit})
	if err := validateNestedArchives(nestedMembers(t, tooDeep), 1); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("archive one level beyond maximum depth was not rejected: %v", err)
	}
}

func TestNestedArchivePositiveArtifactStillValid(t *testing.T) {
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.nestedfixture</string><key>CFBundleVersion</key><string>7</string><key>CFBundleShortVersionString</key><string>2.1</string><key>CFBundleExecutable</key><string>Runner</string></dict></plist>`)
	inner := nestedZipBytes(t, map[string][]byte{
		"Payload/Runner.app/Info.plist": plist,
		"Payload/Runner.app/Runner":     minimalMachOFixture(),
	})
	path := makeZip(t, map[string][]byte{
		"Payload/Runner.app/Info.plist":            plist,
		"Payload/Runner.app/Runner":                minimalMachOFixture(),
		"Payload/Runner.app/Assets/nested-app.zip": inner,
	})
	inspector := testInspector(t)
	inspector.Options.CodesignPath = "/usr/bin/codesign"
	inspector.Options.Runner = func(_ context.Context, spec jobs.ProcessSpec) (jobs.ProcessResult, error) {
		result := jobs.ProcessResult{}
		if len(spec.Args) > 0 && spec.Args[0] == "-d" {
			result.Stderr = []byte("TeamIdentifier=EXAMPLE1234\nAuthority=Example Developer\n")
		}
		return result, nil
	}
	got, err := inspector.Inspect(context.Background(), path)
	if err != nil {
		t.Fatalf("inspect small valid nested application artifact: %v", err)
	}
	if got.Kind != "ipa" || got.Identity.Platform != "ios" || got.Identity.AppID != "com.example.nestedfixture" || got.Identity.Version != "2.1" || got.Identity.Build != "7" {
		t.Fatalf("inspection identity = %#v (kind %q), want nested fixture identity", got.Identity, got.Kind)
	}
	want := map[string]bool{
		"Payload/Runner.app/Info.plist":            false,
		"Payload/Runner.app/Runner":                false,
		"Payload/Runner.app/Assets/nested-app.zip": false,
	}
	for _, file := range got.Files {
		if _, ok := want[file.Path]; !ok {
			t.Errorf("unexpected inspected member %q", file.Path)
			continue
		}
		want[file.Path] = true
	}
	for path, found := range want {
		if !found {
			t.Errorf("inspected members missing %q", path)
		}
	}
}

func minimalMachOFixture() []byte {
	b := make([]byte, 28+20+4)
	copy(b, []byte{0xce, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(b[4:8], 12)
	binary.LittleEndian.PutUint32(b[12:16], 2)
	binary.LittleEndian.PutUint32(b[16:20], 1)
	binary.LittleEndian.PutUint32(b[20:24], 20)
	binary.LittleEndian.PutUint32(b[28:32], 0x21)
	binary.LittleEndian.PutUint32(b[32:36], 20)
	binary.LittleEndian.PutUint32(b[36:40], 48)
	binary.LittleEndian.PutUint32(b[40:44], 4)
	binary.LittleEndian.PutUint32(b[44:48], 1)
	return b
}
