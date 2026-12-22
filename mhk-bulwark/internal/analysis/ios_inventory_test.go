package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIOSBundleImagesExcludeEachExecutableAndKeepExtensionsSeparate(t *testing.T) {
	root := t.TempDir()
	plist := func(bundle, exe string) string {
		return fmt.Sprintf(`<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>%s</string><key>CFBundleExecutable</key><string>%s</string><key>CFBundleVersion</key><string>1</string></dict></plist>`, bundle, exe)
	}
	contents := map[string]string{"Payload/App.app/Info.plist": plist("org.example.app", "App"), "Payload/App.app/App": "main executable", "Payload/App.app/Frameworks/Main.framework/Main": "main bundled image", "Payload/App.app/PlugIns/Widget.appex/Info.plist": plist("org.example.app.widget", "Widget"), "Payload/App.app/PlugIns/Widget.appex/Widget": "extension executable", "Payload/App.app/PlugIns/Widget.appex/Frameworks/WidgetKit.framework/WidgetKit": "extension bundled image"}
	ins := ingest.Inspection{Identity: ingest.Identity{SignerSHA256: strings.Repeat("a", 64)}, IOS: &ingest.IOSMetadata{BundleID: "org.example.app", Executable: "App"}, CodeImages: []ingest.CodeImage{{Path: "Payload/App.app/App", Architectures: []string{"arm64"}}, {Path: "Payload/App.app/Frameworks/Main.framework/Main", Architectures: []string{"arm64"}}, {Path: "Payload/App.app/PlugIns/Widget.appex/Widget", Architectures: []string{"arm64"}}, {Path: "Payload/App.app/PlugIns/Widget.appex/Frameworks/WidgetKit.framework/WidgetKit", Architectures: []string{"arm64"}}}}
	for p, c := range contents {
		full := filepath.Join(root, filepath.FromSlash(p))
		if e := os.MkdirAll(filepath.Dir(full), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(full, []byte(c), 0600); e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256([]byte(c))
		ins.Files = append(ins.Files, ingest.File{Path: p, Size: int64(len(c)), SHA256: hex.EncodeToString(h[:])})
	}
	result, err := Analyze(context.Background(), Request{Artifact: model.Artifact{Identity: model.ArtifactIdentity{ID: "ios-bundles", SHA256: strings.Repeat("c", 64), Platform: model.IOS}}, Inspection: ins, Root: root, SecretKey: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Inventory.IOSBundles) != 2 || len(result.Inventory.BundledImages) != 2 {
		t.Fatalf("bundle/image inventory mixed or incomplete: %#v", result.Inventory)
	}
	for _, image := range result.Inventory.BundledImages {
		if strings.HasSuffix(image.Path, "/App") || strings.HasSuffix(image.Path, "/Widget") {
			t.Fatalf("bundle executable included in image baseline: %#v", image)
		}
	}
	base, err := GenerateBaseline(result.Inventory, "2026-11-06T00:00:00Z")
	if err != nil {
		t.Fatalf("complete bundle inventory rejected: %v", err)
	}
	next := base.Inventory
	next.BundledImages = append([]BundledImage(nil), base.Inventory.BundledImages...)
	next.BundledImages[0].SHA256 = strings.Repeat("d", 64)
	diff, err := DiffInventory(next, base.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, change := range diff.Changes {
		if change.Kind == "ios_bundled_image" && change.Classification == "existing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("bundled image change missing: %#v", diff.Changes)
	}
}
