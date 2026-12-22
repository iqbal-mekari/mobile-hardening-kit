package analysis

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/ingest"
)

func TestCaseTwinsKeepTheirNamesAndContent(t *testing.T) {
	const stored = ".case-twins/one"
	req := protectionRequest(t, map[string][]byte{"res/9n.xml": []byte("lower"), stored: []byte("UPPER CASE")})
	for i := range req.Inspection.Files {
		if f := &req.Inspection.Files[i]; f.Path == stored {
			f.Path, f.StoredPath = "res/9N.xml", stored
		}
	}
	// The stored path has to survive the saved inspection record.
	data, err := json.Marshal(req.Inspection)
	if err != nil {
		t.Fatal(err)
	}
	req.Inspection = ingest.Inspection{}
	if err := json.Unmarshal(data, &req.Inspection); err != nil {
		t.Fatal(err)
	}

	result, err := Analyze(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]int64{}
	for _, f := range result.Inventory.Files {
		sizes[f.Path] = f.Size
	}
	if len(sizes) != 3 || sizes["res/9n.xml"] != 5 || sizes["res/9N.xml"] != 10 {
		t.Errorf("inventory = %v", sizes)
	}
	for _, limit := range result.Inventory.Limitations {
		if strings.Contains(limit, "inventory differ") || strings.Contains(limit, "metadata missing") {
			t.Errorf("limitation %q", limit)
		}
	}

	root, err := os.OpenRoot(req.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	packages, _, err := openPackages(context.Background(), req, root)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"res/9n.xml": "lower", "res/9N.xml": "UPPER CASE"} {
		if got, err := packages[0].read(name, 64); err != nil || string(got) != want {
			t.Errorf("%s holds %q, %v", name, got, err)
		}
	}
}
