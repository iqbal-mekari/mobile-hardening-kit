package catalog

import (
	"bytes"
	"os"
	"testing"
)

func valid() Catalog {
	return Catalog{Schema: "bulwark/catalog@1", Version: "test", Entries: []Entry{{ID: "check.one", Name: "Check", Platforms: []string{"android"}, Modes: []string{"runtime"}, Implementation: "core", Prerequisites: []string{"configured"}, Limitations: []string{"bounded"}, Verification: "not_exercised"}}}
}

func TestRejectInvalidModeVerificationAndSignal(t *testing.T) {
	c := valid()
	c.Entries[0].Modes = []string{"simulate", "unknown"}
	if Validate(c) == nil {
		t.Fatal("unknown mode accepted")
	}
	c = valid()
	c.Entries[0].Verification = "claimed"
	if Validate(c) == nil {
		t.Fatal("unknown verification accepted")
	}
	c = valid()
	c.Entries[0].SignalType = "notARealSignal"
	if Validate(c) == nil {
		t.Fatal("signal outside frozen eleven accepted")
	}
}

func TestRejectDuplicateIDsAndBrokenReferences(t *testing.T) {
	c := valid()
	c.Entries = append(c.Entries, c.Entries[0])
	if Validate(c) == nil {
		t.Fatal("duplicate ID accepted")
	}
	c = valid()
	c.Entries[0].References = []string{"missing"}
	if Validate(c) == nil {
		t.Fatal("broken reference accepted")
	}
}

func TestCanonicalOutputAndEmbeddedCatalog(t *testing.T) {
	b, err := embeddedFS.ReadFile("embedded.json")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := Canonical(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(b, canonical) {
		t.Fatal("embedded catalog is not canonical")
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, entry := range c.Entries {
		if seen[entry.ID] {
			t.Fatalf("duplicate catalog ID %q", entry.ID)
		}
		seen[entry.ID] = true
		if entry.SignalType != "" && !signalTypes[entry.SignalType] {
			t.Fatalf("invalid signal mapping %q", entry.SignalType)
		}
	}
}

func TestCheckFileRequiresExactCanonicalBytes(t *testing.T) {
	path := t.TempDir() + "/catalog.json"
	if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if CheckFile(path, []byte("{}\n")) != nil {
		t.Fatal("identical bytes rejected")
	}
	if CheckFile(path, []byte("{}")) == nil {
		t.Fatal("newline mismatch accepted")
	}
}
