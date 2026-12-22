package engines

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOutputReadRequiresSourceAuthorization(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Recovered.java"), []byte("class A {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := IndexOutput(context.Background(), root)
	if err != nil || len(files) != 1 {
		t.Fatalf("index output: %v %v", files, err)
	}
	if _, _, err = ReadFile(context.Background(), root, files[0].ID, 1, 20, 4096); err == nil {
		t.Fatal("unauthorized source read succeeded")
	}
	text, _, err := ReadFileAuthorized(context.Background(), root, files[0].ID, 1, 20, 4096, true)
	if err != nil || text != "class A {}\n" {
		t.Fatalf("authorized source read failed: %q %v", text, err)
	}
}
