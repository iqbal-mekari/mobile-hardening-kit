package ingest

import "testing"

func TestValidateSelectedMemberPathRequiresExactCanonicalCandidate(t *testing.T) {
	available := map[string]int{"splits/base.apk": 0, "splits/config.arm64.apk": 1}
	seen := map[string]bool{}
	if err := validateSelectedMemberPath("splits/base.apk", seen, available); err != nil {
		t.Fatalf("valid exact member rejected: %v", err)
	}
	seen["splits/base.apk"] = true
	for _, path := range []string{"splits/base", "splits/../base.apk", "/splits/base.apk", `splits\\base.apk`, "splits/base.apk"} {
		if err := validateSelectedMemberPath(path, seen, available); err == nil {
			t.Errorf("selection %q unexpectedly accepted", path)
		}
	}
}

func TestAPKCandidateABIsComeFromNativeLibraryContentPaths(t *testing.T) {
	got := candidateABIs([]member{
		{name: "lib/arm64-v8a/libapp.so"},
		{name: "lib/x86_64/libapp.so"},
		{name: "assets/arm64-v8a/libfake.so"},
		{name: "lib/not-an-abi/libfake.so"},
	})
	if len(got) != 2 || got[0] != "arm64-v8a" || got[1] != "x86_64" {
		t.Fatalf("candidate ABIs = %#v", got)
	}
}
