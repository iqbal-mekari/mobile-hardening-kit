package engines

import "testing"

func TestAOTHashProfilesAreExact(t *testing.T) {
	for hash, want := range map[string]string{"1441d6b13b8623fa7fbf61433abebd31": "2.17.6", "97ff04a728735e6b6b098bdf983faaba": "3.9.2", "41be3daaabd524b8aa7423bc24584957": "3.12.2", "0451907c2eaa8467e848c0067bfe8ed4": "3.13.0"} {
		got, ok := aotHashVersion(hash)
		if !ok || got != want {
			t.Fatalf("hash %q profile = %q, %v; want %q", hash, got, ok, want)
		}
	}
	for _, hash := range []string{"", "0451907c2eaa8467e848c0067bfe8ed5", "00000000000000000000000000000000"} {
		if _, ok := aotHashVersion(hash); ok {
			t.Fatalf("unknown hash %q was accepted", hash)
		}
	}
}
