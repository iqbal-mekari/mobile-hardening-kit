package analysis

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

func safeResourceName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

func networkResourceMatches(path, ref string) bool {
	if ref == "" || ref == "__invalid__" || filepath.Base(path) != ref+".xml" {
		return false
	}
	parts := strings.Split(strings.ToLower(filepath.ToSlash(path)), "/")
	for i := 1; i < len(parts); i++ {
		if parts[i-1] == "res" && (parts[i] == "xml" || strings.HasPrefix(parts[i], "xml-")) {
			return true
		}
	}
	return false
}

// parseNetworkSecurityConfig parses only a decoded Android resource XML file.
// It deliberately reports no policy if declarations are absent or ambiguous.
func parseNetworkSecurityConfig(data []byte, inv *Inventory) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, tokens := 0, 0
	rootSeen, rootClosed := false, false
	sawPolicy, allow := false, false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return
		}
		tokens++
		if tokens > 200000 {
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if rootClosed {
				return
			}
			depth++
			if depth > 64 {
				return
			}
			if !rootSeen {
				rootSeen = true
				if t.Name.Local != "network-security-config" {
					return
				}
			}
			if t.Name.Local == "base-config" || t.Name.Local == "domain-config" {
				for _, a := range t.Attr {
					if a.Name.Local == "cleartextTrafficPermitted" {
						switch strings.ToLower(a.Value) {
						case "true":
							sawPolicy = true
							allow = true
						case "false":
							sawPolicy = true
						default:
							return
						}
					}
				}
			}
		case xml.EndElement:
			depth--
			if depth < 0 {
				return
			}
			if depth == 0 {
				rootClosed = true
			}
		}
	}
	if !rootSeen || !rootClosed || depth != 0 {
		return
	}
	inv.NetworkSecurityParsed = true
	if sawPolicy {
		value := allow
		inv.NetworkCleartext = &value
	}
}

var instrumentationLibraryNames = []string{"libfrida-gadget.so", "libsubstrate.so", "libxposed_art.so", "liblsposed.so", "libedxp.so"}
var instrumentationSignatures = []struct{ needle, id string }{
	{"com/saurik/substrate", "substrate-api"},
	{"de/robv/android/xposed", "xposed-api"},
	{"io/github/libxposed/api", "libxposed-api"},
	{"frida-gadget", "frida-gadget"},
	{"frida_agent_main", "frida-agent"},
}

func instrumentationIndicator(path string, data []byte) string {
	lower := strings.ToLower(filepath.ToSlash(path))
	for _, name := range instrumentationLibraryNames {
		if strings.Contains(lower, name) {
			return name
		}
	}
	for _, sig := range instrumentationSignatures {
		if bytes.Contains(data, []byte(sig.needle)) {
			return sig.id
		}
	}
	return ""
}
