package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/catalog"
)

func main() {
	check := flag.Bool("check", false, "compare generated catalog with embedded copy without writing")
	flag.Parse()
	source := "../catalog/catalog.json"
	target := filepath.Join("internal", "catalog", "embedded.json")
	input, err := os.Open(source)
	if err != nil {
		fatal(err)
	}
	defer input.Close()
	data, err := catalog.Canonical(input)
	if err != nil {
		fatal(err)
	}
	data = append(data, '\n')
	if *check {
		if err := catalog.CheckFile(target, data); err != nil {
			fatal(err)
		}
		return
	}
	if err := os.WriteFile(target, data, 0644); err != nil {
		fatal(err)
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "cataloggen:", err); os.Exit(1) }
