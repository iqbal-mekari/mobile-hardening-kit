package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/client"
	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/lab"
)

var operatorLabelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// runtimeOpts holds trusted operator configuration for an owned service.
// A supplied lab config is rejected when discovery finds an existing owner.
type runtimeOpts struct {
	workspace        string
	rawRoots         multiFlag
	rawTools         multiFlag
	java             string
	goRoot           string
	androidSDK       string
	developerDir     string
	operatorLabel    string
	allowAgentSource bool
	labConfigPath    string

	// resolved
	root            string
	importRoots     []string
	tools           map[string]string
	expectedSigners map[string]string
	baselines       map[string]lab.Baseline
}

// bindRuntime registers owner configuration. Commands that serve an agent
// (mcp) must not bind policy flags.
func bindRuntime(fs *flag.FlagSet, o *runtimeOpts, policy bool) {
	fs.StringVar(&o.workspace, "workspace", "", "absolute workspace directory (default: user config dir/mhk-bulwark)")
	fs.StringVar(&o.java, "java", "", "absolute path to java")
	fs.StringVar(&o.goRoot, "goroot", "", "absolute GOROOT for source builds")
	fs.StringVar(&o.androidSDK, "android-sdk", "", "absolute Android SDK path")
	fs.StringVar(&o.developerDir, "developer-dir", "", "absolute Xcode developer directory")
	fs.Var(&o.rawTools, "tool", "name=/absolute/path of a host tool (repeatable)")
	if policy {
		fs.Var(&o.rawRoots, "import-root", "operator-approved import root (repeatable)")
		fs.StringVar(&o.operatorLabel, "operator-label", "", "opaque operator label (default: local-operator)")
		fs.BoolVar(&o.allowAgentSource, "allow-agent-source", false, "trusted policy: let the agent credential read generated source")
		fs.StringVar(&o.labConfigPath, "lab-config", "", "private owner-only signer and lab baseline JSON file (startup only)")
	}
}

func (o *runtimeOpts) resolve(getenv func(string) string, allowEnvRoots bool) error {
	root := o.workspace
	if root == "" {
		cfg, err := os.UserConfigDir()
		if err != nil {
			return client.Usage("no workspace location; pass --workspace")
		}
		root = filepath.Join(cfg, "mhk-bulwark")
	}
	if !filepath.IsAbs(root) {
		return client.Usage("--workspace must be absolute")
	}
	o.root = filepath.Clean(root)
	for name, v := range map[string]string{"--java": o.java, "--goroot": o.goRoot, "--android-sdk": o.androidSDK, "--developer-dir": o.developerDir} {
		if v != "" && !filepath.IsAbs(v) {
			return client.Usage("%s must be an absolute path", name)
		}
	}
	roots := append([]string(nil), o.rawRoots...)
	if allowEnvRoots {
		if env := getenv("MHK_BULWARK_IMPORT_ROOTS"); env != "" {
			roots = append(roots, filepath.SplitList(env)...)
		}
	}
	for _, r := range roots {
		if !filepath.IsAbs(r) {
			return client.Usage("import roots must be absolute")
		}
		o.importRoots = append(o.importRoots, filepath.Clean(r))
	}
	o.tools = map[string]string{}
	for _, t := range o.rawTools {
		name, path, ok := strings.Cut(t, "=")
		if !ok || !client.ValidID(name) || !filepath.IsAbs(path) {
			return client.Usage("--tool expects name=/absolute/path")
		}
		o.tools[name] = filepath.Clean(path)
	}
	if o.operatorLabel == "" {
		o.operatorLabel = "local-operator"
	}
	if !operatorLabelPattern.MatchString(o.operatorLabel) {
		return client.Usage("operator label must be a short opaque label")
	}
	if o.labConfigPath != "" {
		if !filepath.IsAbs(o.labConfigPath) {
			return client.Usage("--lab-config must be an absolute path")
		}
		o.labConfigPath = filepath.Clean(o.labConfigPath)
		var err error
		o.expectedSigners, o.baselines, err = loadLabConfig(o.labConfigPath)
		if err != nil {
			return client.Usage("%v", err)
		}
	}
	return nil
}

var errHelp = errors.New("help requested")

// parse accepts flags before and after positional arguments and returns the
// positionals. "--" ends flag parsing.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, errHelp
			}
			return nil, client.Usage("%v", err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func newFlagSet(name string, a *app) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	return fs
}

func needArgs(pos []string, n int, usage string) error {
	if len(pos) != n {
		return client.Usage("usage: %s", usage)
	}
	return nil
}
