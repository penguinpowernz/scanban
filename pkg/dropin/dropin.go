// Package dropin manages the files in the drop-in directory. A drop-in is
// disabled by renaming foo.toml to foo.toml.disabled, which config.MergeDropin
// then skips because it only reads files ending in .toml.
package dropin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/penguinpowernz/scanban/pkg/config"
)

// DisabledSuffix is appended to a drop-in's name to disable it.
const DisabledSuffix = ".disabled"

// File is one drop-in config file.
type File struct {
	Path    string // current path on disk
	Name    string // path relative to the drop-in dir, without DisabledSuffix
	Enabled bool

	// Scans are the scans the file defines, sorted by name. Err is set
	// instead when the file can't be parsed.
	Scans []Scan
	Err   error
}

// Scan is a scan block as written in a drop-in, before compiling.
type Scan struct {
	Name, Desc, Preset string
	Watch, Match       []string
	Contains           []string
	IPAfter            string
	BanFor, Within     string // as written ("30m", "forever"); "" = unset
	MaxHits            int    // 0 = unset
	Action             []string
	Ignore             []string
	Enabled            bool // false when the block says enabled = false
}

// List returns every enabled and disabled drop-in in dir, sorted by name.
// A missing directory gives an empty list.
func List(dir string) ([]*File, error) {
	var files []*File
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == dir && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if d.IsDir() {
			return nil
		}

		enabled := strings.HasSuffix(path, ".toml")
		disabled := strings.HasSuffix(path, ".toml"+DisabledSuffix)
		if !enabled && !disabled {
			return nil
		}

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		f := &File{Path: path, Name: strings.TrimSuffix(rel, DisabledSuffix), Enabled: enabled}
		f.load()
		files = append(files, f)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// Reload re-parses the file from disk, refreshing Scans and Err.
func (f *File) Reload() { f.load() }

func (f *File) load() {
	f.Scans, f.Err = nil, nil
	cfg, err := config.LoadFile(f.Path)
	if err != nil {
		f.Err = err
		return
	}
	for name, sc := range cfg.Scans {
		f.Scans = append(f.Scans, Scan{
			Name:     name,
			Desc:     sc.Desc,
			Preset:   sc.Preset,
			Watch:    sc.Watch,
			Match:    sc.Match,
			Contains: sc.Contains,
			IPAfter:  sc.IPAfter,
			BanFor:   sc.BanFor.String(),
			Within:   sc.Within.String(),
			MaxHits:  sc.MaxHits,
			Action:   []string(sc.Action),
			Ignore:   sc.Ignore,
			Enabled:  sc.Enabled == nil || *sc.Enabled,
		})
	}
	sort.Slice(f.Scans, func(i, j int) bool { return f.Scans[i].Name < f.Scans[j].Name })
}

// SetEnabled enables or disables the file by renaming it. It refuses to
// overwrite a file that already has the target name.
func (f *File) SetEnabled(on bool) error {
	if f.Enabled == on {
		return nil
	}

	var to string
	if on {
		to = strings.TrimSuffix(f.Path, DisabledSuffix)
	} else {
		to = f.Path + DisabledSuffix
	}

	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("can't rename %s: %s already exists", filepath.Base(f.Path), filepath.Base(to))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if err := os.Rename(f.Path, to); err != nil {
		return err
	}
	f.Path = to
	f.Enabled = on
	return nil
}

// Check loads the main config, merges the enabled drop-ins in dir, and
// compiles the result, as the daemon would at startup. It returns the
// compiled config even when there are errors.
func Check(cfgFile, dir string) (*config.Config, error) {
	cfg, err := config.LoadFile(cfgFile)
	if err != nil {
		return nil, err
	}
	if err := cfg.MergeDropin(dir); err != nil {
		return cfg, err
	}
	return cfg, cfg.Compile()
}

// Dir works out the drop-in directory the daemon would use: the flag value
// if set, otherwise daemon.include from the main config, otherwise the
// built-in default.
func Dir(flagDir, cfgFile string) string {
	if flagDir != "" {
		return flagDir
	}
	if cfg, err := config.LoadFile(cfgFile); err == nil && cfg.Daemon.Include != "" {
		return cfg.Daemon.Include
	}
	return config.DefaultInclude
}
