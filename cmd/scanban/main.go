package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/penguinpowernz/scanban/pkg/actions"
	"github.com/penguinpowernz/scanban/pkg/config"
	"github.com/penguinpowernz/scanban/pkg/firewall"
	"github.com/penguinpowernz/scanban/pkg/logit"
	"github.com/penguinpowernz/scanban/pkg/metrics"
	"github.com/penguinpowernz/scanban/pkg/once"
	"github.com/penguinpowernz/scanban/pkg/rules"
	"github.com/penguinpowernz/scanban/pkg/scan"
	"github.com/penguinpowernz/scanban/pkg/threshold"
	"github.com/penguinpowernz/scanban/pkg/unban"
)

// actionWorkers is how many ban commands may run at once.
const actionWorkers = 4

var (
	cfgFile   string
	dryRun    bool
	scanAll   bool
	dropInDir string
	unbanlist string
	verbose   bool
	dumpCfg   bool
	testCfg   bool
	filename  string
	stateFile string
	showIPT   bool
)

func main() {
	flag.StringVar(&cfgFile, "c", "/etc/scanban.toml", "config file")
	flag.StringVar(&dropInDir, "d", "", "drop-in directory (default from config, or /etc/scanban.d)")
	flag.BoolVar(&dryRun, "n", false, "dry run")
	flag.StringVar(&filename, "f", "", "entire file to scan")
	flag.BoolVar(&scanAll, "a", false, "scan the entirety of the file, not just new lines")
	flag.StringVar(&unbanlist, "u", "", "unban list file (default from config, or /var/lib/scanban/unbanlist.toml)")
	flag.BoolVar(&verbose, "v", false, "verbose")
	flag.BoolVar(&dumpCfg, "x", false, "dump complete merged config")
	flag.BoolVar(&testCfg, "t", false, "test complete merged config")
	flag.StringVar(&stateFile, "s", "/var/run/scanban.state", "state file path for metrics")
	flag.BoolVar(&showIPT, "iptables", false, "print the iptables rules the config needs, then exit")
	flag.Parse()
	scan.ScanAll = scanAll

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Println("loading config")
	cfg, err := config.LoadFile(cfgFile)
	if err != nil {
		log.Fatal(err)
	}

	overwriteConfigWithFlags(cfg)
	if err := cfg.MergeDropin(dropInDir); err != nil {
		log.Fatal(err)
	}

	if err := cfg.Compile(); err != nil {
		log.Fatalf("config has errors:\n%s", err)
	}

	if testCfg {
		printSummary(cfg)
		return
	}

	if showIPT {
		fmt.Println(strings.Join(firewall.IPTables(cfg), "\n"))
		return
	}

	if dumpCfg {
		cfg.Encode(os.Stdout)
		return
	}

	if len(cfg.Compiled) == 0 {
		log.Fatal("no scans are enabled; add a [scans.<name>] block to the config")
	}

	// open the unban list
	log.Println("opening unban list")
	ublist, err := unban.NewList(cfg.Daemon.UnbanList, cfg.Daemon.Unbans(), cfg.Actions)
	if err != nil {
		log.Fatal(err)
	}

	if !dryRun && cfg.Daemon.Unbans() {
		log.Println("starting unban loop")
		go unban.Loop(ctx, ublist)
	}

	actor := actions.BuildActions(cfg.Actions, cfg.Daemon.Bans())
	if !dryRun && cfg.Daemon.Bans() {
		var used []string
		for _, s := range cfg.Compiled {
			used = append(used, s.Actions...)
		}
		actor.Setup(used)
	}

	log.Println("selecting scanner strategy")
	sources, scansFor := cfg.Sources()

	// engineFor builds a rule engine from the scans watching a source.
	engineFor := func(source string) scan.Handler {
		ruls := rules.BuildRules(scansFor[source])
		log.Printf("watching %s with %d scans", source, len(ruls))
		return rules.NewEngine(ruls)
	}

	var scanners scan.Scanners
	switch {
	case filename == "-":
		scanners = scan.FromStdin(dryRun, rules.NewEngine(rules.BuildRules(cfg.Compiled)))
	case filename != "":
		scanners = scan.FromFile(filename, dryRun, rules.NewEngine(rules.BuildRules(cfg.Compiled)))
	default:
		scanners = scan.BuildScanners(sources, dryRun, engineFor)
	}

	if len(scanners) == 0 {
		log.Fatal("none of the watched log sources could be opened")
	}

	log.Println("building line handlers")
	thresholds := threshold.New()
	logger := logit.New()
	elogger := logit.Errors(verbose)

	log.Println("starting scanner loop")

	// Dry runs must not seed from or overwrite the live state file, so
	// neither load nor write metrics in that mode.
	if !dryRun {
		if err := metrics.Load(stateFile); err != nil {
			log.Printf("could not load previous stats from %s, starting from zero: %v", stateFile, err)
		}
		go metrics.StartWriter(ctx, stateFile, 5*time.Second)
	}

	// finish is the rest of the chain after the ban. Lines whose ban is queued
	// reach it from an action worker once the ban commands have run, so it
	// must be safe to call concurrently.
	finish := func(line *scan.Context) {
		ublist.Handle(line) // schedule unban
		logger.Handle(line) // log the action taken
		elogger.Handle(line)
		metrics.Handle(line)
	}

	// ban commands run on workers so they don't pause reading the logs
	actor.Start(actionWorkers, finish)

	for line := range scanners.Scan(ctx) {
		once.Handle(line)        // ensure each line is processed only once
		line.Engine.Handle(line) // run the per-file rule engine
		thresholds.Handle(line)  // check offense threshold
		if actor.Submit(line) {  // queue ban actions
			continue // the worker calls finish
		}
		finish(line)
	}

	// let queued bans run and be scheduled for unban before exiting
	actor.Close()

	metrics.Done()
	log.Printf("%d lines scanned in %0.2f seconds", metrics.Lines, metrics.Duration)
	log.Printf("%d actioned, %d rejected", metrics.Actioned, metrics.Errs)
	log.Println("shutting down")
	stop()
	<-ctx.Done()
}

// overwriteConfigWithFlags overwrites the loaded config file with CLI flags
func overwriteConfigWithFlags(cfg *config.Config) {
	if dropInDir == "" {
		dropInDir = cfg.Daemon.Include
	}
	if dropInDir == "" {
		dropInDir = config.DefaultInclude
	}

	if unbanlist != "" {
		cfg.Daemon.UnbanList = unbanlist
	}
	if cfg.Daemon.UnbanList == "" {
		cfg.Daemon.UnbanList = config.DefaultUnbanList
	}

	if dryRun {
		cfg.Daemon.DryRun = true
	}
	if verbose {
		cfg.Daemon.Verbose = true
	}
	verbose = cfg.Daemon.Verbose
	dryRun = cfg.Daemon.DryRun
}

// printSummary describes the compiled config for -t.
func printSummary(cfg *config.Config) {
	fmt.Printf("config OK: %d scans enabled\n", len(cfg.Compiled))
	for _, s := range cfg.Compiled {
		fmt.Printf("\n[%s] %s\n", s.Name, s.Desc)
		fmt.Printf("  watch:    %s\n", strings.Join(s.Watch, ", "))
		fmt.Printf("  patterns: %d\n", len(s.Match)+len(s.Contains))
		fmt.Printf("  ban:      after %d hits within %s, using %s\n", s.MaxHits, s.Within, strings.Join(s.Actions, ", "))
		fmt.Printf("  ban_for:  %s\n", s.BanFor)
	}
}
