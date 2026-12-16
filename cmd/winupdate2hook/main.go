package main

//go:generate go run gen_syso.go

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/heliophane/winupdate2hook/internal/config"
	"github.com/heliophane/winupdate2hook/internal/discord"
	"github.com/heliophane/winupdate2hook/internal/doctor"
	"github.com/heliophane/winupdate2hook/internal/engine"
	"github.com/heliophane/winupdate2hook/internal/eventlog"
	"github.com/heliophane/winupdate2hook/internal/lock"
	"github.com/heliophane/winupdate2hook/internal/redact"
	"github.com/heliophane/winupdate2hook/internal/state"
	"github.com/heliophane/winupdate2hook/internal/sysinfo"
	"github.com/heliophane/winupdate2hook/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func defaultDataDir() string {
	if override := strings.TrimSpace(os.Getenv("WINUPDATE2HOOK_DATA_DIR")); override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
			return filepath.Join(pd, "winupdate2hook")
		}
	}
	return config.DefaultDataDir
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.String())
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "run":
		return runCheckCmd(args[1:], stdout, stderr)
	case "doctor":
		return runDoctorCmd(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runCheckCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "Evaluate Windows Update state and print payload JSON without modifying state or posting to Discord")
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory containing config.json, webhook.url, and state/")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "winupdate2hook run: unexpected arguments %v\n", fs.Args())
		return 2
	}

	cfg, err := config.Load(*dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "winupdate2hook run: %v\n", err)
		return 2
	}

	webhookURL, err := config.LoadWebhook(*dataDir)
	if err != nil {
		if !*dryRun {
			fmt.Fprintf(stderr, "winupdate2hook run: %v\n", err)
			return 2
		}
		webhookURL = ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	eng := &engine.Engine{
		Config:     cfg,
		WebhookURL: webhookURL,
		Store:      state.NewStore(config.StatePath(*dataDir)),
		Locker:     lock.FileLock{},
		Events:     eventlog.WevtutilReader{},
		SysInfo:    sysinfo.SystemInspector{},
		Poster:     discord.NewClient(cfg.HTTPTimeout.Duration),
	}

	res, err := eng.Run(ctx, engine.Options{
		DataDir: *dataDir,
		DryRun:  *dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "winupdate2hook run failed: %s\n", redact.Secrets(err.Error(), webhookURL))
		return 1
	}

	if *dryRun {
		fmt.Fprintf(stdout, "dry-run action: %s\n", res.Action)
		for _, note := range res.Notes {
			fmt.Fprintf(stdout, "note: %s\n", note)
		}
		if res.Payload != nil {
			encoded, encErr := json.MarshalIndent(res.Payload, "", "  ")
			if encErr != nil {
				fmt.Fprintf(stderr, "encode dry-run payload: %v\n", encErr)
				return 1
			}
			fmt.Fprintln(stdout, string(encoded))
		}
		return 0
	}

	fmt.Fprintf(stdout, "winupdate2hook run: %s\n", res.Action)
	return 0
}

func runDoctorCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sendTest := fs.Bool("send-test", false, "Send one test embed to the configured Discord webhook")
	dataDir := fs.String("data-dir", defaultDataDir(), "Directory containing config.json, webhook.url, and state/")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "winupdate2hook doctor: unexpected arguments %v\n", fs.Args())
		return 2
	}

	timeout := 15 * time.Second
	if cfg, err := config.Load(*dataDir); err == nil {
		timeout = cfg.HTTPTimeout.Duration
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	runner := doctor.Runner{
		Events:  eventlog.WevtutilReader{},
		SysInfo: sysinfo.SystemInspector{},
		Poster:  discord.NewClient(timeout),
	}
	return runner.Run(ctx, doctor.Options{
		DataDir:  *dataDir,
		SendTest: *sendTest,
		Stdout:   stdout,
		Stderr:   stderr,
	})
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  winupdate2hook run [--dry-run] [--data-dir <path>]")
	fmt.Fprintln(w, "  winupdate2hook doctor [--send-test] [--data-dir <path>]")
	fmt.Fprintln(w, "  winupdate2hook version")
}
