package main

import (
	"fmt"
	"io"
	"os"

	"github.com/heliophane/winupdate2hook/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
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
	case "run", "doctor":
		fmt.Fprintf(stderr, "winupdate2hook %s: implementation is pending Windows Update event schema verification via scripts/collect.ps1\n", args[0])
		return 2
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  winupdate2hook run [--dry-run]")
	fmt.Fprintln(w, "  winupdate2hook doctor [--send-test]")
	fmt.Fprintln(w, "  winupdate2hook version")
}
