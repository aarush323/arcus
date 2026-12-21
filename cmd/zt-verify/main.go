// Command zt-verify verifies tamper-evident audit logs, inspects individual records,
// and exports verified logs to OCSF 6003 / OCSF 2004 / ECS 8.11 JSONL (techspec/AUDIT.md D8).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/keyfiles"
)

const (
	exitOK             = 0
	exitTamperDetected = 1
	exitUsageOrIO      = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsageOrIO
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "export":
		return runExport(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return exitUsageOrIO
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  zt-verify keygen --name <key-id> --out-key <new-file> --out-pub <new-file>")
	fmt.Fprintln(w, "  zt-verify check   --log <file> | --log-dir <dir> [--pubkey <keyring>] [--format auto|native|sandbox] [--checkpoints <dir>] [--witness-pubkey <file>] [--anchor <file-or-dir>] [--allow-partial-tail] [--fail-fast] [--json]")
	fmt.Fprintln(w, "  zt-verify inspect --log <file> --seq <N> [--json]")
	fmt.Fprintln(w, "  zt-verify export  --log <file> | --log-dir <dir> --pubkey <keyring> --format ocsf|ocsf-findings|ecs [--checkpoints <dir>] [--witness-pubkey <file>] [--anchor <file-or-dir>]")
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts audit.VerifyOptions
	var format string
	var jsonOut bool
	fs.StringVar(&opts.LogPath, "log", "", "path to audit.jsonl file")
	fs.StringVar(&opts.LogDir, "log-dir", "", "path to directory of rotated audit segments")
	fs.StringVar(&opts.PubkeyPath, "pubkey", "", "path to broker Ed25519 public keyring (auto-discovers <log>.pub for sandbox logs)")
	fs.StringVar(&format, "format", "auto", "log format: auto | native | sandbox")
	fs.StringVar(&opts.CheckpointDir, "checkpoints", "", "path to checkpoints directory (default: <dir-of-log>/checkpoints)")
	fs.StringVar(&opts.WitnessPubkeyPath, "witness-pubkey", "", "path to witness Ed25519 public keyring")
	fs.StringVar(&opts.AnchorPath, "anchor", "", "path to external anchor dir or witness state file")
	fs.BoolVar(&opts.AllowPartialTail, "allow-partial-tail", false, "treat unterminated final line as warning")
	fs.BoolVar(&opts.FailFast, "fail-fast", false, "stop at first finding")
	fs.BoolVar(&jsonOut, "json", false, "output machine-readable JSON report")

	if err := fs.Parse(args); err != nil {
		return exitUsageOrIO
	}

	switch format {
	case "auto", "native", "sandbox":
	default:
		fmt.Fprintf(stderr, "error: invalid --format %q (must be auto, native, or sandbox)\n", format)
		return exitUsageOrIO
	}

	useSandbox := format == "sandbox" ||
		(format == "auto" && opts.LogPath != "" && opts.LogDir == "" && audit.IsSandboxLog(opts.LogPath))
	if useSandbox {
		return runCheckSandbox(opts.LogPath, opts.PubkeyPath, jsonOut, stdout, stderr)
	}

	report, err := audit.Verify(opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsageOrIO
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "error encoding JSON report: %v\n", err)
			return exitUsageOrIO
		}
	} else {
		fmt.Fprint(stdout, audit.FormatReportHuman(report))
	}

	if report.ExitCode != 0 {
		return exitTamperDetected
	}
	return exitOK
}

type sandboxVerifyOutput struct {
	Status         string `json:"status"`
	Format         string `json:"format"`
	ExitCode       int    `json:"exit_code"`
	RecordsChecked int    `json:"records_checked"`
	Error          string `json:"error,omitempty"`
}

func runCheckSandbox(logPath, pubkeyPath string, jsonOut bool, stdout, stderr io.Writer) int {
	if logPath == "" {
		fmt.Fprintln(stderr, "error: --log is required for sandbox verification")
		return exitUsageOrIO
	}
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsageOrIO
	}

	count, err := audit.VerifySandbox(logPath, pubkeyPath)
	if err != nil {
		if jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(sandboxVerifyOutput{
				Status:         "TAMPER_DETECTED",
				Format:         "sandbox",
				ExitCode:       exitTamperDetected,
				RecordsChecked: count,
				Error:          err.Error(),
			})
		} else {
			fmt.Fprintf(stdout, "TAMPER DETECTED: %v\n", err)
		}
		return exitTamperDetected
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sandboxVerifyOutput{
			Status:         "OK",
			Format:         "sandbox",
			ExitCode:       exitOK,
			RecordsChecked: count,
		}); err != nil {
			fmt.Fprintf(stderr, "error encoding JSON report: %v\n", err)
			return exitUsageOrIO
		}
	} else {
		fmt.Fprintf(stdout, "OK: %d sandbox records verified (seq 0..%d)\n", count, count-1)
	}
	return exitOK
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var logPath string
	var seq int64
	var jsonOut bool
	fs.StringVar(&logPath, "log", "", "path to audit.jsonl file")
	fs.Int64Var(&seq, "seq", 0, "record sequence number to inspect")
	fs.BoolVar(&jsonOut, "json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return exitUsageOrIO
	}

	res, err := audit.InspectRecord(logPath, seq)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsageOrIO
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "error encoding JSON: %v\n", err)
			return exitUsageOrIO
		}
		return exitOK
	}

	fmt.Fprintf(stdout, "Record seq=%d id=%s kind=%s decision=%s\n", res.Record.Seq, res.Record.ID, res.Record.Kind, res.Record.Decision)
	fmt.Fprintf(stdout, "  prev_hash:     %s\n", res.PrevHash)
	fmt.Fprintf(stdout, "  stored_hash:   %s\n", res.StoredHash)
	fmt.Fprintf(stdout, "  computed_hash: %s\n", res.ComputedHash)
	fmt.Fprintf(stdout, "  hash_matches:  %v\n", res.HashMatches)
	fmt.Fprintf(stdout, "  canonical_jcs: %s\n", res.CanonicalJCS)
	return exitOK
}

func runExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts audit.VerifyOptions
	var format string
	fs.StringVar(&opts.LogPath, "log", "", "path to audit.jsonl file")
	fs.StringVar(&opts.LogDir, "log-dir", "", "path to directory of rotated audit segments")
	fs.StringVar(&opts.PubkeyPath, "pubkey", "", "path to broker Ed25519 public keyring")
	fs.StringVar(&opts.CheckpointDir, "checkpoints", "", "path to checkpoints directory")
	fs.StringVar(&opts.WitnessPubkeyPath, "witness-pubkey", "", "path to witness Ed25519 public keyring")
	fs.StringVar(&opts.AnchorPath, "anchor", "", "path to external anchor dir or witness state file")
	fs.StringVar(&format, "format", "ocsf", "export format: ocsf | ocsf-findings | ecs (ECS 8.11)")

	if err := fs.Parse(args); err != nil {
		return exitUsageOrIO
	}

	report, err := audit.ExportLog(opts, format, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsageOrIO
	}
	if report.ExitCode != 0 {
		fmt.Fprint(stderr, audit.FormatReportHuman(report))
		return exitTamperDetected
	}
	return exitOK
}

func runKeygen(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "C2SP Ed25519 signer name")
	key := fs.String("out-key", "", "new private signing key file")
	pub := fs.String("out-pub", "", "new public verification key file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsageOrIO
	}
	if fs.NArg() != 0 || *name == "" || *key == "" || *pub == "" {
		fs.Usage()
		return exitUsageOrIO
	}
	// The keyring parser skips lines beginning with a comment marker.
	if (*name)[0] == '#' {
		fmt.Fprintln(stderr, "keygen: name cannot start with #")
		return exitUsageOrIO
	}
	secret, public, err := audit.GenerateKeypair(*name)
	if err != nil {
		fmt.Fprintf(stderr, "keygen: %v\n", err)
		return exitUsageOrIO
	}
	if err := keyfiles.CreatePair(*key, *pub, []byte(secret+"\n"), []byte(public+"\n")); err != nil {
		fmt.Fprintf(stderr, "keygen: %v\n", err)
		return exitUsageOrIO
	}
	return exitOK
}
