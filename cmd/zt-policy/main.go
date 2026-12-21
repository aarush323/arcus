// Command zt-policy validates, tests, signs, verifies, diffs, suggests tightenings for, and manages ZeroTrust MCP
// policy bundles.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aarush323/zscalerthon/internal/keyfiles"
	"github.com/aarush323/zscalerthon/internal/policy"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "lint":
		return cmdLint(rest, stdout, stderr)
	case "test":
		return cmdTest(rest, stdout, stderr)
	case "keygen":
		return cmdKeygen(rest, stdout, stderr)
	case "sign":
		return cmdSign(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "pin":
		return cmdPin(rest, stdout, stderr)
	case "approve":
		return cmdApprove(rest, stdout, stderr)
	case "suggest":
		return cmdSuggest(rest, stdout, stderr)
	case "discover":
		return cmdDiscover(rest, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", cmd)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: zt-policy <subcommand> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  lint <policy.yaml>                                      Run strict decode + L01-L10 static linter")
	fmt.Fprintln(w, "  test <policy.yaml> <tests.yaml>                         Run declarative policy test suite")
	fmt.Fprintln(w, "  keygen --key-id <id> --out-key <priv> --out-pub <pub>   Generate Ed25519 signing keypair and keyring")
	fmt.Fprintln(w, "  sign --key <priv> --key-id <id> --in <yaml> --out <env> Sign policy YAML into DSSE JSON envelope")
	fmt.Fprintln(w, "  verify --keyring <pub> --in <env>                       Verify DSSE envelope signature and lint payload")
	fmt.Fprintln(w, "  diff <old.yaml> <new.yaml>                              Compute privilege diff between two policies")
	fmt.Fprintln(w, "  pin (--upstream <url> | --definition <tool.json>) [--tool <name>] [--server <label>] [--yaml]")
	fmt.Fprintln(w, "                                                          Print the canonical definition hash to approve (pins.tools)")
	fmt.Fprintln(w, "  approve --policy <yaml|envelope.json> (--upstream <url> | --definition <json>) [--tool <name>] [--server <label>]")
	fmt.Fprintln(w, "          [--out <path>] [--key <priv> --key-id <id>] [--keyring <pub>] [--require-signed-pins]")
	fmt.Fprintln(w, "                                                          Write the pins of the current definitions and sign the bundle")
	fmt.Fprintln(w, "  suggest --log <audit.jsonl> --pubkey <pub> --policy <yaml> --out <yaml>  Propose a monotonic tightening from a verified audit log")
	fmt.Fprintln(w, "  discover --definition <file.json> [--server <label>]    Inventory a local tool or complete tools/list as JSON")
}

func cmdLint(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: zt-policy lint <policy.yaml>")
		return 2
	}
	raw, err := os.ReadFile(args[0]) // #nosec G304 G703 -- the operator names the policy file to lint
	if err != nil {
		fmt.Fprintf(stderr, "read %s: %v\n", args[0], err)
		return 1
	}
	b, err := policy.DecodeYAML(raw)
	if err != nil {
		fmt.Fprintf(stderr, "decode failed: %v\n", err)
		return 1
	}
	findings := policy.Lint(b)
	if len(findings) > 0 {
		for _, f := range findings {
			fmt.Fprintln(stderr, f.String())
		}
		fmt.Fprintf(stderr, "lint failed: %d finding(s)\n", len(findings))
		return 1
	}
	sum := sha256.Sum256(raw)
	if _, err := policy.Compile(b, hex.EncodeToString(sum[:]), "", time.Time{}); err != nil {
		fmt.Fprintf(stderr, "compile failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: %s (bundle_id=%s bundle_version=%d tools=%d agents=%d)\n",
		args[0], b.BundleID, b.BundleVersion, len(b.Tools), len(b.Agents))
	return 0
}

func cmdTest(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: zt-policy test <policy.yaml> <tests.yaml>")
		return 2
	}
	snap, err := loadAndCompileYAML(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "load policy %s: %v\n", args[0], err)
		return 1
	}
	suite, err := policy.LoadTestSuite(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "load tests %s: %v\n", args[1], err)
		return 1
	}
	res := policy.RunTestSuite(snap, suite)
	for _, cr := range res.Results {
		if cr.Passed {
			fmt.Fprintf(stdout, "PASS %s\n", cr.Name)
		} else {
			fmt.Fprintf(stderr, "FAIL %s\n", cr.Name)
			for _, e := range cr.Errors {
				fmt.Fprintf(stderr, "  - %s\n", e)
			}
		}
	}
	fmt.Fprintf(stdout, "%d/%d passed (%d failed)\n", res.Passed, res.Total, res.Failed)
	if res.Failed > 0 {
		return 1
	}
	return 0
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyID := fs.String("key-id", "policy-k1", "key identifier")
	outKey := fs.String("out-key", "", "output private key path (required)")
	outPub := fs.String("out-pub", "", "output JSON keyring path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *outKey == "" || *outPub == "" || *keyID == "" {
		fmt.Fprintln(stderr, "usage: zt-policy keygen --key-id <id> --out-key <priv> --out-pub <pub>")
		return 2
	}
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		fmt.Fprintf(stderr, "generate keypair: %v\n", err)
		return 1
	}
	keyringJSON, err := policy.MarshalKeyring(map[string]ed25519.PublicKey{*keyID: pub})
	if err != nil {
		fmt.Fprintf(stderr, "marshal keyring: %v\n", err)
		return 1
	}
	if err := keyfiles.CreatePair(*outKey, *outPub, policy.EncodePrivateKey(priv), append(keyringJSON, '\n')); err != nil {
		fmt.Fprintf(stderr, "write policy keys: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Generated Ed25519 keypair %q -> priv=%s pub=%s\n", *keyID, *outKey, *outPub)
	return 0
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "private key path (required)")
	keyID := fs.String("key-id", "", "key identifier (required)")
	inPath := fs.String("in", "", "input policy YAML path (required)")
	outPath := fs.String("out", "", "output DSSE envelope JSON path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyPath == "" || *keyID == "" || *inPath == "" || *outPath == "" {
		fmt.Fprintln(stderr, "usage: zt-policy sign --key <priv> --key-id <id> --in <policy.yaml> --out <bundle.dsse.json>")
		return 2
	}
	rawYAML, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "read policy %s: %v\n", *inPath, err)
		return 1
	}
	// Validate before signing so broken policies are never signed.
	b, err := policy.DecodeYAML(rawYAML)
	if err != nil {
		fmt.Fprintf(stderr, "decode policy: %v\n", err)
		return 1
	}
	if err := policy.Validate(b); err != nil {
		fmt.Fprintf(stderr, "lint policy: %v\n", err)
		return 1
	}
	rawKey, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "read private key: %v\n", err)
		return 1
	}
	priv, err := policy.ParsePrivateKey(rawKey)
	if err != nil {
		fmt.Fprintf(stderr, "parse private key: %v\n", err)
		return 1
	}
	env, err := policy.Sign(rawYAML, *keyID, priv)
	if err != nil {
		fmt.Fprintf(stderr, "sign: %v\n", err)
		return 1
	}
	outBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal envelope: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*outPath, append(outBytes, '\n'), 0o644); err != nil { // #nosec G306 G703 -- operator-named output path; signed policy envelope, read by the broker under another uid; integrity is the signature
		fmt.Fprintf(stderr, "write envelope: %v\n", err)
		return 1
	}
	sum := sha256.Sum256(rawYAML)
	fmt.Fprintf(stdout, "Signed %s -> %s (key_id=%s bundle_version=%d sha256=%s)\n",
		*inPath, *outPath, *keyID, b.BundleVersion, hex.EncodeToString(sum[:]))
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyringPath := fs.String("keyring", "", "trusted keyring JSON path (required)")
	inPath := fs.String("in", "", "input DSSE envelope JSON path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyringPath == "" || *inPath == "" {
		fmt.Fprintln(stderr, "usage: zt-policy verify --keyring <keyring.json> --in <bundle.dsse.json>")
		return 2
	}
	kraw, err := os.ReadFile(*keyringPath)
	if err != nil {
		fmt.Fprintf(stderr, "read keyring: %v\n", err)
		return 1
	}
	keyring, err := policy.ParseKeyring(kraw)
	if err != nil {
		fmt.Fprintf(stderr, "parse keyring: %v\n", err)
		return 1
	}
	eraw, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "read envelope: %v\n", err)
		return 1
	}
	var env policy.Envelope
	if err := json.Unmarshal(eraw, &env); err != nil {
		fmt.Fprintf(stderr, "decode envelope JSON: %v\n", err)
		return 1
	}
	yamlBytes, keyID, err := policy.Verify(env, keyring)
	if err != nil {
		fmt.Fprintf(stderr, "verify failed: %v\n", err)
		return 1
	}
	b, err := policy.DecodeYAML(yamlBytes)
	if err != nil {
		fmt.Fprintf(stderr, "payload decode failed: %v\n", err)
		return 1
	}
	if err := policy.Validate(b); err != nil {
		fmt.Fprintf(stderr, "payload lint failed: %v\n", err)
		return 1
	}
	sum := sha256.Sum256(yamlBytes)
	fmt.Fprintf(stdout, "VERIFIED: %s (key_id=%s bundle_id=%s bundle_version=%d sha256=%s)\n",
		*inPath, keyID, b.BundleID, b.BundleVersion, hex.EncodeToString(sum[:]))
	return 0
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: zt-policy diff <old.yaml> <new.yaml>")
		return 2
	}
	oldSnap, err := loadAndCompileYAML(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "load %s: %v\n", args[0], err)
		return 1
	}
	newSnap, err := loadAndCompileYAML(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "load %s: %v\n", args[1], err)
		return 1
	}
	change, expanded := policy.DiffPrivilege(oldSnap, newSnap)
	fmt.Fprintf(stdout, "privilege_change: %s\n", change)
	for _, item := range expanded {
		fmt.Fprintf(stdout, "  + %s\n", item)
	}
	return 0
}

func loadAndCompileYAML(path string) (*policy.Snapshot, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- the operator names the policy file on the command line
	if err != nil {
		return nil, err
	}
	b, err := policy.DecodeYAML(raw)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return policy.Compile(b, hex.EncodeToString(sum[:]), "", time.Time{})
}
