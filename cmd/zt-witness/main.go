// Command zt-witness is the offline local witness sidecar (techspec/AUDIT.md D4).
// It listens on a Unix domain socket, verifies broker-signed C2SP checkpoints and
// RFC 6962 consistency proofs, appends verified checkpoints to its own append-only
// state file, and returns an Ed25519 cosignature line.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
)

// Server holds the witness signing key, trusted broker verifiers, and append-only state.
type Server struct {
	signer          note.Signer
	brokerVerifiers note.Verifiers
	statePath       string
	anchorDir       string
	logger          *slog.Logger

	mu       sync.Mutex
	lastSize int64
	lastRoot tlog.Hash
}

// NewServer loads the witness key, broker public keyring, and any persisted witness state.
func NewServer(keyPath, brokerPubkeyPath, statePath string, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := config.CheckKeyModes([]config.KeyFile{
		{Setting: "--key", Path: keyPath, Secret: true},
		{Setting: "--broker-pubkey", Path: brokerPubkeyPath},
	}); err != nil {
		return nil, err
	}
	signer, err := audit.LoadSigner(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load witness key: %w", err)
	}
	verifiers, err := audit.LoadVerifiers(brokerPubkeyPath)
	if err != nil {
		return nil, fmt.Errorf("load broker pubkey: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir witness state dir: %w", err)
	}

	s := &Server{
		signer:          signer,
		brokerVerifiers: verifiers,
		statePath:       statePath,
		logger:          logger,
	}
	if err := s.loadState(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) loadState() error {
	data, err := os.ReadFile(s.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read witness state %s: %w", s.statePath, err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), audit.MaxRecordBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry audit.WitnessStateEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return fmt.Errorf("parse witness state entry: %w", err)
		}
		cp, err := audit.VerifyCheckpoint([]byte(entry.Checkpoint), s.brokerVerifiers, nil)
		if err != nil {
			return fmt.Errorf("verify stored witness checkpoint: %w", err)
		}
		if cp.Size > s.lastSize {
			s.lastSize = cp.Size
			s.lastRoot = cp.Root
		}
	}
	return scanner.Err()
}

// HandleRequest verifies one checkpoint + consistency proof, persists it, and returns a cosignature.
func (s *Server) HandleRequest(req audit.WitnessRequest) audit.WitnessResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	cp, err := audit.VerifyCheckpoint([]byte(req.Checkpoint), s.brokerVerifiers, nil)
	if err != nil {
		return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("invalid broker checkpoint: %v", err)}
	}
	if cp.Size < s.lastSize {
		return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("rollback detected: new size %d < witnessed size %d", cp.Size, s.lastSize)}
	}

	if s.lastSize > 0 {
		if cp.Size == s.lastSize {
			if cp.Root != s.lastRoot {
				return audit.WitnessResponse{OK: false, Error: "split-view detected: same size with different Merkle root"}
			}
		} else {
			if req.OldSize != s.lastSize {
				return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("expected consistency proof from old_size=%d, got %d", s.lastSize, req.OldSize)}
			}
			proof, err := decodeProof(req.Proof)
			if err != nil {
				return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("invalid proof encoding: %v", err)}
			}
			if err := tlog.CheckTree(proof, cp.Size, cp.Root, s.lastSize, s.lastRoot); err != nil {
				return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("RFC 6962 consistency proof failed: %v", err)}
			}
		}
	}

	body := audit.FormatCheckpointBody(cp.Origin, cp.Size, cp.Root, cp.Head)
	signedByWitness, err := note.Sign(&note.Note{Text: body}, s.signer)
	if err != nil {
		return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("witness sign failed: %v", err)}
	}
	cosigLine, err := extractLastSigLine(signedByWitness)
	if err != nil {
		return audit.WitnessResponse{OK: false, Error: err.Error()}
	}

	fullSigned := audit.AppendCosignature([]byte(req.Checkpoint), cosigLine)
	if err := s.appendState(cp.Size, string(fullSigned)); err != nil {
		return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("persist witness state: %v", err)}
	}
	if s.anchorDir != "" {
		if _, err := audit.WriteCheckpointAtomic(s.anchorDir, cp.Size, fullSigned); err != nil {
			return audit.WitnessResponse{OK: false, Error: fmt.Sprintf("persist witness anchor: %v", err)}
		}
	}
	s.lastSize = cp.Size
	s.lastRoot = cp.Root

	return audit.WitnessResponse{OK: true, Cosignature: cosigLine}
}

func (s *Server) appendState(seq int64, checkpoint string) error {
	f, err := os.OpenFile(s.statePath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640) // #nosec G302 -- witnessed checkpoints are public; group-readable for verifiers
	if err != nil {
		return err
	}
	defer f.Close()

	line, err := json.Marshal(audit.WitnessStateEntry{Seq: seq, Checkpoint: checkpoint})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// Serve accepts connections on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // Accept fails because shutdown closed the listener: a clean stop, not an error
			}
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), audit.MaxRecordBytes)
	if !scanner.Scan() {
		return
	}
	var req audit.WitnessRequest
	var resp audit.WitnessResponse
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		resp = audit.WitnessResponse{OK: false, Error: fmt.Sprintf("decode request: %v", err)}
	} else {
		resp = s.HandleRequest(req)
	}
	out, _ := json.Marshal(resp)
	_, _ = conn.Write(append(out, '\n'))
}

func decodeProof(encoded []string) (tlog.TreeProof, error) {
	proof := make(tlog.TreeProof, len(encoded))
	for i, s := range encoded {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		if len(b) != tlog.HashSize {
			return nil, fmt.Errorf("proof hash %d has length %d, want %d", i, len(b), tlog.HashSize)
		}
		copy(proof[i][:], b)
	}
	return proof, nil
}

func extractLastSigLine(signedNote []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(signedNote)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], "— ") {
			return lines[i], nil
		}
	}
	return "", errors.New("witness signature line not found")
}

func main() {
	var sockPath, keyPath, brokerPubkey, statePath, anchorDir string
	flag.StringVar(&sockPath, "sock", os.Getenv("ZT_WITNESS_SOCK"), "Unix socket path to listen on")
	flag.StringVar(&keyPath, "key", os.Getenv("ZT_WITNESS_KEY_PATH"), "witness Ed25519 private key path")
	flag.StringVar(&brokerPubkey, "broker-pubkey", os.Getenv("ZT_WITNESS_BROKER_PUBKEY_PATH"), "trusted broker Ed25519 public keyring path")
	flag.StringVar(&statePath, "state", os.Getenv("ZT_WITNESS_STATE_PATH"), "append-only witness state file path")
	flag.StringVar(&anchorDir, "anchor-dir", os.Getenv("ZT_WITNESS_ANCHOR_DIR"), "optional witness-owned checkpoint anchor directory")
	flag.Parse()

	if sockPath == "" || keyPath == "" || brokerPubkey == "" || statePath == "" {
		fmt.Fprintln(os.Stderr, "usage: zt-witness --sock <path> --key <path> --broker-pubkey <path> --state <path> [--anchor-dir <dir>]")
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv, err := NewServer(keyPath, brokerPubkey, statePath, logger)
	if err != nil {
		logger.Error("witness init failed", "error", err)
		os.Exit(1)
	}
	srv.anchorDir = anchorDir

	if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
		logger.Error("mkdir socket dir failed", "error", err)
		os.Exit(1)
	}
	_ = os.Remove(sockPath)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	err = listenAndServe(ctx, srv, logger, sockPath, statePath)
	stop()
	if err != nil {
		os.Exit(1)
	}
}

// listenAndServe owns the socket so its deferred cleanup runs before main decides the exit code.
func listenAndServe(ctx context.Context, srv *Server, logger *slog.Logger, sockPath, statePath string) error {
	return listenAndServeReady(ctx, srv, logger, sockPath, statePath, nil)
}

func listenAndServeReady(ctx context.Context, srv *Server, logger *slog.Logger, sockPath, statePath string, ready chan<- struct{}) error {
	ln, err := new(net.ListenConfig).Listen(ctx, "unix", sockPath)
	if err != nil {
		logger.Error("listen unix socket failed", "sock", sockPath, "error", err)
		return err
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
	// The socket carries signed checkpoints and cosignatures, so only the broker and the witness may reach it. The
	// process umask would otherwise leave it world-connectable on a shared volume (AUDIT D4).
	if err := os.Chmod(sockPath, 0o660); err != nil { //nolint:gosec // G302: group write lets the broker (shared group) connect; others get nothing
		logger.Error("set witness socket mode failed", "sock", sockPath, "error", err)
		return err
	}
	if ready != nil {
		close(ready)
	}

	logger.Info("zt-witness listening", "sock", sockPath, "state", statePath, "witnessed_size", srv.lastSize)
	if err := srv.Serve(ctx, ln); err != nil {
		logger.Error("witness serve error", "error", err)
		return err
	}
	return nil
}
