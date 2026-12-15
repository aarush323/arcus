package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// KeyFile is one file of key material the broker loads, paired with the setting that named it so an error can tell
// the operator which variable to fix.
type KeyFile struct {
	Setting string
	Path    string
	Secret  bool // a private key: never allowed to be readable by the group or by other users
}

// KeyFiles lists the key material and trusted verification material the broker depends on at startup: the audit
// signing key (AUDIT D4), the policy verification keyring (POLICY §7.3), the JWKS trust anchor (PROXY D7), the
// downstream TLS certificate/key pair when a deployment terminates TLS at the broker (PROXY D12), and the upstream
// bearer credentials (ZT_UPSTREAM_TOKEN_PATH and per-agent files in ZT_UPSTREAM_TOKEN_DIR).
func (c *Config) KeyFiles() []KeyFile {
	files := []KeyFile{{Setting: "ZT_AUDIT_KEY_PATH", Path: c.Audit.KeyPath, Secret: true}}
	if c.Policy.PubkeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_POLICY_PUBKEY_PATH", Path: c.Policy.PubkeyPath})
	}
	if c.Proxy.TLSKeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_TLS_KEY_PATH", Path: c.Proxy.TLSKeyPath, Secret: true})
	}
	if c.Identity.JWKSPath != "" {
		files = append(files, KeyFile{Setting: "ZT_JWKS_PATH", Path: c.Identity.JWKSPath})
	}
	if c.Proxy.TLSCertPath != "" {
		files = append(files, KeyFile{Setting: "ZT_TLS_CERT_PATH", Path: c.Proxy.TLSCertPath})
	}
	if c.Proxy.TLSClientCAPath != "" {
		files = append(files, KeyFile{Setting: "ZT_TLS_CLIENT_CA_PATH", Path: c.Proxy.TLSClientCAPath})
	}
	if c.Proxy.UpstreamCAPath != "" {
		files = append(files, KeyFile{Setting: "ZT_UPSTREAM_CA_PATH", Path: c.Proxy.UpstreamCAPath})
	}
	if c.Proxy.UpstreamCertPath != "" {
		files = append(files, KeyFile{Setting: "ZT_UPSTREAM_CERT_PATH", Path: c.Proxy.UpstreamCertPath})
	}
	if c.Proxy.UpstreamKeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_UPSTREAM_KEY_PATH", Path: c.Proxy.UpstreamKeyPath, Secret: true})
	}
	if c.Proxy.ApproverPubkeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_APPROVER_PUBKEY_PATH", Path: c.Proxy.ApproverPubkeyPath})
	}
	if c.Proxy.ApproverCAPath != "" {
		files = append(files, KeyFile{Setting: "ZT_APPROVER_CA_PATH", Path: c.Proxy.ApproverCAPath})
	}
	if c.Proxy.ApproverCertPath != "" {
		files = append(files, KeyFile{Setting: "ZT_APPROVER_CERT_PATH", Path: c.Proxy.ApproverCertPath})
	}
	if c.Proxy.ApproverKeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_APPROVER_KEY_PATH", Path: c.Proxy.ApproverKeyPath, Secret: true})
	}
	if c.Proxy.AdminTLSCertPath != "" {
		files = append(files, KeyFile{Setting: "ZT_ADMIN_TLS_CERT_PATH", Path: c.Proxy.AdminTLSCertPath})
	}
	if c.Proxy.AdminTLSKeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_ADMIN_TLS_KEY_PATH", Path: c.Proxy.AdminTLSKeyPath, Secret: true})
	}
	if c.Proxy.AdminTLSClientCAPath != "" {
		files = append(files, KeyFile{Setting: "ZT_ADMIN_TLS_CLIENT_CA_PATH", Path: c.Proxy.AdminTLSClientCAPath})
	}
	if c.Proxy.AdminTokenPath != "" {
		files = append(files, KeyFile{Setting: "ZT_ADMIN_TOKEN_PATH", Path: c.Proxy.AdminTokenPath, Secret: true})
	}
	if c.Audit.WitnessPubkeyPath != "" {
		files = append(files, KeyFile{Setting: "ZT_AUDIT_WITNESS_PUBKEY_PATH", Path: c.Audit.WitnessPubkeyPath})
	}
	if c.Proxy.UpstreamTokenPath != "" {
		files = append(files, KeyFile{Setting: "ZT_UPSTREAM_TOKEN_PATH", Path: c.Proxy.UpstreamTokenPath, Secret: true})
	}
	if c.Proxy.UpstreamTokenDir != "" {
		if len(c.Proxy.Upstreams) > 0 {
			// In Multi-MCP mode, explicitly check every configured server label's subdirectory so missing
			// or symlinked server directories are never silently skipped.
			for label := range c.Proxy.Upstreams {
				subDir := filepath.Join(c.Proxy.UpstreamTokenDir, label)
				info, lerr := os.Lstat(subDir)
				if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
					files = append(files, KeyFile{Setting: "ZT_UPSTREAM_TOKEN_DIR", Path: subDir, Secret: true})
					continue
				}
				subEntries, serr := os.ReadDir(subDir)
				if serr != nil {
					files = append(files, KeyFile{Setting: "ZT_UPSTREAM_TOKEN_DIR", Path: subDir, Secret: true})
					continue
				}
				for _, se := range subEntries {
					if se.IsDir() || !strings.HasSuffix(se.Name(), ".token") {
						continue
					}
					files = append(files, KeyFile{
						Setting: "ZT_UPSTREAM_TOKEN_DIR",
						Path:    filepath.Join(subDir, se.Name()),
						Secret:  true,
					})
				}
			}
		} else if entries, err := os.ReadDir(c.Proxy.UpstreamTokenDir); err == nil {
			for _, entry := range entries {
				entryPath := filepath.Join(c.Proxy.UpstreamTokenDir, entry.Name())
				if entry.Type()&os.ModeSymlink != 0 {
					// Record symlinks so CheckKeyModes inspects/rejects them rather than skipping.
					files = append(files, KeyFile{Setting: "ZT_UPSTREAM_TOKEN_DIR", Path: entryPath, Secret: true})
					continue
				}
				if entry.IsDir() {
					subEntries, serr := os.ReadDir(entryPath)
					if serr != nil {
						continue
					}
					for _, se := range subEntries {
						if se.IsDir() || !strings.HasSuffix(se.Name(), ".token") {
							continue
						}
						files = append(files, KeyFile{
							Setting: "ZT_UPSTREAM_TOKEN_DIR",
							Path:    filepath.Join(entryPath, se.Name()),
							Secret:  true,
						})
					}
					continue
				}
				if !strings.HasSuffix(entry.Name(), ".token") {
					continue
				}
				files = append(files, KeyFile{
					Setting: "ZT_UPSTREAM_TOKEN_DIR",
					Path:    entryPath,
					Secret:  true,
				})
			}
		}
	}
	return files
}

// CheckKeyModes refuses startup when key material is readable or writable by the group or by any other user
// (TM-41 S2). A private key copied by another local process, sidecar or logged-in user forges audit checkpoints,
// TLS sessions or policy signatures. A keyring that the group can write lets an attacker add their own signer, so it
// gets the same treatment even though its contents are public.
//
// A missing or unreadable file is also an error: the broker fails closed with a message that names the setting
// instead of starting without the key it expects.
func CheckKeyModes(files []KeyFile) error {
	var errs []error
	for _, f := range files {
		if f.Path == "" {
			continue
		}
		if f.Setting == "ZT_UPSTREAM_TOKEN_DIR" {
			linfo, lerr := os.Lstat(f.Path)
			if lerr != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.Setting, lerr))
				continue
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				errs = append(errs, fmt.Errorf("%s %s must not be a symlink", f.Setting, f.Path))
				continue
			}
		}
		info, err := os.Stat(f.Path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Setting, err))
			continue
		}
		if !info.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("%s %s is not a regular file", f.Setting, f.Path))
			continue
		}
		perm := info.Mode().Perm()
		if f.Secret && perm&0o077 != 0 {
			errs = append(errs, fmt.Errorf("%s %s is mode %04o: private key material must not be readable by group or "+
				"others (chmod 0400 or 0600, owner the broker user)", f.Setting, f.Path, perm))
			continue
		}
		if !f.Secret && perm&0o022 != 0 {
			errs = append(errs, fmt.Errorf("%s %s is mode %04o: a keyring must not be writable by group or others "+
				"(chmod 0644)", f.Setting, f.Path, perm))
		}
	}
	return errors.Join(errs...)
}
