package upstream

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactStderr(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		mustNot   []string
		mustMatch []string
	}{
		{
			name:      "bearer_token",
			in:        "upstream auth failed: Authorization: Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJmaW5hbmNlIn0.sigvalue12345",
			mustNot:   []string{"eyJhbGciOiJFZERTQSJ9", "sigvalue12345"},
			mustMatch: []string{"[REDACTED]"},
		},
		{
			name:      "openai_github_aws_keys",
			in:        "leaked sk-proj-abc1234567890XYZ ghp_1234567890abcdef1234567890abcdef AKIAIOSFODNN7EXAMPLE",
			mustNot:   []string{"sk-proj-abc1234567890XYZ", "ghp_1234567890abcdef1234567890abcdef", "AKIAIOSFODNN7EXAMPLE"},
			mustMatch: []string{"[REDACTED]"},
		},
		{
			name:      "kv_credentials",
			in:        `db connect error password=supersecret123 token="tok_xyz_987" secret:my_priv_val api_key=key12345`,
			mustNot:   []string{"supersecret123", "tok_xyz_987", "my_priv_val", "key12345"},
			mustMatch: []string{"password=[REDACTED]", "token=[REDACTED]", "secret:[REDACTED]", "api_key=[REDACTED]"},
		},
		{
			name:      "benign_line_unchanged",
			in:        "server listening on stdio",
			mustMatch: []string{"server listening on stdio"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactStderr(tc.in)
			for _, bad := range tc.mustNot {
				if strings.Contains(got, bad) {
					t.Errorf("redactStderr leaked %q in %q", bad, got)
				}
			}
			for _, want := range tc.mustMatch {
				if !strings.Contains(got, want) {
					t.Errorf("redactStderr output %q missing %q", got, want)
				}
			}
		})
	}
}

func TestDrainStderrRedactsBeforeLogging(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ch := &stdioChild{
		parent: &StdioClient{
			cfg: StdioConfig{StderrBytesPerSec: DefaultStderrBytesPerSec},
			log: log,
		},
		key: childKey{agentID: "finance", session: "s1"},
	}
	input := "err: Authorization: Bearer topsecretbearer999 password=my-db-pass sk-live-secretkey123456789\n"
	ch.drainStderr(strings.NewReader(input))

	logged := buf.String()
	for _, secret := range []string{"topsecretbearer999", "my-db-pass", "sk-live-secretkey123456789"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("drainStderr logged unredacted secret %q: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Fatalf("drainStderr log missing [REDACTED]: %s", logged)
	}
}
