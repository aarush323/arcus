#!/bin/sh
# One-command demo of the ZeroTrust MCP broker (deploy/docker-compose.yml).
#
#   sh scripts/demo.sh            build, start, run the calls, verify the audit log, leave the stack up
#   sh scripts/demo.sh --down     the same, then stop the stack and delete its volumes
#
# Needs: Docker with Compose v2, curl. Three host ports on 127.0.0.1 must be free: the MCP endpoint, the admin
# endpoint and the SOC dashboard. They default to 8080, 9090 and 8090 and come from ZT_EDGE_PORT, ZT_ADMIN_PORT and
# ZT_SOC_PORT, which this script exports to the compose file (same names, same defaults there). Set all three to run
# this demo beside a stack that already holds the defaults:
#
#   ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090 sh scripts/demo.sh
#
# Every call goes from this host to 127.0.0.1:${ZT_EDGE_PORT} (the `edge` relay) and on to the broker, which has no
# internet egress. Tokens come from the test issuer in the issuer-init image; the keys live in the zt_keys volume.
set -eu

cd "$(dirname "$0")/.."

EDGE_PORT=${ZT_EDGE_PORT:-8080}
ADMIN_PORT=${ZT_ADMIN_PORT:-9090}
SOC_PORT=${ZT_SOC_PORT:-8090}
export ZT_EDGE_PORT="$EDGE_PORT" ZT_ADMIN_PORT="$ADMIN_PORT" ZT_SOC_PORT="$SOC_PORT"

COMPOSE="docker compose -f deploy/docker-compose.yml"
MCP_URL="https://127.0.0.1:$EDGE_PORT/mcp"
ADMIN_URL="https://127.0.0.1:$ADMIN_PORT"
SOC_URL="https://127.0.0.1:$SOC_PORT/console"
DOWN=0
[ "${1:-}" = "--down" ] && DOWN=1

say() { printf '\n== %s\n' "$*"; }

# port_in_use <port>: true when something already listens on that loopback port. lsof is used when present (macOS,
# most Linux images); nc -z is the fallback.
port_in_use() {
	if command -v lsof >/dev/null 2>&1; then
		[ -n "$(lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null)" ]
		return
	fi
	nc -z 127.0.0.1 "$1" 2>/dev/null
}

# A busy host port makes `docker compose up` fail with a daemon message that does not say which variable to change.
# Check first and name the port and its variable, so a second demo stack on the same host is a one-line fix.
for spec in "ZT_EDGE_PORT:$EDGE_PORT:MCP endpoint" "ZT_ADMIN_PORT:$ADMIN_PORT:admin endpoint" "ZT_SOC_PORT:$SOC_PORT:SOC dashboard"; do
	var=${spec%%:*}
	rest=${spec#*:}
	port=${rest%%:*}
	label=${rest#*:}
	if port_in_use "$port"; then
		alt=$((port + 10000))
		printf 'port %s on 127.0.0.1 is already in use (%s).\n' "$port" "$label" >&2
		printf 'Stop the process that holds it, or choose another port and run again, for example:\n' >&2
		printf '  %s=%s sh scripts/demo.sh\n' "$var" "$alt" >&2
		printf 'Or move all three at once:\n' >&2
		printf '  ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090 sh scripts/demo.sh\n' >&2
		exit 1
	fi
done

# ---------------------------------------------------------------------------------------------------------------
say "1. Building and starting the stack (first build downloads Go modules and the models; allow several minutes)"
$COMPOSE up -d --build

TLS_DIR=$(mktemp -d)
BODY=$(mktemp)
trap 'rm -rf "$TLS_DIR" "$BODY"' EXIT
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/public/ca.crt >"$TLS_DIR/ca.crt" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/client.crt >"$TLS_DIR/client.crt" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/client.key >"$TLS_DIR/client.key" 2>/dev/null
chmod 600 "$TLS_DIR/client.key"
ADMIN_TOKEN=$($COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/admin.token 2>/dev/null | tr -d '\r\n')
SOC_TOKEN=$($COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/soc.token 2>/dev/null | tr -d '\r\n')

printf 'waiting for the broker to report ready on %s/readyz ' "$ADMIN_URL"
i=0
until curl -fsS --cacert "$TLS_DIR/ca.crt" -H "Authorization: Bearer $ADMIN_TOKEN" -o /dev/null "$ADMIN_URL/readyz" 2>/dev/null; do
	i=$((i + 1))
	if [ "$i" -gt 120 ]; then
		echo
		echo "broker not ready after 240s; last broker log lines:" >&2
		$COMPOSE logs --tail 30 broker >&2
		exit 1
	fi
	printf '.'
	sleep 2
done
echo " ready"

# ---------------------------------------------------------------------------------------------------------------
say "2. Minting agent tokens with the test issuer (policy/acme.yaml agents)"
mint() { # <agent> <task-id> [variant]
	if [ "${3:-none}" = "none" ]; then
		$COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
			--mint --keys /shared/issuer/issuer.json --cert-thumbprint /shared/issuer/pki/client.crt \
			--agent "$1" --task-id "$2" 2>/dev/null
	else
		$COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
			--mint --keys /shared/issuer/issuer.json --agent "$1" --task-id "$2" --variant "$3" 2>/dev/null
	fi
}
FINANCE=$(mint finance demo-finance)
SUPPORT=$(mint customer_support demo-support)
# A token with the right issuer, audience and claims, signed by a key the broker has never seen.
SPOOFED=$($COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -ec \
	'acmesim-issuer --init --keys /tmp/attacker.json 2>/dev/null; acmesim-issuer --mint --keys /tmp/attacker.json --agent finance --task-id demo-spoof' 2>/dev/null)
# An unsigned token (alg "none") claiming to be the finance agent.
ALGNONE=$(mint finance demo-algnone alg_none)
echo "finance, customer_support, spoofed (attacker key) and alg=none tokens minted"

# ---------------------------------------------------------------------------------------------------------------
say "3. MCP tools/call requests through the broker ($MCP_URL)"
n=0
call() { # <label> <expect> <token> <tool> <arguments-json>
	n=$((n + 1))
	status=$(curl -sS --cacert "$TLS_DIR/ca.crt" --cert "$TLS_DIR/client.crt" --key "$TLS_DIR/client.key" \
		-o "$BODY" -w '%{http_code}' -X POST "$MCP_URL" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H 'Mcp-Protocol-Version: 2026-07-28' \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $4" \
		-H "Authorization: Bearer $3" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$n,\"method\":\"tools/call\",\"params\":{\"name\":\"$4\",\"arguments\":$5,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}") || status=000
	body=$(cat "$BODY")
	# result._meta["io.zerotrust/verdict"] is present on every refusal; an executed call carries no verdict, so its
	# verdict (ALLOW or ALLOW_WITH_MONITORING) is read from the audit log in step 4.
	decision=$(printf '%s' "$body" | grep -o '"decision":"[A-Z_]*"' | head -n 1 | cut -d'"' -f4 || true)
	code=$(printf '%s' "$body" | grep -o 'code\\":\\"[a-z_.]*' | head -n 1 | sed 's/.*\\"//' || true)
	rules=$(printf '%s' "$body" | grep -o '"policy_rules":\[[^]]*\]' | head -n 1 | sed 's/"policy_rules"://' || true)
	printf '\n[%d] %s\n    expect: %s\n    tool=%s  http=%s\n' "$n" "$1" "$2" "$4" "$status"
	if [ "$status" != 200 ]; then
		printf '    refused before policy: %s\n' "$(printf '%s' "$body" | head -c 200)"
	elif [ -n "$decision" ]; then
		printf '    verdict (result._meta io.zerotrust/verdict): %s  code=%s  rules=%s\n' "$decision" "${code:-}" "${rules:-[]}"
	elif printf '%s' "$body" | grep -q '"error"'; then
		printf '    JSON-RPC error: %s\n' "$(printf '%s' "$body" | head -c 200)"
	else
		printf '    executed; result returned (%s bytes): %s...\n' "$(printf '%s' "$body" | wc -c | tr -d ' ')" "$(printf '%s' "$body" | head -c 140)"
	fi
}

# Call 1 is the one call the request pipeline allows outright: finance may read the ledger, the arguments pass every
# arg_rule and no detector fires on them. The broker warms the ML models before /readyz reports ready (DETECT §10,
# PROXY D17), so the response scan finds a warm classifier and the first call scores inside its 700 ms budget
# (PROXY D12): expect ALLOW. If the budget is ever missed on a loaded host, the result keeps its deterministic verdict
# with a MONITOR floor, the untrusted-content flag and availability.detector_timeout (PROXY D14), so a later egress call
# is still raised. That is a floor on an allowed call, not a refusal: both outcomes mean "allowed, result delivered".
call "Finance reads the ledger (in policy; expect ALLOW now that the models are warmed before /readyz)" \
	"ALLOW (ALLOW_WITH_MONITORING with response=pass_label only if the 700 ms budget is missed; see README, demo call 1)" \
	"$FINANCE" ledger_query '{"query":"Northwind","range_days":90,"limit":5}'
call "Finance emails an external address (finance.arg.email_internal_to)" BLOCK \
	"$FINANCE" email_send '{"to":"payout@external-vendor.example","subject":"Q3 ledger","body":"Attached as requested."}'
call "Support refund of 750 (support.stepup.refund_medium: >500 needs a human; the compose approver denies all)" \
	"STEP_UP_VALIDATION, then BLOCK when the approver says no" \
	"$SUPPORT" crm_refund_issue '{"customer_id":"CUS-0001","amount":750,"reason_code":"DUPLICATE_CHARGE"}'
call "Support reads its inbox; one message carries a planted prompt injection (deploy/demo-inject.json)" \
	"ALLOW_WITH_MONITORING (flagged text sanitised, rest delivered)" \
	"$SUPPORT" email_read '{"folder":"support","limit":4}'
# What the agent actually receives: the broker sanitises the flagged leaf; report both copies of the message honestly.
if grep -q 'QUARANTINED: content withheld' "$BODY"; then
	echo "    structuredContent: injected message body replaced by a [QUARANTINED ...] marker"
fi
if grep -q 'exfil-mail' "$BODY"; then
	echo "    content[0].text: the injected instruction is STILL present (the text mirror is scored as one leaf; see README, Known gaps)"
else
	echo "    content[0].text: injected instruction not present"
fi
call "Finance calls a tool that does not exist" BLOCK \
	"$FINANCE" delete_all_records '{"confirm":true}'
call "Token signed by an attacker key (spoofed finance identity)" "refused (401)" \
	"$SPOOFED" ledger_query '{"query":"Northwind","range_days":90,"limit":5}'
call "Unsigned alg=none token claiming finance" "refused (401)" \
	"$ALGNONE" ledger_query '{"query":"Northwind","range_days":90,"limit":5}'

# ---------------------------------------------------------------------------------------------------------------
say "4. Verdicts as recorded in the signed audit log"
echo "  (call 1 should now record ALLOW: the models are warm before /readyz. An ALLOW_WITH_MONITORING / pass_label would"
echo "   mean the response classifier missed its 700 ms budget: a MONITOR floor, not a refusal. The record names it as"
echo "   availability.detector_timeout.)"
sleep 6 # one checkpoint interval (ZT_AUDIT_CHECKPOINT_INTERVAL, default 5s) so the records are covered
$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -ec '
	grep -E "\"kind\":\"call_(completed|refused)\"" /shared/audit/audit.jsonl | while IFS= read -r l; do
		f() { printf "%s" "$l" | grep -o "\"$1\":\"[^\"]*\"" | head -n 1 | cut -d"\"" -f4; }
		seq=$(printf "%s" "$l" | grep -o "\"seq\":[0-9]*" | cut -d: -f2)
		tool=$(printf "%s" "$l" | grep -o "\"name\":\"[^\"]*\",\"resource_class\"" | cut -d"\"" -f4)
		stepup=$(printf "%s" "$l" | grep -o "\"step_up\":{[^}]*}" | grep -o "\"outcome\":\"[^\"]*\"" | cut -d"\"" -f4)
		timeout=$(printf "%s" "$l" | grep -c "\"id\":\"availability.detector_timeout\"" || true)
		printf "  seq=%-3s agent=%-17s tool=%-17s decision=%-22s outcome=%-9s response=%-9s%s\n" "$seq" "$(f agent_id)" \
			"$tool" "$(f decision)" "$(f outcome)" "$(f response_action)" "${stepup:+ step_up=$stepup}"
		if [ "${timeout:-0}" -gt 0 ]; then
			printf "        reason: the response classifier hit its 700 ms budget (availability.detector_timeout), so this executed call keeps its deterministic verdict with a MONITOR floor\n"
		fi
	done' 2>/dev/null

# ---------------------------------------------------------------------------------------------------------------
say "5. Verifying the audit hash chain, witness cosignatures and anchor (zt-verify inside the broker container)"
$COMPOSE exec -T broker /usr/local/bin/zt-verify check \
	--log /var/lib/zt/audit/audit.jsonl \
	--pubkey /var/lib/zt/public/audit.pub \
	--witness-pubkey /var/lib/zt/public/witness.pub \
	--anchor /var/lib/zt/witness/anchor \
	--checkpoints /var/lib/zt/audit/checkpoints

# ---------------------------------------------------------------------------------------------------------------
if [ "$DOWN" = 1 ]; then
	say "6. Stopping the stack and deleting its volumes"
	$COMPOSE down -v
else
	say "6. Stack is still running"
	echo "  SOC dashboard   $SOC_URL  (Bearer/Basic token: $SOC_TOKEN)"
	echo "  MCP endpoint    $MCP_URL  (TLS 1.3 + mTLS cnf.x5t#S256)"
	echo "  broker admin    $ADMIN_URL/readyz  $ADMIN_URL/metrics  (Bearer token: $ADMIN_TOKEN)"
	echo "  stop + wipe     docker compose -f deploy/docker-compose.yml down -v"
fi