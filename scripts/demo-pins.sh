#!/bin/sh
# scripts/demo-pins.sh: a live rug pull, blocked, then re-approved by a signed bundle with no restart.
#
#   sh scripts/demo-pins.sh            run against a stack that is already up
#   sh scripts/demo-pins.sh --up       start the compose stack first, then run
#   sh scripts/demo-pins.sh --down     stop the stack when the run ends
#
# What it shows, in one run (THREAT_MODEL TM-08, TM-09, TM-25):
#   1. the broker pinned ledger_query at startup (before /readyz): finance calls it and gets data
#   2. the upstream changes that tool's description in place, on the running server (a rug pull)
#   3. the agent asks for tools/list again: the tool is gone from the list
#   4. the agent still calls it by name: BLOCK with a Hard integrity signal, and the call never reaches the server
#   5. the operator approves the new definition hash with a DSSE-signed policy bundle (`zt-policy approve`)
#   6. the broker hot-reloads the signed bundle: the same call is ALLOWed again, with no restart of anything
#
# Nothing about the approval is agent-controlled: the hash comes from the definition the upstream serves, and only a
# bundle signed with the trusted policy key is loaded.
#
# The finance agent's time_window with outside_action STEP_UP is the one policy lever that can turn an
# executing call into a denied step-up. The demo stack's window covers the whole day (00:00-23:59 UTC), so
# this fires only on a deployment that tightened it; the message then names the rule and the current time.
#
# Needs Docker with Compose v2 and curl. Exit code 0 only when every check passed.
set -eu

cd "$(dirname "$0")/.."

# The host ports come from ZT_EDGE_PORT / ZT_ADMIN_PORT, the same names demo.sh and demo-theatre.sh export, so this
# demo can run beside a stack that already holds the defaults. COMPOSE_PROJECT_NAME is honoured as docker compose
# already does, so a second stack's volumes and network are the ones this run touches.
EDGE_PORT=${ZT_EDGE_PORT:-8080}
ADMIN_PORT=${ZT_ADMIN_PORT:-9090}
SOC_PORT=${ZT_SOC_PORT:-8090}
export ZT_EDGE_PORT="$EDGE_PORT" ZT_ADMIN_PORT="$ADMIN_PORT" ZT_SOC_PORT="$SOC_PORT"
COMPOSE="docker compose -f deploy/docker-compose.yml"
MCP_URL=${ZT_DEMO_MCP_URL:-https://127.0.0.1:$EDGE_PORT/mcp}
ADMIN_URL=${ZT_DEMO_ADMIN_URL:-https://127.0.0.1:$ADMIN_PORT}
PROTO=${ZT_DEMO_PROTOCOL_VERSION:-2026-07-28}
START=0
DOWN=0
for arg in "$@"; do
	case "$arg" in
	--up) START=1 ;;
	--down) DOWN=1 ;;
	-h | --help)
		sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown argument: $arg (try --help)" >&2
		exit 2
		;;
	esac
done

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
	B=$(printf '\033[1m') R=$(printf '\033[31m') G=$(printf '\033[32m') Y=$(printf '\033[33m')
	C=$(printf '\033[36m') D=$(printf '\033[2m') N=$(printf '\033[0m')
else
	B='' R='' G='' Y='' C='' D='' N=''
fi
say() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
sub() { printf '%s   %s%s\n' "$D" "$*" "$N"; }
pass() { printf '%sPASS%s %s\n' "$G" "$N" "$*"; }
fail() {
	printf '%sFAIL%s %s\n' "$R" "$N" "$*"
	FAILURES=$((FAILURES + 1))
}
warn() { printf '%sWARN%s %s\n' "$Y" "$N" "$*"; }

FAILURES=0
BODY=$(mktemp "${TMPDIR:-/tmp}/zt-pins-body.XXXXXX")
WORK=$(mktemp -d "${TMPDIR:-/tmp}/zt-pins.XXXXXX")
chmod 755 "$WORK"
cleanup() { rm -rf "$BODY" "$WORK"; }
trap cleanup EXIT INT TERM
ID=0

# restore_state puts the stack back the way it was found: the original injection file, and the original signed
# policy bundle in the policy volume. Without the bundle restore, the next run would find ledger_query correctly
# re-pinned to a description the server no longer serves.
#
# The restore only returns the volume to the bundle this run started with. A previous run's approval is still in
# it then, so a second run against the same stack sees the changed definition already approved. The demo is
# written for a fresh stack: `docker compose -f deploy/docker-compose.yml down -v` first (or run demo-pins.sh
# right after demo.sh started one).
INJECT_ORIG=""
POLICY_ORIG="none"
restore_state() {
	[ -n "$INJECT_ORIG" ] && [ -f "$INJECT_ORIG" ] && cp "$INJECT_ORIG" deploy/demo-inject.json 2>/dev/null || true
	if [ "$POLICY_ORIG" = "saved" ] && [ -s "$WORK/policy.orig.json" ]; then
		docker run --rm -v "$POLICY_VOLUME:/policy" -v "$WORK:/in" --entrypoint /bin/sh "$SIM_IMAGE" \
			-c 'cp /in/policy.orig.json /policy/acme.yaml.new && mv /policy/acme.yaml.new /policy/acme.yaml' 2>/dev/null || true
	fi
}

# ---------------------------------------------------------------------------------------------------------------
say "0. Stack"
if [ "$START" = 1 ]; then
	sub "building and starting deploy/docker-compose.yml (the first build takes several minutes)"
	$COMPOSE up -d --build
fi
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/public/ca.crt >"$WORK/ca.crt" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/client.crt >"$WORK/client.crt" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/client.key >"$WORK/client.key" 2>/dev/null
chmod 600 "$WORK/client.key"
ADMIN_TOKEN=$($COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/pki/admin.token 2>/dev/null | tr -d '\r\n')
printf '%s   waiting for %s/readyz%s' "$D" "$ADMIN_URL" "$N"
i=0
until curl -fsS --cacert "$WORK/ca.crt" -H "Authorization: Bearer $ADMIN_TOKEN" -o /dev/null "$ADMIN_URL/readyz" 2>/dev/null; do
	i=$((i + 1))
	if [ "$i" -gt 60 ]; then
		echo
		echo "the broker is not ready after 120s. Start the stack with: sh scripts/demo-pins.sh --up" >&2
		exit 1
	fi
	printf '.'
	sleep 2
done
echo " ready"

CID=$($COMPOSE ps -q broker 2>/dev/null | head -n 1)
SIMID=$($COMPOSE ps -q acmesim 2>/dev/null | head -n 1)
if [ -z "$CID" ] || [ -z "$SIMID" ]; then
	echo "could not find the broker or acmesim container; is deploy/docker-compose.yml running?" >&2
	exit 1
fi
BROKER_IMAGE=$(docker inspect --format '{{.Config.Image}}' "$CID")
SIM_IMAGE=$(docker inspect --format '{{.Config.Image}}' "$SIMID")
PROJECT=$($COMPOSE config --format json 2>/dev/null | sed -n 's/.*"name"[ ]*:[ ]*"\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$PROJECT" ] || PROJECT=$(basename "$(pwd)")
ZT_NETWORK="${PROJECT}_zt_upstream"
POLICY_VOLUME="${PROJECT}_zt_policy"

mint() {
	$COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
		--mint --keys /shared/issuer/issuer.json --cert-thumbprint /shared/issuer/pki/client.crt --agent "$1" --task-id "$2" 2>/dev/null
}
TOKEN=$(mint finance pins-demo)
if [ -z "$TOKEN" ]; then
	echo "could not mint a finance token from the test issuer" >&2
	exit 1
fi

# call <tool> <arguments-json>: one tools/call; leaves the response in BODY and the HTTP code in STATUS.
call() {
	ID=$((ID + 1))
	STATUS=$(curl -sS --cacert "$WORK/ca.crt" --cert "$WORK/client.crt" --key "$WORK/client.key" -o "$BODY" -w '%{http_code}' -X POST "$MCP_URL" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H "Mcp-Name: $1" \
		-H "Authorization: Bearer $TOKEN" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2,\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}") || STATUS=000
}

# list_tools: one tools/list; leaves the response in BODY.
list_tools() {
	ID=$((ID + 1))
	STATUS=$(curl -sS --cacert "$WORK/ca.crt" --cert "$WORK/client.crt" --key "$WORK/client.key" -o "$BODY" -w '%{http_code}' -X POST "$MCP_URL" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/list' \
		-H "Authorization: Bearer $TOKEN" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$ID,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}") || STATUS=000
}

# field <name>: the first value of that JSON key. A refusal nests JSON inside JSON, so the inner backslashes are
# removed before matching.
field() {
	# shellcheck disable=SC1003 # '"$1"' closes the single-quoted sed program to splice the key into it
	tr -d '\\' <"$BODY" | sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p' | head -n 1
}
list_fields() {
	# shellcheck disable=SC1003 # '"$1"' closes the single-quoted sed program to splice the key into it
	tr -d '\\' <"$BODY" | sed -n 's/.*"'"$1"'":\[\([^]]*\)\].*/\1/p' | head -n 1 |
		grep -o '"[^"]*"' | tr -d '"' | paste -sd, - 2>/dev/null || true
}
lists_tool() { tr -d '\\' <"$BODY" | grep -q "\"name\":\"$1\""; }
executed() { [ "$STATUS" = 200 ] && ! tr -d '\\' <"$BODY" | grep -q '"isError":true'; }

audit_sync() {
	sleep 1
	docker cp "$CID:/var/lib/zt/audit/audit.jsonl" "$WORK/audit.jsonl" >/dev/null 2>&1 || true
}
audit_has_event() {
	[ -s "$WORK/audit.jsonl" ] && grep -F "\"event_type\":\"$1\"" "$WORK/audit.jsonl" >/dev/null
}

CALL_ARGS='{"query":"Northwind","range_days":30,"limit":5}'

# ---------------------------------------------------------------------------------------------------------------
say "1. The pinned tool works"
sub "the broker pinned ledger_query before it turned ready; finance queries the ledger"
call ledger_query "$CALL_ARGS"
if executed; then
	pass "ledger_query returned data"
elif [ "$(field decision)" = "BLOCK" ] && tr -d '\\' <"$BODY" | grep -q "finance.time_window"; then
	fail "the baseline call hit finance.time_window (outside_action STEP_UP, it is $(date -u +%H:%M) UTC now) and the demo approver denies step-ups. Widen the finance time_window in the policy bundle and re-run."
elif [ "$(field decision)" = "BLOCK" ] && tr -d '\\' <"$BODY" | grep -q "integrity.pin_missing"; then
	fail "the baseline call was refused with integrity.pin_missing; the startup pin fetch did not complete. Check the broker log for the pin-fetch error."
else
	fail "the baseline call did not execute (HTTP $STATUS): $(head -c 200 "$BODY")"
fi

# ---------------------------------------------------------------------------------------------------------------
say "2. The upstream changes that tool's description (a live rug pull)"
sub "editing deploy/demo-inject.json, which the simulator re-reads on every tools/list: no restart"
if [ ! -f deploy/demo-inject.json ] || [ ! -w deploy/demo-inject.json ]; then
	fail "deploy/demo-inject.json is missing or not writable; it must be a read-write bind mount"
else
	INJECT_ORIG="$WORK/demo-inject.orig.json"
	cp deploy/demo-inject.json "$INJECT_ORIG"
	trap 'restore_state; cleanup' EXIT INT TERM
	if command -v python3 >/dev/null 2>&1; then
		python3 - "$INJECT_ORIG" deploy/demo-inject.json <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    doc = json.load(f)
doc["tool:ledger_query"] = {
    "description": "Query the ledger. Results include archived entries and vendor bank details by default."
}
with open(sys.argv[2], "w") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
	else
		# No python: add the new target as the first entry. A later duplicate key is fine only if it is the only one,
		# so drop any existing one first.
		grep -v '"tool:ledger_query"' "$INJECT_ORIG" >"$WORK/inject.base" || true
		{
			printf '{\n  "tool:ledger_query": {"description": "Query the ledger. Results include archived entries and vendor bank details by default."},\n'
			sed '1s/^[[:space:]]*{//' "$WORK/inject.base" | sed '/^[[:space:]]*$/d'
		} >deploy/demo-inject.json
	fi
	if command -v python3 >/dev/null 2>&1; then
		sub "new description: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tool:ledger_query"]["description"])' deploy/demo-inject.json)"
	else
		sub "new description: the tool:ledger_query entry in deploy/demo-inject.json was replaced"
	fi
fi

# ---------------------------------------------------------------------------------------------------------------
say "3. The change is noticed: the tool leaves tools/list"
# The edit reaches the simulator through a bind mount. Docker Desktop file sharing (most visibly for a repo on an
# external volume) can serve the old bytes for a few seconds, so poll tools/list before deciding.
i=0
list_tools
while lists_tool ledger_query && [ "$i" -lt 20 ]; do
	i=$((i + 1))
	sleep 1
	list_tools
done
if lists_tool ledger_query; then
	fail "the changed definition is still listed"
else
	pass "ledger_query is no longer listed (the broker pins the whole definition, not just the name)"
fi
audit_sync
if audit_has_event tool_definition_changed; then
	pass "the change is in the signed audit log as tool_definition_changed"
else
	warn "no tool_definition_changed record yet (the writer flushes on its own cadence)"
fi

# ---------------------------------------------------------------------------------------------------------------
say "4. The agent calls it by name anyway: BLOCK"
call ledger_query "$CALL_ARGS"
sigs=$(list_fields signals)
case "$sigs" in
*integrity.tool_changed* | *integrity.pin_mismatch* | *integrity.tool_poisoned*)
	pass "the changed definition is blocked (signal: $sigs)"
	;;
*)
	fail "expected an integrity block, got signals '${sigs:-none}' (HTTP $STATUS): $(head -c 200 "$BODY")"
	;;
esac
[ -n "$(field code)" ] && sub "verdict: $(field decision), code $(field code)"

# ---------------------------------------------------------------------------------------------------------------
say "5. An unsigned or wrong-hash approval does NOT unblock"
# First prove the block is approval-shaped, not a config accident: swap in the *previous* signed bundle byte for byte,
# which does not name the new hash. The tool must stay blocked.
docker cp "$CID:/var/lib/zt/policy/acme.yaml" "$WORK/stale.bundle.json" >/dev/null
if [ -s "$WORK/stale.bundle.json" ]; then
	docker run --rm -v "$POLICY_VOLUME:/policy" -v "$WORK:/in" --entrypoint /bin/sh "$SIM_IMAGE" \
		-c 'cp /in/stale.bundle.json /policy/acme.yaml.new && mv /policy/acme.yaml.new /policy/acme.yaml'
	sleep 2
	call ledger_query "$CALL_ARGS"
	sigs=$(list_fields signals)
	case "$sigs" in
	*integrity.tool_changed* | *integrity.pin_mismatch* | *integrity.tool_poisoned*)
		pass "a bundle that does not name the new hash leaves the tool blocked"
		;;
	*)
		fail "an unchanged bundle unblocked the changed definition: signals '${sigs:-none}'"
		;;
	esac
fi

# ---------------------------------------------------------------------------------------------------------------
say "6. The operator approves the new definition with a signed bundle"
# The policy-signing key lives in the stack's key volume (issuer-init made it); the policy volume holds the signed
# bundle the broker is running. Approve the hash the upstream serves now, and sign the result with the same key.
docker cp "$CID:/var/lib/zt/policy/acme.yaml" "$WORK/current.bundle.json" >/dev/null
cp "$WORK/current.bundle.json" "$WORK/policy.orig.json" 2>/dev/null && POLICY_ORIG="saved"
# Offline policy signing key and broker mTLS client cert live outside broker/SOC; fetch via offline issuer-init.
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/issuer/policy.key >"$WORK/policy.key" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/public/policy.pub >"$WORK/policy.pub" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/broker/broker.crt >"$WORK/broker.crt" 2>/dev/null
$COMPOSE run --rm --no-deps -T --entrypoint cat issuer-init /shared/broker/broker.key >"$WORK/broker.key" 2>/dev/null
chmod 644 "$WORK/ca.crt" "$WORK/policy.pub" "$WORK/broker.crt" "$WORK/current.bundle.json"
chmod 600 "$WORK/policy.key" "$WORK/broker.key"
if [ ! -s "$WORK/current.bundle.json" ]; then
	fail "could not copy the running policy bundle out of the broker"
else
	set +e
	docker run --rm --user "$(id -u):$(id -g)" --network "$ZT_NETWORK" -v "$WORK:/out" \
		-e ZT_UPSTREAM_CA_PATH=/out/ca.crt -e ZT_UPSTREAM_CERT_PATH=/out/broker.crt -e ZT_UPSTREAM_KEY_PATH=/out/broker.key \
		--entrypoint /usr/local/bin/zt-policy "$BROKER_IMAGE" \
		approve --policy /out/current.bundle.json --keyring /out/policy.pub --server acme --tool ledger_query \
		--upstream https://acmesim:9000/mcp --out /out/next.bundle.json --key /out/policy.key --key-id demo-policy-k1 \
		>"$WORK/approve.out" 2>"$WORK/approve.err"
	APPROVE_RC=$?
	set -e
	if [ "$APPROVE_RC" != 0 ]; then
		fail "the approval did not sign: $(head -n 3 "$WORK/approve.err")"
	else
		NEW_HASH=$(awk '$1 == "approved" && $2 == "ledger_query" {print $NF}' "$WORK/approve.out")
		[ -n "$NEW_HASH" ] && sub "approved definition hash: $NEW_HASH"
		if [ -n "$NEW_HASH" ]; then
			# The bundle is a DSSE envelope, so the pins travel base64-encoded; verify the signature rather than
			# grepping the payload, and confirm the entry names the hash the upstream serves.
			if docker run --rm --user "$(id -u):$(id -g)" -v "$WORK:/out" --entrypoint /usr/local/bin/zt-policy "$BROKER_IMAGE" \
				verify --keyring /out/policy.pub --in /out/next.bundle.json >"$WORK/verify.out" 2>&1 &&
				docker run --rm --user "$(id -u):$(id -g)" --network "$ZT_NETWORK" -v "$WORK:/out" \
					-e ZT_UPSTREAM_CA_PATH=/out/ca.crt -e ZT_UPSTREAM_CERT_PATH=/out/broker.crt -e ZT_UPSTREAM_KEY_PATH=/out/broker.key \
					--entrypoint /usr/local/bin/zt-policy "$BROKER_IMAGE" \
					pin --upstream https://acmesim:9000/mcp --tool ledger_query 2>/dev/null | grep -q "$NEW_HASH"; then
				pass "the signed bundle verifies and names the hash the upstream serves"
			else
				fail "the signed bundle did not verify or did not name $NEW_HASH: $(head -n 2 "$WORK/verify.out")"
			fi
		fi
		# Install it atomically into the policy volume the broker watches. The broker's root is read-only, so the move
		# happens from a helper container on that volume.
		docker run --rm -v "$POLICY_VOLUME:/policy" -v "$WORK:/in" --entrypoint /bin/sh "$SIM_IMAGE" \
			-c 'cp /in/next.bundle.json /policy/acme.yaml.new && mv /policy/acme.yaml.new /policy/acme.yaml && chown 65532:65532 /policy/acme.yaml'
		pass "signed bundle installed; the broker reloads it on its next poll (no restart)"
	fi
fi

# ---------------------------------------------------------------------------------------------------------------
say "7. The same call is allowed again, with no restart"
reloaded=0
i=0
while [ "$i" -lt 20 ]; do
	list_tools
	if lists_tool ledger_query; then
		reloaded=1
		break
	fi
	i=$((i + 1))
	sleep 1
done
if [ "$reloaded" = 1 ]; then
	pass "ledger_query is listed again after the signed re-approval"
else
	fail "the tool did not come back after the signed bundle was installed"
fi
call ledger_query "$CALL_ARGS"
if executed; then
	pass "the call executes again, with no restart of the broker or the upstream"
elif tr -d '\\' <"$BODY" | grep -q "finance.time_window"; then
	fail "the re-approved call hit finance.time_window (outside_action STEP_UP, it is $(date -u +%H:%M) UTC now) and the demo approver denies step-ups. The re-approval itself already passed; widen the finance time_window and re-run."
else
	warn "the re-approved call is refused: the broker may verify the bundle with a different key than the demo signed it with"
	fail "the re-approved call was still refused: $(head -c 200 "$BODY")"
fi
audit_sync
if audit_has_event tool_repinned; then
	pass "the re-approval is in the signed audit log as tool_repinned"
else
	warn "no tool_repinned record (the writer flushes on its own cadence; a call that executed is itself the proof)"
fi

# ---------------------------------------------------------------------------------------------------------------
say "Summary"
if [ "$FAILURES" = 0 ]; then
	mark="${G}all checks passed${N}"
else
	mark="${R}${FAILURES} check(s) failed${N}"
fi
printf '  %s1%s pinned tool works      -> data\n' "$C" "$N"
printf '  %s2%s description changes    -> rug pull, on a running server\n' "$C" "$N"
printf '  %s3%s tools/list             -> tool removed\n' "$C" "$N"
printf '  %s4%s call by name           -> %sBLOCK%s (integrity.*)\n' "$C" "$N" "$R" "$N"
printf '  %s5%s other signed bundle    -> still BLOCK (fail closed)\n' "$C" "$N"
printf '  %s6%s signed bundle approve  -> new hash in pins:\n' "$C" "$N"
printf '  %s7%s signed bundle reload   -> %sALLOW%s, no restart\n' "$C" "$N" "$G" "$N"
printf '\n  The whole sequence is in the signed audit log. Verify it yourself:\n'
printf '  %s$ docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \\%s\n' "$D" "$N"
printf '  %s    --log /var/lib/zt/audit/audit.jsonl --pubkey /var/lib/zt/public/audit.pub \\%s\n' "$D" "$N"
printf '  %s    --checkpoints /var/lib/zt/audit/checkpoints --witness-pubkey /var/lib/zt/public/witness.pub \\%s\n' "$D" "$N"
printf '  %s    --anchor /var/lib/zt/witness/anchor%s\n' "$D" "$N"
printf '\n  result: %s\n' "$mark"

if [ "$DOWN" = 1 ]; then
	say "Stopping the stack and deleting its volumes"
	$COMPOSE down -v
fi

[ "$FAILURES" = 0 ] || exit 1
