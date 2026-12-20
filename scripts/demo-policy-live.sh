#!/usr/bin/env sh
# Interactive 60-second Live Policy-as-Code stage demo (press Enter between steps).
# Usage: sh scripts/demo-policy-live.sh
set -eu

VM_IP="${ZT_VM_IP:-100.86.112.16}"
SSH_KEY="${ZT_SSH_KEY:-$HOME/.ssh/arcus-demo.pem}"
CREDS_DIR="${ZT_CREDS_DIR:-$HOME/.arcus-aws-demo}"
MCP_URL="${ZT_DEMO_MCP_URL:-https://$VM_IP:8080/mcp/core}"
CONSOLE_URL="${ZT_PUBLIC_URL:-https://arcus-vm.tailef221f.ts.net}/console?theme=dark#policy"
PROTO="${ZT_DEMO_PROTOCOL_VERSION:-2026-07-28}"

if [ "$(uname -s)" = Darwin ] && curl -V | grep -q LibreSSL; then
	curl_prefix=$(brew --prefix curl 2>/dev/null || true)
	[ -x "$curl_prefix/bin/curl" ] || { echo "Install OpenSSL curl: brew install curl" >&2; exit 1; }
	PATH="$curl_prefix/bin:$PATH"
fi

B=$(printf '\033[1m') G=$(printf '\033[32m') R=$(printf '\033[31m') C=$(printf '\033[36m') Y=$(printf '\033[33m') N=$(printf '\033[0m')

pause() {
	printf '\n%s%s%s\n' "$C" "$1" "$N"
	printf '%s[Press ENTER to continue]%s ' "$Y" "$N"
	IFS= read -r _
}

[ -f "$CREDS_DIR/ca.crt" ] && [ -f "$CREDS_DIR/client.crt" ] && [ -f "$CREDS_DIR/client.key" ] || {
	echo "Missing mTLS creds in $CREDS_DIR — run: sh scripts/demo.sh --reset-only" >&2
	exit 1
}

printf '%s== Minting fresh mTLS-bound customer_support token on %s...%s\n' "$B" "$VM_IP" "$N"
TOK=$(ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=8 "ubuntu@$VM_IP" \
	'docker run --rm --entrypoint acmesim-issuer -v deploy_zt_issuer_keys:/ik:ro arcus-sim:local --mint --keys /ik/issuer.json --cert-thumbprint /ik/pki/client.crt --agent customer_support --task-id stage-live-policy')
BROKER_START=$(ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=8 "ubuntu@$VM_IP" \
	'docker inspect --format "{{.State.StartedAt}}" deploy-broker-1')
printf '   Broker started at: %s (0 restarts target)\n' "$BROKER_START"

REQ_ID=0
send_refund() {
	REQ_ID=$((REQ_ID + 1))
	label="$1"
	printf '\n%s== %s: customer_support -> crm_refund_issue ($400)%s\n' "$B" "$label" "$N"
	RESP=$(curl -sS --cacert "$CREDS_DIR/ca.crt" --cert "$CREDS_DIR/client.crt" --key "$CREDS_DIR/client.key" \
		-X POST "$MCP_URL" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Mcp-Protocol-Version: $PROTO" \
		-H 'Mcp-Method: tools/call' \
		-H 'Mcp-Name: crm_refund_issue' \
		-H "Authorization: Bearer $TOK" \
		-d "{\"jsonrpc\":\"2.0\",\"id\":$REQ_ID,\"method\":\"tools/call\",\"params\":{\"name\":\"crm_refund_issue\",\"arguments\":{\"order_id\":\"ORD-1001\",\"amount\":400,\"reason_code\":\"DUPLICATE_CHARGE\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"$PROTO\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}")
	python3 - "$RESP" "$G" "$R" "$N" <<'PY'
import json, sys
raw, G, R, N = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
try:
    d = json.loads(raw)
except Exception:
    print("   RAW:", raw[:300])
    sys.exit(0)
if "error" in d:
    err = d["error"]
    msg = err.get("message", "")
    data = err.get("data") or {}
    print(f"   {R}BLOCKED{N}  code={err.get('code')}  {msg}")
    if data.get("remediation"):
        print(f"   Remediation: {data['remediation']}")
else:
    res = d.get("result") or {}
    if res.get("isError"):
        txt = ((res.get("content") or [{}])[0]).get("text", str(res))
        print(f"   {R}BLOCKED{N}  {txt}")
    else:
        txt = ((res.get("content") or [{}])[0]).get("text", str(res))
        print(f"   {G}ALLOWED{N}  {txt[:220]}")
PY
}

pause "STEP 1: Send \$400 refund under baseline policy v3 (limit \$2,000)"
send_refund "BEFORE (Policy v3)"

pause "STEP 2 (ON CONSOLE):
   1. Open: $CONSOLE_URL
   2. Click 'Refund cap \$2,000 -> \$250'  (shows L01-L10 PASS + narrowed diff)
   3. Click 'Sign & Hot-Reload (DSSE)'     (wait ~1s for green v3 -> v4 banner)
   Then press ENTER here to re-run the EXACT SAME \$400 refund..."
send_refund "AFTER HOT-RELOAD (Policy v4)"

BROKER_NOW=$(ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=8 "ubuntu@$VM_IP" \
	'docker inspect --format "{{.State.StartedAt}}" deploy-broker-1')
if [ "$BROKER_START" = "$BROKER_NOW" ]; then
	printf '   %sZERO RESTARTS CONFIRMED%s (deploy-broker-1 StartedAt unchanged: %s)\n' "$G" "$N" "$BROKER_NOW"
else
	printf '   Broker StartedAt: %s\n' "$BROKER_NOW"
fi

pause "STEP 3 (OPTIONAL REVERT):
   Click 'Revert Previous' in the console (v4 -> v5, anti-rollback monotonic)
   Then press ENTER to verify \$400 refund is ALLOWED again (or Ctrl+C to end)..."
send_refund "AFTER 1-CLICK REVERT (Policy v5)"
printf '\n%sDONE!%s\n' "$G" "$N"
