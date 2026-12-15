#!/bin/sh
# scripts/demo-aws-20agents.sh: 1-command Friday stage demo firing all 20 parallel
# multi-role + red-team + cross-MCP agents (plus optional --burst 50) against AWS Arcus.
#
# Usage:
#   sh scripts/demo-aws-20agents.sh                  # run 20 agents against AWS EC2
#   sh scripts/demo-aws-20agents.sh --refresh        # re-mint fresh 1h mTLS tokens over SSH first
#   sh scripts/demo-aws-20agents.sh --refresh --burst 50
set -eu

EC2_IP="${ZT_PUBLIC_IP:-15.134.76.101}"
SSH_KEY="${ZT_SSH_KEY:-$HOME/.ssh/arcus-demo.pem}"
CREDS_DIR="${ZT_CREDS_DIR:-$HOME/.arcus-aws-demo}"
REFRESH=0
EXTRA_ARGS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --refresh)
      REFRESH=1
      shift
      ;;
    *)
      EXTRA_ARGS="$EXTRA_ARGS $1"
      shift
      ;;
  esac
done

# Auto-refresh if requested or if finance.token is missing / older than 50 minutes.
if [ "$REFRESH" -eq 1 ] || [ ! -f "$CREDS_DIR/finance.token" ] || [ -n "$(find "$CREDS_DIR/finance.token" -mmin +50 2>/dev/null)" ]; then
  echo "==> Minting fresh 1h mTLS-bound JWTs on AWS EC2 ($EC2_IP) into $CREDS_DIR..."
  mkdir -p "$CREDS_DIR"
  chmod 700 "$CREDS_DIR"
  ssh -i "$SSH_KEY" -o BatchMode=yes "ubuntu@$EC2_IP" '
    set -eu
    rm -rf /tmp/demo-mint && mkdir -p /tmp/demo-mint
    docker run --rm --entrypoint /bin/sh \
      -v deploy_zt_public_keys:/pub:ro \
      -v deploy_zt_issuer_keys:/ik:ro \
      -v /tmp/demo-mint:/out \
      arcus-sim:local -ec "
        cp /pub/ca.crt /out/ca.crt
        cp /ik/pki/client.crt /out/client.crt
        cp /ik/pki/client.key /out/client.key
        for a in finance hr customer_support cloud_ops security_investigator; do
          acmesim-issuer --mint --keys /ik/issuer.json --cert-thumbprint /ik/pki/client.crt \
            --agent \$a --task-id stage-demo-\$a --out /out/\$a.token
        done
      "
    sudo chown -R ubuntu:ubuntu /tmp/demo-mint
    chmod 600 /tmp/demo-mint/*
  '
  scp -q -i "$SSH_KEY" -o BatchMode=yes "ubuntu@$EC2_IP:/tmp/demo-mint/*" "$CREDS_DIR/"
  ssh -i "$SSH_KEY" -o BatchMode=yes "ubuntu@$EC2_IP" 'rm -rf /tmp/demo-mint'
  chmod 600 "$CREDS_DIR"/*.key "$CREDS_DIR"/*.token
  echo "==> Fresh tokens ready."
fi

# shellcheck disable=SC2086
exec go run ./scripts/aws-demo \
  --creds "$CREDS_DIR" \
  --host "$EC2_IP" \
  --addr "$EC2_IP:8080" \
  $EXTRA_ARGS
