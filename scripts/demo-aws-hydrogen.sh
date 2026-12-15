#!/bin/sh
# scripts/demo-aws-hydrogen.sh: 1-command launcher that spawns 20 REAL autonomous
# Gemini 4 Hydrogen LLM agents in parallel via the `agy` CLI against the live AWS
# Arcus broker (and optionally runs the 50-agent concurrent Go burst alongside!).
#
# Usage:
#   sh scripts/demo-aws-hydrogen.sh                     # 20 live Hydrogen agents + 50-agent Go burst
#   sh scripts/demo-aws-hydrogen.sh --agents 10         # 10 live Hydrogen agents + 50-agent Go burst
#   sh scripts/demo-aws-hydrogen.sh --no-burst          # 20 live Hydrogen agents only
#   sh scripts/demo-aws-hydrogen.sh --refresh --stress  # refresh tokens + 20 Hydrogen + full Go stress
set -eu

EC2_IP="${ZT_PUBLIC_IP:-15.134.76.101}"
SSH_KEY="${ZT_SSH_KEY:-$HOME/.ssh/arcus-demo.pem}"
CREDS_DIR="${ZT_CREDS_DIR:-$HOME/.arcus-aws-demo}"
REFRESH=0
RUN_BURST=1
STRESS=0
SWARM_ARGS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --refresh)
      REFRESH=1
      shift
      ;;
    --no-burst)
      RUN_BURST=0
      shift
      ;;
    --stress)
      STRESS=1
      shift
      ;;
    *)
      SWARM_ARGS="$SWARM_ARGS $1"
      shift
      ;;
  esac
done

# Auto-refresh tokens if requested or if finance.token is missing / older than 50 min.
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
            --agent \$a --task-id hydrogen-swarm-\$a --out /out/\$a.token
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

# Optionally fire the 50-agent Go burst/stress in parallel while the 20 Hydrogen agents think & execute!
BURST_PID=""
if [ "$RUN_BURST" -eq 1 ]; then
  BURST_FLAGS="--burst 50"
  if [ "$STRESS" -eq 1 ]; then
    BURST_FLAGS="--burst 50 --stress"
  fi
  echo "==> Firing 50-agent concurrent Go burst in parallel with live Hydrogen swarm..."
  # shellcheck disable=SC2086
  go run ./scripts/aws-demo --creds "$CREDS_DIR" --host "$EC2_IP" --addr "$EC2_IP:8080" --stagger 0s $BURST_FLAGS &
  BURST_PID=$!
fi

# shellcheck disable=SC2086
go run ./scripts/aws-hydrogen-swarm --creds "$CREDS_DIR" --host "$EC2_IP" --port 8080 $SWARM_ARGS

if [ -n "$BURST_PID" ]; then
  wait "$BURST_PID"
fi
