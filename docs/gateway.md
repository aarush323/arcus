# Self-host the Arcus gateway

[Compose](../deploy/compose.gateway.yml) runs one strict-mode broker, a network-isolated audit witness and a read-only SOC console. The broker calls one external Streamable HTTP MCP server using a dedicated client certificate. It denies every step-up. The console cannot approve requests or sign policy changes.

Use a Linux host with Docker Compose v2, an amd64 runtime and persistent local storage supporting Unix sockets. Run commands from the repository root. The first build downloads pinned models and runtime dependencies.

## Provision the host

Set these nonsecret values in the deployment shell. Replace the examples. Keep the broker ID stable across restarts and use a URL free of credentials and query tokens.

```sh
export ARCUS_ROOT=/srv/arcus
export ARCUS_BROKER_ID=gateway-01
export ARCUS_UPSTREAM_URL=https://tools.example.org/mcp
export ARCUS_UPSTREAM_LABEL=tools
export ARCUS_ISSUER=https://identity.example.org
export ARCUS_AUDIENCE=arcus
export COMPOSE_FILE=deploy/compose.gateway.yml
```

Keep the deployment directory outside the build context. On a **fresh host**, create the mounts with the image UIDs and shared GID. Adjust ownership for user namespace remapping.

```sh
sudo install -d -m 0700 "$ARCUS_ROOT"
sudo install -d -m 0750 -o 0 -g 65532 "$ARCUS_ROOT/trust" "$ARCUS_ROOT/policy"
sudo install -d -m 0700 -o 65532 -g 65532 "$ARCUS_ROOT/broker" "$ARCUS_ROOT/soc" \
  "$ARCUS_ROOT/audit" "$ARCUS_ROOT/quarantine"
sudo install -d -m 0700 -o 65533 -g 65532 "$ARCUS_ROOT/witness" "$ARCUS_ROOT/state"
sudo install -d -m 0750 -o 65533 -g 65532 "$ARCUS_ROOT/socket" "$ARCUS_ROOT/anchor"
```

Provision the following files through your existing PKI and secret store. Use the parent directory's owner and group, mode `0600` in private directories and `0640` in `trust` and `policy`. Use PEM for TLS files.

| Directory | Required files |
| --- | --- |
| `trust/` | `agents-ca.crt` for agent clients, `admin-ca.crt` for metrics and admin clients, `server-ca.crt` for Arcus servers, `upstream-ca.crt` for the external server |
| `trust/` | Issuer public `jwks.json`, policy JSON keyring `policy.pub`, C2SP note verifier keys `audit.pub` and `witness.pub` |
| `policy/` | Signed DSSE `bundle.json` with reviewed tool pins for the exact upstream label and `global.require_signed_pins` enabled. Keep the signing key offline. See [policy release steps](integration.md#prepare-a-signed-policy). |
| `broker/` | `broker.crt` and `broker.key` with server SANs DNS `broker` and IP `127.0.0.1`, client pair `upstream.crt` and `upstream.key`, C2SP note signer `audit.key` |
| `witness/` | Independent C2SP note signer `witness.key` matching `witness.pub` |
| `soc/` | Server pair `soc.crt` and `soc.key` for IP `127.0.0.1`, client pair `metrics.crt` and `metrics.key` with CN `soc`, `operators.json` and one unique high-entropy token file per operator |

In `soc/operators.json`, use absolute **container** paths. This entry reads the token from `$ARCUS_ROOT/soc/alice.token` on the host.

```json
[{"id":"alice","role":"viewer","token_file":"/private/alice.token"}]
```

Allow the broker certificate to discover and call only the intended upstream tools. All agents share that upstream identity. Restrict outbound traffic at the host and prevent direct agent access to the upstream.

## Create signing material

If your secret store does not already contain compatible keys, build the utilities from reviewed source. Use separate private working directories for the broker, witness and policy signer outside the checkout. The custodian for each key runs only their own command. Use new file names and a unique key ID for every generation. Keep the policy signing key offline.

```sh
mkdir -p "$HOME/.local/bin"
go build -o "$HOME/.local/bin/zt-verify" ./cmd/zt-verify
go build -o "$HOME/.local/bin/zt-policy" ./cmd/zt-policy
```

In each custodian's private directory, with the tools on PATH, use the appropriate command.

```sh
umask 077
zt-verify keygen --name audit-k1 --out-key audit.key --out-pub audit.pub
zt-verify keygen --name witness-k1 --out-key witness.key --out-pub witness.pub
zt-policy keygen --key-id policy-k1 --out-key policy.key --out-pub policy.pub
```

Distribute public files through your trusted provisioning process. Mount each audit or witness signing key only in its own service directory. Confirm ownership and permissions against the table before startup. Configure the signed bundle using the [policy release steps](integration.md#prepare-a-signed-policy).

## Start and verify

```sh
docker compose config --quiet
docker compose up --build -d
docker compose logs --tail=50 witness broker soc
```

Use a separate client certificate with CN `admin` issued by your admin CA. Set the three paths below to operator-accessible files. Wait for model warmup and check for discovery errors even when readiness succeeds.

```sh
curl --fail --cacert "$SERVER_CA" --cert "$ADMIN_CERT" --key "$ADMIN_KEY" \
  https://127.0.0.1:9090/readyz
```

Open [the console](https://127.0.0.1:8090/console) after trusting the server CA. Enter the operator ID and token using HTTP Basic. Restart the SOC after rotating its operator files.

Connect a [client](clients.md) to `https://127.0.0.1:8080/mcp`. Issue an EdDSA or RS256 `at+jwt` with a matching `kid`, issuer, audience, policy agent `sub`, `iat`, `exp` within one hour and `cnf.x5t#S256` bound to its client certificate. Test one permitted and one forbidden call. Confirm only the permitted call reached the tool server. Once a checkpoint appears, verify the chain.

```sh
docker compose exec broker /usr/local/bin/zt-verify check \
  --log /audit/audit.jsonl --pubkey /trust/audit.pub --checkpoints /audit/checkpoints \
  --witness-pubkey /trust/witness.pub --anchor /anchor
```

Keep `audit/`, `anchor/` and `state/` together in consistent backups. Protect `quarantine/` as sensitive data. Stop with `docker compose down`. Preserve all host directories for the next start.
