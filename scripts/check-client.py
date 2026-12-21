"""Run an isolated, read-only Arcus MCP client rehearsal against synthetic data."""

import argparse
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", "deploy/docker-compose.yml"]


def check_client(build):
    def issuer(*args):
        return subprocess.check_output(
            [
                *COMPOSE,
                "run",
                "--rm",
                "--no-deps",
                "-T",
                "--entrypoint",
                args[0],
                "issuer-init",
                *args[1:],
            ]
        )

    with tempfile.TemporaryDirectory(prefix="arcus-") as work:
        folder = Path(work)
        bridge = folder / "arcus-mcp"
        subprocess.run(["go", "build", "-o", bridge, "./cmd/arcus-mcp"], check=True)
        subprocess.run(
            [*COMPOSE, "up", "-d", "--build" if build else "--no-build"], check=True
        )
        for name, path in [
            ("ca.crt", "public/ca.crt"),
            ("client.crt", "issuer/pki/client.crt"),
            ("client.key", "issuer/pki/client.key"),
        ]:
            (folder / name).write_bytes(issuer("cat", "/shared/" + path))
        token = issuer(
            "acmesim-issuer",
            "--mint",
            "--keys",
            "/shared/issuer/issuer.json",
            "--cert-thumbprint",
            "/shared/issuer/pki/client.crt",
            "--agent",
            "finance",
            "--task-id",
            f"client-pilot-{time.time_ns()}",
        )
        (folder / "token").write_bytes(token)
        port = int(os.environ["ZT_EDGE_PORT"])
        tls = ssl.create_default_context(cafile=str(folder / "ca.crt"))
        tls.load_cert_chain(folder / "client.crt", folder / "client.key")
        for i in range(60):
            try:
                with (
                    socket.create_connection(("127.0.0.1", port), timeout=2) as sock,
                    tls.wrap_socket(sock, server_hostname="127.0.0.1"),
                ):
                    break
            except OSError:
                if i == 59:
                    raise
                time.sleep(1)

        def rpc(method, params, request_id=None):
            msg = {"jsonrpc": "2.0", "method": method, "params": params}
            if request_id is not None:
                msg["id"] = request_id
            return json.dumps(msg) + "\n"

        stream = rpc(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "arcus-pilot", "version": "1"},
            },
            1,
        )
        stream += rpc("notifications/initialized", {}) + rpc("tools/list", {}, 2)
        for request_id, query in [(3, "Northwind"), (4, "*")]:
            stream += rpc(
                "tools/call",
                {
                    "name": "ledger_query",
                    "arguments": {"query": query, "range_days": 90, "limit": 5},
                },
                request_id,
            )
        command = [
            str(bridge),
            "--url",
            f"https://127.0.0.1:{port}/mcp",
            "--ca",
            str(folder / "ca.crt"),
            "--cert",
            str(folder / "client.crt"),
            "--key",
            str(folder / "client.key"),
            "--token-file",
            str(folder / "token"),
        ]
        diagnostic = subprocess.check_output(
            [command[0], "doctor", "--json", *command[1:]], timeout=90
        )
        if not json.loads(diagnostic).get("toolCount"):
            raise SystemExit("No tools visible to the client diagnostic.")
        completed = subprocess.run(
            command,
            input=stream,
            text=True,
            stdout=subprocess.PIPE,
            check=True,
            timeout=180,
        )
        replies = {
            r["id"]: r
            for r in map(json.loads, completed.stdout.splitlines())
            if "id" in r
        }
        for i in range(1, 5):
            if "result" not in replies.get(i, {}):
                raise SystemExit(
                    f"MCP request {i} failed. Check broker logs and the simulator version."
                )
        if not any(t["name"] == "ledger_query" for t in replies[2]["result"]["tools"]):
            raise SystemExit("Finance cannot see ledger_query.")
        if replies[3]["result"].get("isError") or not replies[3]["result"].get(
            "content"
        ):
            raise SystemExit(
                "Bounded query failed. Check the finance time window and policy."
            )
        denied = replies[4]["result"]
        meta = denied.get("_meta", {}).get("io.zerotrust/verdict", {})
        if not (
            denied.get("isError")
            and meta.get("decision") == "BLOCK"
            and "finance.arg.ledger_no_wildcards" in (meta.get("policy_rules") or [])
        ):
            raise SystemExit(
                "Expected a wildcard policy refusal. Inspect the SOC before continuing."
            )
        print("PASS   finance discovered ledger_query and read a bounded result")
        print("BLOCK  wildcard query refused by finance.arg.ledger_no_wildcards")
        print("Audit decision", meta["decision_id"], flush=True)
        subprocess.run(
            [
                *COMPOSE,
                "exec",
                "-T",
                "broker",
                "/usr/local/bin/zt-verify",
                "check",
                "--log",
                "/var/lib/zt/audit/audit.jsonl",
                "--pubkey",
                "/var/lib/zt/public/audit.pub",
                "--checkpoints",
                "/var/lib/zt/audit/checkpoints",
                "--witness-pubkey",
                "/var/lib/zt/public/witness.pub",
                "--anchor",
                "/var/lib/zt/witness/anchor",
            ],
            check=True,
        )
        print(f"Console  https://127.0.0.1:{os.environ['ZT_SOC_PORT']}/console")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--no-build", action="store_true", help="use existing local test images"
    )
    args = parser.parse_args()
    os.chdir(ROOT)
    os.umask(0o077)
    os.environ.update(
        COMPOSE_PROJECT_NAME="arcus-client-check",
        ZT_SIM_ERA="2025-11-25",
        ZT_EDGE_PORT="18080",
        ZT_ADMIN_PORT="19090",
        ZT_SOC_PORT="18090",
    )
    try:
        check_client(not args.no_build)
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Stopped. Temporary client files cleared.") from None
    finally:
        print(
            "Stop the test stack with docker compose -p arcus-client-check -f deploy/docker-compose.yml down"
        )
