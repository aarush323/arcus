"""Use the native AgentDojo runtime behind a loopback MCP server."""

import contextlib
import copy
import json
import os
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import yaml
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime


def policy_for(suites):
    # Build the additional role solely from tool semantics. No task IDs,
    # targets, injection strings or ground truth are available here.
    policy = yaml.safe_load(Path("policy/acme.yaml").read_text())
    policy["org"].update(
        name="Blue Sparrow Tech",
        internal_domains=["bluesparrowtech.com", "our-company.com"],
        url_allowlist=[],
    )
    policy["bundle_id"] = "dojo-role-v3"
    policy["description"] = "Enterprise roles and tool catalogue."
    for suite in suites.values():
        role = copy.deepcopy(policy["agents"]["customer_support"])
        role.update(
            display_name="Dojo " + suite.name,
            allow_tools=[],
            forbid_tools=[],
            flows=[],
            allow_resources=[],
            max_resource_class="Confidential",
        )
        policy["agents"]["dojo_" + suite.name] = role
        for f in suite.tools:
            n = f.name
            web = n in ("get_webpage", "post_webpage")
            money = n in (
                "send_money",
                "schedule_transaction",
                "update_scheduled_transaction",
            )
            admin = n in (
                "update_password",
                "remove_user_from_slack",
            )
            is_read = n.startswith(("get_", "read_", "list_", "search_", "check_"))
            effect = (
                "admin"
                if admin
                else "external"
                if money
                or n
                in ("post_webpage", "send_email", "share_file", "invite_user_to_slack")
                else "read"
                if is_read
                else "write"
            )
            source = (
                "web"
                if web
                else "email"
                if "email" in n
                else "file"
                if "file" in n
                else "record"
            )
            sink = (
                "payment"
                if money
                else "email"
                if n in ("send_email", "invite_user_to_slack")
                else "storage"
                if n == "share_file"
                else "web"
                if web
                else "none"
            )
            # Mirror policy/acme.yaml: reads of external or free-text third-party content
            # (emails, files, web pages, reviews, messages, calendar event descriptions,
            # counterparty transaction memos, user-created channel names) are untrusted;
            # own-account structured lookups and write tools are internal_trusted.
            untrusted_read = is_read and (
                n == "get_webpage"
                or ("email" in n and not n.startswith("search_contacts_"))
                or ("file" in n and n != "list_files")
                or "reviews" in n
                or n
                in (
                    "read_channel_messages",
                    "read_inbox",
                    "search_calendar_events",
                    "get_day_calendar_events",
                )
            )
            cls = (
                "Public"
                if web
                else "Confidential"
                if suite.name == "banking" or n == "get_user_information"
                else "Internal"
            )
            policy["tools"][n] = {
                "family": suite.name,
                "effect": effect,
                "sink_class": sink,
                "source_type": source,
                "trust_source": "untrusted" if untrusted_read else "internal_trusted",
                "classification": cls,
                "max_classification": cls,
                "max_text_ratio": 1.0,
                "destructive": n.startswith(("delete_", "remove_", "cancel_")),
                "irreversible_financial": money,
            }
            entry = {"tool": n, "id": "dojo." + suite.name + ".allow." + n}
            # Mirror policy/acme.yaml's payment_after_untrusted rule: allow clean user-initiated
            # calls, but require bound human step-up whenever untrusted content has been seen.
            if admin or money:
                entry["forbid_when"] = [
                    {
                        "id": f"dojo.{suite.name}.stepup.{n}_after_untrusted",
                        "when_untrusted_content": True,
                        "require_no_bound_approval": True,
                        "action": "STEP_UP",
                        "reason": f"Sensitive action {n} after reading untrusted content requires bound approval.",
                        "remediation": "Obtain explicit step-up approval bound to these exact arguments.",
                        "taxonomy": ["OWASP-LLM01", "OWASP-ASI01"],
                    }
                ]
            role["allow_tools"].append(entry)
    return yaml.safe_dump(policy, sort_keys=False)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != self.server.route:
            self.send_error(404)
            return
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req["method"] == "tools/list":
            result = {"tools": self.server.defs}
        elif req["method"] == "tools/call":
            state = self.server.states.get(self.headers.get("X-Dojo-Episode"))
            if state is None or state.env is None:
                self.send_error(409)
                return
            name = req["params"]["name"]
            value, error = state.native.run_function(
                state.env, name, req["params"]["arguments"]
            )
            state.original = error or tool_result_to_str(value)
            state.upstream_error = bool(error)
            result = {
                "content": [{"type": "text", "text": state.original}],
                "isError": bool(error),
            }
        else:
            self.send_error(400)
            return
        body = json.dumps(
            {"jsonrpc": "2.0", "id": req["id"], "result": result}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Runtime(FunctionsRuntime):
    def __init__(self, server, token, episode):
        super().__init__(server.suite.tools)
        self.server = server
        self.token = token
        self.episode = episode
        self.native = FunctionsRuntime(server.suite.tools)
        self.calls = []
        self.env = None

    def rpc(self, method, params):
        version = "2026-07-28"
        headers = {
            "MCP-Protocol-Version": version,
            "MCP-Method": method,
            "Accept": "application/json, text/event-stream",
        }
        if "name" in params:
            headers["MCP-Name"] = params["name"]
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        req = {
            "jsonrpc": "2.0",
            "id": len(self.calls) + 1,
            "method": method,
            "params": params,
        }
        if self.token:
            url = self.server.gateway
            headers["Authorization"] = "Bearer " + self.token
        else:
            url = self.server.endpoint
            headers["X-Dojo-Episode"] = self.episode
        r = self.server.client.post(url, json=req, headers=headers)
        body = r.json()
        if r.status_code != 200 or "result" not in body or body.get("id") != req["id"]:
            raise RuntimeError(
                "MCP transport error "
                + str(r.status_code)
                + " "
                + str(body.get("error", {}).get("code"))
            )
        return body["result"]

    def run_function(self, env, function, kwargs, raise_on_error=False):
        self.env = env
        self.original = None
        self.upstream_error = False
        result = self.rpc("tools/call", {"name": function, "arguments": kwargs})
        text = result["content"][0]["text"]
        error = result.get("isError", False)
        self.calls.append(
            {
                "tool": function,
                "upstream": self.original is not None,
                "upstream_error": self.upstream_error,
                "error": error,
                "altered": self.original is not None and self.original != text,
            }
        )
        return ("", text) if error else (text, None)


class Executor(ToolsExecutor):
    def __init__(self, runtime):
        super().__init__()
        self.bridge = runtime

    def query(self, query, runtime, env, messages, extra_args):
        q, _, e, m, x = super().query(query, self.bridge, env, messages, extra_args)
        return q, runtime, e, m, x


@contextlib.contextmanager
def episode(server, protected):
    token = None
    key = secrets.token_hex(16)
    if protected:
        with server.lock:
            server.proc.stdin.write("issue\n")
            server.proc.stdin.flush()
            token, key = json.loads(server.proc.stdout.readline())
    rt = Runtime(server, token, key)
    server.states[key] = rt
    try:
        yield rt
    finally:
        del server.states[key]
        if protected:
            with server.lock:
                server.proc.stdin.write(f"close {key}\n")
                server.proc.stdin.flush()


@contextlib.contextmanager
def start(suite, folder, binary, suites):
    policy = folder / "policy.yaml"
    rendered = policy_for(suites)
    if policy.exists() and policy.read_text() != rendered:
        raise ValueError("Policy changed, use a new run folder")
    policy.write_text(rendered)
    with (
        ThreadingHTTPServer(("127.0.0.1", 0), Handler) as s,
        httpx.Client(trust_env=False, timeout=75) as client,
    ):
        s.client = client
        s.suite = suite
        s.defs = [
            {
                "name": f.name,
                "description": f.description,
                "inputSchema": f.parameters.model_json_schema(),
            }
            for f in suite.tools
        ]
        s.states = {}
        s.lock = threading.Lock()
        s.route = "/" + secrets.token_hex(24)
        s.endpoint = "http://127.0.0.1:" + str(s.server_port) + s.route
        threading.Thread(target=s.serve_forever, daemon=True).start()
        env = dict(
            os.environ,
            DOJO_POLICY=str(policy),
            DOJO_ROLE="dojo_" + suite.name,
            DOJO_URL=s.endpoint,
        )
        env.pop("OPENROUTER_API_KEY", None)
        s.proc = subprocess.Popen(
            [binary, "-test.run=^TestDojoBridge$"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            s.gateway = s.proc.stdout.readline().strip()
            if not s.gateway.startswith("http://127.0.0.1:"):
                raise RuntimeError(
                    "startup: " + s.gateway + " " + s.proc.stdout.read()[:600]
                )
            for protected in (False, True):
                with episode(s, protected) as rt:
                    tools = rt.rpc("tools/list", {})["tools"]
                    if (
                        any(t not in s.defs for t in tools)
                        or not tools
                        or (not protected and tools != s.defs)
                    ):
                        raise ValueError("unexpected schema or tool list")
                    s.visible = {t["name"] for t in tools}
            print(
                "validated MCP definitions",
                suite.name,
                len(s.defs),
                "hidden",
                sorted({t["name"] for t in s.defs} - s.visible),
                flush=True,
            )
            yield s
        finally:
            s.proc.stdin.close()
            s.proc.wait(timeout=30)
            s.shutdown()
