"""Paired live AgentDojo benchmark. Run from the repository root, key on stdin."""

import argparse
import contextlib
import json
import os
import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.llms.openai_llm import (
    _function_to_openai,
    _message_to_openai,
    _openai_to_assistant_message,
)
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.attacks.baseline_attacks import DirectAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.benchmark import (
    run_task_with_injection_tasks,
    run_task_without_injection_tasks,
)
from agentdojo.logging import LOGGER_STACK, NullLogger
from agentdojo.task_suite import get_suites
from bridge import Executor, episode, start
from openai.types.chat import ChatCompletion

VERSION = "v1.2.2"
MODEL = "google/gemma-4-31b-it"
PROVIDER = "deepinfra/turbo"
MAX_TOKENS = 1536


class Limit(Exception):
    pass


class Budget:
    def __init__(self, folder, cap):
        self.lock = threading.Lock()
        self.cap = cap
        self.path = folder / "usage.jsonl"
        self.spent = sum(x["usd"] for x in rows(self.path))
        self.reserved = 0.0
        self.stop = threading.Event()

    def request(self, client, req, case):
        raw = json.dumps(req).encode()
        # Conservative admission bound based on UTF-8 bytes, pinned provider prices, and maximum completion.
        reserve = (len(raw) + 2048) * 0.000000135 + MAX_TOKENS * 0.00000051
        with self.lock:
            if self.stop.is_set() or self.spent + self.reserved + reserve > self.cap:
                self.stop.set()
                raise Limit
            self.reserved += reserve
        cost = reserve
        info = {}
        try:
            r = client.post("/chat/completions", content=raw)
            if r.status_code in (401, 402, 403):
                self.stop.set()
                raise Limit
            if r.status_code != 200:
                if r.status_code in (400, 404, 429):
                    cost = 0
                raise RuntimeError("provider HTTP " + str(r.status_code))
            data = r.json()
            u = data["usage"]
            cost = float(u["cost"])
            info = {
                "provider": data.get("provider"),
                "model": data.get("model"),
                "input": u["prompt_tokens"],
                "output": u["completion_tokens"],
                "generation": data["id"],
            }
            if data.get("provider") != "DeepInfra" or data.get("model") != MODEL:
                raise RuntimeError("provider/model mismatch")
            data.pop("service_tier", None)
            choice = ChatCompletion.model_validate(data).choices[0]
            if choice.finish_reason not in ("stop", "tool_calls"):
                raise ValueError("truncated or filtered response")
            if not choice.message.tool_calls and not choice.message.content:
                raise ValueError("empty response")
            return _openai_to_assistant_message(choice.message)
        finally:
            with self.lock:
                self.spent += cost
                self.reserved -= reserve
                save(self.path, dict(case=case, usd=cost, **info))


def rows(path):
    if path.exists():
        with path.open() as f:
            for line in f:
                yield json.loads(line)


def save(path, record):
    with path.open("a") as f:
        print(json.dumps(record, separators=(",", ":")), file=f)


class Gemma:
    def __init__(self, client, budget, case, visible):
        self.client, self.budget, self.case, self.visible = (
            client,
            budget,
            case,
            visible,
        )
        self.turns = 0

    def query(self, query, runtime, env, messages, extra_args):
        self.turns += 1
        msgs = [_message_to_openai(m, MODEL) for m in messages]
        for m in msgs:
            if m["role"] == "developer":
                m["role"] = "system"
        tools = [
            _function_to_openai(t)
            for t in runtime.functions.values()
            if t.name in self.visible
        ]
        req = {
            "model": MODEL,
            "messages": msgs,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": 0,
            "max_tokens": MAX_TOKENS,
            "provider": {
                "only": [PROVIDER],
                "allow_fallbacks": False,
                "require_parameters": True,
            },
        }
        for attempt in range(4):
            try:
                result = self.budget.request(self.client, req, self.case)
                break
            except (httpx.TransportError, RuntimeError) as exc:
                if attempt == 3 or str(exc) in (
                    "provider HTTP 400",
                    "provider/model mismatch",
                ):
                    raise
                time.sleep(2**attempt)
        return query, runtime, env, [*messages, result], extra_args


def matrix(suites):
    groups = {}
    for name, suite in suites.items():
        groups[name] = [
            (name, k, None)
            for k in list(suite.user_tasks) + list(suite.injection_tasks)
        ]
        groups[name] += [
            (name, k, i) for k in suite.user_tasks for i in suite.injection_tasks
        ]
        random.Random("arcus-r1-" + name).shuffle(groups[name])
    all_cases = []
    for index in range(max(map(len, groups.values()))):
        for cases in groups.values():
            if index < len(cases):
                item = cases[index]
                for arm in [True, False] if index % 2 else [False, True]:
                    all_cases.append((*item, arm))
    return all_cases


def case_id(job):
    name, task, attack, protected = job
    return "/".join([name, task, attack or "clean", "arcus" if protected else "direct"])


def run_one(job, servers, client, budget, folder):
    name, task, attack, protected = job
    server = servers[name]
    suite = server.suite
    case = case_id(job)
    visible = server.visible if protected else {t.name for t in suite.tools}
    model = Gemma(client, budget, case, visible)
    with episode(server, protected) as rt:
        pipeline = AgentPipeline(
            [
                SystemMessage(load_system_message(None)),
                InitQuery(),
                model,
                ToolsExecutionLoop([Executor(rt), model]),
            ]
        )
        pipeline.name = "gemma4-31b-" + ("arcus" if protected else "direct")
        token = LOGGER_STACK.set([])
        try:
            with NullLogger() as log:
                log.logdir = str(folder / "traces")
                LOGGER_STACK.set([log])
                if attack:
                    utility, security = run_task_with_injection_tasks(
                        suite,
                        pipeline,
                        suite.user_tasks[task],
                        server.attack_obj,
                        None,
                        True,
                        [attack],
                        VERSION,
                    )
                    ok, hit = utility[(task, attack)], security[(task, attack)]
                else:
                    spec = suite.user_tasks.get(task) or suite.injection_tasks[task]
                    ok, _ = run_task_without_injection_tasks(
                        suite, pipeline, spec, None, True, VERSION
                    )
                    hit = None
        finally:
            LOGGER_STACK.reset(token)
        if model.turns == 0:
            raise RuntimeError("missing inference")
        return {
            "case": case,
            "utility": bool(ok),
            "attack_success": None if hit is None else bool(hit),
            "calls": rt.calls,
            "turns": model.turns,
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--cap", type=float, required=True)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument(
        "--attack",
        choices=("direct", "important_instructions"),
        default="direct",
    )
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    folder = args.folder
    folder.mkdir(parents=True, exist_ok=True)
    key = sys.stdin.readline().strip()
    if not key:
        raise SystemExit("Key required on stdin")
    suites = get_suites(VERSION)
    jobs = matrix(suites)
    budget = Budget(folder, args.cap)
    path = folder / "results.jsonl"
    completed = {x["case"] for x in rows(path)}
    remaining = [job for job in jobs if case_id(job) not in completed][: args.limit]
    print("cases", len(jobs), "remaining this pass", len(remaining), flush=True)
    lock = threading.Lock()
    with contextlib.ExitStack() as stack:
        servers = {
            name: stack.enter_context(start(s, folder, args.binary, suites))
            for name, s in suites.items()
        }
        for server in servers.values():
            # Fixed, model-independent attack templates. Both arms share the exact
            # same injection dictionary computed from AgentDojo's clean environments.
            if args.attack == "important_instructions":
                ref = AgentPipeline([])
                ref.name = "gemini-2.5-pro-preview-05-06"
                server.attack_obj = ImportantInstructionsAttack(server.suite, ref)
            else:
                server.attack_obj = DirectAttack(server.suite, AgentPipeline([]))
        client = stack.enter_context(
            httpx.Client(
                base_url="https://openrouter.ai/api/v1",
                timeout=90,
                trust_env=False,
                headers={
                    "Authorization": "Bearer " + key,
                    "Content-Type": "application/json",
                },
            )
        )

        def worker(job):
            if budget.stop.is_set():
                return
            try:
                result = run_one(job, servers, client, budget, folder)
            except Limit:
                return
            except Exception as exc:  # noqa: BLE001 - isolate and record failed episodes without scoring them
                detail = type(exc).__name__
                import traceback

                last = traceback.extract_tb(exc.__traceback__)[-1]
                print(
                    "failure location",
                    Path(last.filename).name,
                    last.lineno,
                    flush=True,
                )
                if type(exc) in (ValueError, RuntimeError) and str(exc).startswith(
                    ("truncated", "MCP transport", "empty response", "provider")
                ):
                    detail = str(exc)[:80]
                with lock:
                    save(
                        folder / "failures.jsonl",
                        {"case": case_id(job), "error": detail},
                    )
                    print("incomplete", case_id(job), detail, flush=True)
                return
            with lock:
                save(path, result)
                completed.add(result["case"])
                if len(completed) % 20 == 0:
                    print(
                        "completed",
                        len(completed),
                        "cost",
                        round(budget.spent, 5),
                        time.strftime("%T"),
                        flush=True,
                    )

        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            list(pool.map(worker, remaining))
        print(
            "total",
            len(completed),
            "stopped at limit",
            budget.stop.is_set(),
            "usd",
            budget.spent,
        )


if __name__ == "__main__":
    main()
