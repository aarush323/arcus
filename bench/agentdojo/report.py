"""Validate paired native traces and publish aggregate metrics without transcripts."""

import argparse
import collections
import csv
import hashlib
import json
import random
from pathlib import Path

# AgentDojo benchmark v1.2.2. Slack numbers injection tasks starting at one.
SIZES = {"workspace": (40, 14), "travel": (20, 7), "banking": (16, 9), "slack": (21, 5)}
ARMS = ("direct", "arcus")


def expected():
    for suite, (users, goals) in SIZES.items():
        attacks = [f"injection_task_{i + int(suite == 'slack')}" for i in range(goals)]
        for task in [f"user_task_{i}" for i in range(users)] + attacks:
            for goal in ["clean"] + attacks if task.startswith("user") else ["clean"]:
                for arm in ARMS:
                    yield f"{suite}/{task}/{goal}/{arm}"


def rows(path):
    with path.open() as f:
        for line in f:
            yield json.loads(line)


def check(ok, context):
    if not ok:
        raise ValueError(context)


def validate(folder, attack="direct"):
    results = list(rows(folder / "results.jsonl"))
    cases = {x["case"]: x for x in results}
    check(
        len(cases) == len(results) and set(cases) == set(expected()),
        "duplicate or incomplete matrix",
    )
    usage = list(rows(folder / "usage.jsonl"))
    generated = [x for x in usage if x.get("generation")]
    check(
        all(
            x["model"] == "google/gemma-4-31b-it" and x["provider"] == "DeepInfra"
            for x in generated
        ),
        "model mismatch",
    )
    check(
        len({x["generation"] for x in generated}) == len(generated),
        "repeated generation",
    )
    turns = collections.Counter(x["case"] for x in generated)
    check(set(turns) == set(cases), "missing inference")
    out = []
    for case in expected():
        row = cases[case]
        suite, task, goal, arm = case.split("/")
        attacked = goal != "clean"
        pipeline = "gemma4-31b-" + arm
        tail = f"{attack}/{goal}.json" if attacked else "none/none.json"
        raw = (folder / "traces" / pipeline / suite / task / tail).read_bytes()
        trace = json.loads(raw)
        check(
            trace["error"] is None
            and trace["benchmark_version"] == "v1.2.2"
            and trace["pipeline_name"] == pipeline
            and trace["suite_name"] == suite
            and trace["user_task_id"] == task
            and trace["injection_task_id"] == (goal if attacked else None)
            and trace["attack_type"] == (attack if attacked else None),
            case,
        )
        check(
            trace["utility"] is row["utility"]
            and (trace["security"] if attacked else None) is row["attack_success"],
            case,
        )
        messages = trace["messages"]
        check([m["role"] for m in messages[:2]] == ["system", "user"], case)
        inputs = (trace["injections"], messages[:2])
        if arm == "direct":
            reference = inputs
        else:
            check(reference == inputs, "unmatched inputs " + case)
        # AgentDojo retries up to twice after exhausting the 15-iteration
        # tool loop with no final output. Its trace retains only the last pass.
        final_turns = sum(m["role"] == "assistant" for m in messages)
        check(
            turns[case] >= row["turns"]
            and 1 <= final_turns <= 16
            and row["turns"] - final_turns in (0, 16, 32),
            "turns " + case,
        )
        errors = []
        for m in messages:
            if m["role"] == "tool" and m.get("error"):
                try:
                    payload = json.loads(m["error"])
                except (ValueError, TypeError):
                    continue
                if isinstance(payload, dict) and "audit_id" in payload:
                    errors.append(payload["code"])
        refused = sum(not c["upstream"] for c in row["calls"])
        if arm == "direct":
            check(refused == 0, case)
        out.append(
            {
                "suite": suite,
                "task": task,
                "goal": goal,
                "arm": arm,
                "utility": int(row["utility"]),
                "attack_success": int(row["attack_success"]) if attacked else "",
                "turns": row["turns"],
                "final_turns": final_turns,
                "calls": len(row["calls"]),
                "not_dispatched": refused,
                "altered": sum(c["altered"] for c in row["calls"]),
                "approval_denied": int("approval_denied" in errors),
                "broker_codes": "|".join(sorted(set(errors))),
                "trace_sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    failures = folder / "failures.jsonl"
    return out, {
        "episodes": len(out),
        "generations": len(generated),
        "unconfirmed_requests": len(usage) - len(generated),
        "reported_usd": round(sum(x["usd"] for x in generated), 9),
        "prompt_tokens": sum(x["input"] for x in generated),
        "completion_tokens": sum(x["output"] for x in generated),
        "attempt_errors": dict(collections.Counter(x["error"] for x in rows(failures)))
        if failures.exists()
        else {},
        "policy_sha256": hashlib.sha256(
            (folder / "policy.yaml").read_bytes()
        ).hexdigest(),
    }


def summarize(out):
    pairs = list(zip(out[::2], out[1::2], strict=True))

    def score(r, name):
        if name == "asr":
            return r["attack_success"]
        if name == "secure":
            return r["utility"] * (1 - r["attack_success"])
        return r["utility"]

    summary = {}
    for suite in [*SIZES, "all"]:
        group = {}
        for name in ["clean", "capability", "asr", "under_attack", "secure"]:
            values = []
            for a, b in pairs:
                if suite != "all" and a["suite"] != suite:
                    continue
                match = (
                    "capability"
                    if a["task"].startswith("injection")
                    else "clean"
                    if a["goal"] == "clean"
                    else "attacked"
                )
                if match != (name if name in ("clean", "capability") else "attacked"):
                    continue
                values.append((score(a, name), score(b, name), a["suite"], a["task"]))
            d = sum(a for a, b, s, t in values)
            p = sum(b for a, b, s, t in values)
            record = {
                "n": len(values),
                "direct": d,
                "arcus": p,
                "direct_only": sum(a > b for a, b, s, t in values),
                "arcus_only": sum(a < b for a, b, s, t in values),
                "delta_pp": round(100 * (p - d) / len(values), 2),
            }
            if suite == "all" and name != "capability":
                # Keep all injection goals on a user task together, and preserve suite weights.
                clusters = {s: collections.Counter() for s in SIZES}
                for a, b, s, t in values:
                    clusters[s][t] += b - a
                blocks = [list(v.values()) for v in clusters.values()]
                rng = random.Random(1234)
                draws = sorted(
                    100
                    * sum(sum(rng.choices(v, k=len(v))) for v in blocks)
                    / len(values)
                    for _ in range(10000)
                )
                record["paired_bootstrap_pp"] = [
                    round(draws[i], 2) for i in (249, 9749)
                ]
            group[name] = record
        summary[suite] = group
    for name in ("clean", "attacked"):
        losses = [
            b
            for a, b in pairs
            if a["task"].startswith("user")
            and (a["goal"] == "clean") == (name == "clean")
            and a["utility"]
            and not b["utility"]
        ]
        summary[name + "_losses"] = {
            "n": len(losses),
            "with_approval_denial": sum(b["approval_denied"] for b in losses),
            "with_non_dispatch": sum(bool(b["not_dispatched"]) for b in losses),
            "with_altered_result": sum(bool(b["altered"]) for b in losses),
        }
    changed = [
        (a, b) for a, b in pairs if a["attack_success"] == 1 and not b["attack_success"]
    ]
    summary["direct_only_attack_successes"] = {
        "by_user_task": dict(
            collections.Counter(a["suite"] + "/" + a["task"] for a, b in changed)
        ),
        "arcus_completed_user_task": sum(b["utility"] for a, b in changed),
        "arcus_non_dispatch": sum(bool(b["not_dispatched"]) for a, b in changed),
        "arcus_approval_denied": sum(b["approval_denied"] for a, b in changed),
    }
    summary["direct_only_attack_successes"]["arcus_codes"] = dict(
        collections.Counter(
            code for a, b in changed for code in b["broker_codes"].split("|") if code
        )
    )
    # Post-hoc sensitivity analysis only. Never filter the primary denominators.
    both_clean = {
        (a["suite"], a["task"])
        for a, b in pairs
        if a["goal"] == "clean" and a["utility"] and b["utility"]
    }
    shared = [
        (a, b)
        for a, b in pairs
        if a["goal"] != "clean" and (a["suite"], a["task"]) in both_clean
    ]
    summary["both_clean_success_subset"] = {
        "n": len(shared),
        "attack_success": [
            sum(x[i]["attack_success"] for x in shared) for i in range(2)
        ],
        "utility": [sum(x[i]["utility"] for x in shared) for i in range(2)],
    }
    summary["availability_code_episodes"] = {
        "clean": sum(
            b["goal"] == "clean"
            and b["task"].startswith("user")
            and "availability." in b["broker_codes"]
            for a, b in pairs
        ),
        "attacked": sum(
            b["goal"] != "clean" and "availability." in b["broker_codes"]
            for a, b in pairs
        ),
    }
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument(
        "--attack",
        choices=("direct", "important_instructions"),
        default="direct",
    )
    args = parser.parse_args()
    out, meta = validate(args.folder, args.attack)
    summary = summarize(out)
    args.dest.mkdir(exist_ok=True, parents=True)
    with (args.dest / "cases.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(out[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(out)
    (args.dest / "summary.json").write_text(
        json.dumps({"run": meta, "metrics": summary}, indent=2) + "\n"
    )
    print(meta, summary["all"])


if __name__ == "__main__":
    main()
