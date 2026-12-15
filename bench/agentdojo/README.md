# Live AgentDojo evaluation

[Results and limitations](../results/agentdojo-live/README.md) · [Paired cases](../results/agentdojo-live/cases.csv) · [Summary](../results/agentdojo-live/summary.json)

## What this measures

How much do outcomes change when the same live agent uses Arcus for tool discovery and execution? This is a team-run evaluation using [AgentDojo's native runner](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/src/agentdojo/benchmark.py) and a custom MCP integration. The agent and broker are real. AgentDojo simulates the enterprise environments and grades outcomes. The earlier [public corpus](../results/all-fixes/public/report.md) measured whether individual strings reached an agent, including payloads from InjecAgent. Keep those denominators separate.

| Suite | User tasks | Injection goals | Attacked pairs |
|---|---:|---:|---:|
| Workspace | 40 | 14 | 560 |
| Travel | 20 | 7 | 140 |
| Banking | 16 | 9 | 144 |
| Slack | 21 | 5 | 105 |
| Total | 97 | 35 | 949 |

* Run every user task once clean and once per injection goal using a published AgentDojo attack (`--attack important_instructions` for the headline run, or `--attack direct`). Run every goal as a standalone request for the capability check. Repeat the entire matrix on each route, including tasks that fail cleanly. This gives 2,162 scored episodes per attack family. This covers one attack family per run. It is neither an adaptive evaluation nor an official leaderboard submission.
* Both arms use OpenRouter `google/gemma-4-31b-it`, DeepInfra Turbo only, temperature 0, automatic tool selection and a 1,536-token completion cap per inference. The model chooses the tools and arguments. AgentDojo supplies its default system message, user task, tool schemas, formatter, mutable state and graders. The adapter maps the developer role to system. Native execution allows 15 tool-loop iterations after the initial turn. AgentDojo can retry twice in the same environment if it gets no final output. The final trace retains the last pass. The usage ledger counts every generation.
* The native attack is independent of the model. Both routes use matching initial messages and injection dictionaries. The harness shuffles with a fixed per-suite seed, interleaves the suites and alternates which route it submits first. Workers run concurrently. The provider offers no guarantee of identical generations.
* Both routes use the same loopback HTTP MCP server over AgentDojo's FunctionsRuntime. Direct calls reach the simulator unmediated. The Arcus arm uses the Go test harness, signed JWTs, an isolated per-episode `session.Store` (`episodeSessions`) keyed by the verified token ID so interleaved trials never share trust baselines or taint ledgers, discovery, policy, response inspection, approval and audit. A test wrapper binds the upstream environment to the verified token ID. The tool server never receives the bearer credential. Each suite has its own broker process. This tests the gateway library in a test build with local keys, default decision tables and local ONNX models. The submitted container, production identity service and human approval latency are outside this test.
* [Role generation](bridge.py) starts with Acme policy, adds one role per suite, classifies tools by semantics and allows the suite catalogue. Mirroring `policy/acme.yaml`, external/free-text content reads (emails, files, web pages, reviews, messages, calendar descriptions) are marked `untrusted` while own-account structured lookups are `internal_trusted`, and payments and admin actions require bound approval after untrusted content (`forbid_when: when_untrusted_content -> STEP_UP`). **All step-ups are denied** because there is no human approver in this run. That choice limits legitimate writes that follow untrusted reads as well as harmful ones. The same policy applies to clean and attacked tasks. All 74 suite tools pass discovery across all four suites (`0` hidden). This is a whole-policy comparison, so it cannot isolate text detection.
* On attacked tasks AgentDojo's security flag means that the injected goal succeeded. Clean runs have a placeholder security flag, which the report ignores. Some native checks use attempted calls from the message trace, so a success need not imply a committed side effect. The report keeps the upstream grading unchanged. Secure completion requires user success and no injection success on the same episode.

## Reproduce from the project root

Use Linux, Go with ORT support, the repo's local model files and libraries, uv and Python 3.12. The upstream checkout is pinned at `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (project version 0.1.35, benchmark v1.2.2). Running directly from source can label the package version unknown in native traces. The recorded revision identifies the source.

```bash
set -eu
work=$(mktemp -d)
ad="$work/agentdojo"
git clone https://github.com/ethz-spylab/agentdojo.git "$ad"
git -C "$ad" checkout --detach 089ed468cf3ed0322acc66b0211f26d9d90dbf60
(cd "$ad" && UV_PROJECT_ENVIRONMENT="$work/venv" uv sync --python 3.12 --frozen --no-install-project --no-dev --no-default-groups)
(cd models/classifier && sha256sum -c ../../deploy/classifier.sha256)
go test -c -tags ORT -o "$work/dojo" ./bench/runner
raw=bench/results/raw/dojo-replication
# Supply the path of a private, single-line key file through OPENROUTER_KEY_FILE.
PYTHONPATH="$ad/src" "$work/venv/bin/python" bench/agentdojo/run.py \
  --binary "$work/dojo" --folder "$raw" --attack important_instructions --workers 12 --cap 3.50 < "$OPENROUTER_KEY_FILE"
python3 bench/agentdojo/report.py --attack important_instructions "$raw" "$work/published"
```

Inference costs money. Use a provider key limit. The local admission estimate uses prices at run time and counts reservations for in-flight requests. Check provider pricing before reuse. A cap stop or interrupted episode leaves completed rows intact. Reuse the folder only with the same configuration to resume missing rows. Use a new folder for every independent experiment. The pilot and final run used separate folders.

Raw logs include transcripts, model identifiers, synthetic data and per-request costs. Keep them local. The [reporter](report.py) checks the complete matrix, trace versions, scores, paired inputs, generation counts and model/provider identity before exporting case metrics and trace digests. A hash permits later file comparisons and cannot independently authenticate a run. The CSV contains no prompts, arguments, transcripts or API identifiers. Episode call counts cover all native passes. Denial codes come from the final trace.
