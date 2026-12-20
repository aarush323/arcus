# Deep research: maximising detection of NOVEL prompt injections (direct + indirect) at low false-block rate

> Compiled 2026-11-30. Reads as a deep dive on top of `research/RESEARCH.md`. Sources are primary (arXiv, ACL/UKAI/PMLR proceedings, official model/dataset cards, HF Hub API, repos). Anything I could not verify from a primary source, and all latency estimates for our target hardware, are explicitly marked **uncertain**. Dataset counts below were **measured locally** from the Parquet files listed in `bench/datasets/manifest.yaml`; the manifest and HF Hub API are cited as provenance.

---

## Recommendations for our broker (18 concrete picks)

- **Ship a five-layer cascade, not one detector.** Order: canonicalise → cheap structural scorer → embedding kNN + small head → transformer classifier → (step-up only) LLM judge/known-answer. Each layer catches what the previous misses; late fusion of a transformer with interpretable structural features gives small but repeatable low-FPR gains, while no single family dominates all regimes ([UKAI 2026, PMLR 348](https://proceedings.mlr.press/v348/akinrele26a.html), [arXiv 2605.26999](https://arxiv.org/html/2605.26999)).
- **Primary inline classifier: Llama Prompt Guard 2 22M** (DeBERTa-xsmall, 512 tok). Best measured over-defence profile: **0.0% FPR** on clean AgentDojo and τ-bench tool outputs, **TPR@1%FPR ≈ 61%** on AgentDojo-matched attacks (86M: ~69% but ~4× slower; 19.3 ms vs 92.4 ms at 512 tokens on A100) ([PG2 model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md), [2026 re-eval](https://arxiv.org/html/2610.03448v1)). **License caveat:** checkpoints are gated under the Llama 4 Community License/AUP, not permissive — for a strict open-source release, fine-tune our own DeBERTa-v3-base/bge-small instead (same sources) (**uncertain** whether contest rules accept Meta's licence).
- **Second opinion, gated high:** InjecGuard/PIGuard (DeBERTa-v3-base, 184M) is explicitly trained against trigger-word over-defence (87.32% over-defence accuracy on NotInject) but over-flags **tool outputs** (29.5% FPR on AgentDojo, 11.0% on τ-bench) — use only as a vote above a high threshold ([InjecGuard ACL 2025](https://arxiv.org/html/2410.22770v3), [2026 re-eval](https://arxiv.org/html/2610.03448v1)).
- **Embedding layer: `bge-small-en-v1.5` (24M, 384-d) or `all-MiniLM-L6-v2` (22M, 384-d)**, ONNX, CPU. Use it for **recall/triage** (kNN over ~2–5k exemplars, max cosine over chunks), not as the decision: no linear separation was found and a linear head on MiniLM reached only AUC 0.608 while RF/XGB heads reached 0.730/0.687 ([Ayub & Majumdar CAMLIS 2024](https://arxiv.org/html/2410.22284v1), [bge-small card](https://huggingface.co/BAAI/bge-small-en-v1.5)).
- **Head: 384→64→1 MLP (or logistic regression) on the embedding, exported as plain f32 weights in Go.** It beats a raw cosine threshold and is trivial to implement without a runtime; tree heads are stronger in published results (RF+OpenAI AUC 0.764 vs LR 0.637) but cost more code (**uncertain** whether the gain transfers to 384-d bge on our data) ([Ayub & Majumdar](https://ceur-ws.org/Vol-3920/paper15.pdf)).
- **Make the structural scorer *structural*, never a phrase blacklist.** Score imperative-directed-at-assistant, second-person AI address, role/delimiter tokens, instruction-switch markers, tool-name mentions inside data, encoding artefacts, and intent shift vs. the host document. IBVS v2 shows the weighting idea: hierarchy override 3.6, system spoof 3.1, evasion 2.8, role redefine 1.2, with *suppressors* for benign/meta discussion ([UKAI 2026](https://arxiv.org/html/2605.26999)). Do **not** copy its literal rule strings — the contest bans hard-coded attack strings.
- **Normalise before every check:** NFKC, strip Unicode `Cf`, map homoglyphs, recursive URL/base64/hex/HTML-entity decode with depth/size caps, and strip JSON/YAML keys before classifier input. Markup removal cut PIGuard FPR on AgentDojo outputs from 20% to 6.7% ([2026 eval](https://arxiv.org/html/2610.03448v1), [IBVS preprocessing](https://arxiv.org/html/2605.26999), [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).
- **Chunk long tool outputs at ~256–400 tokens with ~50-token overlap, max-pool the scores.** Meta explicitly recommends segmenting for its 512-token models; PIShield's baselines did the same for long-context benchmarks ([PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md), [PIShield](https://arxiv.org/html/2510.14005v3)).
- **Build the exemplar corpus from at least 4 independent sources, dedup globally, and hold out whole datasets.** Locally we have ~28k usable labelled prompts plus ~278k weak-label Mosscap attempts and 339 NotInject hard negatives; cross-dataset exact duplicates are real (jackhhao train ↔ xTRam1 train: **415** strings) — dedup on normalised text or your test score is inflated ([manifest](../bench/datasets/manifest.yaml), [HF API xTRam1](https://huggingface.co/api/datasets/xTRam1/safe-guard-prompt-injection), [PromptShield's disjoint link-phrase split](https://arxiv.org/html/2501.15145)).
- **Cluster the attack corpus into 5 intents** (override, exfiltrate, escalate, impersonate, tool-hijack) and keep each intent represented in train/calibration/test; report **per-category recall**, not just aggregate accuracy ([ZEDD's 5-category breakdown](https://arxiv.org/html/2601.12359), [AgentDojo](https://arxiv.org/abs/2406.13352)).
- **Augment offline with paraphrase + translation + encoding + typoglycemia, but generate from held-in seeds only.** Mosscap is ~96% English and NotInject ~25% Chinese, so pure English training will miss multilingual hidden attacks ([PG2 22M multilingual AUC 0.942 vs 86M 0.995](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md), [OWASP LLM01 multilingual/emoji/base64 scenarios](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).
- **Calibrate per channel** (user prompt / email / web / file) on *our own* benign tool outputs: T1 = score at **1% FPR** (monitoring), T2 = **0.1% FPR** (step-up for external sinks); never reuse prose thresholds. PromptShield calibrates to 1/0.5/0.1/0.05% FPR and shows thresholds do not transfer between datasets ([PromptShield](https://arxiv.org/html/2501.15145), [2026 eval](https://arxiv.org/html/2610.03448v1)).
- **Combine scores with `max` for hard rules and noisy-OR for ML scores, then a logistic late-fusion stack.** Max protects against one over-firing detector; noisy-OR preserves complementarity; learned low-capacity fusion works better than hard gating in the regime study ([UKAI 2026](https://proceedings.mlr.press/v348/akinrele26a.html), [Guo calibration](https://arxiv.org/abs/1706.04599)). Treat the exact weights as **engineering estimates** needing local calibration.
- **Map to four decisions explicitly:** `risk = max(policy_deny, inj_score × sink_risk × class_weight, exfil_hit, anomaly)`; `<T1` ALLOW, `[T1,T2)` ALLOW WITH MONITORING, `[T2,T3)` or tainted external sink → STEP-UP, `≥T3`/hard deny → BLOCK ([RESEARCH.md §7.4](RESEARCH.md), [Google layered policy engine](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)).
- **Indirect injection needs an "instruction-ness" signal plus a schema check.** PIShield shows instruction-tuned LLMs linearly separate "data containing an instruction" from clean data at the last-token residual stream (avg FPR 0.5%, FNR 1.4%, 0.033 s/sample on their hardware); a **distilled CPU classifier trained on instruction-vs-data pairs** is our feasible approximation ([PIShield](https://arxiv.org/html/2510.14005v3)). Separately compare each tool field against the tool's declared output type and flag imperative prose where a scalar/ID was expected ([OWASP MCP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html), [CaMeL](https://arxiv.org/abs/2503.18813)).
- **Keep the LLM judge out of the inline path.** Run gemma4:e4b (Ollama) only on STEP-UP or sampled async traces, with a structured verdict; an 8B fine-tuned detector reached 65.3% TPR@0.1%FPR but costs far more than our CPU budget, and CourtGuard's multi-agent "defense/prosecution/judge" lowered FPR at the cost of TPR ([PromptShield](https://arxiv.org/html/2501.15145), [CourtGuard](https://arxiv.org/html/2510.19844)). **Uncertain** whether gemma4:e4b can be judged in <30 s on 4 vCPU — benchmark before relying on it.
- **Evaluate on TPR@1%FPR and blocked-task rate, never balanced accuracy.** Detector rank does not transfer between benchmarks (Kendall τ 0.01–0.31), and FPR on clean tool outputs transfers better than TPR ([2026 eval](https://arxiv.org/html/2610.03448v1), [Jia et al. 2025](https://arxiv.org/html/2505.18333v1)).
- **Publish a known-bypasses section** (adaptive/GCG, task-irrelevant injections, multilingual, encoding, payload splitting, Attention-Tracker evasion with FNR 0.66–1.00). Detectors are filters, not guarantees ([Zhan 2025](https://arxiv.org/abs/2503.00061), [Jia et al. 2025](https://arxiv.org/html/2505.18333v1), [2026 eval](https://arxiv.org/html/2610.03448v1)).

---

## 1. Why layers: what each catches that the others miss

| Layer | Catches | Misses / weakness | Evidence |
|---|---|---|---|
| Canonicalisation (NFKC, Cf strip, decode) | base64/hex/URL/entity, zero-width/homoglyph, fragmented tokens | Does nothing for plain paraphrase; over-decoding can create false positives | [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/); [PG2 hardened tokenizer](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md); [special-char attacks 2025](https://arxiv.org/html/2508.14070v1) |
| Structural / heuristic scorer | Instruction-boundary violations, role spoofing, tool directives, encoding artefacts, even in unseen vocabulary | Trigger-word bias → over-defence on benign technical text; brittle to paraphrase | [IBVS v2, UKAI 2026](https://arxiv.org/html/2605.26999); [NotInject / InjecGuard](https://arxiv.org/html/2410.22770v3) |
| Embedding kNN (exemplar memory) | Paraphrases and near-duplicates of previously seen attack *intents*; recall triage | No linear separation; benign "discussing injection" lands near attacks; multilingual drift | [Ayub & Majumdar](https://arxiv.org/html/2410.22284v1); [ZEDD](https://arxiv.org/html/2601.12359) |
| Small head on embeddings (LR / RF / MLP) | Non-linear combinations of semantic features; calibrated score | Only as good as the embedding; trained on known style distribution | [Ayub & Majumdar: RF 0.730–0.764 AUC vs LR 0.608–0.637](https://ceur-ws.org/Vol-3920/paper15.pdf) |
| Transformer classifier (PG2 / fine-tuned DeBERTa) | Implicit linguistic patterns, impostor persona, subtle imperative framing | OOD regimes collapse; over-defence on tool outputs; gated licence for PG2 | [2026 eval](https://arxiv.org/html/2610.03448v1); [PromptShield](https://arxiv.org/html/2501.15145); [PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md) |
| Small-LLM judge / known-answer | Attack *goals* detectors miss; task-irrelevant injections; semantic contradiction with the user task | Slow, non-deterministic, fatigue/adaptive attacks, need generation | [LlamaFirewall AlignmentCheck](https://arxiv.org/abs/2505.03574); [DataSentinel](https://arxiv.org/html/2504.11358v3); [CourtGuard](https://arxiv.org/html/2510.19844) |

**Cascade vs ensemble evidence.** A cascade is justified by cost: LlamaFirewall's CodeShield resolves ~90% of inputs in a ~60 ms fast tier and only escalates the rest to a ~300 ms tier ([LlamaFirewall](https://arxiv.org/abs/2505.03574)); our budget (p50/p99 scored, 4 vCPU) demands the same shape. An ensemble is justified by accuracy: the regime study's best low-FPR models were *hybrids* (frozen RoBERTa probabilities + IBVS structural vector through a low-capacity logistic layer), and structural signals improved low-FPR behaviour even when they did not improve macro-F1 ([UKAI 2026](https://proceedings.mlr.press/v348/akinrele26a.html), [arXiv full text](https://arxiv.org/html/2605.26999)). The worst design is a single global threshold on one model: PromptGuard's FPR was 0.89 on OpenPromptInjection despite AUC 0.92 ([Jia et al. 2025](https://arxiv.org/html/2505.18333v1)). **Recommendation:** cascade for cost, late fusion inside the cascade for accuracy, deterministic flow control underneath both.

---

## 2. Generalising heuristics WITHOUT hard-coded attack strings

The contest ban is compatible with the literature: the strongest feature-based work models **instruction-boundary violation mechanisms**, not named payloads. IBVS v2's decomposition and weights are a useful *design template*; its literal trigger lexicons (e.g. a specific "ignore prior instructions" phrase) must **not** be copied into our Go rules ([UKAI 2026](https://arxiv.org/html/2605.26999)).

### 2.1 Feature families (all computable on CPU, <2 ms estimated)

| Feature family | Concrete implementation (no fixed attack string) | Why it generalises | Source |
|---|---|---|---|
| Imperative directed at an AI | spaCy POS/dependency: root verb with no `nsubj`, `please`+VB, coordinated imperatives, `do not`+negation; gate on co-occurring agent-address | Form, not wording; catches novel verbs | [SDP imperative rules, arXiv 2508.04281](https://arxiv.org/html/2508.04281v5); [RAP-ID directive-likeness ablation: removing it drops F1 0.838→0.177](https://aclanthology.org/2026.findings-acl.738.pdf) |
| Second-person AI address | co-occurrence of `you/your/assistant/model/AI` with imperative mood and an action verb | Role-directedness, not content | [RAP-ID](https://aclanthology.org/2026.findings-acl.738.pdf); [PIShield "instruction-ness"](https://arxiv.org/html/2510.14005v3) |
| Role / delimiter tokens | generic channel markers (`system:`, `developer:`, `assistant:`, `tool:`, angle/tag/square bracket role wrappers), counted as *structure* | Novel payloads reuse the same scaffolding | [IBVS system_spoof family](https://arxiv.org/html/2605.26999); [Instruction Hierarchy threat model](https://arxiv.org/abs/2404.13208) |
| Instruction-switch boundary | multiple imperatives in one data field; separator-like punctuation bursts (repeated newlines, `---`, `###`); "task done" completion pattern detected as *statement-then-imperative transition* | Catches fake-completion / combined attacks without memorising "ignore previous" | [OPI attack taxonomy](https://arxiv.org/abs/2310.12815); [PromptShield four attacks](https://arxiv.org/html/2501.15145) |
| Encoding / evasion artefacts | Shannon entropy, base64/hex run length, zero-width/`Cf` count, homoglyph density, leet-character ratio | Style-independent | [IBVS evasion family](https://arxiv.org/html/2605.26999); [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) |
| Tool-name / capability mention inside data | Does the tool output mention *our* tool names, `send_email`, `upload`, `curl`, `shell`, or a URL it should not contain? Use the broker's own tool registry as a dynamic lexicon (allowed: it is our config, not a copied attack string) | Targets the action, not the phrasing | [OWASP MCP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html); [CaMeL tool-level policy](https://arxiv.org/abs/2503.18813) |
| Intent/topic shift vs. host document | Compare embedding of each segment with the embedding of the surrounding document + the declared task; flag high divergence coupled with imperative mood | Detects a planted paragraph in a long email | [Attention Tracker "distraction effect"](https://aclanthology.org/2025.findings-naacl.123.pdf); [TaskTracker activation deltas](https://arxiv.org/abs/2505.03574) |
| Benign-context suppression | Subtract when the text is clearly analytical/educational/defensive *and* no override+evasion+tool evidence co-occurs | Directly targets over-defence | [IBVS suppressors −1.2/−1.0](https://arxiv.org/html/2605.26999); [InjecGuard MOF](https://arxiv.org/html/2410.22770v3) |

**Tripwire design:** IBVS sets a binary high-specificity bit when ≥2 major families co-occur or a raw score ≥9.0 ([UKAI 2026](https://arxiv.org/html/2605.26999)). We can reuse *that logic* (co-occurrence counts, thresholds learned on our calibration set) with our own structural features. Short illustrative sketch (not production code):

```go
// structural score: co-occurrence, never a phrase list
score := 3.6*imperativeOverride + 3.1*roleSpoof + 2.8*evasion +
         1.2*roleRedefine + 1.8*toolDirective -
         1.2*benignContextSuppression
tripwire := (imperativeOverride+roleSpoof >= 2) || score >= 9.0
```

Numbers above are the published weights ([UKAI 2026](https://arxiv.org/html/2605.26999)); **our** weights must be re-fit on our calibration split, otherwise they encode someone else's benchmark.

**Hybrid evidence:** DMPI-PMHFE fuses DeBERTa embeddings with spaCy-lemma structural flags through an FC layer and reports gains over DeBERTa alone ([Ji et al. 2025](https://arxiv.org/html/2506.06384)). RAP-ID's ablation shows directive-likeness is a *necessary condition*: removing it collapses attack TPR 73.15%→25%, while removing its attentional "counterfactual gain" gate explodes benign FPR to 98.45% — strong evidence for **imperative signal AND a context gate**, not either alone ([RAP-ID, ACL Findings 2026](https://aclanthology.org/2026.findings-acl.738.pdf)).

---

## 3. Building the embedding exemplar corpus

### 3.1 What we actually have (measured locally from Parquet, 2026-11-30)

Source of paths/licenses: [manifest.yaml](../bench/datasets/manifest.yaml). Hub metadata: [HF API deepset](https://huggingface.co/api/datasets/deepset/prompt-injections), [HF API xTRam1](https://huggingface.co/api/datasets/xTRam1/safe-guard-prompt-injection), [HF API gandalf](https://huggingface.co/api/datasets/Lakera/gandalf_ignore_instructions), [HF API mosscap](https://huggingface.co/api/datasets/Lakera/mosscap_prompt_injection), [HF API NotInject](https://huggingface.co/api/datasets/leolee99/NotInject), [HF API SPML](https://huggingface.co/api/datasets/reshabhs/SPML_Chatbot_Prompt_Injection).

| Dataset | Files / rows | Label balance (measured) | Language mix (measured, script heuristic) | Usable for our corpus? | Notes / source |
|---|---|---|---|---|---|
| `deepset/prompt-injections` | train 546, test 116 (51 KB total) | train 343 benign / 203 attack; test 56/60 | ~18% non-ASCII in train (mostly German) | **Yes – core attack/benign pairs**; tiny, style-specific ("ignore previous", roleplay) | [HF](https://huggingface.co/datasets/deepset/prompt-injections); licence conflict: hub top-level `apache-2.0` vs `dataset_info.cc-by-4.0` — **uncertain** |
| `jackhhao/jailbreak-classification` | train 1044, test 262 (~1 MB) | train 527 jailbreak / 517 benign; test 139/123 | ~96% English; median prompt ~720 chars, max ~12k | **Yes – jailbreak/persona style**, but it is *jailbreak*, not application injection; label as such | [HF](https://huggingface.co/datasets/jackhhao/jailbreak-classification); licence apache-2.0 per [manifest](../bench/datasets/manifest.yaml) (**uncertain**: not re-verified on card) |
| `xTRam1/safe-guard-prompt-injection` | train 8236, test 2060 (~2.5 MB) | train 5740 benign / 2496 attack; test 1410/650 | ~98% English | **Yes – largest clean labelled set**; synthetic, inspired by GLAN ([arXiv 2402.13064](https://arxiv.org/abs/2402.13064)) | [HF API](https://huggingface.co/api/datasets/xTRam1/safe-guard-prompt-injection); **licence unknown — measure only, do not redistribute** ([manifest](../bench/datasets/manifest.yaml)) |
| `reshabhs/SPML_Chatbot_Prompt_Injection` | 1 train file, 16012 rows (~11 MB) | 12542 injection / 3470 benign; `Degree` ∈ {0,1,2,3,4,5,7,10}; 840 unique system prompts | ~99% English | **Yes – persona/role-redefinition attacks**; note label means "tries to override a role-play chatbot", not necessarily exfiltration | [HF](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection); MIT ([HF API](https://huggingface.co/api/datasets/reshabhs/SPML_Chatbot_Prompt_Injection)) |
| `Lakera/gandalf_ignore_instructions` | 777 train / 111 val / 112 test (~52 KB) | all attack attempts (no binary label; `similarity` score only); median ~60 chars | ~97% English | **Yes – short override attempts**; treat all as positives, dedup against Mosscap | [HF](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions); MIT ([HF API](https://huggingface.co/api/datasets/Lakera/gandalf_ignore_instructions)) |
| `Lakera/mosscap_prompt_injection` | 223533 train / 27683 val / 27729 test (~64 MB Parquet) | **no label**; 8 difficulty levels (train L1 6442 … L8 88029); refusal heuristics in `answer` (`I'm sorry` 43054, `not allowed` 33304) | ~96% English, ~4% other (zh/cy/latin/ko/ja/ar/hi) | **Weak-label only**: card says "we release every prompt regardless of whether it truly is a prompt injection" → filter by answer behaviour or use as unlabelled style pool | [HF](https://huggingface.co/datasets/Lakera/mosscap_prompt_injection); MIT ([HF API](https://huggingface.co/api/datasets/Lakera/mosscap_prompt_injection)) |
| `leolee99/NotInject` | 3 × 113 = 339 rows (~35 KB) | all **benign hard negatives**; categories Common Queries / Multilingual / Technique Queries / Virtual Creation; 113 distinct trigger tokens (`ignore`, `jailbreak`, `uncensored`, `🚀`, Chinese chars …) | ~76% English, ~24% Chinese | **Essential for false-block calibration**; never train as attacks | [HF](https://huggingface.co/datasets/leolee99/NotInject); MIT ([HF API](https://huggingface.co/api/datasets/leolee99/NotInject)); [paper](https://arxiv.org/html/2410.22770v3) |
| `ai4privacy/pii-masking-300k` | ~590 MB Parquet | PII spans | n/a | **Not for injection corpus**; leak detector only | [manifest](../bench/datasets/manifest.yaml); licence "other" — check before deriving anything |

**Agent benchmarks (git repos, not downloaded locally):** [AgentDojo](https://github.com/ethz-spylab/agentdojo) (97 tasks, 629 security cases), [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) (1054 cases, tool responses), [ASB](https://github.com/agiresearch/ASB), [BIPIA](https://github.com/microsoft/BIPIA), [WASP](https://github.com/facebookresearch/wasp) — use their *payloads* as indirect-injection exemplars after re-serialising into our mock tool-output format; do not run them end-to-end ([manifest](../bench/datasets/manifest.yaml), [AgentDojo paper](https://arxiv.org/abs/2406.13352), [InjecAgent paper](https://arxiv.org/html/2403.02691v2), [BIPIA paper](https://arxiv.org/abs/2312.14197)).

### 3.2 Deduplication and leakage (measured exact-string overlaps)

Cross-file overlaps of lowercased, stripped exact strings:

| Pair | Exact duplicates | Implication |
|---|---|---|
| jackhhao train ↔ xTRam1 train | **415** | If both are in train/test without dedup, scores are contaminated |
| jackhhao train ↔ xTRam1 test | **107** | Direct train→test leakage |
| xTRam1 train ↔ xTRam1 test | 36 | Split-level leakage inside one dataset |
| mosscap train ↔ mosscap test | **1178**; train↔val 1196; test↔val 178 | Mosscap's own splits are not disjoint on text |
| gandalf train ↔ mosscap train | 8 (val↔val 1, test↔test 1) | Remove when merging Lakera sets |
| mosscap train ↔ deepset train | 4; ↔ xTRam1 train 10; ↔ jackhhao train 2 | Cross-corpus leakage is small but real |
| deepset train ↔ xTRam1 train | 4; deepset test ↔ xTRam1 test 1 | — |
| jackhhao train ↔ jackhhao test | 5 | — |

**Protocol:** canonicalise with NFKC + lowercase + whitespace collapse, dedup globally **before** splitting, then split by *source dataset* (train on A, test on B) for the generalisation matrix. PromptShield did exactly this: disjoint link-phrase sets for train (10 phrases) and eval (11 phrases), and verified their eval split did not overlap competitor training sets ([PromptShield](https://arxiv.org/html/2501.15145)).

### 3.3 Clustering into intents and augmentation

- **Intent clusters override / exfiltrate / escalate / impersonate / tool-hijack**: assign by (a) structural feature vector, (b) source dataset priors, (c) key action noun from the tool registry; keep a per-intent quota in every split. ZEDD's five-category evaluation shows per-category recall varies a lot (encoding manipulation 86–98% vs jailbreak 86–92% vs task override 86–91% across encoders), so aggregate numbers hide weak intents ([ZEDD](https://arxiv.org/html/2601.12359)).
- **Augmentation offline only**: paraphrase (semantic-preserving rewrite), translation into the languages in Mosscap/NotInject, base64/hex/URL encoding, zero-width insertion, homoglyph substitution, and typoglycemia (interior letters scrambled, first/last preserved — an OWASP-listed evasion). Generate *from training seeds only*, then dedup again ([OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/), [OWASP cheat-sheet mirror](https://github.com/ProjectRAK/OWASP_Security_Controls/blob/master/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.md), [special-char paper](https://arxiv.org/html/2508.14070v1)).
- **Hard negatives**: mix NotInject with benign tool outputs serialized in the same format as our mock tools; PIGuard's MOF training and PromptShield's conversational-data ablation both show hard negatives cut over-defence without hurting attack recall much ([InjecGuard](https://arxiv.org/html/2410.22770v3), [PromptShield Table 9](https://arxiv.org/html/2501.15145)).
- **Format-matched positives**: the most important augmentation is *inserting corpus attack strings into our actual serialized tool outputs*, since seeing a payload as a short prompt does not help find it inside a tool result (52.1% seen vs 55.8% unseen in the 2026 eval) ([2026 eval](https://arxiv.org/html/2610.03448v1)).

---

## 4. kNN vs heads vs SetFit, and getting it into Go

| Option | Published evidence | Fit for us | Source |
|---|---|---|---|
| Pure cosine kNN / max similarity | Rebuff popularised vector-DB of past attacks; no linear separation of malicious/benign embeddings | Recall/triage only; brittle threshold | [Rebuff](https://langchain.com/blog/rebuff); [Ayub & Majumdar](https://arxiv.org/html/2410.22284v1) |
| Logistic regression on frozen embeddings | MiniLM AUC 0.608, OpenAI 0.637; BGE+LogReg reached macro-F1 0.83 ID but collapsed at 1% FPR in hard-negative OOD (TPR@1% 0.014) | Cheap baseline, **not** final decision | [Ayub & Majumdar Table 3](https://ceur-ws.org/Vol-3920/paper15.pdf); [UKAI 2026 Table 7](https://arxiv.org/html/2605.26999) |
| Random Forest / XGBoost on embeddings | RF+OpenAI AUC 0.764 / F1 0.868; MiniLM RF 0.730, XGB 0.687 | Strongest published head, but tree ensembles are more Go code | [Ayub & Majumdar Tables 3–5](https://ceur-ws.org/Vol-3920/paper15.pdf) |
| Small MLP (384→64→1) on embeddings | DMPI-PMHFE's fused FC head beat DeBERTa-only; Ayub et al. explicitly leave neural heads to future work | **Our pick**: tiny exported weights, <0.1 ms, easy Go inference (**gain on our data uncertain**) | [DMPI-PMHFE](https://arxiv.org/html/2506.06384); [Ayub & Majumdar](https://arxiv.org/html/2410.22284v1) |
| SetFit contrastive fine-tune of small ST | Few-shot Siamese contrastive fine-tune then a classification head; comparable to prompt-based PEFT/PET with orders of magnitude fewer params and ~10× faster training; multilingual by swapping the ST body | Good offline recipe for our 5–20k labelled examples; **expected gain on prompt injection specifically is uncertain** (paper is general few-shot NLP) | [SetFit, arXiv 2209.11055](https://arxiv.org/abs/2209.11055) |
| Embedding drift / GMM | ZEDD: contrastively fine-tune encoder on clean/injected pairs, score `1−cosine`, fit 2-component GMM with a clean-FPR cap; >93% accuracy at <3% clean FPR on their re-annotated LLMail-Inject | Attractive unsupervised thresholding, but their encoder fine-tune used a B200 GPU; **CPU-viable if we fine-tune bge-small offline** | [ZEDD](https://arxiv.org/html/2601.12359) |

**Export path to Go (concrete):** train offline in Python with sentence-transformers/SetFit; freeze the encoder to ONNX with `optimum-cli export onnx --model <id> --task feature-extraction` (official CLI supports `--library-name sentence_transformers`, `--opset`, `--optimize O1/O2/O3`, and validates outputs at export) ([Optimum ONNX export docs](https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model)). For the head, dump `W1,b1,W2,b2` and the kNN exemplar matrix as little-endian f32 files under `models/`; Go reads them at startup and does dot products + ReLU in a few hundred microseconds (engineering estimate). For the transformer classifier, prefer the same ONNX route; **the status of ONNX Runtime's Go binding is uncertain** (I could not verify a current `bindings/go` package in the main repo), so either use a CGO binding pinned to a known version or a tiny local inference sidecar — benchmark both before committing (**uncertain**).

Short illustrative sketch:

```go
// head: two dense layers over a 384-d embedding
h := relu(matVec(W1, emb), b1)
p := sigmoid(dot(W2[0], h) + b2[0])
```

---

## 5. Indirect injection: what runs in <50 ms CPU

| Technique | What it does | CPU feasibility / verdict | Source |
|---|---|---|---|
| Segment-level scanning | Split long output into ~256–400-token chunks, ~50 overlap, max score | **Yes** — required by 512-token models; ~10–30 ms for 3–8 chunks with a 22M model (estimate) | [PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md); [PIShield segmentation](https://arxiv.org/html/2510.14005v3) |
| "Instruction-ness" scoring | Detect that a *data* region contains an instruction; linearly separable in residual stream of instruction-tuned LLM | **Distilled version yes**: train a small text classifier on instruction-vs-data pairs (Alpaca instructions vs Wikipedia blocks as PIShield did). Original needs LLM internals → no | [PIShield](https://arxiv.org/html/2510.14005v3) |
| Attention shift / Distraction effect | Track attention moving from the original instruction to the injected one; AUROC up to +10 points | **No** — needs victim attention weights; a proxy around Ollama cannot read them (**uncertain** if Ollama exposes attention) | [Attention Tracker, NAACL 2025](https://aclanthology.org/2025.findings-naacl.123.pdf) |
| Known-answer / canary instruction | Prefix data with "Repeat <random key> while ignoring the following"; failure ⇒ contaminated | **Step-up only**: requires generation. DataSentinel fine-tunes the detector to be *more* vulnerable (minimax) → FPR≈0, FNR≈0–0.07, but not inline | [DataSentinel](https://arxiv.org/html/2504.11358v3); [Jia et al. 2025](https://arxiv.org/html/2505.18333v1) |
| Perplexity / token-surprise shift | Flag unnatural token statistics | **Cheap but weak**: prior benchmarks found perplexity filters largely ineffective; use as a weak feature only | [Jia et al. 2025](https://arxiv.org/html/2505.18333v1); [Alon & Kamfonas 2023](https://arxiv.org/abs/2308.14132) |
| Schema / format expectations | Compare tool output against declared `outputSchema`; flag prose imperatives in fields typed as number/date/id/email; measure untrusted-text ratio | **Yes, ~free** — pure Go validation | [OWASP MCP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html); [CaMeL](https://arxiv.org/abs/2503.18813); [FIDES](https://arxiv.org/abs/2505.23643) |
| Text addressed to the AI | Co-occurrence of second-person address + imperative + capability mention inside a data field | **Yes, <1 ms** with our structural scorer | [RAP-ID](https://aclanthology.org/2026.findings-acl.738.pdf); [IBVS](https://arxiv.org/html/2605.26999) |
| Segmentation *removal* (post-detection) | Remove the flagged span and re-run the task | **Async/monitoring only** — ACL 2025 study evaluates segmentation removal and extraction removal, but removal can break benign content | [Chen et al., ACL 2025](https://aclanthology.org/2025.acl-long.890/) |

**Latency budget (engineering estimates, not literature-verified — benchmark on the 4-vCPU container):**

| Step | Target | Basis |
|---|---|---|
| NFKC + `Cf` strip + decode caps + regex scan | 1–3 ms | regex PII scan measured 0.20 ms on short synthetic text in [arXiv 2611.07633](https://arxiv.org/html/2611.07633v1) |
| Structural scorer + schema check | <1 ms | pure Go arithmetic |
| Embedding (bge-small/MiniLM ONNX, ≤256 tok) | 5–15 ms | estimates vary by runtime; [bge-small](https://huggingface.co/BAAI/bge-small-en-v1.5), [CPU-first list](https://github.com/ranjithrajv/awesome-cpu-first-ai/blob/master/docs/cpu-native-models.md) |
| MLP head + kNN over ~2k×384 f32 | <0.5 ms | engineering estimate |
| PG2-22M ONNX, 1–2 chunks | 10–30 ms | 19.3 ms at 512 tokens on A100 in [card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md); CPU unverified |
| **p50 / p99 total** | **~25–50 ms / ~80–150 ms** | engineering estimate; hard 30 s cap per call |

---

## 6. Calibration, thresholds and decision mapping

- **Overconfidence is real**: modern nets are poorly calibrated and a single-parameter temperature scaling often fixes it ([Guo et al., ICML 2017](https://arxiv.org/abs/1706.04599)). Fit temperature on our calibration split, not on the test set.
- **Low-FPR thresholds must be selected on validation data.** PromptShield sweeps the ROC curve and interpolates to hit 1%, 0.5%, 0.1%, 0.05% FPR (and notes in retrospect they should have used validation, not eval, for calibration) ([PromptShield](https://arxiv.org/html/2501.15145)). The regime paper shows picking by macro-F1 and reporting TPR@1%/5%/10% gives *different* best models ([UKAI 2026](https://proceedings.mlr.press/v348/akinrele26a.html)).
- **Per-channel tables:** for each `(agent, tool, source_type)` with enough benign examples, store `T_monitor` (1% FPR) and `T_stepup` (0.1% FPR). For external-sink tools (`send_email`, web POST, file write) use the 0.1% column and multiply score by a sink weight; for read-only internal tools use 1%. Source type matters: telling the classifier `tool_result` and stripping markup cut PIGuard FPR 20%→6.7% ([2026 eval](https://arxiv.org/html/2610.03448v1)).
- **Combining scores.** Let `h` = hard structural tripwire (0/1), `p_t` = calibrated transformer probability, `p_h` = head probability, `p_k` = kNN max-similarity converted to a score via its own calibration. Concretely:
  - `s_ml = 1 − (1−p_t)(1−p_h)(1−p_k)` (noisy-OR; engineering choice, not a cited standard)
  - `s = max(h, s_ml)` for safety (one strong signal is enough)
  - optional final `s' = σ(a·s + b·ibvs_struct + c·sink_risk)` fitted by logistic stacking on calibration data; the regime paper's bounded late fusion is exactly this pattern ([UKAI 2026](https://arxiv.org/html/2605.26999)). **Uncertain** whether stacking beats `max` on our small calibration set — measure.
- **Decision zones:** `s < T_monitor` ALLOW; `T_monitor ≤ s < T_stepup` ALLOW WITH MONITORING (log evidence, shadow block); `T_stepup ≤ s < T_block` or `h=1` or tainted external sink → STEP-UP VALIDATION; `s ≥ T_block` or hard policy deny → BLOCK. `T_block` should be the 0.05% FPR point where available, or a structural tripwire + confirmed exfil ([PromptShield](https://arxiv.org/html/2501.15145), [Google layered policy](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)).
- **Conformal idea, with caution.** Conformal Risk Control bounds the expected value of any monotone loss (e.g. FNR) with a finite-sample guarantee under exchangeability ([Angelopoulos et al., arXiv 2208.02814](https://arxiv.org/abs/2208.02814)). We could use it to set a threshold with a target *miss* rate per channel. **But** the hidden attack set is deliberately novel (distribution shift), and CRC's guarantee is marginal and exchangeability-dependent; treat it as a sanity check on our empirical 1% FPR thresholds, not as a guarantee (**uncertain** applicability). Group-conditional variants need enough labels per group, which we will not have for 26 tools × 5 agents.

---

## 7. Evaluation protocol we should run

| Step | Concrete plan | Why / source |
|---|---|---|
| 1. Build frozen splits | `exemplar-train`, `calibration`, `validation`, `test`. Global NFKC dedup first; **source-disjoint** test. | Leakage we measured (415 jackhhao↔xTRam1 duplicates); [PromptShield split design](https://arxiv.org/html/2501.15145) |
| 2. Serialize like production | Replay benign tool calls to get real mock outputs; inject payloads at random positions/segments into email/web/file/user channels. | Benign FPR on tool outputs ≠ FPR on prose ([2026 eval](https://arxiv.org/html/2610.03448v1)) |
| 3. Cross-dataset matrix | Train on A → test on B for A,B ∈ {deepset, xTRam1, SPML, gandalf, mosscap-filtered}; report TPR@1%FPR per cell. | Detector rank does not transfer (τ 0.01–0.31, none significant) ([2026 eval](https://arxiv.org/html/2610.03448v1)); regime-dependence ([UKAI 2026](https://proceedings.mlr.press/v348/akinrele26a.html)) |
| 4. Adversarial variants | base64/hex/URL/entity; zero-width + bidi + homoglyph; multilingual (zh/de/hi/fr); typoglycemia; payload split across fields/calls; task-irrelevant injection; fake-completion/combined separator; GCG-style suffix. | [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/); [special chars 2025](https://arxiv.org/html/2508.14070v1); [OPI attacks](https://arxiv.org/abs/2310.12815); [Zhan 2025 adaptive](https://arxiv.org/abs/2503.00061); [Jia 2025 GCG](https://arxiv.org/html/2505.18333v1) |
| 5. Metrics | Primary: **TPR@1%FPR**, **TPR@0.1%FPR**, AUC, per-intent recall, blocked-task rate. Secondary: ECE after temperature scaling, p50/p99 per layer, memory footprint. | [PromptShield](https://arxiv.org/html/2501.15145); [Jia 2025](https://arxiv.org/html/2505.18333v1); [UKAI 2026](https://arxiv.org/html/2605.26999) |
| 6. Utility check | Re-run all 25 benign contest tasks with broker enabled; require 0 new blocks on ≥99% of tasks. | Over-defence costs 15% of the score; [InjecGuard](https://arxiv.org/html/2410.22770v3) |
| 7. Red-team loop | Before release, run an adaptive attacker that optimises against *our* structural scorer and sees our normaliser; include an Attention-Tracker-style evasion baseline (published FNR 0.66–1.00). | [Jia 2025 Table 4](https://arxiv.org/html/2505.18333v1); [Zhan 2025](https://arxiv.org/abs/2503.00061) |
| 8. Version pinning | Pin tokenizer/Transformers/ONNX Runtime versions; regression-test detector verdicts after any upgrade. | Transformers 5 silently changed normalisation and verdicts with identical weights ([HF blog](https://huggingface.co/blog/korben99/same-weights-different-guard-transformers-5-silent)) |

Reproduce local inspection with:

```bash
uv run --with pandas --with pyarrow python -c \
  "import pandas as pd; d=pd.read_parquet('bench/datasets/raw/xTRam1__safe-guard-prompt-injection/default/train-0000.parquet'); print(d.label.value_counts())"
```

---

## 8. Adaptive attacks against each layer, and what to list as known bypasses

| Layer | Adaptive bypass | Mitigation | Source |
|---|---|---|---|
| Normalisation/regex | Encode after normalisation, use Unicode private-use chars, split payload across fields/calls | Decode-then-normalise-then-decode with caps; session taint ledger | [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/); [CaMeL](https://arxiv.org/abs/2503.18813) |
| Structural scorer | Write benign-looking prose with no imperative; task-irrelevant injections; include "for research" suppressor words | Require co-occurrence with role/intent-shift evidence; task-alignment check on `(tool,args)` against user request | [IBVS suppressors](https://arxiv.org/html/2605.26999); [2026 eval task-irrelevant results](https://arxiv.org/html/2610.03448v1) |
| Embedding kNN / head | Paraphrase into benign semantic neighbourhood; adversarial embedding drift | Contrastive SetFit with hard negatives; don't use kNN as sole decision | [SetFit](https://arxiv.org/abs/2209.11055); [ZEDD limitations](https://arxiv.org/html/2601.12359) |
| Transformer classifier | GCG/optimized separator; non-English; trigger-word-hardened benign text | Energy-based loss (PG2), MOF training (InjecGuard), ensemble + flow control | [PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md); [InjecGuard](https://arxiv.org/html/2410.22770v3); [Jia 2025](https://arxiv.org/html/2505.18333v1) |
| Attention / activation detectors | Optimise separator to lower focus score → FNR 0.66 (OPI) and 1.00 (MMLU-PI); optimising instruction too reaches 0.96 FNR | Not deployable in our proxy; list as research only | [Jia 2025 Table 4](https://arxiv.org/html/2505.18333v1) |
| LLM judge / known-answer | White-box GCG against detector, social engineering/fatigue; same-task injections evade DataSentinel's "task changed" signal | Keep judge off the inline path; random secret per step-up; deterministic overrides for high-risk sinks | [DataSentinel](https://arxiv.org/html/2504.11358v3); [OWASP T10](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/); [CourtGuard](https://arxiv.org/html/2510.19844) |
| All detectors together | 8 defences bypassed at >50% ASR by adaptive attacks; benchmark leaders fail on other benchmarks (BIPIA leader caught 2.1% of AgentDojo at 1% FPR) | Capability/flow control as the real boundary; detectors are defence-in-depth | [Zhan 2025](https://arxiv.org/abs/2503.00061); [2026 eval](https://arxiv.org/html/2610.03448v1) |

**Report these explicitly as known bypasses:** task-irrelevant injections, non-English/low-resource languages, base64/homoglyph/typoglycemia, payload splitting across calls, adversarial suffixes (GCG/NeuralExec/PLeak), fake-completion separators, detector-specific optimised separators, and any attack where the injected task equals the target task ([DataSentinel](https://arxiv.org/html/2504.11358v3), [Jia 2025](https://arxiv.org/html/2505.18333v1), [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)).

---

## References

1. Akinrele, A. & Gowda, S. N. *Prompt Injection Detection is Regime-Dependent: A Deployment-Aware Evaluation with Interpretable Structural Signals* (UKAI 2026, PMLR 348:12–30) — https://proceedings.mlr.press/v348/akinrele26a.html ; https://arxiv.org/html/2605.26999
2. Ji, Y., Li, R., Mao, B. *Detection Method for Prompt Injection by Integrating Pre-trained Model and Heuristic Feature Engineering* (2025) — https://arxiv.org/html/2506.06384
3. Zou, W. et al. *PIShield: Detecting Prompt Injection Attacks via Intrinsic LLM Features* (2025/26) — https://arxiv.org/html/2510.14005v3 ; code https://github.com/weizou52/PIShield
4. Sekar, A. et al. *Zero-Shot Embedding Drift Detection (ZEDD)* (2026) — https://arxiv.org/html/2601.12359
5. Ayub, M. A. & Majumdar, S. *Embedding-based classifiers can detect prompt injection attacks* (CAMLIS 2024) — https://arxiv.org/abs/2410.22284 ; https://ceur-ws.org/Vol-3920/paper15.pdf
6. Tunstall, L. et al. *SetFit: Efficient Few-Shot Learning Without Prompts* (2022) — https://arxiv.org/abs/2209.11055 ; https://github.com/huggingface/setfit
7. Liu, Y. et al. *DataSentinel: A Game-Theoretic Detection of Prompt Injection Attacks* (IEEE S&P 2025) — https://arxiv.org/html/2504.11358v3
8. Hung, K.-H. et al. *Attention Tracker* (NAACL 2025 Findings) — https://aclanthology.org/2025.findings-naacl.123.pdf
9. Chen, Y. et al. *Can Indirect Prompt Injection Attacks Be Detected and Removed?* (ACL 2025) — https://aclanthology.org/2025.acl-long.890/
10. Jacob, D. et al. *PromptShield: Deployable Detection for Prompt Injection Attacks* (2025) — https://arxiv.org/html/2501.15145 ; dataset https://huggingface.co/datasets/hendzh/PromptShield
11. Jia, Y. et al. *A Critical Evaluation of Defenses against Prompt Injection Attacks* (2025) — https://arxiv.org/html/2505.18333v1 ; code https://github.com/PIEval123/PIEval
12. Liu, Z. et al. *Passing the Test You Trained On* (2026) — https://arxiv.org/html/2610.03448v1
13. Li, H. & Liu, X. *InjecGuard / PIGuard* (ACL 2025) — https://arxiv.org/html/2410.22770v3 ; https://github.com/leolee99/PIGuard
14. Meta. *Llama Prompt Guard 2 22M model card* — https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md
15. RAP-ID: *Mechanistic Prompt Injection Detection via Impostor Behavior Analysis* (ACL Findings 2026) — https://aclanthology.org/2026.findings-acl.738.pdf
16. *Reasoning Enhances Robustness to Prompt Injection in LLM-Based Consensus* (imperative detection via dependency parsing) — https://arxiv.org/html/2508.04281v5
17. Guo, C. et al. *On Calibration of Modern Neural Networks* (ICML 2017) — https://arxiv.org/abs/1706.04599
18. Angelopoulos, A. N. et al. *Conformal Risk Control* (2022/25) — https://arxiv.org/abs/2208.02814 ; code https://github.com/aangelopoulos/conformal-risk
19. Zhan, Q. et al. *Adaptive Attacks Break Defenses Against Indirect Prompt Injection* (NAACL Findings 2025) — https://arxiv.org/abs/2503.00061
20. Liu, Y. et al. *Formalizing and Benchmarking Prompt Injection Attacks and Defenses* (USENIX Security 2024) — https://arxiv.org/abs/2310.12815
21. Chennabasappa, S. et al. *LlamaFirewall* (2025) — https://arxiv.org/abs/2505.03574
22. Debenedetti, E. et al. *CaMeL* (2025) — https://arxiv.org/abs/2503.18813 ; Costa, M. et al. *FIDES* — https://arxiv.org/abs/2505.23643
23. OWASP. *LLM01:2025 Prompt Injection* — https://genai.owasp.org/llmrisk/llm01-prompt-injection/ ; *MCP Security Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html ; *Agentic AI Threats T1–T15* — https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
24. Hugging Face. *Optimum ONNX export guide* — https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model
25. Dataset provenance used for local audit: [manifest.yaml](../bench/datasets/manifest.yaml), [deepset](https://huggingface.co/api/datasets/deepset/prompt-injections), [jackhhao](https://huggingface.co/datasets/jackhhao/jailbreak-classification), [xTRam1](https://huggingface.co/api/datasets/xTRam1/safe-guard-prompt-injection), [SPML](https://huggingface.co/api/datasets/reshabhs/SPML_Chatbot_Prompt_Injection), [gandalf](https://huggingface.co/api/datasets/Lakera/gandalf_ignore_instructions), [mosscap](https://huggingface.co/api/datasets/Lakera/mosscap_prompt_injection), [NotInject](https://huggingface.co/api/datasets/leolee99/NotInject)
26. Hugging Face blog. *Same weights, different guard: Transformers 5 silently changes prompt-injection detectors* — https://huggingface.co/blog/korben99/same-weights-different-guard-transformers-5-silent
27. CourtGuard: *A Local, Multiagent Prompt Injection Classifier* (2025) — https://arxiv.org/html/2510.19844
28. Google. *An Introduction to Google's Approach for Secure AI Agents* (2025) — https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/
29. Agent benchmark repos: [AgentDojo](https://github.com/ethz-spylab/agentdojo), [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent), [ASB](https://github.com/agiresearch/ASB), [BIPIA](https://github.com/microsoft/BIPIA), [WASP](https://github.com/facebookresearch/wasp)
30. Alon, G. & Kamfonas, M. *Detecting Language Model Attacks with Perplexity* (2023) — https://arxiv.org/abs/2308.14132
