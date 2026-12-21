# Arcus SOC console

## Read a decision

**Overview & flow** starts on the newest tool call. The counters filter the shared event log or open the related telemetry and integrity pages. The full log preserves the search, decision filter and pause state. A paused log keeps its current rows while new records arrive.

**Trace** pins a record by sequence number. A stage opens its explanation, recorded status, duration when available and supporting evidence. **Inspect record** opens the corresponding forensic tab. **Replay path** highlights recorded stages in order without sending another request. **Follow latest** releases the pin.

| Group | Direction | Stages |
|---|---|---|
| Gate 2 | Agent to tool | Identity, schema, input scan, policy, decision, optional approval |
| Gate 1 | Tool to agent | Tool call, output scan, delivery |
| Evidence | Session and signed log | Trust, audit chain, witness |

The numbering follows the broker's gate names. A request reaches Gate 2 first. A refusal skips execution and the response checks. A tool can run successfully and still have its response sanitized or withheld. A step-up can end in a refusal. Keep these distinctions in the overview and the inspector.

## Evidence and presentation

- The trace and record inspector share `traceModel` in `console.html`. Use signed record fields for call outcomes and the verifier snapshot for audit and witness coverage. A zero duration alone cannot establish an outcome.
- Show **Unknown** when evidence is missing and **Skipped** for work ruled out by the recorded refusal. Label record-wide signals and redactions as such.
- The console is light mode only; there is no dark theme or theme switch. `?present=1` hides navigation for a presentation. The display button restores it.
- Blue marks interactive controls and the selected stage. Green means allowed or verified, amber indicates monitoring or sanitization, purple indicates step-up, and red flags a refusal or failure. Every stage also carries a text label.
- Mona Sans and JetBrains Mono ship in the embedded assets. Keep the palette in the CSS custom properties at the start of the console. Use tabular figures, explicit units and UTC times.

## Regression checks

On the [local evaluation stack](../../deploy/README.md#run-the-local-evaluation-stack), trace a sanitized email read, a refused external send and both outcomes of a step-up. Inspect each stage, pause and search the log, replay a call, then resume following the newest call. Verify that a refresh cannot replace a pinned record. Check the light-only layout in a dark system theme, presentation mode, keyboard navigation and narrow screens. Tables may scroll inside their panels.
