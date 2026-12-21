# How teams adopt Arcus

This review compares documented onboarding and operations workflows. It does not measure market share, conversion or security effectiveness.

| Published workflow | Decision for Arcus | How to check it |
| --- | --- | --- |
| [NeatLogs](https://github.com/NeatLogs/neatlogs) offers a setup skill alongside SDK instructions. Its [Codex integration](https://github.com/neatlogs/neatlogs-codex) tells users how to confirm the first trace. | Offer a copyable setup prompt, an installable skill and a manual path. Keep runtime instructions separate. | The prompt must preserve unrelated settings, discover tools and report gaps without invoking tools. |
| [Portkey's Cursor guide](https://portkey.ai/docs/aigw/integrations/mcp-clients/cursor) gives a client-specific gateway connection. [Composio Connect](https://docs.composio.dev/docs/composio-connect) lets agents discover available integrations. | Generate the right configuration for each client and let the caller see the visible tool count before running anything. | Test Codex TOML and Cursor and Claude Code JSON. Reject endpoints containing embedded credentials. Show a zero tool count distinctly from a connection failure. |
| [Wazuh](https://documentation.wazuh.com/current/getting-started/components/wazuh-dashboard.html) separates security findings from deployment management in the dashboard. | Give operators direct links to the event log, approvals, policy and audit. Show missing data and disconnected streams explicitly. | Open an administration link as a viewer, reload it, then navigate back. No approval or release action should be available. |
| [Teleport](https://goteleport.com/docs/identity-governance/access-requests/resource-requests/) connects resource requests to review decisions. Its [CLI reference](https://goteleport.com/docs/reference/cli/tsh/) includes identity and status checks. | Bind reviews to individually authenticated operators, separate release permissions and provide a CLI diagnostic. | Confirm the server rejects unauthorized writes. Verify that submitting a second ID under the same credential cannot count as a second reviewer. |

## Agent handoff and privacy

[NeatLogs publishes a setup prompt](https://neatlogs.com/prompt.md) and [an agent index](https://neatlogs.com/llms.txt). [Kong distributes role-specific skills](https://developer.konghq.com/skills/). Arcus publishes the same prompt the landing page copies, a portable skill archive and a separate runtime instruction file. A human retains control of credentials, policy signing and approvals.

[Wazuh documents the data sent to an AI provider](https://documentation.wazuh.com/current/proof-of-concept-guide/investigating-security-data-ai-assistant.html). In Arcus the forensic record offers a copyable evidence brief and an investigation prompt. Both include bounded identifiers, rule names and checkpoint status. They omit free-form explanations, arguments, replies and session material. Review identifiers before sharing outside the team. The console does not send the brief to an AI provider.

## Release criteria

A developer should be able to install a reviewed build, validate the connection, inspect the settings change and reverse it without disclosing credentials. A team should be able to identify who approved a change, confirm a denial prevented dispatch, and verify the corresponding audit checkpoint independently.

Measure time to the first successful diagnosis, the first verified decision and rollback in a staging deployment. Collect those timings with consent. Arcus does not need a hosted telemetry service to run these checks.

Before a production rollout, review direct routes, key custody, operator offboarding and evidence retention with the deployment owner. Rehearse credential rotation, loss of the witness and policy rollback. Validate compatibility with the actual client and upstream server. Publish signed builds through the adopting organization's release process if required.
