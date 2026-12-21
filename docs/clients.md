# Connect an MCP client

You need an approved Arcus gateway and a client identity. For a source build, extract the [source kit](https://arcus-mcp.vercel.app/arcus-starter.zip) and install Go 1.27. If your team runs the infrastructure, start with [Self-host Arcus](gateway.md). The public site serves files only. Credentials and tool calls stay on your own systems.

## Install the CLI

Download the binary for your workstation or build it from source below. The archives contain the CLI and MIT license. The builds are unsigned. If your organization requires signed software, build and sign the reviewed source in your own release pipeline.

| Platform | ARM64 | Intel / AMD 64-bit |
| --- | --- | --- |
| macOS | [Apple silicon](https://arcus-mcp.vercel.app/arcus-mcp-darwin-arm64.zip) | [Intel](https://arcus-mcp.vercel.app/arcus-mcp-darwin-amd64.zip) |
| Linux | [ARM64](https://arcus-mcp.vercel.app/arcus-mcp-linux-arm64.zip) | [AMD64](https://arcus-mcp.vercel.app/arcus-mcp-linux-amd64.zip) |

Compare the archive digest with [SHA256SUMS](https://arcus-mcp.vercel.app/SHA256SUMS) before extracting. These hashes check download integrity. They do not authenticate the publisher. From the extracted binary directory, run the following.

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 arcus-mcp "$HOME/.local/bin/arcus-mcp"
"$HOME/.local/bin/arcus-mcp" version
```

## Connect to your gateway

Get an approved HTTPS endpoint, gateway CA, workload certificate and private key, and a file containing a short-lived raw JWT bound to that certificate. Use a credential manager to refresh the token by atomic file replacement. Restrict the key and token to the bridge user. Keep all credentials outside the repository.

The bridge connects a stdio client to a stateful Arcus HTTP route. It sends the protocol version at initialization and needs an upstream that returns `Mcp-Session-Id`. Use the exact configured path, usually `/mcp` or `/mcp/core` for a named server. Confirm your client and server share a supported version, such as 2025-11-25. Each bridge handles one session sequentially. It does not support concurrent cancellation, server-initiated requests or a stateless-only server.

If building from source, run the following from the extracted source directory. Replace the example binary path, host and four credential paths below. Merge the entry into your existing configuration without replacing other servers.

```sh
mkdir -p "$HOME/.local/bin"
go build -trimpath -o "$HOME/.local/bin/arcus-mcp" ./cmd/arcus-mcp
```

### Check the connection and generate settings

Set the following arguments in a fresh shell using the approved endpoint and file paths. The diagnostic initializes a session, counts visible tools and closes it without calling any tool. A count of zero means the connection worked but no tools were visible.

```sh
set -- --url https://gateway.example.org/mcp \
  --ca /run/arcus/ca.crt --cert /run/arcus/client.crt \
  --key /run/arcus/client.key --token-file /run/arcus/agent.jwt
"$HOME/.local/bin/arcus-mcp" doctor --json "$@"
"$HOME/.local/bin/arcus-mcp" config --client codex "$@"
```

Choose `codex`, `claude` or `cursor`. The config command prints a snippet with absolute paths. It does not edit files or contact the gateway. Inspect the output before merging. For automation, check the diagnostic exit status first. Success returns `ok`, `protocolVersion` and `toolCount`. Exit 1 means a failed check, and exit 2 means invalid usage. Use `arcus-mcp help` for the full syntax. Avoid generating configuration with `go run`, which uses a temporary executable.

### Codex

Use [Codex MCP settings](https://developers.openai.com/codex/mcp/) in your user configuration or a trusted project's `.codex/config.toml`.

```toml
[mcp_servers.arcus]
command = "/home/me/.local/bin/arcus-mcp"
args = [
  "--url", "https://gateway.example.org/mcp",
  "--ca", "/run/arcus/ca.crt",
  "--cert", "/run/arcus/client.crt",
  "--key", "/run/arcus/client.key",
  "--token-file", "/run/arcus/agent.jwt"
]
```

### Claude Code and Cursor

Use the project's [Claude Code](https://code.claude.com/docs/en/mcp) `.mcp.json` or [Cursor](https://cursor.com/docs/context/mcp) `.cursor/mcp.json`. Keep machine-specific paths local.

```json
{
  "mcpServers": {
    "arcus": {
      "command": "/home/me/.local/bin/arcus-mcp",
      "args": [
        "--url", "https://gateway.example.org/mcp",
        "--ca", "/run/arcus/ca.crt",
        "--cert", "/run/arcus/client.crt",
        "--key", "/run/arcus/client.key",
        "--token-file", "/run/arcus/agent.jwt"
      ]
    }
  }
}
```

Restart the client and approve only the reviewed binary. List tools and verify the expected role. In staging, try a permitted read and a deliberately out-of-policy synthetic read. Confirm both decisions in the SOC and ensure only the permitted call reached the upstream. Remove the direct server route and restrict upstream credentials before relying on enforcement. Native shell, browser and API access need separate controls.

### Troubleshooting

| Symptom | Check |
| --- | --- |
| Connection failed | Check the hostname, gateway CA, certificate expiry and key pair. Restart the bridge after certificate rotation. |
| HTTP 401 | Check issuer, audience, expiry and certificate binding. The bridge rereads the JWT for each request. A single-use issuer must refresh it for each request. |
| Missing session or 404 | Check the exact route and stateful upstream. Restart after a session expires. |
| Tool missing or refused | Review the workload identity, signed policy, schema pins and time window. Never bypass the gateway to retry a refusal. |
| Interrupted write | Reconcile execution through the audit trail before trying again. |

## Let a coding agent help

Copy the [setup prompt](https://arcus-mcp.vercel.app/prompt.md) into a coding agent or install the skill for repeated use. Review the [setup skill](../skills/arcus-setup/SKILL.md). Extract the [skill archive](https://arcus-mcp.vercel.app/arcus-setup.zip) or use the source kit. Copy the whole `arcus-setup` folder into your preferred project's skills directory. For Codex, use the following command from the kit, replacing the project path. For Claude Code, change `.agents/skills` to `.claude/skills`.

```sh
target=/absolute/path/to/project/.agents/skills
mkdir -p "$target" && test ! -e "$target/arcus-setup" && cp -R skills/arcus-setup "$target/"
```

The folder includes `SKILL.md` and Codex metadata in `agents/openai.yaml`. Restart your client and ask it to use the Arcus setup skill for a read-only pilot. On other clients, supply the skill file as task instructions. For ongoing work, add the [runtime prompt](agent-prompt.md) to the agent's managed instructions. It describes how to handle refusals and incomplete results. The gateway enforces policy. See the [team rollout guide](integration.md) before introducing real data.
