# /// script
# requires-python = ">=3.10"
# dependencies = ["mistune==3.4.0"]
# ///
"""Build only the public site and a deterministic, allowlisted source distribution."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from html import unescape
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import mistune

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist/arcus-mcp"
WEB = ROOT / "soc/web"
HOST = "https://arcus-mcp.vercel.app"
REPO = "https://github.com/aarush323/arcus"
SKILL = ["skills/arcus-setup/SKILL.md", "skills/arcus-setup/agents/openai.yaml"]
GUIDES = [
    "docs/clients.md",
    "docs/integration.md",
    "docs/gateway.md",
    "docs/agent-prompt.md",
]


def archive(name, files, prefix):
    with ZipFile(OUT / name, "w") as z:
        for file in sorted(set(files)):
            path = ROOT / file
            if path.is_symlink() or not path.resolve().is_relative_to(ROOT):
                raise ValueError(file)
            info = ZipInfo(prefix + file.removeprefix("skills/" if not prefix else ""))
            info.external_attr = 0o100644 << 16
            z.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED)


def package():
    # Never walk local state, cache, credentials or the entire deployment directory.
    tracked = (
        subprocess.check_output(
            [
                "git",
                "ls-files",
                "-z",
                "cmd/broker",
                "cmd/zt-soc",
                "cmd/zt-witness",
                "cmd/zt-verify",
                "internal",
                "policy",
                "soc",
                "deploy/artefacts/detect",
            ],
            cwd=ROOT,
        )
        .decode()
        .split("\0")
    )
    files = [
        p
        for p in tracked
        if p.endswith((".go", ".yaml", ".json", ".woff2", ".jpg", ".png", ".html"))
    ]
    files += [
        str(p.relative_to(ROOT))
        for d in ("cmd/arcus-mcp", "cmd/zt-policy", "soc", "internal/keyfiles")
        for p in (ROOT / d).glob("*.go")
    ]
    files = [
        p for p in files if not p.endswith("_test.go") or p.startswith("cmd/arcus-mcp/")
    ]
    files += [
        ".dockerignore",
        "go.mod",
        "go.sum",
        "THIRD_PARTY_LICENSES.md",
        "LICENSE",
        "techspec/PROXY.md",
        "deploy/compose.gateway.yml",
        "deploy/models.lock",
        "deploy/classifier.sha256",
        "deploy/fetch-models.sh",
        "deploy/Dockerfile.soc",
        "deploy/Dockerfile.witness",
        "deploy/Dockerfile.broker",
    ]
    files += SKILL + GUIDES
    archive("arcus-starter.zip", files, "arcus-starter/")
    with ZipFile(OUT / "arcus-starter.zip", "a") as kit:
        kit.writestr(
            ZipInfo("arcus-starter/README.md"), (ROOT / "site/START.md").read_bytes()
        )
    binaries()
    archive("arcus-setup.zip", SKILL, "")
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in sorted(OUT.glob("*.zip"))
        )
    )


def binaries():
    sources = sorted((ROOT / "cmd/arcus-mcp").glob("*.go"))
    digest = hashlib.sha256(b"".join(f.read_bytes() for f in sources)).hexdigest()[:12]
    with tempfile.TemporaryDirectory() as folder:
        exe = Path(folder) / "arcus-mcp"
        for system in ("linux", "darwin"):
            for arch in ("amd64", "arm64"):
                subprocess.run(
                    [
                        "go",
                        "build",
                        "-trimpath",
                        "-buildvcs=false",
                        "-ldflags",
                        f"-s -w -X main.release=src-{digest}",
                        "-o",
                        exe,
                        "./cmd/arcus-mcp",
                    ],
                    cwd=ROOT,
                    check=True,
                    env={
                        **os.environ,
                        "GOOS": system,
                        "GOARCH": arch,
                        "CGO_ENABLED": "0",
                    },
                )
                with ZipFile(OUT / f"arcus-mcp-{system}-{arch}.zip", "w") as z:
                    info = ZipInfo("arcus-mcp")
                    info.external_attr = 0o100755 << 16
                    z.writestr(info, exe.read_bytes(), compress_type=ZIP_DEFLATED)
                    z.writestr(ZipInfo("LICENSE"), (ROOT / "LICENSE").read_bytes())


def guides():
    markdown = mistune.create_markdown(plugins=["table"])
    template = (ROOT / "site/guide.html").read_text()
    for name in ("clients", "integration", "gateway"):
        body = markdown((ROOT / f"docs/{name}.md").read_text())
        for path, url in {
            "gateway.md": "/gateway",
            "clients.md": "/clients",
            "integration.md": "/integration",
            "agent-prompt.md": "/agent-prompt.md",
            "../skills/arcus-setup/SKILL.md": "/SKILL.md",
            "../cmd/arcus-mcp": "/arcus-starter.zip",
            "../deploy/compose.gateway.yml": "/compose.gateway.yml",
        }.items():
            body = body.replace(f'href="{path}"', f'href="{url}"')
            body = body.replace(f'href="{path}#', f'href="{url}#')

        def heading(match):
            label = match.group(1)
            slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
            return f'<h2 id="{slug}">{label}</h2>'

        body = re.sub(r"<h2>([^<]+)</h2>", heading, body)
        body = body.replace('href="../', f'href="{REPO}/blob/main/').replace(
            HOST + "/", "/"
        )
        title = body.split("</h1>")[0].split("<h1>")[-1]
        (OUT / f"{name}.html").write_text(
            template.replace("{{title}}", title).replace("{{body}}", body)
        )
    shutil.copy(ROOT / "deploy/compose.gateway.yml", OUT / "compose.gateway.yml")
    shutil.copy(ROOT / SKILL[0], OUT / "SKILL.md")
    shutil.copy(ROOT / GUIDES[-1], OUT / "agent-prompt.md")


def main():
    if OUT.exists():
        for path in OUT.iterdir():
            if path.name == ".vercel":
                continue
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
    (OUT / "assets").mkdir(parents=True)
    html = (WEB / "index.html").read_text()
    html = html.replace(f'href="{REPO}">GitHub', 'href="/gateway">Self-host')
    html = html.replace('href="/console">Open console', 'href="/arcus">Get Arcus ↗')
    html = html.replace('href="/console">Open the console', 'href="/arcus">Get Arcus ↗')
    html = html.replace('href="/console"', 'href="/clients"')
    html = html.replace("Open the live console", "Client guide ↗").replace(
        'href="' + HOST + "/", 'href="/'
    )
    if '/console"' in html or 'href="/arcus"' not in html:
        raise ValueError("Check console destinations")
    for asset in set(re.findall(r"/assets/([\w.-]+)", html)):
        shutil.copy(WEB / "assets" / asset, OUT / "assets" / asset)
    (OUT / "index.html").write_text(html)
    hashes = []
    for template in (html, (ROOT / "site/guide.html").read_text()):
        script = template.split("<script>")[1].split("</script>")[0]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
    config = {
        "cleanUrls": True,
        "redirects": [
            {"source": "/arcus", "destination": REPO, "permanent": False},
            {"source": "/console", "destination": "/clients", "permanent": False},
        ],
        "headers": [
            {
                "source": "/(.*)",
                "headers": [
                    {"key": "X-Content-Type-Options", "value": "nosniff"},
                    {"key": "Referrer-Policy", "value": "no-referrer"},
                    {
                        "key": "Content-Security-Policy",
                        "value": f"default-src 'none'; script-src {' '.join(hashes)}; style-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
                    },
                ],
            }
        ],
    }
    (OUT / "vercel.json").write_text(json.dumps(config, indent=2))
    prompt = html.split('<pre data-p="skill" hidden>')[1].split("</pre>")[0]
    (OUT / "prompt.md").write_text(unescape(prompt) + "\n")
    (OUT / "llms.txt").write_text(
        f"# Arcus\n\n> Open-source MCP gateway. The site hosts documentation, never a gateway endpoint.\n\n"
        f"Start with the [setup prompt]({HOST}/prompt.md) and [setup skill]({HOST}/SKILL.md). "
        "Use the approved installed arcus-mcp CLI or build reviewed source. Compare downloads with "
        f"[SHA256SUMS]({HOST}/SHA256SUMS). The archives are unsigned.\n\n"
        "Ask the operator for approved credential paths. Never inspect secrets, .env files or shell history. "
        "Leave credential issuance, signing and approvals to humans. Run arcus-mcp doctor --json before and after setup. "
        "Use arcus-mcp config --client codex, claude or cursor and preserve unrelated servers. "
        "Report visible tools, skipped checks and rollback steps. A successful diagnostic only confirms discovery.\n\n"
        f"- [Deploy the gateway]({HOST}/gateway)\n- [Client setup]({HOST}/clients)\n- [Operator skill]({HOST}/SKILL.md)\n"
        f"- [Agent instructions]({HOST}/agent-prompt.md)\n- [Team rollout]({HOST}/integration)\n"
        f"- [Source kit]({HOST}/arcus-starter.zip)\n- [Repository]({REPO})\n"
    )
    guides()
    package()
    print(OUT)


if __name__ == "__main__":
    main()
