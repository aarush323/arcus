"""Verify release links, file boundaries, checksums and buildability before publication."""

import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

OUT = Path(__file__).resolve().parents[1] / "dist/arcus-mcp"


def check():
    for page in OUT.glob("*.html"):
        text = page.read_text()
        if re.search(r"\b(demo|trial)\b", text, re.IGNORECASE):
            raise ValueError(f"Unexpected sample flow in {page.name}")
        for url in re.findall(r'(?:src|href)="([^"]+)"', text):
            if url.startswith(("https://", "data:", "http://")):
                continue
            link, _, anchor = url.partition("#")
            if link == "/arcus":
                continue
            target = OUT / (link.lstrip("/") or "index") if link else page
            if not target.is_file():
                target = target.with_suffix(".html")
            if not target.is_file() or (
                anchor and f'id="{anchor}"' not in target.read_text()
            ):
                raise ValueError(f"{page.name} has a broken link to {url}")
    for line in (OUT / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split()
        if hashlib.sha256((OUT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Digest mismatch for {name}")
    with ZipFile(OUT / "arcus-starter.zip") as z, tempfile.TemporaryDirectory() as work:
        for path in z.namelist():
            if re.search(
                r"(/sim/|/cmd/acmesim|/deploy/cache/|/\.env|\.(key|pem|token)$)", path
            ):
                raise ValueError(f"Unexpected distribution entry {path}")
        z.extractall(work)
        kit = Path(work) / "arcus-starter"
        subprocess.run(["go", "build", "./..."], cwd=kit, check=True)
        subprocess.run(["go", "test", "./cmd/arcus-mcp"], cwd=kit, check=True)
    print("Release checks passed")


if __name__ == "__main__":
    check()
