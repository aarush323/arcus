#!/usr/bin/env python3
"""Count the threat-model controls by status, from the one file that owns them.

`techspec/THREAT_MODEL.md` §3 gives every control of every threat a status in the threat row's **Status (per control)**
column, written as a control label followed by a bold marker, for example `P1 **built**` or `S2 **partial**`. The totals
quoted in the docs drifted (132/13, 134/11 and 126/145 were all in the tree at once), so this script derives them from
the table instead: it parses every `TM-xx` row, reads each control label with its marker, and prints the counts.

    python3 scripts/tm_counts.py            # print the totals
    python3 scripts/tm_counts.py --check    # also fail when a doc quotes a different number
    python3 scripts/tm_counts.py --selftest # check the parser itself

No dependencies, so it runs in CI and on a bare checkout. Exit status 1 means the table is malformed (a control label
without a marker, a marker without a label, or a row whose declared controls do not match its statuses), or with
--check that a doc is out of date.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "techspec" / "THREAT_MODEL.md"

# One control label with its status marker, e.g. "P1 **built**", "S2 **not built**".
CONTROL = re.compile(r"\b([PS]\d+)\s*\*\*(built|partial|not built)\*\*")
# Any status marker, labelled or not, so a stray one ("… and **partial** somewhere") is reported rather than ignored.
ANY_MARKER = re.compile(r"\*\*(built|partial|not built)\*\*")
# The control labels a threat declares in its Primary/Secondary columns, e.g. "**P1** `PROXY D8b`; **P2** ...".
DECLARED = re.compile(r"\*\*([PS]\d+)\*\*")
ROW = re.compile(r"^\|\s*\*\*(TM-\d+)\*\*\s*\|")
STATUSES = ("built", "partial", "not built")

# The columns of a §3 threat row, named for the errors this script prints.
ID, PRIMARY, SECONDARY, STATUS_COLUMN = 0, 7, 8, 9

# Every place a doc quotes a total, with the role of each captured number. The role, not the value alone, is what makes
# the check exact: "134 built" is wrong even though 134 might match some other true total.
CLAIMS = [
    # "132 of the 145 controls are built and tested; the remaining 13 are partial"
    (re.compile(r"(\d+) of the (\d+) controls are built[^.]*?(?:(\d+) are partial|none is missing)?"),
     ("built", "controls", "partial")),
    # "132 built / 145, 13 partial, 0 not built"
    (re.compile(r"(\d+) built / (\d+),? (\d+) partial"), ("built", "controls", "partial")),
    # "42 threats, 145 controls, 132 built / 13 partial / 0 missing"
    (re.compile(r"(\d+) threats, (\d+) controls, (\d+) built / (\d+) partial"),
     ("threats", "controls", "built", "partial")),
    # "already updated to 126/145 controls"
    (re.compile(r"updated to (\d+)/(\d+) controls"), ("built", "controls")),
    # "111 of 145 controls are built"
    (re.compile(r"(\d+) of (\d+) controls are built"), ("built", "controls")),
    # "111 controls tested" (SOC console tile)
    (re.compile(r"(\d+) controls tested"), ("built",)),
    # "**Partial (13), by what is missing.**" and "**Not built (0).**"
    (re.compile(r"\*\*Partial \((\d+)\)"), ("partial",)),
    (re.compile(r"\*\*Not built \((\d+)\)"), ("not built",)),
    # Coverage summary table rows in THREAT_MODEL.md: "| built | 143 |", "| partial | 2 |", "| not built | 0 |"
    (re.compile(r"^\|\s*built\s*\|\s*(\d+)\s*\|$"), ("built",)),
    (re.compile(r"^\|\s*partial\s*\|\s*(\d+)\s*\|$"), ("partial",)),
    (re.compile(r"^\|\s*not built\s*\|\s*(\d+)\s*\|$"), ("not built",)),
]

# Check the root, guides and project notes, write-up, specs, submission docs/specs and the SOC console
# (its tiles are static HTML, so a stale number there ships to the demo).
CLAIM_DIRS = ((ROOT, "*.md"), (ROOT / "docs", "**/*.md"),
              (ROOT / "writeup", "*.md"), (ROOT / "techspec", "*.md"),
              (ROOT / "submission", "*.md"), (ROOT / "submission" / "docs", "*.md"),
              (ROOT / "submission" / "specs", "*.md"), (ROOT / "soc" / "web", "*.md"),
              (ROOT / "soc" / "web", "*.html"))


def split_row(line):
    """Split a Markdown table row on unescaped pipes; escaped pipes (\\|) stay in the cell."""
    cells, cur, i = [], [], 0
    if not line.startswith("|"):
        raise ValueError(f"not a table row: {line[:40]!r}")
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur))
    return cells[1:-1]  # drop the empty edges of the row


def parse(text):
    """Return ({status: count}, [(threat_id, [control labels])], [error]) for the §3 catalogue."""
    rows, errors = [], []
    counts = dict.fromkeys(STATUSES, 0)
    for line in text.splitlines():
        if not ROW.match(line):
            continue
        threat = ROW.match(line).group(1)
        cells = split_row(line)
        if len(cells) <= STATUS_COLUMN:
            errors.append(f"{threat}: {len(cells)} columns, want more than {STATUS_COLUMN}")
            continue
        status = cells[STATUS_COLUMN]
        found = CONTROL.findall(status)
        declared = sorted(DECLARED.findall(cells[PRIMARY] + " " + cells[SECONDARY]))
        labelled = sorted(label for label, _ in found)
        if not found:
            errors.append(f"{threat}: the status column names no control with a **built**/**partial** marker")
        stray = len(ANY_MARKER.findall(status)) - len(found)
        if stray != 0:
            # A marker with no control label in front of it would be counted for the wrong control, or not at all.
            errors.append(f"{threat}: {stray} status marker(s) with no control label in front of them")
            continue
        if declared != labelled:
            errors.append(f"{threat}: declares {declared} but its status column covers {labelled}")
        if len(set(labelled)) != len(labelled):
            errors.append(f"{threat}: a control label appears twice in the status column")
        if declared != labelled or len(set(labelled)) != len(labelled):
            continue  # an inconsistent row is reported, never counted: a wrong total is worse than no total
        rows.append((threat, labelled))
        for _, state in found:
            counts[state] += 1
    if not rows:
        errors.append("no TM-xx rows found; the table format changed")
    return counts, rows, errors


def claims(counts, threats, docs=None):
    """Yield (path, line number, matched text, [(role, stated number)]) for every quoted total."""
    if docs is None:
        docs = [Path(p) for d, glob in CLAIM_DIRS for p in sorted(d.glob(glob))]
    for doc in docs:
        rel = doc.relative_to(ROOT) if doc.is_relative_to(ROOT) else doc
        for num, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for pat, roles in CLAIMS:
                for m in pat.finditer(line):
                    stated = [(role, int(v)) for role, v in zip(roles, m.groups(), strict=False) if v is not None]
                    yield rel, num, m.group(0), stated


def true_value(role, counts, threats):
    return {"built": counts["built"], "partial": counts["partial"], "not built": counts["not built"],
            "controls": sum(counts.values()), "threats": threats}[role]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Count the threat-model controls by status.")
    ap.add_argument("--check", action="store_true", help="fail when a doc quotes a number this script does not produce")
    ap.add_argument("--selftest", action="store_true", help="check the parser and the claim matcher themselves")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()

    counts, rows, errors = parse(TABLE.read_text(encoding="utf-8"))
    threats = len(rows)
    total = sum(counts.values())
    print(f"threats:  {threats}")
    print(f"controls: {total}")
    for state in STATUSES:
        print(f"  {state:<10} {counts[state]}")
    print(f"  {'built share':<10} {100 * counts['built'] / total:.0f}%" if total else "")
    for err in errors:
        print(f"error: {err}", file=sys.stderr)

    stale = 0
    if args.check:
        for rel, num, text, stated in claims(counts, threats):
            wrong = [(role, n, true_value(role, counts, threats)) for role, n in stated
                     if n != true_value(role, counts, threats)]
            if wrong:
                stale += 1
                detail = ", ".join(f"{role} {n} != {want}" for role, n, want in wrong)
                print(f"stale: {rel}:{num}: {text!r} ({detail})", file=sys.stderr)

    if errors or stale:
        return 1
    return 0


def selftest():
    """Prove the parser on a synthetic table: counts, a declared/status mismatch, and an exact-role claim check."""
    bad = "\n".join([
        "| **TM-01** | t | e | c | o | a | m | **P1** x | **S1** y | P1 **built**: ok. S1 **partial**: not yet. | r | t |",
        "| **TM-02** | t | e | c | o | a | m | **P1** x | **S1** y | P1 **built**: ok. S1 **built** (as TM-01). | r | t |",
        # Declares S1 but the status column omits it: the table is inconsistent, and the script must say so.
        "| **TM-03** | t | e | c | o | a | m | **P1** x | **S1** y, **S2** z | P1 **built**: ok. S1 **built**: ok. | r | t |",
        # A marker with no control label: malformed.
        "| **TM-04** | t | e | c | o | a | m | **P1** x | | P1 **built**: ok, and **partial** somewhere. | r | t |",
    ])
    counts, rows, errors = parse(bad)
    fails = []
    # TM-03 (declares S2 but omits it) and TM-04 (a bold marker with no control label) are reported and not counted,
    # so only TM-01 and TM-02 contribute: three built controls and one partial.
    if counts != {"built": 3, "partial": 1, "not built": 0}:
        fails.append(f"counts {counts}")
    if len(rows) != 2:
        fails.append(f"{len(rows)} counted rows, want 2")
    joined = " | ".join(errors)
    if "TM-03" not in joined or "declares" not in joined:
        fails.append(f"TM-03 mismatch not reported: {errors}")
    if "TM-04" not in joined or "no control label" not in joined:
        fails.append(f"TM-04 marker-without-label not reported: {errors}")
    # A malformed row must not be silently counted.
    if counts["built"] != 3:
        fails.append("a malformed row changed the built count")

    # The claim check is role-exact: "134 built" fails although 134 is not a total, and "13 partial" passes.
    doc = ROOT / "scripts" / ".selftest-claims.md"
    doc.write_text(
        "132 built / 145, 13 partial, 0 not built\n"
        "134 built / 145, 13 partial\n"
        "| built | 130 |\n"
        "| partial | 15 |\n",
        encoding="utf-8",
    )
    try:
        got = list(claims({"built": 132, "partial": 13, "not built": 0}, 42, [doc]))
    finally:
        doc.unlink()
    if len(got) != 4:
        fails.append(f"{len(got)} claims found, want 4")
    else:
        first = [(role, n) for role, n in got[0][3] if n == true_value(role, {"built": 132, "partial": 13, "not built": 0}, 42)]
        if len(first) != 3:
            fails.append(f"the correct claim was not accepted: {got[0][3]}")
        second = [(role, n) for role, n in got[1][3]
                  if n != true_value(role, {"built": 132, "partial": 13, "not built": 0}, 42)]
        if second != [("built", 134)]:
            fails.append(f"the stale claim was not caught: {got[1][3]}")
        third = [(role, n) for role, n in got[2][3]
                 if n != true_value(role, {"built": 132, "partial": 13, "not built": 0}, 42)]
        fourth = [(role, n) for role, n in got[3][3]
                  if n != true_value(role, {"built": 132, "partial": 13, "not built": 0}, 42)]
        if third != [("built", 130)] or fourth != [("partial", 15)]:
            fails.append(f"the stale summary table rows were not caught: {got[2][3]}, {got[3][3]}")

    for f in fails:
        print(f"selftest: {f}", file=sys.stderr)
    if fails:
        return 1
    print("selftest: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
