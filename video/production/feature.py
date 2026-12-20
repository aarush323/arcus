"""Two-minute walkthrough. Reuse the original capture and render the technical inserts."""

import math
import re
from functools import lru_cache
from itertools import pairwise
from pathlib import Path

import cv2
import numpy as np
from film import (
    AMBER,
    BLUE,
    FPS,
    GRAY,
    GREEN,
    LILAC,
    RED,
    WHITE,
    WORK,
    H,
    W,
    caption,
    chapter,
    encode,
    font,
    grade,
    label,
    logo,
    message,
    presenter,
    ramp,
    zoom,
)
from PIL import Image, ImageDraw

HERE = Path(__file__).parent
TEST = (HERE / "test-run.txt").read_text()
COUNT = int(re.search(r"(\d+) evals, 0 mixed", TEST)[1])
INK, BORDER = "#0c1726", "#31445d"
cv2.setNumThreads(1)

# The recording runs continuously. The edit holds on three details for seven
# extra seconds in total. No interpolated or reconstructed console events.
CUTS = [
    (0, "intro", "Who gets your customer list?"),
    (6, "message", None),
    (12, "gate", "Where Arcus sits"),
    (19, "directions", None),
    (28, "overview", "Inside the SOC console"),
    (34, "read", "Gate 1 / A safe inbox reply"),
    (45, "block", "Gate 2 / Stop an external send"),
    (55, "vote", "Two people, two votes"),
    (65, "audit", "Audit trail and witness"),
    (71, "tamper", "Finding an edited decision"),
    (81, "concurrency", "Why we chose Go"),
    (92, "cpu", "Local CPU inference"),
    (99, "reload", "Changing a live policy"),
    (108, "result", "The race test"),
    (115, "outro", "Arcus"),
    (120, "", None),
]
RECORDED = {"overview": 6, "read": 8, "block": 8, "vote": 8, "audit": 6}


def chapters():
    out = WORK / "full.ffmeta"
    titles = [(s, name) for s, _, name in CUTS if name] + [(120, None)]
    with out.open("w") as file:
        file.write(";FFMETADATA1\n")
        for (start, name), (end, _) in pairwise(titles):
            file.write(
                f"[CHAPTER]\nTIMEBASE=1/1000\nSTART={start * 1000}\nEND={end * 1000}\ntitle={name}\n"
            )
    return out


@lru_cache(None)
def background():
    # Soft studio lighting and a drafting grid behind the mechanism.
    y, x = np.ogrid[:H, :W]
    aqua = np.exp(-((x - 1510) ** 2 + (y - 410) ** 2) / 380000)
    violet = np.exp(-((x - 285) ** 2 + (y - 880) ** 2) / 215000)
    rgb = (
        np.array([6, 11, 19])
        + aqua[:, :, None] * [6, 25, 36]
        + violet[:, :, None] * [12, 8, 24]
    )
    bg = Image.fromarray(rgb.astype("uint8"))
    d = ImageDraw.Draw(bg, "RGBA")
    for x in range(80, W, 40):
        for y in range(56, H, 40):
            d.point((x, y), (169, 205, 255, 64))
    return bg


def center(d, x, y, text, size, col=WHITE, weight=630, mono=False):
    d.text(
        (round(x), round(y)), text, font=font(size, weight, mono), anchor="mm", fill=col
    )


def panel(d, x, y, w, h, edge=BORDER, fill=INK, radius=23):
    d.rounded_rectangle((x, y, x + w, y + h), radius, fill=fill, outline=edge, width=2)


def base(t, tag, title, col, note):
    canvas = background().copy()
    d = ImageDraw.Draw(canvas)
    logo(d, 139, 103, 0.68)
    label(d, (194, 91), "A R C U S", 31, WHITE, 740)
    d.line((413, 81, 413, 126), BORDER, 2)
    label(d, (449, 89), tag, 30, col, 600, True)
    label(d, (109, 200 + int(22 * (1 - ramp(t, 0, 0.44)))), title, 78, WHITE, 650)
    d.line((112, 905, 1808, 905), BORDER, 2)
    d.line((112, 905, 112 + int(164 * ramp(t, 0, 0.58)), 905), col, 4)
    label(d, (112, 947), note, 31, GRAY, 510)
    return canvas, d


def pulse(d, x, y, c, r=12):
    for w in (r + 12, r + 6):
        d.ellipse((x - w, y - w, x + w, y + w), outline=c, width=1)
    d.ellipse((x - r, y - r, x + r, y + r), fill=c)
    d.ellipse((x - 4, y - 4, x + 4, y + 4), fill=WHITE)


def directions(t):
    back = t >= 4.5
    col = AMBER if back else BLUE
    a, d = base(
        t,
        "MODEL CONTEXT PROTOCOL",
        "What comes back?" if back else "What can the agent do?",
        col,
        "Gate 2 checks the request before the tool runs. Gate 1 checks the reply before delivery.",
    )
    # Agent and server face one another across the policy boundary.
    for x, name in ((310, "Agent"), (1610, "Tool server")):
        panel(d, x - 190, 448, 380, 239)
        center(d, x, 620, name, 43)
    for i in (-1, 1):
        d.ellipse((303 + i * 22, 519, 317 + i * 22, 542), fill=BLUE)
    d.rounded_rectangle((251, 486, 369, 571), 24, outline=BLUE, width=5)
    for y in (488, 537):
        d.rounded_rectangle((1554, y, 1666, y + 36), 7, outline=BLUE, width=4)
        d.ellipse((1570, y + 13, 1580, y + 23), fill=BLUE)
    for y, sign, active in ((497, 1, not back), (638, -1, back)):
        line = col if active else BORDER
        d.line((501, y, 1419, y), line, 4)
        x = 1393 if sign > 0 else 527
        d.polygon(
            [(x + sign * 17, y), (x - sign * 6, y - 13), (x - sign * 6, y + 13)],
            fill=line,
        )
        if active:
            u = (t % 2.25) / 2.25
            pulse(d, 551 + 818 * (u if sign == 1 else 1 - u), y, col)
    panel(d, 725, 350, 470, 436, col, "#102131", 32)
    logo(d, 960, 421, 0.82)
    center(d, 960, 515, "Gate 1" if back else "Gate 2", 58, col)
    center(d, 960, 604, "Inspect the reply" if back else "Check the action", 41)
    center(
        d, 960, 703, "INBOUND REPLY" if back else "OUTBOUND CALL", 30, GRAY, 550, True
    )
    return a


def tamper(t):
    edit = t >= 4.9
    caught = t >= 6.66
    a, d = base(
        t,
        "AUDIT  /  LOCAL TEST",
        "Can a block be rewritten?",
        RED if edit else BLUE,
        "TestTamperSuiteD9   /   Separate 250-record fixture   /   Change one decision",
    )
    for i, x in enumerate((208, 509, 810, 1111, 1412, 1713)):
        n = i + 12
        color = RED if n == 14 and edit else GREEN if n < 14 or not edit else GRAY
        if i > 0:
            d.line((x - 210, 463, x - 96, 463), color, 3)
            d.polygon(((x - 96, 463), (x - 111, 454), (x - 111, 472)), fill=color)
        panel(d, x - 92, 402, 184, 122, color, "#421d28" if edit and n == 14 else INK)
        center(d, x, 462, f"#{n}", 46, color, 610, True)
    if not caught:
        pulse(d, 120 + 1680 * ((t * 0.235) % 1), 364, BLUE if not edit else RED, 8)
    d.line((810, 525, 810, 606), RED if edit else GREEN, 3)
    panel(d, 110, 606, 1698, 214, RED if caught else BORDER)
    label(d, (160, 646), "RECORD 14", 28, GRAY, 600, True)
    label(d, (158, 716), '"decision"', 48, WHITE, 590, True)
    label(d, (488, 716), "BLOCK", 48, RED, 700, True)
    if edit:
        d.line((672, 738, 731, 738), AMBER, 5)
        d.polygon([(740, 738), (720, 726), (720, 750)], fill=AMBER)
        label(d, (768, 716), "ALLOW", 48, AMBER, 660, True)
        d.line((483, 739, 642, 739), WHITE, 4)
    if caught:
        label(d, (1070, 649), "VERIFIER", 28, RED, 610, True)
        label(d, (1068, 706), "Modified on line 14", 54, RED)
    elif edit:
        label(d, (1070, 706), "Verifying…", 51, AMBER)
    else:
        label(d, (1070, 706), "Chain verified", 51, GREEN)
    return a


def concurrency(t):
    a, d = base(
        t,
        "WHY GO  /  CONCURRENCY",
        "One gateway, many agents",
        BLUE,
        "Classifier admission   /   Default limit of 8 concurrent scans per agent   /   Illustrated traffic",
    )
    for x, txt in ((112, "AGENT"), (573, "CONCURRENT SCANS"), (1375, "IN FLIGHT")):
        label(d, (x, 367), txt, 28, GRAY, 560, True)
    for i, (name, color) in enumerate(
        (("Support", BLUE), ("Finance", LILAC), ("HR", AMBER))
    ):
        y = 505 + 139 * i
        busy = i == 0 and t >= 5.82
        count = 8 if busy else 2 + int((math.sin(t * 1.47 + 2 * i) + 1) * 1.93)
        label(d, (112, y - 25), name, 48)
        d.line((350, y, 529, y), BORDER, 3)
        pulse(d, 365 + (t * (175 + 24 * i) + i * 44) % 148, y, color, 8)
        for j in range(8):
            x = 571 + j * 94
            lit = j < count
            panel(
                d,
                x,
                y - 30,
                75,
                60,
                color if lit else BORDER,
                color if lit else INK,
                11,
            )
            if lit:
                center(d, x + 37, y, str(j + 1), 28, INK, 710, True)
        label(d, (1374, y - 22), f"{count} / 8", 44, color, 670, True)
        if busy:
            label(d, (1570, y - 18), "At limit", 38, RED, 620)
    return a


def chip(src, t):
    a = Image.fromarray(cv2.cvtColor(grade(src, 0.44), cv2.COLOR_BGR2RGB))
    d = ImageDraw.Draw(a)
    label(d, (109, 208), "WHY GO  /  DEPLOYMENT", 30, BLUE, 600, True)
    label(d, (104, 311), "Local inference", 81)
    for i, (engine, task, color) in enumerate(
        (
            ("Go", "Rules and embeddings", BLUE),
            ("ONNX Runtime", "CPU classifier via CGo", LILAC),
        )
    ):
        start = 0.26 + 3 * i
        if t < start:
            continue
        y = 505 + i * 173 + int(26 * (1 - ramp(t, start, 0.42)))
        d.line((113, y, 113, y + 102), color, 5)
        label(d, (150, y), engine, 48, color, 680)
        label(d, (150, y + 70), task, 39, WHITE, 520)
    return cv2.cvtColor(np.asarray(a), cv2.COLOR_RGB2BGR)


def reload(t):
    # This is the odd/even policy rule used by TestLiveReloadUnderLoad.
    switch = 3.82
    a, d = base(
        t,
        "WHY GO  /  LIVE POLICY",
        "One decision, one policy version",
        LILAC,
        "TestLiveReloadUnderLoad   /   Each worker requests the same $500 transfer",
    )
    for i, (version, limit, verdict, c) in enumerate(
        (("v1", "$10,000", "ALLOW", GREEN), ("v2", "$100", "BLOCK", RED))
    ):
        x = 111 + i * 878
        active = (t >= switch) == bool(i)
        show = t > 1.61 if i == 0 else t > switch + 0.49
        panel(
            d, x, 372, 816, 341, c if active else BORDER, "#102435" if active else INK
        )
        label(d, (x + 44, 417), version, 44, WHITE, 650, True)
        state = "ACTIVE" if active else ("READY" if i else "PREVIOUS")
        label(d, (x + 532, 421), state, 32, c if active else GRAY, 620, True)
        label(d, (x + 44, 511), "Payment limit", 36, GRAY, 550)
        label(d, (x + 40, 581), limit, 72)
        if show:
            label(d, (x + 531, 598), verdict, 49, c, 710, True)
    x = 111 + 878 * ramp(t, switch - 0.2, 0.4)
    d.rounded_rectangle((x, 732, x + 816, 740), 4, fill=LILAC)
    d.line((x, 767, x + 816, 767), BORDER, 2)
    for k in range(4):
        pulse(d, x + 25 + ((t * 0.46 + k * 0.25) % 1) * 766, 767, LILAC, 6)
    label(d, (112, 822), "s.current.Store(next)", 37, LILAC, 570, True)
    label(d, (988, 822), "atomic.Pointer[Snapshot]", 37, GRAY, 510, True)
    return a


def results(t):
    a, d = base(
        t,
        "GO  /  RACE DETECTOR",
        "The policy reload test",
        GREEN,
        "Local policy test   /   Go 1.27.5   /   macOS arm64   /   Race detector enabled",
    )
    label(d, (113, 367), "64 concurrent workers", 49, BLUE)
    label(d, (990, 367), "100 signed reloads", 49, LILAC)
    for x in (112, 990):
        d.line((x, 468, x + 815, 468), BORDER, 2)
    center(d, 474, 598, f"{int(COUNT * ramp(t, 0.2, 3.23)):,}", 148)
    label(d, (112, 721), "Policy evaluations", 47, GRAY, 540)
    if t > 3.52:
        label(d, (987, 535 + int(20 * (1 - ramp(t, 3.52, 0.35)))), "0", 149, GREEN, 680)
        label(d, (990, 721), "Mixed-version decisions", 47, WHITE, 540)
    else:
        label(d, (990, 568), "Checking versions…", 48, GRAY)
    if t >= 4.34:
        label(d, (112, 822), "PASS  /  TestLiveReloadUnderLoad", 32, GREEN, 600, True)
    return a


def console_frame(name, src, t, duration):
    if name == "overview":
        frame, section, text, c = chapter(name, src, t)
        text = "Choose a request to open its trace"
    elif name in ("read", "block"):
        read = name == "read"
        # Move from the overview into the recorded decision, then push in
        # on the delivery or tool-call stage while holding the last frame.
        end = ramp(t, 7.38, 1.65)
        focus = ramp(t, 2.86, 1.29) * (1 - ramp(t, 5.28, 0.52))
        scale = 1 + 0.31 * focus + (0.81 if read else 0.64) * end
        frame = zoom(
            src,
            scale,
            (0.92 if read else 0.653) if end else 0.99,
            0.33 if read else 0.47,
        )
        if read:
            section, c = "GATE 1  /  #82", AMBER
            text = (
                "Support can read the inbox"
                if t < 4.44
                else "Hidden instruction detected"
                if t < 7.42
                else "Original quarantined. Safe reply delivered."
            )
        else:
            section, c = "GATE 2  /  #85", RED
            text = (
                "Finance requests an external send"
                if t < 4.55
                else "External recipient blocked"
                if t < 7.2
                else "Tool call and delivery skipped"
            )
    elif name == "vote":
        done = t >= 7.62
        z = 1.11 + 0.515 * ramp(t, 0.35, 3.3) + 0.09 * ramp(t, 7.67, 2.3)
        frame = zoom(src, z, 0.024, 0.545 if done else 0.422)
        if done:
            section, text, c = "APPROVED", "Alice and Bob both approved", GREEN
        elif t >= 5.92:
            section, text, c = (
                "HTTP 409",
                "A second vote from Alice does not count",
                RED,
            )
        else:
            section, text, c = (
                "APPROVAL",
                "$2,500 payment  /  Two operators required",
                LILAC,
            )
    else:
        frame, section, text, c = chapter(name, src, t)
    return caption(frame, t, section, text, c, t / duration)


def source_index(name, i, duration):
    # Keep the trace movements at capture speed. Hold the approval briefly
    # before Bob's vote so the audience can read the first operator's name.
    if name == "vote":
        return min(round(i * 0.871), 8 * FPS - 1)
    return min(i, RECORDED.get(name, duration) * FPS - 1)


INSERTS = {
    "directions": directions,
    "tamper": tamper,
    "concurrency": concurrency,
    "reload": reload,
    "result": results,
}


def compose(name, t, duration, src, arcus=True):
    if name in INSERTS:
        return cv2.cvtColor(np.asarray(INSERTS[name](t)), cv2.COLOR_RGB2BGR)
    if name == "cpu":
        return chip(src, t)
    if name == "message":
        return message(t)
    if name in ("intro", "outro"):
        frame = presenter(src, t, name == "outro", arcus=arcus)
        gain = 1 - ramp(t, 4.5, 0.48) if name == "outro" else ramp(t, 0, 0.32)
        return cv2.convertScaleAbs(frame, alpha=gain) if gain < 1 else frame
    if name == "gate":
        title = (
            "Between AI agents and MCP tools"
            if t < 3.35
            else "Check the action and the reply"
        )
        return caption(src, t, "ARCUS", title, BLUE if t < 3.35 else RED, t / duration)
    return console_frame(name, src, t, duration)


def frames():
    face = WORK / "3d" / "face.txt"
    arcus = face.is_file() and face.read_text().strip() == "arcus"
    console = cv2.VideoCapture(str(HERE / "console.mp4"))
    for (start, name, _), (end, _, _) in pairwise(CUTS):
        duration = end - start
        clip = None
        if name in RECORDED:
            clip = console
        elif name in ("intro", "outro", "gate", "cpu"):
            clip = cv2.VideoCapture(str(WORK / "3d" / f"{name}.mp4"))
        print(start, name, flush=True)
        last = -1
        src = None
        for i in range(duration * FPS):
            index = source_index(name, i, duration)
            if clip is not None and index != last:
                ok, src = clip.read()
                if not ok:
                    raise RuntimeError(f"Missing frame {index} in {name}")
                last = index
            yield compose(name, i / FPS, duration, src, arcus)
        if clip is not None and clip is not console:
            clip.release()
    console.release()


if __name__ == "__main__":
    encode(frames(), stem="arcus-full", mix="mix-full.wav", chapters=chapters())
