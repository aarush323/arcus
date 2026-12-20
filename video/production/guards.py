"""Assemble three pairs of Arcus protectors and a six-way comparison."""

import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import cv2
import numpy as np
from film import OUT, font, grade
from guard_sound import CUT, LOCK, MOTORS
from PIL import Image, ImageDraw

WORK = Path(sys.argv[1]).resolve()
CAST = ["Aegis", "Rook", "Kestrel", "Ronin", "Iris", "Arcus"]
VEHICLES = ["Coupe", "Truck", "Interceptor", "Delta wing", "Drone", "VTOL"]
ACCENT = ["#74d9ff", "#ffb462", "#92b5ff", "#ff785e", "#6aefc5", "#d7abff"]
FPS = 30
LENGTH = CUT * FPS
IMPACT = round(LOCK * FPS)
cv2.setNumThreads(1)


@lru_cache(None)
def title(i, state):
    """A status strip is kept outside each chest plate, even in the contact sheet."""
    tint = ACCENT[i]
    mini = state == "grid"
    w, h = (480, 60) if mini else (960, 120)
    card = Image.new("RGB", (w, h), "#080d15")
    d = ImageDraw.Draw(card)
    y = h // 2
    x = w // 22
    d.line((0, 0, w, 0), "#273345")
    d.text(
        (x, y),
        f"0{i + 1}",
        font=font(22 if mini else 31, 620, True),
        anchor="lm",
        fill=tint,
    )
    d.text(
        (x + (43 if mini else 69), y - 2),
        CAST[i],
        font=font(29 if mini else 54, 660),
        anchor="lm",
        fill="#f5f9ff",
    )
    if mini and MOTORS:
        d.text((w - x, y), VEHICLES[i], font=font(21, 540), anchor="rm", fill="#a7b4c8")
    if not mini:
        c = {
            "PATROL": "#98acc4",
            "ON WATCH": "#98acc4",
            "DEPLOYING": tint,
            "INCOMING": "#ffbc7b",
            "BLOCKED": "#ff786b",
        }[state]
        face = font(29, 610, True)
        d.text((w - x, y), state, font=face, anchor="rm", fill=c)
        left = w - x - round(d.textlength(state, font=face))
        if state == "BLOCKED":
            d.rounded_rectangle((left - 38, y - 2, left - 13, y + 16), 4, fill=c)
            d.arc((left - 34, y - 17, left - 17, y + 7), 180, 360, fill=c, width=4)
            d.line((left - 32, y - 6, left - 32, y), fill=c, width=4)
            d.line((left - 19, y - 6, left - 19, y), fill=c, width=4)
        else:
            d.ellipse((left - 32, y - 7, left - 18, y + 7), fill=c)
    return cv2.cvtColor(np.asarray(card), cv2.COLOR_RGB2BGR)


def shot(members):
    grid = len(members) == 6
    panels = [cv2.VideoCapture(str(WORK / (CAST[i].lower() + ".mp4"))) for i in members]
    for j in range(LENGTH):
        frame = np.full((1080, 1920, 3), (19, 12, 7), np.uint8)
        if MOTORS and j < 68:
            state = "PATROL" if j < 20 else "DEPLOYING"
        elif not MOTORS and j < 21:
            state = "ON WATCH"
        else:
            state = "INCOMING" if j < IMPACT else "BLOCKED"
        for i, clip in zip(members, panels, strict=True):
            ok, raw = clip.read()
            if not ok or raw.shape[:2] != (960, 960):
                raise ValueError(f"Bad frame {j} for {CAST[i]}")
            if grid:
                x = 234 + (i % 3) * 486
                y = (i // 3) * 540
                frame[y : y + 480, x : x + 480] = grade(
                    cv2.resize(raw, (480, 480), interpolation=cv2.INTER_AREA)
                )
                frame[y + 480 : y + 540, x : x + 480] = title(i, "grid")
            else:
                x = (i % 2) * 960
                frame[:960, x : x + 960] = grade(raw)
                frame[960:, x : x + 960] = title(i, state)
                cv2.line(
                    frame,
                    (x, 1077),
                    (x + round(j * 960 / (LENGTH - 1)), 1077),
                    (130, 124, 116),
                    2,
                )
        if grid:
            frame[537:543] = (19, 12, 7)
            if j > LENGTH - 13:
                frame = cv2.convertScaleAbs(frame, alpha=(LENGTH - 1 - j) / 12)
        else:
            frame[:, 958:962] = (19, 12, 7)
        yield frame
    for clip in panels:
        clip.release()


def main():
    target = OUT / ("arcus-shift.mp4" if MOTORS else "arcus-guardians.mp4")
    temp = target.with_suffix(".partial.mp4")
    command = [
        "ffmpeg",
        "-v",
        "error",
        "-y",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "bgr24",
        "-s",
        "1920x1080",
        "-r",
        str(FPS),
        "-i",
        "pipe:0",
        "-i",
        str(WORK / ("motors.wav" if MOTORS else "guards.wav")),
        "-map",
        "0:v",
        "-map",
        "1:a",
        "-vf",
        "scale=out_color_matrix=bt709,format=yuv420p",
        "-c:v",
        "libx264",
        "-crf",
        "17",
        "-preset",
        "fast",
        "-colorspace",
        "bt709",
        "-color_primaries",
        "bt709",
        "-color_trc",
        "bt709",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-movflags",
        "+faststart",
        "-metadata",
        "title=Arcus | Six transformations"
        if MOTORS
        else "title=Arcus | Six guardians",
        str(temp),
    ]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as encoder:
        for members in [(0, 1), (2, 3), (4, 5), range(6)]:
            for frame in shot(members):
                encoder.stdin.write(frame.tobytes())
        encoder.stdin.close()
        if encoder.wait():
            raise RuntimeError("Failed to encode guardian comparison")
    temp.replace(target)


if __name__ == "__main__":
    main()
