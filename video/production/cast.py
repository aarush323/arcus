"""Compare three rendered presenters using the narration from the finished demo."""

import io
import subprocess
import sys
import tempfile
from pathlib import Path

from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "assets/demo"
ROLES = (("A", "Pip", "#ffd190"), ("B", "Echo", "#86edda"), ("C", "Mochi", "#ffaf9c"))
W, H, FRAME = 1920, 864, 712
FPS, COUNT = 30, 330


def typeface(name, weight, size):
    face = TTFont(ROOT / "soc/web/assets" / f"{name}.woff2")
    axes = {"wght": weight}
    if name == "mona-sans":
        axes["wdth"] = 100
    instance = instantiateVariableFont(face, axes)
    instance.flavor = None
    stream = io.BytesIO()
    instance.save(stream)
    return ImageFont.truetype(io.BytesIO(stream.getvalue()), size)


def labels(path):
    # Typeset at twice delivery size for crisp outlines and gently rounded corners.
    d = 2
    title = typeface("mona-sans", 585, d * 54)
    badge = typeface("jetbrains-mono", 740, d * 31)
    art = Image.new("RGBA", (W * d, H * d))
    paint = ImageDraw.Draw(art)
    paint.rectangle((0, FRAME * d, W * d, H * d), fill="#0b111d")
    paint.line((0, FRAME * d, W * d, FRAME * d), fill="#2c394a", width=d)
    y = (FRAME + H) * d // 2
    for i, (letter, name, tint) in enumerate(ROLES):
        cx = (i * 640 + 320) * d
        if i:
            x = i * 640 * d
            paint.rectangle((x - d, 0, x + d - 1, FRAME * d - 1), fill="#070f1b")
            paint.line((x, y - 33 * d, x, y + 33 * d), fill="#2f3d50", width=d)
        left = cx - (title.getlength(name) + d * 78) / 2
        by = y - 1 * d
        paint.rounded_rectangle(
            (left, by - 27 * d, left + 54 * d, by + 27 * d), radius=13 * d, fill=tint
        )
        for font, text, x, color in (
            (title, name, left + 78 * d, "#f5f8ff"),
            (badge, letter, left + 27 * d, tint),
        ):
            if font == badge:
                x -= font.getlength(text) / 2
                color = "#0b111d"
            # Align the uppercase cap centres of the name and the badge.
            cap = font.getbbox("H", anchor="ls")[1]
            paint.text((x, by - cap / 2), text, font=font, anchor="ls", fill=color)
    art.resize((W, H), Image.Resampling.LANCZOS).save(path)


def compose(sources, destination):
    with tempfile.TemporaryDirectory(prefix="cast-art-") as tmp:
        strip = Path(tmp) / "titles.png"
        labels(strip)
        command = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y"]
        for path in sources:
            command.extend(["-i", str(path)])
        command.extend(["-i", str(OUT / "arcus.mp4"), "-i", str(strip)])
        filters = [
            f"[{i}:v]trim=end_frame={COUNT},setpts=N/({FPS}*TB),"
            "crop=2*floor(ih*320/712):ih:iw*0.705-ow/2:0,"
            "scale=640:712:flags=lanczos:out_color_matrix=bt709,setsar=1,format=yuv420p"
            f"[panel{i}]"
            for i in range(3)
        ]
        filters.extend(
            [
                "[panel0][panel1][panel2]hstack=inputs=3:shortest=1,pad=1920:864:0:0:color=0x0b111d[base]",
                "[4:v]format=rgba[labels]",
                (
                    "[base][labels]overlay=repeatlast=1:format=auto,"
                    "fade=in:s=0:n=6,fade=out:s=319:n=10,"
                    "scale=out_color_matrix=bt709,format=yuv420p[cast]"
                ),
                "[3:a]asplit=2[a][b]",
                "[a]atrim=start=0:end=6,asetpts=PTS-STARTPTS,afade=t=out:st=5.90:d=0.1[intro]",
                (
                    "[b]atrim=start=55:end=60,asetpts=PTS-STARTPTS,afade=t=in:st=0:d=0.05,"
                    "afade=t=out:st=4.95:d=0.05[outro]"
                ),
                "[intro][outro]concat=n=2:v=0:a=1[audio]",
            ]
        )
        command.extend(
            [
                "-filter_complex",
                ";".join(filters),
                "-map",
                "[cast]",
                "-map",
                "[audio]",
                "-t",
                str(COUNT / FPS),
                "-r",
                "30",
                "-c:v",
                "libx264",
                "-preset",
                "fast",
                "-crf",
                "17",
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
                "title=Arcus | Pip, Echo and Mochi",
                str(destination),
            ]
        )
        subprocess.run(command, check=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python cast.py RENDER_DIR")
    clips = [Path(sys.argv[1]) / (name.lower() + ".mp4") for _, name, _ in ROLES]
    for path in clips:
        if not path.exists():
            raise SystemExit(
                f"Missing {path}. Run render.sh with the cast option first."
            )
    target = OUT / "arcus-cast.mp4"
    with tempfile.TemporaryDirectory(dir=OUT, prefix="cast-output-") as tmp:
        export = Path(tmp) / target.name
        compose(clips, export)
        frames = subprocess.check_output(
            [
                "ffprobe",
                "-v",
                "error",
                "-select_streams",
                "v",
                "-show_entries",
                "stream=nb_frames",
                "-of",
                "csv=p=0",
                str(export),
            ],
            text=True,
        )
        if int(frames.strip()) != COUNT:
            raise RuntimeError("Check input frame counts before publishing")
        export.replace(target)
    print(target)
