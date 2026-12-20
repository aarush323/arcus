"""Generate Arcus narration, a stereo synth score and captions. See ../README.md."""

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import numpy as np
import soundfile as sf
from scipy import signal

HERE = Path(__file__).resolve().parent
WORK = Path(sys.argv[1]).resolve()
FULL = "--full" in sys.argv[2:]
STEM = "arcus-full" if FULL else "arcus"
VOICE = WORK / ("voice-full" if FULL else "voice")
LINES = json.loads((HERE / ("full.json" if FULL else "narration.json")).read_text())
RATE = 48000
SECONDS = 120 if FULL else 60
LENGTH = RATE * SECONDS
TAU = 2 * np.pi
music = np.zeros((LENGTH, 2))
voice = np.zeros(LENGTH)
rng = np.random.default_rng(482)


def write_speech():
    from kokoro_onnx import Kokoro

    k = Kokoro(str(WORK / "kokoro-v1.0.onnx"), str(WORK / "voices-v1.0.bin"))
    blend = k.get_voice_style("af_heart") * 0.68 + k.get_voice_style("af_bella") * 0.32
    VOICE.mkdir(exist_ok=True)
    for i, (_, _, line) in enumerate(LINES):
        speech = line.replace("Goroutines", "Go routines")
        audio, sr = k.create(speech, voice=blend, speed=1.025, lang="en-us")
        active = np.flatnonzero(abs(audio) > 0.006)
        audio = audio[max(0, active[0] - 960) : active[-1] + 1440]
        sf.write(VOICE / f"{i:02d}.wav", audio, sr)


def stamp(t):
    ms = round(t * 1000)
    minutes, rest = divmod(ms, 60_000)
    return f"00:{minutes:02d}:{rest // 1000:02d},{rest % 1000:03d}"


def dialogue():
    captions = []
    for i, (a, b, words) in enumerate(LINES):
        path = VOICE / f"{i:02d}.wav"
        length = sf.info(path).duration
        speed = max(0.91, length / (b - a))
        data = subprocess.check_output(
            [
                "ffmpeg",
                "-v",
                "error",
                "-i",
                str(path),
                "-af",
                f"highpass=f=80,atempo={speed:.4f},acompressor=threshold=0.085:ratio=2.5:attack=6:release=95",
                "-ar",
                str(RATE),
                "-f",
                "f32le",
                "-",
            ]
        )
        x = np.frombuffer(data, dtype="<f4").astype(float)
        x *= 0.117 / np.sqrt(np.mean(x * x))
        x[-480:] *= np.linspace(1, 0, 480)
        pos = round(a * RATE)
        voice[pos : pos + len(x)] = x
        end = min(b, a + len(x) / RATE + 0.14)
        caption = textwrap.fill(words, 47)
        captions.append(f"{i + 1}\n{stamp(a)} --> {stamp(end)}\n{caption}\n")
    (WORK / f"{STEM}.srt").write_text("\n".join(captions))


def wave(seconds):
    return np.arange(round(RATE * seconds)) / RATE


def add(start, samples, pan=0):
    i = round(start * RATE)
    data = samples[: LENGTH - i]
    music[i : i + len(data)] += data[:, None] * np.sqrt([1 - pan, 1 + pan])


def pitch(key):
    return 440 * 2 ** ((key - 69) / 12)


def bell(at, key, volume, pan, decay=0.25):
    t = wave(4.8 * decay)
    p = TAU * pitch(key) * t
    tone = np.sin(p + 0.38 * np.sin(p * 2) * np.exp(-t * 16)) + 0.2 * np.sin(2 * p)
    env = np.exp(-t / decay) * (1 - np.exp(-t * 300))
    add(at, volume * tone * env, pan)


def score():
    # Four bars per phrase, 96 bpm. Let the low register drop out at the reveal.
    chords = [
        (38, 57, 60, 64, 65),
        (34, 53, 57, 60, 62),
        (41, 57, 60, 64, 67),
        (36, 55, 58, 62, 64),
    ]
    bars = SECONDS * 2 // 5
    for bar in range(bars):
        at = bar * 2.5
        chord = chords[bar % 4] if bar < bars - 2 else (38, 57, 62, 65, 76)
        t = wave(3.4)
        for i, key in enumerate(chord):
            phase = TAU * pitch(key) * t
            env = np.minimum(1, t / 0.45) * np.clip((3.4 - t) / 1.12, 0, 1)
            gain = 0.036 if not i else 0.009
            add(
                at,
                gain * env * (np.sin(phase) + 0.48 * np.sin(phase * 1.0025)),
                (i % 3 - 1) * 0.4,
            )
        if bar in (0, 1, 6, bars - 3, bars - 1) or (
            FULL and bar in (17, 21, 28, 29, 32, 39, 43)
        ):
            continue
        for j, note in enumerate((1, 3, 2, 4, 3, 2, 4, 3)):
            start = at + j * 0.3125
            bell(
                start,
                chord[note] + 12,
                0.016 if j % 2 else 0.026,
                (-1) ** j * 0.42,
                0.155,
            )
            if not j % 4:
                t = wave(0.46)
                add(
                    start,
                    0.093
                    * np.sin(TAU * (49 * t + 2.4 * (1 - np.exp(-39 * t))))
                    * np.exp(-12 * t),
                )
            if j % 2:
                t = wave(0.095)
                click = np.diff(rng.normal(size=len(t) + 1)) * np.exp(-57 * t)
                add(start, 0.007 * click, 0.3)
    cuts = (
        (6, 12, 16.5, 19, 28, 34, 45, 55, 65, 71, 75.8, 81, 92, 99, 103, 108, 115)
        if FULL
        else (6, 12, 16.5, 19, 25, 33, 41, 49, 55)
    )
    for at in cuts:
        t = wave(0.88)
        noise = signal.sosfilt(
            signal.butter(2, [330, 4300], fs=RATE, btype="band", output="sos"),
            rng.normal(size=len(t)),
        )
        add(at - 0.58, 0.040 * noise * np.exp(-(((t - 0.48) / 0.18) ** 2)), -0.25)
        add(
            at,
            0.105
            * np.sin(TAU * (50 * t + 1.7 * (1 - np.exp(-50 * t))))
            * np.exp(-6 * t),
        )
    chimes = (
        (0.28, 74),
        (0.46, 81),
        (6.12, 81),
        (8.85, 69),
        (16.48, 50),
        (22.7, 74),
        (28.95, 77),
        (36.94, 57),
        (43.4, 74),
        (46.1, 67),
        (48.55, 81),
        (51, 77),
        (SECONDS - 4.93, 74),
        (SECONDS - 4.72, 81),
        (SECONDS - 4.49, 86),
    )
    if FULL:
        chimes = (
            chimes[:5]
            + (
                (23.72, 76),
                (31.2, 69),
                (38.65, 57),
                (41.66, 76),
                (51.9, 45),
                (59.7, 69),
                (61.2, 52),
                (63.1, 74),
                (63.31, 81),
                (68.05, 77),
                (76.17, 50),
                (78.32, 45),
                (85.75, 69),
                (89.6, 57),
                (95.35, 72),
                (102.65, 64),
                (105.6, 55),
                (108.35, 74),
                (111.67, 77),
                (113.06, 81),
            )
            + chimes[-3:]
        )
    for at, key in chimes:
        bell(at, key, 0.064, 0.12, 0.42)
    for delay, gain in ((0.205, 0.12), (0.418, 0.08), (0.62, 0.04)):
        n = round(delay * RATE)
        music[n:] += gain * music[:-n, ::-1]
    music[-RATE:] *= np.linspace(1, 0, RATE)[:, None]


if __name__ == "__main__":
    if "--speak" in sys.argv:
        write_speech()
    dialogue()
    score()
    # Short look-ahead ducking, then a soft peak limit on the master.
    energy = np.sqrt(np.mean(voice.reshape(-1, 480) ** 2, axis=1))
    mask = np.convolve(np.clip(energy * 18, 0, 1), np.hanning(71) / 35, mode="same")
    music *= np.repeat(1 - 0.47 * mask, 480)[:, None]
    face = WORK / "3d" / "face.txt"
    if face.is_file() and face.read_text().strip() == "arcus":
        from guard_sound import render

        # The dry stem is leveled for dialogue. Bypass score ducking and
        # compensate for the small-signal gain of the soft limiter below.
        effects = render(intro=True)
        music[: len(effects)] += effects / (0.93 * 1.42)
    master = 0.93 * np.tanh(1.42 * (voice[:, None] + music))
    sf.write(
        WORK / ("mix-full.wav" if FULL else "mix.wav"), master, RATE, subtype="PCM_24"
    )
