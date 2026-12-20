"""Synthesize the guardian comparisons and Arcus's opening effects at 48 kHz."""

import sys

import numpy as np
import soundfile as sf
from scipy import signal

SR = 48000
TAU = 2 * np.pi
MOTORS = "--motors" in sys.argv[2:]
CUT = 5 if MOTORS else 4
LOCK = 3.4 if MOTORS else 1.6


def time(seconds):
    return np.arange(round(SR * seconds)) / SR


def hz(note):
    return 440 * 2 ** ((note - 69) / 12)


def render(*, intro=False):
    rng = np.random.default_rng(817)
    mix = np.zeros((SR * (6 if intro else CUT * 4), 2))

    def place(at, wave, pan=0):
        i = round(at * SR)
        wave = wave[: len(mix) - i]
        mix[i : i + len(wave)] += wave[:, None] * np.sqrt([1 - pan, 1 + pan])

    def air(t, low, high):
        band = signal.butter(2, [low, high], btype="band", output="sos", fs=SR)
        noise = signal.sosfilt(band, rng.standard_normal(t.size))
        return noise / noise.std()

    def kick(at, gain):
        t = time(0.54)
        phase = TAU * (52 * t + 2.95 * (1 - np.exp(-43 * t)))
        place(at, gain * np.tanh(1.6 * np.sin(phase)) * np.exp(-11 * t))

    def pulse(at, note, gain, pan, decay):
        t = time(7 * decay)
        phase = TAU * hz(note) * t
        env = -np.expm1(-600 * t) * np.exp(-t / decay)
        tone = np.sin(phase + 1.9 * np.sin(2 * phase) * np.exp(-t * 45))
        place(at, gain * env * (tone + 0.22 * np.sin(2 * phase)), pan)

    def deploy(start, variant):
        # Two drives cross the stereo field as the axles or nacelles separate.
        # Each stroke ends with a pawl hitting the next mechanical stop.
        pitch = (0.86, 1.22, 1.05, 0.93)[variant]
        for at, duration, lo, hi, side in (
            (0.64 if intro else 0.61, 0.33, 75, 178, -0.64),
            (0.87, 0.32, 213, 82, 0.68),
            (1.14, 0.28, 84, 263, -0.44),
            (1.42, 0.38, 199, 74, 0.38),
            (1.74, 0.45, 95, 52, 0),
        ):
            t = time(duration)
            x = t / duration
            rpm = pitch * (lo + (hi - lo) * (0.5 - 0.5 * np.cos(np.pi * x)))
            phase = TAU * np.cumsum(rpm) / SR
            teeth = 0.6 + 0.4 * np.cos(phase / 4)
            wind = np.sin(phase + 2.4 * np.sin(phase * 1.51))
            gear = np.sin(3 * phase + np.sin(phase * 0.51))
            stroke = (0.15 * wind + 0.068 * gear + 0.043 * air(t, 360, 2200)) * teeth
            env = np.minimum(t * 55, 1) * np.minimum((duration - t) * 90, 1)
            place(start + at, stroke * env, side)
            t = time(0.24)
            pawl = 0.143 * air(t, 1200, 5700) * np.exp(-t * 115)
            pawl += 0.14 * np.sin(TAU * 208 * pitch * t) * np.exp(-t * 34)
            place(start + at + duration, pawl, side * 0.55)
        # Pressure release and a heavy last detent when the collar seats.
        t = time(0.49)
        place(start + 2.16, 0.104 * air(t, 810, 5100) * np.exp(-11 * t))
        kick(start + 2.2, 0.49)

    def lock(at, root, variant):
        # Accelerating ratchet and a counter-moving pneumatic sweep.
        for side in (-1, 1):
            t = time(0.76)
            place(
                at - 0.79,
                0.056 * air(t, 180, 1560) * t**3 * np.sin(4.13 * t),
                side * 0.74,
            )
            for offset in (0.38, 0.24, 0.143, 0.079):
                t = time(0.055)
                place(
                    at - offset,
                    0.067 * air(t, 1680, 7100) * np.exp(-t * 123),
                    side * 0.5,
                )
        # Low body, steel plate modes and the second, shorter latch.
        t = time(1.75)
        phase = TAU * (hz(root) * t + 3.1 * (1 - np.exp(-30 * t)))
        place(at, 0.62 * np.tanh(1.8 * np.sin(phase)) * np.exp(-3.45 * t))
        for offset, pan, level in (
            (0, -0.12, 1),
            (0.077, 0.35, 0.49),
            (0.133, -0.5, 0.29),
        ):
            t = time(1.12)
            hit = 0.33 * air(t, 310, 4800) * np.exp(-t * 85)
            hit += 0.15 * air(t, 90, 540) * np.exp(-t * 16)
            for j, f in enumerate((142, 237, 392, 678, 1037, 1891, 3048)):
                mode = TAU * f * (1 + 0.041 * variant + offset) * t
                hit += 0.16 * np.sin(mode) * np.exp(-(6 + j) * t) / (j + 1) ** 0.71
            place(at + offset, level * hit, pan)
        # Descending two-note refusal. Short retriggers roughen the onset.
        for dt, note in ((0.4, 76), (0.6, 66)):
            t = time(0.29)
            phase = TAU * hz(note) * t
            env = np.exp(-18 * t) * np.minimum(1, t * 660)
            gate = 1 - 0.8 * np.exp(-t * 24) * (np.sin(227 * t) < 0)
            place(at + dt, 0.112 * env * gate * np.tanh(2 * np.sin(phase)), 0.12)

    if intro:
        # The VTOL is in the third pairing. Tune its shield to the film's
        # second chord and keep the low impact well below the spoken question.
        lock(3.4, 34, 2)
        mix *= 0.48
        deploy(0, 2)
        return 0.16 * np.tanh(2.4 * mix)

    # Keep the same 200 ms beat subdivisions on either side of deployment.
    for index, (root, chord) in enumerate(
        (
            (30, (54, 61, 68, 69)),
            (26, (54, 57, 64, 69)),
            (28, (52, 59, 66, 68)),
            (30, (54, 61, 66, 69)),
        )
    ):
        start = index * CUT
        last = index == 3
        if MOTORS:
            deploy(start, index)
        # Stereo string bed and a detuned, biting low brass swell.
        t = time(CUT)
        env = np.minimum(t * 5, 1) * np.minimum((CUT - t) * 2.5, 1)
        env *= 1 - 0.90 * np.exp(-(((t - LOCK + 0.05) / 0.15) ** 2))
        for side in (-1, 1):
            pad = sum(np.sin(TAU * hz(n) * t * (1 + side * 0.0018)) for n in chord)
            place(start, 0.016 * env * pad, side)
            phase = TAU * hz(root + 12) * t * (1 + side * 0.006)
            swell = np.exp(-(((t - LOCK + 0.35) / 0.62) ** 2)) + 0.74 * np.exp(
                -(((t - LOCK - 1.11) / 0.41) ** 2)
            )
            brass = sum(np.sin(h * phase) / h**0.82 for h in range(1, 17))
            place(start, 0.093 * env * swell * np.tanh(1.8 * brass), side * 0.67)
        beats = (
            (0, 3, 6, 8, 12, 14, 15, 21, 23) if MOTORS else (0, 3, 4, 6, 12, 14, 15, 18)
        )
        resolve = 21 if MOTORS else 12
        for tick in beats:
            if last and tick > resolve:
                break
            at = start + tick * 0.2
            t = time(0.38 if tick % 4 == 0 else 0.19)
            decay = np.exp(-9 * t) * np.minimum(1, (t[-1] - t) * 70)
            p = TAU * hz(root) * t
            growl = np.sin(p) + 0.46 * np.sin(2 * p) + 0.27 * np.sin(3 * p + decay * 2)
            place(at, 0.21 * decay * np.minimum(t * 850, 1) * np.tanh(1.8 * growl))
            if tick in (0, 4, 12, 15, 18):
                kick(at, 0.36 if tick == 0 else 0.27)
        notes = (
            (0, 2, 3, 5, 6, 9, 10, 12, 13, 15, 21, 22, 23)
            if MOTORS
            else (0, 2, 3, 5, 6, 12, 13, 15, 17, 18)
        )
        for step in notes:
            if last and step > resolve:
                break
            i = (step + index) % 4
            pulse(start + step * 0.2, chord[i], 0.041, (-1) ** step * 0.48, 0.115)
            t = time(0.085)
            place(
                start + step * 0.2 + 0.1,
                0.026 * air(t, 5720, 11300) * np.exp(-t * 76),
                0.3,
            )
        lock(start + LOCK, root, index)
        if last:
            for i, note in enumerate((42, 54, 61, 66)):
                pulse(start + LOCK + 0.8 + i * 0.047, note, 0.103, 0.1 * i - 0.15, 0.49)
        else:
            t = time(0.86)
            place(
                start + CUT - 0.6,
                0.05 * air(t, 160, 1820) * np.exp(-(((t - 0.53) / 0.125) ** 2)),
            )

    # Short, diffuse stereo reflections. Keep the low end centered.
    t = time(0.8)
    for channel in range(2):
        ir = air(t, 510, 4800) * np.exp(-8 * t) * np.minimum(1, t * 43)
        ir /= np.linalg.norm(ir)
        tail = signal.oaconvolve(mix[:, channel], ir)
        mix[:, channel] += 0.26 * tail[: len(mix)]
    mix[-round(0.48 * SR) :] *= np.linspace(1, 0, round(0.48 * SR))[:, None]
    return 0.84 * np.tanh(1.55 * mix)


if __name__ == "__main__":
    sf.write(sys.argv[1], render(), SR, subtype="PCM_24")
