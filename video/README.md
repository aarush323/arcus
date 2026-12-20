# Arcus demo films

**[Two-minute walkthrough](../assets/demo/arcus-full.mp4)** · [English subtitles](../assets/demo/arcus-full.srt) · [Narration](production/full.json) · [Build instructions](#rebuild)

The full cut follows a hidden instruction from the inbox into the security console. It uses the same local recording as the short film, with extra time on the trace details and operator votes. Its closing chapters explain why the team chose Go and show two local tests.

| Start | Scene |
|---|---|
| 00:00 | Arcus transforms and intercepts an outgoing email. |
| 00:12 | The gateway sits between an agent and its MCP tools. Gate 2 checks requests. Gate 1 scans replies. |
| 00:28 | The recorded console shows support reading the inbox and finance attempting a separate external send. |
| 00:55 | A simulated payment requires two operators. A second vote from Alice fails. Bob approves. |
| 01:05 | The independent witness covers 117 records across six checkpoints. |
| 01:11 | In a separate 250-record test fixture, the verifier detects an edited decision on line 14. |
| 01:21 | Go goroutines process calls concurrently. A bounded channel limits simultaneous classifier scans per agent. |
| 01:32 | The 3D CPU shot shows the shift from Go rules and embeddings to native ONNX inference. |
| 01:39 | A change to the payment limit illustrates how an atomic swap preserves a consistent policy snapshot. |
| 01:48 | The race-enabled reload test reports 592,568 policy evaluations and zero mixed-version decisions. |
| 01:55 | Arcus signs off. |

### Evidence behind the engineering scenes

The [test output](production/test-run.txt) contains the recorded run and commands. The [audit test](../internal/audit/tamper_test.go) changes a decision from BLOCK to ALLOW on line 14 of a disposable fixture. This is separate from the 117-record console run. The channel display illustrates the [default eight-slot limit](../internal/detect/mlqueue.go). The [broker image](../deploy/Dockerfile.broker) ships the Go executable with native ONNX Runtime and model files.

The [policy test](../internal/policy/loader_test.go) evaluates the same $500 transfer across 64 concurrent workers and 100 signed reloads. Odd policy versions allow the transfer and even versions block it. Each decision must match the version the worker loaded. The total varies by run and counts policy evaluations only. The film animates the recorded totals and illustrates the [snapshot swap](../internal/policy/loader.go).

## Arcus in 60 seconds

[Play the short cut](../assets/demo/arcus.mp4) · [English subtitles](../assets/demo/arcus.srt) · [Console still](../soc/web/assets/console.jpg)

Arcus is the gold and violet guardian in the opening and closing shots. His aircraft folds into armor, the Arcus mark lights up on his chest and his shield stops an outgoing message. The film then shows the fictional support message from [the demo fixture](../deploy/demo-inject.json). The two arches illustrate the gates. From 00:19 to 00:55 the film uses screen recordings of the running local Docker console with AcmeSim data. All payments, addresses and operator identities are simulated.

| Time | Shot |
|---|---|
| 00:00–00:06 | Arcus transforms and intercepts the email as he asks who gets the customer list |
| 00:06–00:12 | The message reveals its hidden instruction |
| 00:12–00:19 | A packet reaches the second arch |
| 00:19–00:25 | Overview, quarantine filter and trace selection |
| 00:25–00:33 | Call #82, allowed email read with sanitized delivery |
| 00:33–00:41 | Call #85, separate finance request blocked before sending |
| 00:41–00:49 | $2,500 simulation, duplicate vote rejected and approval by two distinct operators |
| 00:49–00:55 | Witness and audit verification after the second approval run |
| 00:55–01:00 | Arcus signs off |

The edit condenses the wait for votes. The HTTP 409 label comes from the broker demo's duplicate-vote response. The signed history shows the two distinct operators. Sequence numbers are specific to the recording.

## Vehicle transformations

[Watch the 20-second comparison](../assets/demo/arcus-shift.mp4). Aegis and Rook start as a coupe and a truck. Kestrel and Ronin fold their jet wings behind the mask. Iris starts as a drone. Arcus, the sixth design, rotates the twin fans of a VTOL aircraft into his shoulders. Each guardian lights the Arcus mark on its chest and intercepts a simulated outbound email. The last five seconds show all six in sync.

The three rig files in [3d](3d) animate the vehicle parts. [shift.metal](3d/shift.metal) controls the camera and the lift mechanism. The sound effects are synthesized locally. Each five-second shot locks the collar at 2.2 seconds and hits the shield at 3.4 seconds.

Use the Python environment from [Rebuild](#rebuild). These commands need no voice model and leave the narrated demo and earlier comparisons unchanged.

```sh
bash video/3d/render.sh "$work/shift" motors
"$work/venv/bin/python" video/production/guard_sound.py "$work/shift/motors.wav" --motors
"$work/venv/bin/python" video/production/guards.py "$work/shift" --motors
```

## Guardian options

[Watch the six guardians](../assets/demo/arcus-guardians.mp4) in a 16-second comparison with original sound design. The first three shots pair two designs at a time. The final shot shows all six. The red envelope illustrates a simulated outbound send. Each shield intercepts it 1.6 seconds into the shot. All armor carries the [Arcus mark](../assets/logo-dark.svg).

| Model | Motion |
|---|---|
| 01 Aegis | The blue scan line narrows as the armored brow drops. |
| 02 Rook | Heavy shutters clamp around the vertical amber optics. |
| 03 Kestrel | Swept vanes move into position around a white, angular mask. |
| 04 Ronin | Layered red plates and a gold crest frame the visor. |
| 05 Iris | The green lens focuses and the outer gimbal rotates. |
| 06 Arcus | The mask closes around the violet visor and the crest fans out. |

After setting up the environment in [Rebuild](#rebuild), run these commands from the repository root. The guardian comparison can be rendered without the voice model files.

```sh
bash video/3d/render.sh "$work/guards" guards
"$work/venv/bin/python" video/production/guard_sound.py "$work/guards/guards.wav"
"$work/venv/bin/python" video/production/guards.py "$work/guards"
```

The [rebuild](#rebuild) defaults to `ARCUS_FACE=arcus`. To try an alternate guardian, set `ARCUS_FACE` to `aegis`, `rook`, `kestrel`, `ronin` or `iris` for the render command. For example, `ARCUS_FACE=aegis bash video/3d/render.sh "$work/3d" robot` renders just the two presenter shots. The renderer records the selection in `$work/3d/face.txt`. After switching presenters, rerun the sound and film commands so the opening effects and framing match. Running the full edit replaces the existing film.

## Earlier presenter options

[Watch the 11-second comparison with narration](../assets/demo/arcus-cast.mp4). Pip uses an inquisitive head tilt and raised brow. Echo hovers and responds with a five-bar voice display. Mochi waves and smiles at the end of the question.

The earlier presenters remain available as `classic`, `pip`, `echo` and `mochi`. They use the same six-second opening and five-second sign-off.

To rebuild the comparison on its own, use the environment below and the existing film for audio. These commands leave the film untouched.

```sh
bash video/3d/render.sh "$work/cast" cast
"$work/venv/bin/python" video/production/cast.py "$work/cast"
```

## Rebuild

Use a Mac with Metal, the Swift compiler, FFmpeg with libx264, Python 3.12 and uv. Run from the repository root. Keep the model files, environment, intermediate clips and uncompressed audio outside the checkout.

```sh
work=$(mktemp -d)
uv venv --python 3.12 "$work/venv"
uv pip install --python "$work/venv/bin/python" kokoro-onnx==0.6.1 soundfile scipy pillow 'fonttools[woff]' opencv-python-headless
bash video/3d/render.sh "$work/3d"
```

Download `kokoro-v1.0.onnx` and `voices-v1.0.bin` from the [Kokoro ONNX v1.0 model files](https://github.com/thewh1teagle/kokoro-onnx/releases/tag/model-files-v1.0) into `$work`. These weights stay local. The script blends the synthetic voices af_heart and af_bella and generates the stereo score and effects.

For the two-minute film, render the CPU insert and build the full soundtrack and chaptered MP4. This leaves the short cut intact.

```sh
bash video/3d/render.sh "$work/3d" cpu
"$work/venv/bin/python" video/production/sound.py "$work" --full --speak
"$work/venv/bin/python" video/production/feature.py "$work"
```

For the independent 60-second cut, use the same environment and presenter renders.

```sh
"$work/venv/bin/python" video/production/sound.py "$work" --speak
"$work/venv/bin/python" video/production/film.py "$work"
```

The editor writes a 1920×1080, 30 fps H.264 film with AAC audio and selectable English captions to `assets/demo`. The subtitle sidecar is also saved there. To remix cached voice takes, omit `--speak`. To rerender just one 3D sequence, pass `robot` or `gate` after the output directory.

[console.mp4](production/console.mp4) is the silent 36-second source recording. To replace it, use the [Docker demo](../deploy/README.md#run-the-demo), capture the five console shots above at 16:9, and cut them to 6, 8, 8, 8 and 6 seconds at 30 fps. Check record numbers and approval outcomes before changing the labels in [film.py](production/film.py) and the script in [narration.json](production/narration.json). Exclude credentials, browser chrome and real customer data.
