# Wardline

> **Formerly Livware.** Version 2.0 is a ground-up rebuild and the project is now called **Wardline**. The old Livware code (PyQt UI, FastAPI backend) was replaced entirely; see the git history for the original.

A Windows antivirus that **only runs while its window is open**, with a local AI assistant that explains what it finds.

- No tray icon, no service, no auto-start. Close the window and every Wardline process stops, the AI model and the signature engine included, and their memory is released.
- Scanning: ClamAV signatures, curated YARA detection rules, heuristics and a LightGBM model, combined into one verdict per file.
- Local AI: a small GGUF model run by llama.cpp. Nothing is sent online, and chats are never saved.

## Screenshots

| | |
|---|---|
| ![Home](docs/screenshots/1-home.png) | ![Detections](docs/screenshots/2-detections.png) |
| ![AI assistant](docs/screenshots/3-ai-assistant.png) | ![Security Checkup](docs/screenshots/4-security-checkup.png) |

## Features

| Page | What it does |
|---|---|
| Home | Protection status, quick actions, engine status, recent scans |
| Scan | Quick (running programs, startup entries, user folders), Full (all drives), Custom (folders/files, drag & drop); live progress and cancel |
| Detections | Everything flagged, with the evidence; Quarantine / Allow / Dismiss / Ask AI / Deep Analysis |
| Quarantine | Encoded vault; restore or delete permanently |
| Deep Analysis | One file, never executed: hashes, publisher signature, capabilities from imports, section entropy, embedded URLs/IPs/commands. "Open in Windows Sandbox" appears on Windows editions that include it (Pro/Enterprise/Education) |
| Security Checkup | Read-only check of Defender, Firewall, UAC, SmartScreen, file extensions, pending updates, BitLocker, Remote Desktop, plus every program that starts with Windows and whether it is signed |
| Assistant | Chat with the local model. It is given your real detections, latest analysis and checkup, so it explains facts instead of guessing |
| Settings | Live watch, auto-quarantine, exclusions, allowed files, signature updates, AI model/effort/idle unload, per-process memory table |

### Verdicts

| Verdict | When |
|---|---|
| Threat | ClamAV signature match, or a *critical* detection rule |
| Suspicious | A *high* detection rule, or several weak signals together on an unsigned file |
| Clean | Nothing meaningful found |

Weak signals (trait rules such as anti-debugging, packing, ML score) never flag a file on their own. Only confirmed threats are quarantined automatically; suspicious files wait for you.

### AI effort levels

| Level | CPU threads* | Context | Max reply | Answer style |
|---|---|---|---|---|
| Low | 2 | 2K | 320 | 2-4 sentences |
| Medium | 4 | 4K | 650 | answer + short steps |
| High | 6 | 8K | 1100 | cause, severity, steps, caveats |
| Maximum | all physical cores | 16K | 1800 | full walkthrough of the evidence |

\*On an 8-core CPU. Changing threads or context reloads the model (a few seconds).

## How "no background activity" is guaranteed

1. **Graceful:** closing the window sends `app.shutdown`; the core stops scans, live watch, the AI server and ClamAV, then exits.
2. **Pipe:** the core reads commands from stdin; if the shell dies, stdin closes and the core shuts down.
3. **Parent watch:** the core waits on the shell's process handle and exits the moment it disappears.
4. **Windows Job Object:** the core runs in a job with `KILL_ON_JOB_CLOSE`; every child (llama-server, clamd, freshclam) inherits it. If the core dies for any reason, Windows kills the whole job.
5. **Last resort:** the shell runs `taskkill /T /F` on the core's process tree if it has not exited after 5 seconds.

Tested: normal close, force-killing the window process, and force-killing the engine. All three left zero processes behind.

Memory is also released *while* the app is open: ClamAV (~1 GB) loads only for scans and unloads after 3 idle minutes; the AI model loads on your first message and unloads after 5 idle minutes (both configurable).

## Setup (development)

Requirements: Windows 10/11 x64, Python 3.11, Node 20+.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm install
```

Third-party pieces that are not in git (`runtime/` and `models/` are git-ignored):

| Path | What |
|---|---|
| `runtime/llama/` | llama.cpp Windows CPU build (`llama-server.exe` + its DLLs), from [llama.cpp releases](https://github.com/ggml-org/llama.cpp/releases) (`llama-*-bin-win-cpu-x64.zip`). Tested with build b13056 |
| `runtime/clamav/` | ClamAV 1.4 for Windows x64 (`clamd.exe`, `freshclam.exe`, DLLs, `database/`), from [clamav.net/downloads](https://www.clamav.net/downloads) |
| `models/**/*.gguf` | The chat model: download `Qwen3VL-2B-Instruct-Q4_K_M.gguf` (1.1 GB) from [Qwen/Qwen3-VL-2B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen3-VL-2B-Instruct-GGUF/tree/main) and put it in `models/qwen3vl-2b/`. Any subfolder works; `mmproj` files are ignored |

The installer built with `npm run dist` already contains all three, so people who install Wardline don't download anything separately.
| `models/malware_model.txt` | LightGBM model (in git) |

Run:

```powershell
npm start
```

## Choosing the AI model

Benchmarked on an i5-12450HX with the same "explain this detection" prompt:

| Model | Speed | Result |
|---|---|---|
| **Qwen3-VL-2B-Instruct Q4_K_M** (recommended) | ~35 tok/s (6 threads) | Accurate, structured, followed the facts |
| Qwen3.5-0.8B Q4_K_XL | ~61 tok/s | Fell into a repetition loop; not reliable enough |

Gemma files in `.task` / `.litertlm` format (MediaPipe / LiteRT) cannot be loaded by llama.cpp; a GGUF conversion would be needed.

## Building an installer

```powershell
npm run dist
```

This bundles the core with PyInstaller (`build_core.py`) and packages everything with electron-builder into `release/`.

## Project layout

```
app/            Electron shell (main.js, preload.js) and UI (renderer/)
core/           Python engine: RPC loop, scans, AI, quarantine, checkup
core/engines/   ClamAV daemon client, YARA/heuristics scanner, PE parser, ML, Authenticode
rules/          detection.yar (can flag files), traits.yar (observations only)
tools/          make_icon.py (draws logo.ico / logo.png)
```

## Notes

- Windows Defender may delete test files such as EICAR before Wardline can read them. That is expected.
- The bundled ClamAV database can be old; use **Settings > Malware signatures > Update now** (downloads from the official ClamAV mirrors).
