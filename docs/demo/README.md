# AgentGuard Demo Video & Portfolio Presentation Package

This directory contains the complete, reproducible **5–7 minute (target: 6:15)** demonstration package for **AgentGuard — AI Agent Safety, Execution Verification & Intelligent Recovery Middleware**, aligned with `docs/week8-end-to-end-demo-guide.md` and `docs/architecture/README.md`.

> **Recording Availability Disclosure:** No `.mp4` video file was produced in this headless automated environment. A tool audit confirmed `ffmpeg` / `ffprobe` (`8.0.1`) are installed on the host, while interactive screen-capture tooling (`obs64`, `playwright`, `cv2`, `mss`, `PIL`) is **not** installed. Rather than risking capture of unrelated desktop content or fabricating a synthetic video, this package provides the verified storyboard, verbatim narration script, portfolio copy, and exact 1080p recording instructions so you can record a genuine demo cleanly in one take.

## Contents

| File | Purpose |
| --- | --- |
| [storyboard-and-script.md](storyboard-and-script.md) | Timestamped 6:15 scene-by-scene storyboard, screen cues, terminal commands, and verbatim narration covering all 7 required segments. |
| [portfolio-description.md](portfolio-description.md) | Ready-to-paste GitHub / YouTube / Loom / LinkedIn video description, chapter timestamps, and interview talking points. |

## Pre-Recording Safety & Secret-Hygiene Checklist

- [ ] Use **only** synthetic local demo data (`demo-refund-agent`, `sk_test_<SYNTHETIC_DEMO_KEY_NOT_REAL>`, `examples.local_stripe_provider.server` on `127.0.0.1:9110`).
- [ ] **Never** display `.env`, real API keys, real passwords, personal notifications, bookmarks, or unrelated desktop windows.
- [ ] Do **not** print `AGENTGUARD_API_KEY` or `REVIEWER_API_KEY` inside the recorded terminal — export them before starting recording (or keep them in a hidden side window).
- [ ] Use a clean browser profile (`1920×1080` window, `100%` zoom, bookmarks bar hidden, Do Not Disturb enabled).
- [ ] Clear terminal scrollback and shorten the PowerShell prompt before hitting Record:
  ```powershell
  function prompt { "PS AgentGuard> " }
  Clear-Host
  ```

## Recommended 1080p Recording Setup (Windows)

### Option A — OBS Studio (Recommended for crisp audio + scene switching)
1. **Canvas / Output Resolution:** `1920×1080`, `30 fps`, MP4 (or MKV remuxed to MP4), H.264 (`x264` or hardware NVENC), `6–10 Mbps`, AAC `160 kbps` audio.
2. **Capture Source:** Window Capture (never full-screen Display Capture if other apps hold personal info) for:
   - Browser (`http://localhost:5173` & `docs/architecture/` rendered on GitHub/VS Code preview)
   - Windows Terminal (4 labeled tabs: `Provider`, `API`, `Worker`, `Agent`)
3. **Output Path:** Save locally (e.g. `docs/demo/agentguard-demo.mp4` or external hosting like YouTube Unlisted / Loom — avoid committing large binary MP4 files directly into Git history).

### Option B — FFmpeg (Using Host `ffmpeg 8.0.1`)
> Only run interactively from your desktop session with a dedicated, clean screen region and microphone name verified via `ffmpeg -list_devices true -f dshow -i dummy`:
```powershell
ffmpeg -f gdigrab -framerate 30 -video_size 1920x1080 -i desktop `
  -f dshow -i audio="<YOUR_MICROPHONE_DEVICE_NAME>" `
  -c:v libx264 -preset veryfast -crf 20 -pix_fmt yuv420p `
  -c:a aac -b:a 160k `
  agentguard-demo-1080p.mp4
```

## Windows Timing Tip for Scenario B2
On Windows, a cold isolated Python subprocess can take ~3.5–4 seconds to import modules before issuing `POST /v1/refunds`. For reliable live recording of Scenario B2, use:
- `hang_seconds: 12.0` on the local provider, and
- `EXECUTION_ADAPTER_TIMEOUT_OVERRIDES = '{"stripe-refund-test": 6.0}'` on the API/Worker (or run the automated E2E test directly alongside the walkthrough).

## Source of Truth & Cleanup

- Full setup, terminal startup commands, Scenario A/B1/B2 commands, and scoped database cleanup: [docs/week8-end-to-end-demo-guide.md](../week8-end-to-end-demo-guide.md) (Sections 3–13).
- After recording, stop the temporary API, Worker, Provider, and Vite processes, run the scoped cleanup script from Section 13 of the Week 8 guide, reset `http://127.0.0.1:9110/_demo/reset`, and verify all 12 PostgreSQL tables and Redis `ag:*` keys are clean.
