# Streamlink Updated Plugins – Chaturbate & Stripchat

Updated **Streamlink plugins** for **Chaturbate** and **Stripchat**, kept working
after the sites change their APIs or streaming endpoints.

---

## ✅ What this repository does

- Ships fixed, drop-in `chaturbate.py` and `stripchat.py` plugins
- Restores playback/recording when the official or older plugins break
- Needs nothing beyond Streamlink itself (no Node.js, no extra `pip` packages)

---

## 🔧 Installation

Clone or download this repository, then copy the plugin files
(`chaturbate.py`, `stripchat.py`) into your Streamlink plugins directory:

| OS | Plugins directory |
|---|---|
| Windows | `%APPDATA%\streamlink\plugins` |
| Linux | `~/.local/share/streamlink/plugins` |
| macOS | `~/Library/Application Support/streamlink/plugins` |

Windows example (from the repository root):

```powershell
copy plugin\chaturbate.py "$env:APPDATA\streamlink\plugins\chaturbate.py"
copy plugin\stripchat.py  "$env:APPDATA\streamlink\plugins\stripchat.py"
```

Plugins in that directory are loaded automatically. You can also keep the files
anywhere and point Streamlink at them with `--plugin-dirs <dir>`.

Tested with Streamlink **7.1.3**, **7.6.0** and **8.6.3**.

---

## ▶️ Usage

```bash
# play the best quality in your player
streamlink https://stripchat.com/<username> best

# record to a file
streamlink -o recording.ts https://stripchat.com/<username> 1080p60

# wait until the room is public, checking every 30 s
streamlink --retry-streams 30 https://stripchat.com/<username> best
```

`stripchat.com/<user>` and `es.stripchat.com/<user>` are both supported.
Qualities are named after the real resolution (`240p`, `480p`, `720p`, `720p60`,
`1080p60`...); `best` and `worst` work as usual.

---

## 🎥 Stripchat plugin

`stripchat.py` is a single self-contained file: it only uses the Python standard
library plus `requests`, which Streamlink already ships.

- **Room check**: the plugin reads the room state first and only offers streams
  while the model is broadcasting publicly. Private shows, group shows, offline
  rooms and unknown users are reported with a clear message, and if the room
  leaves public mode while you are watching, it tells you why the stream stopped.
- **Encrypted segment names**: Stripchat's player (Mouflon v2) encrypts the
  names of the video parts; the plugin decrypts them in pure Python, the same
  way the official player does.
- **Low-latency HLS**: the LL-HLS playlist is rewritten into a regular playlist
  that Streamlink can follow without stalls or skipped segments.
- **Plain HTTP/1.1**: video traffic goes through `requests` with a browser-like
  header set (current Chrome user agent and client hints). No HTTP/2, no
  vendored libraries — only the LL-HLS low latency is given up, with no lost
  frames and no gaps (and roughly 3 % less data per minute).

### Optional environment variables

| Variable | Effect |
|---|---|
| `STRIPCHAT_WARMUP=0` | Disables the playlist warm-up (cache-bypass fetch on start). Not normally needed. |

### Smoke test

```bash
python smoke_test.py                        # default room
python smoke_test.py https://stripchat.com/<username>
```

Exit code `0` means Streamlink resolved `best` (or a 1080p stream); `1` means
something is broken. Handy after touching the plugin.

---

## 🩺 Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `No playable streams` | The room is not public right now, or the site changed. Try `--retry-streams 30`, and run `smoke_test.py` against a known-live room. |
| `... is offline` | The model is not broadcasting. Nothing to record; wait or use `--retry-streams`. |
| `... broadcasting publicly but the cam isn't available` | The room is public but the cam is not serving video yet (just started/stopped). Retry in a few seconds. |
| `... in a private show` / `in a group show` | Paid modes are not accessible with the public stream. Retry when the show ends. |

Add `--loglevel debug` to see which step failed (room lookup, master playlist,
segment decryption).

---

## ⚠️ Notes

- These plugins are unofficial and may break again if the sites change; updates
  will follow.
- Resolutions depend on what the room publishes: a room may only offer a single
  rendition, and the quality list shrinks accordingly.
- Use them in accordance with the websites' terms of service and the laws of
  your country.

See `README.md` for the technical internals (API fields, Mouflon v2, warm-up,
measurements).
