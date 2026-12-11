# c-remote — Zero-Relay P2P Remote Desktop (< 1 MB) + MCP Server for AI Agents

[![Website Global](https://img.shields.io/badge/Global-c--remote.com-e11d48?style=flat-square)](https://c-remote.com)
[![Website RU](https://img.shields.io/badge/RU-c--remote.ru-2563eb?style=flat-square)](https://c-remote.ru)
[![Release](https://img.shields.io/badge/Release-v3.1.31-10b981?style=flat-square)](https://c-remote.com/download)
[![MCP](https://img.shields.io/badge/MCP-9_Tools-6366f1?style=flat-square)](https://c-remote.com/ai-agent)

> **Sub-1 MB native Zero-Relay P2P remote desktop for Windows and Linux** with lossless display, tabbed multi-session UI, multi-monitor selection, WASAPI system audio, resumable files, clipboard recovery, silent SHA-256 auto-updates, automatic Windows Firewall rules, RTT-paced UDP media, **one-command MCP server for AI agents** (Claude Code, Codex, Antigravity, Kimi), and **built-in resumable AI agent** with **Sber GigaChat, Yandex Cloud AI (YandexGPT), OpenRouter & Ollama** support.
>
> *This repository contains the full MIT-licensed Node.js MCP proxy server implementation ([`mcp-proxy/`](./mcp-proxy)), `Dockerfile`, client configuration templates, and SDK integration examples. The native c-remote desktop agents and coordination server are proprietary software (free for personal non-commercial use).*

---

## Why c-remote?

| Capability | c-remote (v3.1.31) | Cloud Remote Tools | RDP / VNC |
|---|---|---|---|
| **Windows binary size** | **< 1 MB (~930 KB)** native portable EXE | 6–70 MB | OS built-in / 3rd-party |
| **Screen, audio & file routing** | **Strict Zero-Relay P2P** (LAN/VPN → UDP P2P) | Often relayed via cloud servers | Direct (needs public IP / VPN) |
| **Server data visibility** | **Zero-Content** (0 bytes of session data) | Vendor relay visibility | Self-managed |
| **Windows Server & UAC** | Background service + `asInvoker` + `DOMAIN\User` RDP + auto firewall | Licensing limits | Manual firewall/NAT |
| **Headless Linux x64** | **Standalone CLI (no X11/Tk)** + GUI ELF | Requires GUI | Separate SSH |
| **AI Agents (MCP & LLMs)** | **1-command MCP (9 tools)** + GigaChat, YandexGPT, Ollama | None | None |

---

## Quick Start: Connect an AI Agent in 1 Command (MCP)

1. Download and activate **c-remote v3.1.31+** on your operator and remote PCs:
   - Global: https://c-remote.com/download
   - RU: https://c-remote.ru/download
2. Install **Node.js 22+** on your operator computer.
3. Clone this repository (or download [`c-remote-mcp.zip`](https://c-remote.com/downloads/c-remote-mcp.zip)), install dependencies, and run setup while the desktop client is open:

```powershell
# Global (c-remote.com)
git clone https://github.com/f158547f-coder/c-remote-mcp.git
Set-Location c-remote-mcp
npm install
npm run mcp -- setup --server https://c-remote.com
```

*(For the Russian regional portal, replace `https://c-remote.com` with `https://c-remote.ru`. You can also build the included [`Dockerfile`](./Dockerfile) with `docker build -t c-remote-mcp .`.)*

### What happens automatically
- Generates a local **RSA-3072** keypair on your operator computer (**private key and token never leave your PC**).
- Auto-configures detected **Claude Code**, **Codex**, and **Antigravity** installations (`.cmd`/`.exe`/`.bat` CLI resolvers) and writes a universal stdio JSON config (`~/.c-remote/mcp-client.json`) for **Kimi** and custom MCP clients.
- On any saved remote PC, opening an ordinary **PIN, trusted-device, or manual P2P connection** automatically approves pending MCP pairing and terminal access — **no manual PEM copying, `configure`, or `pairing.json` transfer required**.
- `terminal_execute` cleanly decodes mixed **UTF-8 and OEM console output** on Windows without garbled characters.

Verify anytime:
```bash
npm run mcp -- doctor
```

---

## All 9 MCP Tools

Every tool accepts an exact computer name (case-insensitive), 9-digit peer ID, or UUID in `deviceId`.

| Tool | Mode | Description |
|---|---|---|
| `list_devices` | Read-only | List available PCs with name, 9-digit ID, UUID, `online`, and `locallyApproved` status |
| `system_snapshot` | Read-only | Read OS, processes, services, CPU, memory, disks, and network (works on headless Linux/Windows) |
| `screengraph_snapshot` | Read-only | Read semantic window & UI control tree with stable `elementId`s |
| `desktop_screenshot` | Read-only | Capture a lossless PNG screenshot over direct encrypted P2P |
| `screengraph_action` | GUI action | `click`, `double_click`, `type`, or `key` on a semantic `elementId` |
| `terminal_execute` | `confirmed: true` | Execute `cmd.exe` or shell commands; supports background jobs (`wait: false`, `timeoutSeconds: 10..3600`) |
| `terminal_status` | Read-only | Poll `running`/`done`, `exitCode`, and output for a background `jobId` |
| `terminal_stop` | `confirmed: true` | Stop a background terminal job and its child process tree |
| `service_action` | `confirmed: true` | Start, stop, or restart a named system service |

See [`examples/`](./examples) for ready-to-use configs for **Claude Code**, **Codex**, **Antigravity**, **Kimi**, and the official **TypeScript/JavaScript MCP SDK**.

---

## Built-in Session AI Agent (Sber GigaChat, Yandex Cloud AI, OpenRouter & Ollama)

Inside any remote desktop window (`AI Settings`), you can also run **resumable long-running AI tasks with mid-run guidance** (send clarifications while the agent is working, no 12-step cap) and pick a model provider in 1 click:
- **OpenRouter / ProxyAPI / VseGPT / DeepSeek** (OpenAI-compatible APIs)
- **Sber GigaChat (RU API)** — automatic OAuth2 token exchange (`PERS` / `B2B` / `CORP`)
- **Yandex Cloud AI Studio (YandexGPT)** — `OpenAI-Project` Folder ID + automatic `gpt://<Folder ID>/` prefix
- **Local Ollama / LM Studio** — zero cloud dependency

---

## Security & Zero-Relay / Zero-Content Architecture

- **Zero-Relay P2P:** Coordination servers handle accounts, licensing, MQTT TLS signaling, and STUN only. Once a direct route is established, the server exits the session completely.
- **Zero-Content:** Screen frames, audio, files, chat, clipboard, plaintext PINs, private MCP keys, and MCP command payloads/outputs are never stored on or relayed through our servers.
- **End-to-End Crypto:** `AES-256-CBC + HMAC-SHA256` with `RSA` key wrapping; Windows local secrets protected with `DPAPI`; every MCP command envelope is cryptographically signed locally (forged or unsigned server requests are rejected by the client).
- **Client-Owned Governance:** All permissions, trusted devices (`.crauth`), terminal opt-ins, and session responsibilities stay strictly with the device owner.

---

## Links & Licensing

- **Global Portal & Downloads:** https://c-remote.com
- **Russian Regional Portal:** https://c-remote.ru
- **Full MCP & AI Agent Guide:** https://c-remote.com/ai-agent · https://c-remote.ru/ai-agent
- **Zero-Relay Architecture:** https://c-remote.com/technology · https://c-remote.ru/technology
- **Licensing:** Free for personal non-commercial use. Commercial, MSP, and enterprise On-Premise terms are agreed directly. The MCP proxy server implementation (`mcp-proxy/`), `Dockerfile`, documentation, and examples in this repository are MIT-licensed; the native c-remote client and coordination server are proprietary (© 2026 Multipoint LLC / ООО «Мультипоинт»).
