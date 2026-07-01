# 🛡️ Port Sentry

Real-time Linux **port & process monitor** with a kill switch — right in your browser.

See every listening port on a server, exactly which process owns it (command, PID, user), and **terminate it with one click**. Live-updating over WebSockets. Clone onto any Linux box and run.

![status](https://img.shields.io/badge/platform-Linux-informational) ![node](https://img.shields.io/badge/node-%3E%3D16-green) ![license](https://img.shields.io/badge/license-MIT-blue)

---

## Features

- **Live port table** — every TCP/UDP socket, updated every few seconds over WebSockets
- **Process attribution** — process name, full command line, PID, owning user for each port
- **Kill from the browser** — send `SIGTERM` / `SIGKILL` / `SIGINT` / `SIGHUP` to any process, with a confirm dialog
- **Safety rails** — PID 1 and Port Sentry itself are protected; optional `KILL_BLOCKLIST`; read-only mode via `ALLOW_KILL=false`
- **Search & sort** — filter by port, process, PID, user, or address; sort any column
- **Zero build step** — single Node process, single-file frontend, no database
- **Deploy anywhere** — pure `ss`/`lsof` + procfs; works on any modern Linux distro

---

## Quick start

```bash
git clone https://github.com/The-Code-Labz/port-sentry.git
cd port-sentry
npm install
npm start
```

Open **http://localhost:9088** (or `http://<server-ip>:9088`).

> Run as **root** (or via `sudo`) to see and kill processes owned by other users.
> Without root you'll only see sockets owned by your own user.

---

## Configuration

| Env var | Default | Description |
|---|---|---|
| `PORT` | `9088` | HTTP port the dashboard listens on |
| `REFRESH_MS` | `3000` | How often the live feed refreshes (ms) |
| `ALLOW_KILL` | `true` | Set to `false` for a read-only, view-only dashboard |
| `KILL_BLOCKLIST` | – | Comma-separated PIDs that can never be killed (e.g. `1234,5678`) |

Example — read-only mode on a custom port:

```bash
PORT=8000 ALLOW_KILL=false npm start
```

---

## API

| Method | Route | Description |
|---|---|---|
| `GET` | `/api/health` | Liveness + kill-enabled flag |
| `GET` | `/api/ports` | Full JSON snapshot (summary + socket list) |
| `POST` | `/api/kill` | Body: `{ "pid": 1234, "signal": "SIGTERM" }` |

WebSocket: connect and listen for the `ports` event for live snapshots.

```bash
curl http://localhost:9088/api/ports | jq
curl -X POST http://localhost:9088/api/kill \
  -H 'Content-Type: application/json' \
  -d '{"pid": 1234, "signal": "SIGTERM"}'
```

---

## Run as a service (systemd)

```bash
sudo cp deploy/port-sentry.service /etc/systemd/system/
sudo sed -i "s#/opt/port-sentry#$(pwd)#" /etc/systemd/system/port-sentry.service
sudo systemctl daemon-reload
sudo systemctl enable --now port-sentry
```

---

## ⚠️ Security

Port Sentry can **kill any process** on the host. That is powerful and dangerous.

- **Never expose it to the public internet** without authentication in front of it.
- Put it behind a reverse proxy with auth (nginx basic-auth, Authelia, a VPN, or an SSH tunnel).
- Use `ALLOW_KILL=false` on shared/production boxes where you only need visibility.
- Add critical PIDs to `KILL_BLOCKLIST`.

It ships with **no built-in auth by design** — it's meant for private/internal networks and short-lived debugging sessions.

---

## How it works

Port Sentry runs `ss -tulpnH` (falling back to `lsof`) to enumerate listening sockets, then reads `/proc/<pid>/{cmdline,comm,status}` to attribute each port to a process and user. Kills go through Node's `process.kill(pid, signal)`.

---

## License

MIT
