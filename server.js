// Port Sentry — real-time Linux port/process monitor with kill capability.
// Default port 9088 (override with PORT env). No external deps beyond express + socket.io.
// Uses `ss` (iproute2) with an `lsof`/procfs fallback to enumerate listening sockets.

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const { execFile } = require('child_process');
const os = require('os');
const fs = require('fs');
const path = require('path');

const PORT = parseInt(process.env.PORT, 10) || 9088;
const REFRESH_MS = parseInt(process.env.REFRESH_MS, 10) || 3000;
// Safety: refuse to kill these PIDs (self + init). Extend via KILL_BLOCKLIST=1,2,3
const SELF_PID = process.pid;
const BLOCKLIST = new Set(
  [1, SELF_PID, ...String(process.env.KILL_BLOCKLIST || '')
    .split(',')
    .map((n) => parseInt(n.trim(), 10))
    .filter(Boolean)]
);
// Set ALLOW_KILL=false to run in read-only mode.
const ALLOW_KILL = String(process.env.ALLOW_KILL || 'true').toLowerCase() !== 'false';

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function run(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 8000, maxBuffer: 1024 * 1024 * 8 }, (err, stdout) => {
      resolve({ err, stdout: stdout || '' });
    });
  });
}

// Read a process command line + owner from procfs (Linux). Best-effort.
function procInfo(pid) {
  const info = { command: null, cmdline: null, user: null, uid: null };
  try {
    const cmdlineRaw = fs.readFileSync(`/proc/${pid}/cmdline`);
    const parts = cmdlineRaw.toString('utf8').split('\0').filter(Boolean);
    if (parts.length) {
      info.cmdline = parts.join(' ');
      info.command = path.basename(parts[0]);
    }
  } catch (_) {}
  if (!info.command) {
    try {
      info.command = fs.readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
    } catch (_) {}
  }
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = status.match(/^Uid:\s+(\d+)/m);
    if (m) {
      info.uid = parseInt(m[1], 10);
      try {
        const passwd = fs.readFileSync('/etc/passwd', 'utf8');
        const line = passwd.split('\n').find((l) => l.split(':')[2] === m[1]);
        if (line) info.user = line.split(':')[0];
      } catch (_) {}
    }
  } catch (_) {}
  return info;
}

// Parse `ss -tulpnH` output. Each row is one listening socket.
// Columns: Netid State Recv-Q Send-Q Local-Addr:Port Peer-Addr:Port Process
function parseSs(stdout) {
  const rows = [];
  const lines = stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    // Split on whitespace but keep the trailing users:(("proc",pid=NNN,fd=N)) blob.
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const netid = cols[0];
    const state = cols[1];
    // Local address is the 5th column (index 4)
    const local = cols[4];
    const lastColon = local.lastIndexOf(':');
    if (lastColon === -1) continue;
    const addr = local.slice(0, lastColon);
    const port = parseInt(local.slice(lastColon + 1), 10);
    if (!port) continue;

    // Extract process info from users:(("name",pid=123,fd=4),...)
    const procMatch = line.match(/users:\(\((.+)\)\)/);
    const procs = [];
    if (procMatch) {
      const inner = procMatch[1];
      const re = /"([^"]+)",pid=(\d+)/g;
      let m;
      while ((m = re.exec(inner)) !== null) {
        procs.push({ name: m[1], pid: parseInt(m[2], 10) });
      }
    }
    rows.push({
      protocol: netid,
      state,
      address: addr.replace(/^\[|\]$/g, ''),
      port,
      family: addr.includes(':') ? 'IPv6' : 'IPv4',
      procs,
    });
  }
  return rows;
}

async function collectPorts() {
  // Prefer ss (fast, no root needed for own procs; root for all).
  let { stdout } = await run('ss', ['-tulpnH']);
  let rows = parseSs(stdout);

  // Fallback to lsof if ss produced nothing.
  if (!rows.length) {
    const lsof = await run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN']);
    const udp = await run('lsof', ['-nP', '-iUDP']);
    const combined = (lsof.stdout || '') + '\n' + (udp.stdout || '');
    const seen = new Set();
    for (const line of combined.split('\n')) {
      const m = line.match(/^(\S+)\s+(\d+)\s+\S+.*?(\S+):(\d+)\s*\(?(LISTEN)?\)?/);
      if (!m) continue;
      const key = `${m[4]}-${m[2]}`;
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push({
        protocol: line.includes('UDP') ? 'udp' : 'tcp',
        state: m[5] || 'LISTEN',
        address: m[3],
        port: parseInt(m[4], 10),
        family: m[3].includes(':') ? 'IPv6' : 'IPv4',
        procs: [{ name: m[1], pid: parseInt(m[2], 10) }],
      });
    }
  }

  // Enrich each socket with full process detail + de-dupe by port+pid.
  const map = new Map();
  for (const r of rows) {
    const primary = r.procs[0] || {};
    const pid = primary.pid || null;
    const key = `${r.protocol}-${r.port}-${r.address}-${pid || 'none'}`;
    if (map.has(key)) continue;
    const enriched = { ...r, pid, processName: primary.name || null };
    if (pid) {
      const info = procInfo(pid);
      enriched.command = info.command || primary.name || null;
      enriched.cmdline = info.cmdline || null;
      enriched.user = info.user || null;
      enriched.uid = info.uid;
      enriched.killable = ALLOW_KILL && !BLOCKLIST.has(pid);
    } else {
      enriched.killable = false;
    }
    map.set(key, enriched);
  }

  const list = [...map.values()].sort((a, b) => a.port - b.port);
  return list;
}

function systemSummary(ports) {
  const uniquePids = new Set(ports.map((p) => p.pid).filter(Boolean));
  const listening = ports.filter((p) => (p.state || '').toUpperCase().includes('LISTEN'));
  return {
    hostname: os.hostname(),
    platform: `${os.type()} ${os.release()}`,
    uptimeSec: Math.floor(os.uptime()),
    totalSockets: ports.length,
    listeningPorts: listening.length,
    uniqueProcesses: uniquePids.size,
    tcp: ports.filter((p) => p.protocol.startsWith('tcp')).length,
    udp: ports.filter((p) => p.protocol.startsWith('udp')).length,
    killEnabled: ALLOW_KILL,
    timestamp: Date.now(),
  };
}

async function snapshot() {
  const ports = await collectPorts();
  return { summary: systemSummary(ports), ports };
}

// ---- REST API ----
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, hostname: os.hostname(), killEnabled: ALLOW_KILL, self: SELF_PID });
});

app.get('/api/ports', async (_req, res) => {
  try {
    res.json(await snapshot());
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

app.post('/api/kill', (req, res) => {
  if (!ALLOW_KILL) return res.status(403).json({ error: 'Kill disabled (ALLOW_KILL=false)' });
  const pid = parseInt(req.body && req.body.pid, 10);
  const signal = (req.body && req.body.signal) || 'SIGTERM';
  if (!pid || pid < 2) return res.status(400).json({ error: 'Invalid pid' });
  if (BLOCKLIST.has(pid)) return res.status(403).json({ error: `PID ${pid} is protected` });
  const allowed = ['SIGTERM', 'SIGKILL', 'SIGINT', 'SIGHUP'];
  if (!allowed.includes(signal)) return res.status(400).json({ error: 'Bad signal' });
  try {
    process.kill(pid, signal);
    res.json({ ok: true, pid, signal });
    // Push a fresh snapshot to all clients shortly after.
    setTimeout(async () => {
      try { io.emit('ports', await snapshot()); } catch (_) {}
    }, 400);
  } catch (e) {
    res.status(500).json({ error: `Failed to kill ${pid}: ${e.code || e.message}` });
  }
});

// ---- WebSocket live feed ----
io.on('connection', async (socket) => {
  try { socket.emit('ports', await snapshot()); } catch (_) {}
});

let timer = null;
async function broadcast() {
  try {
    if (io.engine.clientsCount > 0) io.emit('ports', await snapshot());
  } catch (_) {}
}
timer = setInterval(broadcast, REFRESH_MS);

server.listen(PORT, () => {
  console.log(`Port Sentry listening on http://0.0.0.0:${PORT} (refresh ${REFRESH_MS}ms, kill ${ALLOW_KILL ? 'ON' : 'OFF'})`);
});

process.on('SIGTERM', () => { clearInterval(timer); server.close(() => process.exit(0)); });
