#!/usr/bin/env node
/**
 * kali-net-relay.mjs — Zero-dependency Cross-Platform Multiplexed WebSocket L3/L4 Tunnel Daemon
 * Provides real TCP, UDP, and ICMP network access + Chrome PNA + optional static UI hosting for KaliWasm OS.
 */

import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION = '1.0.0';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_PAYLOAD = 16 * 1024 * 1024; // 16 MiB safety cap
const TCP_CHUNK_MAX = 16384;
const UDP_IDLE_MS = 60_000;
const UDP_SWEEP_MS = 10_000;
const SAFE_HOST_RE = /^[a-zA-Z0-9._-]+$/;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
  '.bin': 'application/octet-stream',
  '.elf': 'application/octet-stream',
};

function printHelp() {
  console.log(`kali-net-relay v${VERSION} (engine: node)
Cross-platform multiplexed WebSocket L3/L4 TCP/UDP/ICMP network tunnel for KaliWasm OS

Usage:
  node kali-net-relay.mjs [options]

Options:
  --host <addr>         Bind address (default: HOST env or 127.0.0.1)
  --port <port>         Bind port (default: PORT env or 8787)
  --allow-lan           Allow private/LAN/loopback targets (default when bound to 127.0.0.1)
  --block-private       Block private/LAN/loopback targets (for public relay deployments)
  --token <secret>      Require ?token=<secret> on WebSocket /tunnel upgrade
  --static-dir <path>   Static directory to serve (default: ../../dist)
  -h, --help            Show this help
  -V, --version         Show version`);
}

function parseArgs(argv) {
  let host = process.env.HOST || '0.0.0.0';
  let explicitHost = Boolean(process.env.HOST);
  let port = Number(process.env.PORT || '8787');
  let allowLanFlag = false;
  let blockPrivateFlag = false;
  let token = process.env.KALI_RELAY_TOKEN || '';
  let staticDir = '';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      printHelp();
      process.exit(0);
    } else if (arg === '-V' || arg === '--version') {
      console.log(`kali-net-relay ${VERSION} (node)`);
      process.exit(0);
    } else if ((arg === '--host' || arg === '-H') && i + 1 < argv.length) {
      host = argv[++i];
      explicitHost = true;
    } else if (arg.startsWith('--host=')) {
      host = arg.slice('--host='.length);
      explicitHost = true;
    } else if ((arg === '--port' || arg === '-p') && i + 1 < argv.length) {
      port = Number(argv[++i]);
    } else if (arg.startsWith('--port=')) {
      port = Number(arg.slice('--port='.length));
    } else if (arg === '--allow-lan') {
      allowLanFlag = true;
    } else if (arg === '--block-private') {
      blockPrivateFlag = true;
    } else if (arg === '--token' && i + 1 < argv.length) {
      token = argv[++i];
    } else if (arg.startsWith('--token=')) {
      token = arg.slice('--token='.length);
    } else if (arg === '--static-dir' && i + 1 < argv.length) {
      staticDir = path.resolve(argv[++i]);
    } else if (arg.startsWith('--static-dir=')) {
      staticDir = path.resolve(arg.slice('--static-dir='.length));
    }
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`Invalid port: ${port}`);
    process.exit(1);
  }

  const isLoopbackBind =
    !explicitHost || host === '127.0.0.1' || host === 'localhost' || host === '::1';
  const allowLan = blockPrivateFlag ? false : allowLanFlag || isLoopbackBind;

  if (!staticDir) {
    const candidates = [
      path.resolve(__dirname, '../../dist'),
      path.resolve(process.cwd(), '../../dist'),
      path.resolve(process.cwd(), 'dist'),
    ];
    staticDir = candidates.find((p) => {
      try {
        return fs.statSync(p).isDirectory();
      } catch {
        return false;
      }
    }) || path.resolve(__dirname, '../../dist');
  }

  return { host, port, allowLan, token, staticDir };
}

function isPrivateIp(ip) {
  let addr = ip.trim().toLowerCase();
  if (addr.startsWith('::ffff:')) {
    const mapped = addr.slice(7);
    if (net.isIPv4(mapped)) {
      addr = mapped;
    }
  }

  if (net.isIPv4(addr)) {
    const parts = addr.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
    if (a >= 224) return true; // multicast / broadcast / reserved
    return false;
  }

  if (net.isIPv6(addr)) {
    if (addr === '::1' || addr === '::' || addr === '0:0:0:0:0:0:0:1' || addr === '0:0:0:0:0:0:0:0') {
      return true;
    }
    if (addr.startsWith('fc') || addr.startsWith('fd')) return true; // fc00::/7
    if (
      addr.startsWith('fe8') ||
      addr.startsWith('fe9') ||
      addr.startsWith('fea') ||
      addr.startsWith('feb')
    ) {
      return true; // fe80::/10
    }
    return false;
  }

  return true;
}

async function resolveTargetHost(host, allowLan) {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253) {
    const err = new Error('Invalid host');
    err.code = 'EINVAL';
    throw err;
  }
  const trimmed = host.trim();
  if (net.isIP(trimmed)) {
    if (!allowLan && isPrivateIp(trimmed)) {
      const err = new Error('Private network access blocked by relay policy');
      err.code = 'EBLOCKED';
      throw err;
    }
    return { address: trimmed, family: net.isIPv6(trimmed) ? 6 : 4 };
  }

  const records = await dns.lookup(trimmed, { all: true });
  if (!records || records.length === 0) {
    const err = new Error('Host not found');
    err.code = 'ENOTFOUND';
    throw err;
  }

  if (!allowLan) {
    for (const rec of records) {
      if (isPrivateIp(rec.address)) {
        const err = new Error('Private network access blocked by relay policy');
        err.code = 'EBLOCKED';
        throw err;
      }
    }
  }

  const v4 = records.find((r) => r.family === 4);
  return v4 || records[0];
}

function setCorsAndPnaHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
}

async function serveStaticFile(req, res, pathname, staticDir) {
  try {
    const rootStat = await fsp.stat(staticDir).catch(() => null);
    if (!rootStat || !rootStat.isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Static UI directory (../../dist) not found' }));
      return;
    }

    let decoded;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (decoded.includes('\0')) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    const relPath = decoded.replace(/^\/+/, '');
    let candidate = path.resolve(staticDir, relPath || 'index.html');
    const staticRootWithSep = staticDir.endsWith(path.sep) ? staticDir : staticDir + path.sep;
    if (candidate !== staticDir && !candidate.startsWith(staticRootWithSep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    let stat = await fsp.stat(candidate).catch(() => null);
    if (stat && stat.isDirectory()) {
      candidate = path.join(candidate, 'index.html');
      stat = await fsp.stat(candidate).catch(() => null);
    }

    if (!stat || !stat.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const ext = path.extname(candidate).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Embedder-Policy', 'credentialless');
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': stat.size,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
    });

    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    const stream = fs.createReadStream(candidate);
    stream.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(500);
      }
      res.destroy();
    });
    stream.pipe(res);
  } catch {
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Internal Server Error');
    } else {
      res.destroy();
    }
  }
}

/**
 * Encode an unmasked RFC 6455 server-to-client WebSocket frame.
 */
function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

function sendWsJson(socket, state, obj) {
  if (state.closed || socket.destroyed || !socket.writable) return;
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  try {
    socket.write(encodeWsFrame(0x01, payload));
  } catch {
    // Socket closed mid-write
  }
}

/**
 * Measure ICMP ping via system `ping` binary (no shell!), falling back to timed TCP probe on 80/443/22.
 */
function runPingExec(host) {
  return new Promise((resolve) => {
    const platform = process.platform;
    let args;
    if (platform === 'win32') {
      args = ['-n', '1', '-w', '1000', host];
    } else if (platform === 'darwin') {
      args = ['-n', '-c', '1', '-W', '1000', host];
    } else {
      args = ['-n', '-c', '1', '-W', '1', host];
    }

    const start = performance.now();
    execFile('ping', args, { timeout: 2200, windowsHide: true }, (err, stdout = '', stderr = '') => {
      const elapsed = Number((performance.now() - start).toFixed(3));
      const combined = `${stdout}\n${stderr}`;

      if (!err) {
        const timeMatch = combined.match(/time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms/i);
        const subMsMatch = !timeMatch && /time<1\s*ms/i.test(combined);
        const ttlMatch = combined.match(/ttl=(\d+)/i);
        const rttMs = timeMatch
          ? Number(parseFloat(timeMatch[1]).toFixed(3))
          : subMsMatch
            ? 0.5
            : elapsed;
        const ttl = ttlMatch ? parseInt(ttlMatch[1], 10) : 64;
        resolve({ ok: true, rttMs, ttl, restricted: false });
        return;
      }

      const errMsg = `${err.code || ''} ${err.message || ''} ${combined}`.toLowerCase();
      const restricted =
        err.code === 'ENOENT' ||
        err.code === 'EACCES' ||
        err.code === 'EPERM' ||
        errMsg.includes('operation not permitted') ||
        errMsg.includes('permission denied') ||
        errMsg.includes('lacking privilege') ||
        errMsg.includes('socket type not supported') ||
        errMsg.includes('cap_net_raw') ||
        errMsg.includes('socket:');

      resolve({ ok: false, rttMs: 0, ttl: 0, restricted });
    });
  });
}

function tcpProbePort(address, port, timeoutMs, countRefusedAsAlive) {
  return new Promise((resolve) => {
    const start = performance.now();
    const sock = new net.Socket();
    let settled = false;

    const done = (alive) => {
      if (settled) return;
      settled = true;
      const rttMs = Number((performance.now() - start).toFixed(3));
      sock.destroy();
      resolve(alive ? { alive: true, rttMs } : { alive: false, rttMs: 0 });
    };

    sock.setTimeout(timeoutMs);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false));
    sock.once('error', (err) => {
      if (countRefusedAsAlive && err && err.code === 'ECONNREFUSED') {
        done(true);
      } else {
        done(false);
      }
    });

    try {
      sock.connect(port, address);
    } catch {
      done(false);
    }
  });
}

async function performIcmpPing(host, allowLan) {
  if (
    typeof host !== 'string' ||
    host.length === 0 ||
    host.length > 253 ||
    host.startsWith('-') ||
    !SAFE_HOST_RE.test(host)
  ) {
    return { alive: false, rttMs: 0, ttl: 0 };
  }

  let resolved;
  try {
    resolved = await resolveTargetHost(host, allowLan);
  } catch {
    return { alive: false, rttMs: 0, ttl: 0 };
  }

  const pingRes = await runPingExec(resolved.address);
  if (pingRes.ok) {
    return { alive: true, rttMs: pingRes.rttMs, ttl: pingRes.ttl };
  }

  // Fallback to timed TCP probe on ports 80 / 443 / 22
  const probePorts = [80, 443, 22];
  const probes = await Promise.all(
    probePorts.map((p) => tcpProbePort(resolved.address, p, 800, pingRes.restricted))
  );
  const aliveProbes = probes.filter((p) => p.alive);
  if (aliveProbes.length > 0) {
    aliveProbes.sort((a, b) => a.rttMs - b.rttMs);
    return { alive: true, rttMs: aliveProbes[0].rttMs, ttl: 64 };
  }

  return { alive: false, rttMs: 0, ttl: 0 };
}

function mapTcpConnectError(err) {
  const code = (err && err.code) || '';
  if (code === 'ECONNREFUSED') {
    return { code: 'refused', message: 'Connection refused' };
  }
  if (code === 'ETIMEDOUT' || code === 'TIMEOUT') {
    return { code: 'timeout', message: 'Connection timed out' };
  }
  return {
    code: 'unreachable',
    message: (err && err.message) || 'Host unreachable',
  };
}

function handleTunnelConnection(wsSocket, initialHead, config) {
  wsSocket.setNoDelay(true);

  const state = {
    closed: false,
    tcpFlows: new Map(), // flowId -> { sock, connected, closed, pendingWrites, timer }
    udpFlows: new Map(), // srcPort -> { sock4, sock6, lastActive }
    udpSweepTimer: null,
  };

  const cleanupAll = () => {
    if (state.closed) return;
    state.closed = true;

    if (state.udpSweepTimer) {
      clearInterval(state.udpSweepTimer);
      state.udpSweepTimer = null;
    }

    for (const [, flow] of state.tcpFlows) {
      flow.closed = true;
      if (flow.timer) clearTimeout(flow.timer);
      if (flow.sock) {
        try {
          flow.sock.destroy();
        } catch {
          // ignore
        }
      }
    }
    state.tcpFlows.clear();

    for (const [, uflow] of state.udpFlows) {
      if (uflow.sock4) {
        try {
          uflow.sock4.close();
        } catch {
          // ignore
        }
      }
      if (uflow.sock6) {
        try {
          uflow.sock6.close();
        } catch {
          // ignore
        }
      }
    }
    state.udpFlows.clear();

    try {
      wsSocket.destroy();
    } catch {
      // ignore
    }
  };

  state.udpSweepTimer = setInterval(() => {
    const now = Date.now();
    for (const [srcPort, uflow] of state.udpFlows.entries()) {
      if (now - uflow.lastActive > UDP_IDLE_MS) {
        state.udpFlows.delete(srcPort);
        if (uflow.sock4) {
          try {
            uflow.sock4.close();
          } catch {
            // ignore
          }
        }
        if (uflow.sock6) {
          try {
            uflow.sock6.close();
          } catch {
            // ignore
          }
        }
      }
    }
  }, UDP_SWEEP_MS);
  if (typeof state.udpSweepTimer.unref === 'function') {
    state.udpSweepTimer.unref();
  }

  // Send immediate hello greeting
  sendWsJson(wsSocket, state, {
    type: 'hello',
    version: VERSION,
    engine: 'node',
    capabilities: ['tcp', 'udp', 'icmp', 'pna'],
  });

  const handleTcpOpen = async (msg) => {
    const flowId = Number(msg.flowId);
    const host = String(msg.host || '');
    const port = Number(msg.port);
    const timeoutMs = Math.max(100, Math.min(30_000, Number(msg.timeoutMs) || 3500));

    if (!Number.isFinite(flowId) || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      sendWsJson(wsSocket, state, {
        type: 'tcp_error',
        flowId: Number.isFinite(flowId) ? flowId : 0,
        code: 'unreachable',
        message: 'Invalid tcp_open parameters',
      });
      return;
    }

    // Tear down any duplicate existing flowId
    const existing = state.tcpFlows.get(flowId);
    if (existing) {
      existing.closed = true;
      if (existing.timer) clearTimeout(existing.timer);
      if (existing.sock) existing.sock.destroy();
      state.tcpFlows.delete(flowId);
    }

    const flow = {
      sock: null,
      connected: false,
      closed: false,
      pendingWrites: [],
      timer: null,
    };
    state.tcpFlows.set(flowId, flow);

    let resolved;
    try {
      resolved = await resolveTargetHost(host, config.allowLan);
    } catch (err) {
      if (flow.closed || state.closed) return;
      flow.closed = true;
      state.tcpFlows.delete(flowId);
      const mapped = mapTcpConnectError(err);
      sendWsJson(wsSocket, state, {
        type: 'tcp_error',
        flowId,
        code: mapped.code,
        message: mapped.message,
      });
      return;
    }

    if (flow.closed || state.closed) {
      state.tcpFlows.delete(flowId);
      return;
    }

    const sock = new net.Socket();
    flow.sock = sock;

    const finishErrorBeforeOpen = (err) => {
      if (flow.closed || state.closed) return;
      flow.closed = true;
      if (flow.timer) {
        clearTimeout(flow.timer);
        flow.timer = null;
      }
      state.tcpFlows.delete(flowId);
      sock.destroy();
      const mapped = mapTcpConnectError(err);
      sendWsJson(wsSocket, state, {
        type: 'tcp_error',
        flowId,
        code: mapped.code,
        message: mapped.message,
      });
    };

    const finishCloseAfterOpen = (rst) => {
      if (flow.closed || state.closed) return;
      flow.closed = true;
      if (flow.timer) {
        clearTimeout(flow.timer);
        flow.timer = null;
      }
      state.tcpFlows.delete(flowId);
      sock.destroy();
      sendWsJson(wsSocket, state, {
        type: 'tcp_closed',
        flowId,
        rst: Boolean(rst),
      });
    };

    flow.timer = setTimeout(() => {
      if (!flow.connected && !flow.closed) {
        const timeoutErr = new Error('Connection timed out');
        timeoutErr.code = 'ETIMEDOUT';
        finishErrorBeforeOpen(timeoutErr);
      }
    }, timeoutMs);

    sock.once('connect', () => {
      if (flow.closed || state.closed) {
        sock.destroy();
        return;
      }
      if (flow.timer) {
        clearTimeout(flow.timer);
        flow.timer = null;
      }
      flow.connected = true;
      sock.setNoDelay(true);

      const localAddr = `${sock.localAddress || '0.0.0.0'}:${sock.localPort || 0}`;
      sendWsJson(wsSocket, state, {
        type: 'tcp_opened',
        flowId,
        localAddr,
      });

      while (flow.pendingWrites.length > 0) {
        const buf = flow.pendingWrites.shift();
        try {
          sock.write(buf);
        } catch {
          finishCloseAfterOpen(true);
          return;
        }
      }
    });

    sock.on('data', (chunk) => {
      if (flow.closed || state.closed) return;
      for (let off = 0; off < chunk.length; off += TCP_CHUNK_MAX) {
        const slice = chunk.subarray(off, Math.min(off + TCP_CHUNK_MAX, chunk.length));
        sendWsJson(wsSocket, state, {
          type: 'tcp_data',
          flowId,
          dataB64: slice.toString('base64'),
        });
      }
    });

    sock.on('error', (err) => {
      if (!flow.connected) {
        finishErrorBeforeOpen(err);
      } else {
        finishCloseAfterOpen(true);
      }
    });

    sock.on('close', (hadError) => {
      if (!flow.connected) {
        const err = new Error('Connection closed during handshake');
        err.code = 'ECONNRESET';
        finishErrorBeforeOpen(err);
      } else {
        finishCloseAfterOpen(Boolean(hadError));
      }
    });

    try {
      sock.connect(port, resolved.address);
    } catch (err) {
      finishErrorBeforeOpen(err);
    }
  };

  const handleTcpData = (msg) => {
    const flowId = Number(msg.flowId);
    const flow = state.tcpFlows.get(flowId);
    if (!flow || flow.closed || typeof msg.dataB64 !== 'string') return;
    const raw = Buffer.from(msg.dataB64, 'base64');
    if (raw.length === 0) return;

    if (!flow.connected || !flow.sock) {
      flow.pendingWrites.push(raw);
      return;
    }

    try {
      flow.sock.write(raw);
    } catch {
      flow.closed = true;
      state.tcpFlows.delete(flowId);
      flow.sock.destroy();
      sendWsJson(wsSocket, state, { type: 'tcp_closed', flowId, rst: true });
    }
  };

  const handleTcpClose = (msg) => {
    const flowId = Number(msg.flowId);
    const flow = state.tcpFlows.get(flowId);
    if (!flow) return;
    flow.closed = true;
    if (flow.timer) {
      clearTimeout(flow.timer);
      flow.timer = null;
    }
    state.tcpFlows.delete(flowId);
    if (flow.sock) {
      try {
        flow.sock.end();
        setTimeout(() => {
          try {
            flow.sock.destroy();
          } catch {
            // ignore
          }
        }, 1000).unref?.();
      } catch {
        try {
          flow.sock.destroy();
        } catch {
          // ignore
        }
      }
    }
  };

  const getOrCreateUdpSocket = (srcPort, family) => {
    let entry = state.udpFlows.get(srcPort);
    if (!entry) {
      entry = { sock4: null, sock6: null, lastActive: Date.now() };
      state.udpFlows.set(srcPort, entry);
    }
    entry.lastActive = Date.now();

    const key = family === 6 ? 'sock6' : 'sock4';
    if (entry[key]) return entry[key];

    const udpSock = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
    entry[key] = udpSock;

    udpSock.on('message', (data, rinfo) => {
      if (state.closed) return;
      entry.lastActive = Date.now();
      let remoteHost = rinfo.address || '';
      if (remoteHost.startsWith('::ffff:')) {
        remoteHost = remoteHost.slice(7);
      }
      sendWsJson(wsSocket, state, {
        type: 'udp_recv',
        srcPort,
        host: remoteHost,
        port: rinfo.port,
        dataB64: data.toString('base64'),
      });
    });

    udpSock.on('error', () => {
      if (entry[key] === udpSock) {
        entry[key] = null;
      }
      try {
        udpSock.close();
      } catch {
        // ignore
      }
    });

    udpSock.bind(0);
    return udpSock;
  };

  const handleUdpSend = async (msg) => {
    const srcPort = Number(msg.srcPort);
    const host = String(msg.host || '');
    const port = Number(msg.port);
    if (
      !Number.isInteger(srcPort) ||
      srcPort < 1 ||
      srcPort > 65535 ||
      !host ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535 ||
      typeof msg.dataB64 !== 'string'
    ) {
      return;
    }

    let resolved;
    try {
      resolved = await resolveTargetHost(host, config.allowLan);
    } catch {
      return;
    }
    if (state.closed) return;

    const payload = Buffer.from(msg.dataB64, 'base64');
    const udpSock = getOrCreateUdpSocket(srcPort, resolved.family);
    try {
      udpSock.send(payload, port, resolved.address);
    } catch {
      // ignore datagram send failure
    }
  };

  const handleIcmpPing = async (msg) => {
    const id = Number.isFinite(Number(msg.id)) ? Number(msg.id) : 0;
    const seq = Number.isFinite(Number(msg.seq)) ? Number(msg.seq) : 0;
    const host = String(msg.host || '');

    const res = await performIcmpPing(host, config.allowLan);
    if (state.closed) return;

    sendWsJson(wsSocket, state, {
      type: 'icmp_pong',
      id,
      seq,
      host,
      rttMs: res.rttMs,
      ttl: res.ttl,
      alive: res.alive,
    });
  };

  const dispatchJsonMessage = (text) => {
    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    switch (msg.type) {
      case 'tcp_open':
        void handleTcpOpen(msg);
        break;
      case 'tcp_data':
        handleTcpData(msg);
        break;
      case 'tcp_close':
        handleTcpClose(msg);
        break;
      case 'udp_send':
        void handleUdpSend(msg);
        break;
      case 'icmp_ping':
        void handleIcmpPing(msg);
        break;
      default:
        break;
    }
  };

  // RFC 6455 Streaming Frame Parser with Fragmentation Support
  let rxBuf = initialHead && initialHead.length > 0 ? Buffer.from(initialHead) : Buffer.alloc(0);
  let fragOpcode = 0;
  let fragChunks = [];
  let fragTotalLen = 0;

  const processFrames = () => {
    while (!state.closed && rxBuf.length >= 2) {
      const b0 = rxBuf[0];
      const b1 = rxBuf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (rxBuf.length < 4) return;
        payloadLen = rxBuf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (rxBuf.length < 10) return;
        const bigLen = rxBuf.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_WS_PAYLOAD)) {
          try {
            const closeCode = Buffer.allocUnsafe(2);
            closeCode.writeUInt16BE(1009, 0);
            wsSocket.write(encodeWsFrame(0x08, closeCode));
          } catch {
            // ignore
          }
          cleanupAll();
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      if (payloadLen > MAX_WS_PAYLOAD) {
        cleanupAll();
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (rxBuf.length < offset + maskLen + payloadLen) {
        return; // Wait for full frame
      }

      const payload = Buffer.from(
        rxBuf.subarray(offset + maskLen, offset + maskLen + payloadLen)
      );
      if (masked) {
        const maskKey = rxBuf.subarray(offset, offset + 4);
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= maskKey[i & 3];
        }
      }

      rxBuf = rxBuf.subarray(offset + maskLen + payloadLen);

      // Control frames (may arrive interleaved between fragments)
      if (opcode === 0x08) {
        // Close
        const echoPayload = payload.length >= 2 ? payload.subarray(0, 2) : Buffer.alloc(0);
        try {
          wsSocket.write(encodeWsFrame(0x08, echoPayload));
        } catch {
          // ignore
        }
        cleanupAll();
        return;
      } else if (opcode === 0x09) {
        // Ping -> Pong
        try {
          wsSocket.write(encodeWsFrame(0x0a, payload));
        } catch {
          // ignore
        }
        continue;
      } else if (opcode === 0x0a) {
        // Pong
        continue;
      }

      // Data frames (0x01 text, 0x02 binary, 0x00 continuation)
      if (opcode === 0x01 || opcode === 0x02) {
        if (fin) {
          if (opcode === 0x01) {
            dispatchJsonMessage(payload.toString('utf8'));
          }
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragTotalLen = payload.length;
        }
      } else if (opcode === 0x00) {
        if (fragOpcode === 0) {
          cleanupAll();
          return;
        }
        fragTotalLen += payload.length;
        if (fragTotalLen > MAX_WS_PAYLOAD) {
          cleanupAll();
          return;
        }
        fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(fragChunks, fragTotalLen);
          const completedOpcode = fragOpcode;
          fragOpcode = 0;
          fragChunks = [];
          fragTotalLen = 0;
          if (completedOpcode === 0x01) {
            dispatchJsonMessage(full.toString('utf8'));
          }
        }
      } else {
        // Unsupported opcode
        cleanupAll();
        return;
      }
    }
  };

  wsSocket.on('data', (chunk) => {
    if (state.closed) return;
    rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);
    processFrames();
  });

  wsSocket.on('close', cleanupAll);
  wsSocket.on('end', cleanupAll);
  wsSocket.on('error', cleanupAll);

  if (rxBuf.length > 0) {
    processFrames();
  }
}

function main() {
  const config = parseArgs(process.argv.slice(2));

  const server = http.createServer((req, res) => {
    setCorsAndPnaHeaders(res);

    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'Content-Length': '0' });
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/health') {
      const body = JSON.stringify({
        ok: true,
        service: 'kali-net-relay',
        version: VERSION,
        engine: 'node',
        capabilities: ['tcp', 'udp', 'icmp', 'pna', 'static-ui'],
      });
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
      });
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(body);
      }
      return;
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      void serveStaticFile(req, res, pathname, config.staticDir);
      return;
    }

    res.writeHead(405, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Method Not Allowed' }));
  });

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {
      try {
        socket.destroy();
      } catch {
        // ignore
      }
    });

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    if (pathname !== '/tunnel' && pathname !== '/' && pathname !== '/tunnel/') {
      socket.write(
        'HTTP/1.1 404 Not Found\r\n' +
          'Access-Control-Allow-Origin: *\r\n' +
          'Access-Control-Allow-Private-Network: true\r\n' +
          'Connection: close\r\n\r\n'
      );
      socket.destroy();
      return;
    }

    if (config.token) {
      const queryToken = parsedUrl.searchParams.get('token') || '';
      const authHeader = req.headers['authorization'] || '';
      const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (queryToken !== config.token && bearerToken !== config.token) {
        socket.write(
          'HTTP/1.1 401 Unauthorized\r\n' +
            'Access-Control-Allow-Origin: *\r\n' +
            'Access-Control-Allow-Private-Network: true\r\n' +
            'Connection: close\r\n\r\n'
        );
        socket.destroy();
        return;
      }
    }

    const wsKey = (req.headers['sec-websocket-key'] || '').trim();
    const upgradeHeader = (req.headers['upgrade'] || '').toLowerCase();
    if (!wsKey || !upgradeHeader.includes('websocket')) {
      socket.write(
        'HTTP/1.1 400 Bad Request\r\n' +
          'Access-Control-Allow-Origin: *\r\n' +
          'Access-Control-Allow-Private-Network: true\r\n' +
          'Connection: close\r\n\r\n'
      );
      socket.destroy();
      return;
    }

    const acceptKey = crypto
      .createHash('sha1')
      .update(wsKey + WS_GUID, 'utf8')
      .digest('base64');

    const responseHeaders = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${acceptKey}`,
      'Access-Control-Allow-Origin: *',
      'Access-Control-Allow-Private-Network: true',
      '\r\n',
    ].join('\r\n');

    socket.write(responseHeaders);
    handleTunnelConnection(socket, head, config);
  });

  const onListening = () => {
    const displayHost = config.host || 'localhost';
    const staticExists = fs.existsSync(config.staticDir);
    console.log(
      `[kali-net-relay] v${VERSION} (node) listening on http://${displayHost}:${config.port}`
    );
    console.log(
      `[kali-net-relay] WebSocket tunnel: ws://${displayHost}:${config.port}/tunnel (LAN/private: ${config.allowLan ? 'allowed' : 'blocked'}, auth: ${config.token ? 'token' : 'open'}, static-ui: ${staticExists ? config.staticDir : 'not built'})`
    );
  };
  if (config.host) {
    server.listen(config.port, config.host, onListening);
  } else {
    server.listen(config.port, onListening);
  }

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 500).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main();
