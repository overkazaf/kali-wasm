import type {
  KernelClientInterface,
  NetBackendMode,
  NetRouterStatus,
  VirtualHttpRequest,
} from '../types/os';
import { decodeDnsWireName, formatIpv4, formatMac } from './eth-dissector';

export const GATEWAY_IP_STR = '10.0.2.2';
export const GATEWAY_IP = new Uint8Array([10, 0, 2, 2]);
export const GATEWAY_MAC_STR = '52:54:00:12:34:56';
export const GATEWAY_MAC = new Uint8Array([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

export const DNS_IP_STR = '10.0.2.3';
export const DNS_IP = new Uint8Array([10, 0, 2, 3]);
export const DNS_MAC_STR = '52:54:00:12:34:53';
export const DNS_MAC = new Uint8Array([0x52, 0x54, 0x00, 0x12, 0x34, 0x53]);

export const VM_IP_STR = '10.0.2.15';
export const VM_IP = new Uint8Array([10, 0, 2, 15]);
export const SUBNET_MASK = new Uint8Array([255, 255, 255, 0]);
export const BROADCAST_MAC = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
export const BROADCAST_IP = new Uint8Array([255, 255, 255, 255]);

export const DEFAULT_PUBLIC_WSS_URL = 'wss://relay.widgetry.org/';

function detectDefaultLocalRelayUrl(): string {
  if (typeof window !== 'undefined' && window.location) {
    const h = window.location.hostname;
    if ((h === 'localhost' || h === '127.0.0.1') && window.location.port === '8787') {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${proto}//${window.location.host}/tunnel`;
    }
  }
  return 'ws://localhost:8787/tunnel';
}

export const DEFAULT_LOCAL_RELAY_URL = detectDefaultLocalRelayUrl();

const TCP_FIN = 0x01;
const TCP_SYN = 0x02;
const TCP_RST = 0x04;
const TCP_PSH = 0x08;
const TCP_ACK = 0x10;

const TCP_MSS = 1400;
const L2_MESH_CHANNEL = 'kali-wasm-l2-mesh';

const LOCAL_DNS_RECORDS: Record<string, Uint8Array> = {
  'gw.corp.local': new Uint8Array([10, 13, 37, 1]),
  'web01.corp.local': new Uint8Array([10, 13, 37, 10]),
  'db01.corp.local': new Uint8Array([10, 13, 37, 20]),
  'dc01.corp.local': new Uint8Array([10, 13, 37, 30]),
  'vault.ctf.local': new Uint8Array([10, 13, 37, 99]),
  kali: new Uint8Array([10, 0, 2, 15]),
  'kali.local': new Uint8Array([10, 0, 2, 15]),
  'kali.corp.local': new Uint8Array([10, 0, 2, 15]),
  'gateway.local': new Uint8Array([10, 0, 2, 2]),
  'host.kali.internal': new Uint8Array([10, 0, 2, 2]),
  'host.docker.internal': new Uint8Array([10, 0, 2, 2]),
  localhost: new Uint8Array([127, 0, 0, 1]),
};

const LOCAL_PTR_RECORDS: Record<string, string> = {
  '1.37.13.10.in-addr.arpa': 'gw.corp.local',
  '10.37.13.10.in-addr.arpa': 'web01.corp.local',
  '20.37.13.10.in-addr.arpa': 'db01.corp.local',
  '30.37.13.10.in-addr.arpa': 'dc01.corp.local',
  '99.37.13.10.in-addr.arpa': 'vault.ctf.local',
  '2.2.0.10.in-addr.arpa': 'gateway.local',
  '15.2.0.10.in-addr.arpa': 'kali.corp.local',
};

const CYBER_RANGE_ICMP_HOSTS = new Set([
  '10.13.37.1',
  '10.13.37.2',
  '10.13.37.10',
  '10.13.37.20',
  '10.13.37.30',
  '10.13.37.99',
]);

const CYBER_RANGE_OPEN_PORTS: Record<string, Set<number>> = {
  '10.13.37.1': new Set([22, 53, 80, 161]),
  '10.13.37.10': new Set([80, 443, 8080]),
  '10.13.37.20': new Set([22, 5432, 6379]),
  '10.13.37.30': new Set([88, 135, 389, 445, 3389]),
  '10.13.37.99': new Set([22, 31337]),
};

const REDIS_KV_STORE: Record<string, string> = {
  vault_hint: 'KALI-VAULT-7F9A-2026',
  admin_hash: '5f4dcc3b5aa765d61d8327deb882cf99',
  session_env: 'production-corp-db01',
};

type TcpRouteKind = 'cyber-range' | 'relay' | 'wasm-http80';
type TcpFlowState = 'CONNECTING_RELAY' | 'SYN_RECEIVED' | 'ESTABLISHED' | 'LAST_ACK';

interface TcpFlow {
  key: string;
  route: TcpRouteKind;
  state: TcpFlowState;
  clientIp: Uint8Array;
  clientIpStr: string;
  clientPort: number;
  clientMac: Uint8Array;
  serverIp: Uint8Array;
  serverIpStr: string;
  serverPort: number;
  serverMac: Uint8Array;
  clientNextSeq: number;
  serverSeq: number;
  rxBuffer: Uint8Array;
  greetingSent: boolean;
  clientClosed: boolean;
  serverClosed: boolean;
  pendingAsync: boolean;
  relayFlowId?: number;
  cleanupTimer?: ReturnType<typeof setTimeout>;
  createdAt: number;
}

interface UdpNatEntry {
  origDstIp: Uint8Array;
  origDstPort: number;
  srcMac: Uint8Array;
  vmIp: Uint8Array;
  vmMac: Uint8Array;
  createdAt: number;
}

interface PendingIcmpPing {
  id: number;
  seq: number;
  dstIp: Uint8Array;
  vmIp: Uint8Array;
  vmMac: Uint8Array;
  payload: Uint8Array;
  createdAt: number;
}

type RelayToClientMsg =
  | { type: 'hello'; version: string; engine: string; capabilities: string[] }
  | { type: 'tcp_opened'; flowId: number; localAddr?: string }
  | {
      type: 'tcp_error';
      flowId: number;
      code: 'refused' | 'timeout' | 'unreachable';
      message: string;
    }
  | { type: 'tcp_data'; flowId: number; dataB64: string }
  | { type: 'tcp_closed'; flowId: number; rst?: boolean }
  | { type: 'udp_recv'; srcPort: number; host: string; port: number; dataB64: string }
  | {
      type: 'icmp_pong';
      id: number;
      seq: number;
      host: string;
      rttMs: number;
      ttl: number;
      alive: boolean;
    };

type MeshMessage =
  | { type: 'presence'; peerId: string; mac: string; ts: number }
  | { type: 'presence-ack'; peerId: string; mac: string; ts: number }
  | { type: 'leave'; peerId: string }
  | { type: 'frame'; peerId: string; frame: Uint8Array | number[] };

function u32(n: number): number {
  return n >>> 0;
}

function readU16BE(buf: Uint8Array, offset: number): number {
  return ((buf[offset] << 8) | buf[offset + 1]) >>> 0;
}

function writeU16BE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 8) & 0xff;
  buf[offset + 1] = val & 0xff;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) |
      (buf[offset + 1] << 16) |
      (buf[offset + 2] << 8) |
      buf[offset + 3]) >>>
    0
  );
}

function writeU32BE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

export function parseIpv4Bytes(ipStr: string): Uint8Array | null {
  const parts = ipStr.trim().split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

export function parseMacBytes(macStr: string): Uint8Array | null {
  const parts = macStr.trim().split(':');
  if (parts.length !== 6) return null;
  const out = new Uint8Array(6);
  for (let i = 0; i < 6; i++) {
    const n = parseInt(parts[i], 16);
    if (Number.isNaN(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function macEquals(a: Uint8Array, b: Uint8Array): boolean {
  return (
    a[0] === b[0] &&
    a[1] === b[1] &&
    a[2] === b[2] &&
    a[3] === b[3] &&
    a[4] === b[4] &&
    a[5] === b[5]
  );
}

function ipEquals(a: Uint8Array, b: Uint8Array): boolean {
  return a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3];
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return new Uint8Array(b);
  if (b.length === 0) return a;
  const merged = new Uint8Array(a.length + b.length);
  merged.set(a, 0);
  merged.set(b, a.length);
  return merged;
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(bytes.length, i + chunkSize));
    for (let j = 0; j < slice.length; j++) {
      bin += String.fromCharCode(slice[j]);
    }
  }
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function rfc1071Checksum(
  buf: Uint8Array,
  offset = 0,
  length = buf.length - offset,
  initialSum = 0
): number {
  let sum = initialSum >>> 0;
  const end = offset + length;
  let i = offset;
  while (i + 1 < end) {
    sum += (buf[i] << 8) | buf[i + 1];
    i += 2;
  }
  if (i < end) {
    sum += buf[i] << 8;
  }
  while (sum >>> 16) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return ~sum & 0xffff;
}

function ipv4PseudoHeaderSum(
  srcIp: Uint8Array,
  dstIp: Uint8Array,
  proto: number,
  l4Len: number
): number {
  let sum = 0;
  sum += (srcIp[0] << 8) | srcIp[1];
  sum += (srcIp[2] << 8) | srcIp[3];
  sum += (dstIp[0] << 8) | dstIp[1];
  sum += (dstIp[2] << 8) | dstIp[3];
  sum += proto & 0xff;
  sum += l4Len & 0xffff;
  return sum >>> 0;
}

function encodeDnsName(domain: string): Uint8Array {
  const clean = domain.replace(/\.$/, '').trim();
  if (!clean) return new Uint8Array([0]);
  const labels = clean.split('.');
  const bytes: number[] = [];
  for (const label of labels) {
    const len = Math.min(63, label.length);
    bytes.push(len);
    for (let i = 0; i < len; i++) {
      bytes.push(label.charCodeAt(i) & 0xff);
    }
  }
  bytes.push(0);
  return new Uint8Array(bytes);
}

function buildDnsWireReply(
  queryPayload: Uint8Array,
  questionEndOffset: number,
  rcode: number,
  answers: Array<{ type: number; ttl: number; rdata: Uint8Array }>
): Uint8Array {
  const txid = readU16BE(queryPayload, 0);
  const reqFlags = readU16BE(queryPayload, 2);
  const rd = reqFlags & 0x0100;
  // QR=1 (0x8000), AA=1 (0x0400), RD preserved, RA=1 (0x0080), RCODE
  const respFlags = 0x8000 | 0x0400 | rd | 0x0080 | (rcode & 0x0f);
  const questionSlice = queryPayload.subarray(12, questionEndOffset);

  let answerBytesLen = 0;
  for (const ans of answers) {
    // 2-byte compression pointer (0xc00c) + type(2) + class(2) + ttl(4) + rdlength(2) + rdata
    answerBytesLen += 12 + ans.rdata.length;
  }

  const out = new Uint8Array(12 + questionSlice.length + answerBytesLen);
  writeU16BE(out, 0, txid);
  writeU16BE(out, 2, respFlags);
  writeU16BE(out, 4, 1); // QDCOUNT = 1
  writeU16BE(out, 6, answers.length); // ANCOUNT
  writeU16BE(out, 8, 0); // NSCOUNT
  writeU16BE(out, 10, 0); // ARCOUNT
  out.set(questionSlice, 12);

  let offset = 12 + questionSlice.length;
  for (const ans of answers) {
    writeU16BE(out, offset, 0xc00c); // Pointer to QNAME at byte 12
    writeU16BE(out, offset + 2, ans.type);
    writeU16BE(out, offset + 4, 1); // CLASS IN
    writeU32BE(out, offset + 6, ans.ttl);
    writeU16BE(out, offset + 10, ans.rdata.length);
    out.set(ans.rdata, offset + 12);
    offset += 12 + ans.rdata.length;
  }

  return out;
}

function unrefIfPossible(handle: unknown): void {
  if (handle && typeof (handle as { unref?: () => void }).unref === 'function') {
    (handle as { unref: () => void }).unref();
  }
}

export class NetRouter {
  private readonly sendFrameToVm: (frame: Uint8Array) => void;
  private readonly kernel: KernelClientInterface;
  private readonly encoder = new TextEncoder();
  private readonly decoder = new TextDecoder('utf-8');

  private mode: NetBackendMode = 'wasm-nat';
  private publicWssUrl = DEFAULT_PUBLIC_WSS_URL;
  private localRelayUrl = DEFAULT_LOCAL_RELAY_URL;
  private wsConnected = false;
  private relayEngine?: string;
  private lastError?: string;

  private vmMacBytes: Uint8Array = new Uint8Array([0x00, 0x22, 0x15, 0x00, 0x00, 0x01]);
  private vmMacStr = '00:22:15:00:00:01';
  private ipIdCounter = 1;

  private txFrames = 0;
  private rxFrames = 0;
  private txBytes = 0;
  private rxBytes = 0;

  private readonly tcpFlows = new Map<string, TcpFlow>();
  private readonly relayIdToFlow = new Map<number, TcpFlow>();
  private nextRelayFlowId = 1;

  private readonly udpNatMap = new Map<string, UdpNatEntry>();
  private readonly pendingIcmpPings = new Map<string, PendingIcmpPing>();

  private publicSocket: WebSocket | null = null;
  private publicSendQueue: Uint8Array[] = [];
  private relaySocket: WebSocket | null = null;

  private readonly statusListeners = new Set<(status: NetRouterStatus) => void>();

  // Multi-tab BroadcastChannel L2 Mesh
  private readonly peerId =
    Math.random().toString(36).slice(2, 10) + '-' + Date.now().toString(36);
  private meshChannel: BroadcastChannel | null = null;
  private readonly meshPeers = new Map<string, { mac: string; lastSeen: number }>();
  private meshTimer: ReturnType<typeof setInterval> | null = null;

  constructor(sendFrameToVm: (frame: Uint8Array) => void, kernel: KernelClientInterface) {
    this.sendFrameToVm = sendFrameToVm;
    this.kernel = kernel;
    this.initL2Mesh();
  }

  private initL2Mesh(): void {
    if (typeof BroadcastChannel === 'undefined') return;
    try {
      const ch = new BroadcastChannel(L2_MESH_CHANNEL);
      unrefIfPossible(ch);
      this.meshChannel = ch;

      ch.onmessage = (ev: MessageEvent<MeshMessage>) => {
        const msg = ev.data;
        if (!msg || typeof msg !== 'object' || msg.peerId === this.peerId) return;

        if (msg.type === 'presence' || msg.type === 'presence-ack') {
          const prevSize = this.meshPeers.size;
          const isNew = !this.meshPeers.has(msg.peerId);
          this.meshPeers.set(msg.peerId, { mac: msg.mac, lastSeen: Date.now() });
          if (msg.type === 'presence' && isNew) {
            this.postMeshMessage({
              type: 'presence-ack',
              peerId: this.peerId,
              mac: this.vmMacStr,
              ts: Date.now(),
            });
          }
          if (this.meshPeers.size !== prevSize) {
            this.notifyStatusChange();
          }
          return;
        }

        if (msg.type === 'leave') {
          if (this.meshPeers.delete(msg.peerId)) {
            this.notifyStatusChange();
          }
          return;
        }

        if (msg.type === 'frame' && msg.frame) {
          this.meshPeers.set(msg.peerId, {
            mac: this.meshPeers.get(msg.peerId)?.mac ?? '',
            lastSeen: Date.now(),
          });
          const raw =
            msg.frame instanceof Uint8Array ? msg.frame : new Uint8Array(msg.frame);
          if (raw.length < 14) return;
          const isBroadcast = macEquals(raw, BROADCAST_MAC);
          const isMulticast = (raw[0] & 0x01) === 1;
          const isForOurVm = macEquals(raw, this.vmMacBytes);
          if (isBroadcast || isMulticast || isForOurVm) {
            this.emitToVm(new Uint8Array(raw));
          }
        }
      };

      this.postMeshMessage({
        type: 'presence',
        peerId: this.peerId,
        mac: this.vmMacStr,
        ts: Date.now(),
      });

      this.meshTimer = setInterval(() => {
        const now = Date.now();
        let changed = false;
        for (const [id, info] of this.meshPeers) {
          if (now - info.lastSeen > 16000) {
            this.meshPeers.delete(id);
            changed = true;
          }
        }
        this.postMeshMessage({
          type: 'presence',
          peerId: this.peerId,
          mac: this.vmMacStr,
          ts: now,
        });
        this.pruneStaleNatEntries(now);
        if (changed) {
          this.notifyStatusChange();
        }
      }, 5000);
      unrefIfPossible(this.meshTimer);
    } catch {
      // BroadcastChannel unavailable in restricted sandbox
    }
  }

  private postMeshMessage(msg: MeshMessage): void {
    try {
      this.meshChannel?.postMessage(msg);
    } catch {
      // Ignore closed channel errors
    }
  }

  private pruneStaleNatEntries(now: number): void {
    for (const [k, v] of this.udpNatMap) {
      if (now - v.createdAt > 30000) {
        this.udpNatMap.delete(k);
      }
    }
    for (const [k, v] of this.pendingIcmpPings) {
      if (now - v.createdAt > 15000) {
        this.pendingIcmpPings.delete(k);
      }
    }
  }

  destroy(): void {
    this.closeSockets();
    for (const flow of this.tcpFlows.values()) {
      if (flow.cleanupTimer) clearTimeout(flow.cleanupTimer);
    }
    this.tcpFlows.clear();
    this.relayIdToFlow.clear();
    if (this.meshTimer) {
      clearInterval(this.meshTimer);
      this.meshTimer = null;
    }
    if (this.meshChannel) {
      this.postMeshMessage({ type: 'leave', peerId: this.peerId });
      try {
        this.meshChannel.close();
      } catch {
        // Ignore
      }
      this.meshChannel = null;
    }
  }

  setVmMac(macStr: string): void {
    const parsed = parseMacBytes(macStr);
    if (!parsed) return;
    this.vmMacBytes = parsed;
    this.vmMacStr = formatMac(parsed, 0);
    this.notifyStatusChange();
  }

  getStatus(): NetRouterStatus {
    const activeRelayUrl =
      this.mode === 'public-wss'
        ? this.publicWssUrl
        : this.mode === 'local-relay'
          ? this.localRelayUrl
          : this.localRelayUrl;

    return {
      mode: this.mode,
      connected: this.mode === 'wasm-nat' ? true : this.wsConnected,
      relayUrl: activeRelayUrl,
      vmIp: VM_IP_STR,
      gatewayIp: GATEWAY_IP_STR,
      dnsIp: DNS_IP_STR,
      macAddress: this.vmMacStr,
      txFrames: this.txFrames,
      rxFrames: this.rxFrames,
      txBytes: this.txBytes,
      rxBytes: this.rxBytes,
      activeTcpFlows: this.tcpFlows.size,
      broadcastPeers: this.meshPeers.size,
      relayEngine:
        this.mode === 'wasm-nat'
          ? 'wasm-nat'
          : this.relayEngine,
      lastError: this.lastError,
    };
  }

  onStatusChange(listener: (status: NetRouterStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  private notifyStatusChange(): void {
    const snap = this.getStatus();
    for (const listener of this.statusListeners) {
      try {
        listener(snap);
      } catch {
        // Keep router resilient against UI listener exceptions
      }
    }
  }

  private closeSockets(): void {
    if (this.publicSocket) {
      this.publicSocket.onopen = null;
      this.publicSocket.onmessage = null;
      this.publicSocket.onerror = null;
      this.publicSocket.onclose = null;
      try {
        this.publicSocket.close();
      } catch {
        // Ignore
      }
      this.publicSocket = null;
    }
    this.publicSendQueue = [];

    if (this.relaySocket) {
      this.relaySocket.onopen = null;
      this.relaySocket.onmessage = null;
      this.relaySocket.onerror = null;
      this.relaySocket.onclose = null;
      try {
        this.relaySocket.close();
      } catch {
        // Ignore
      }
      this.relaySocket = null;
    }

    // Abort any relay-backed TCP flows cleanly
    for (const [key, flow] of this.tcpFlows) {
      if (flow.route === 'relay') {
        if (flow.cleanupTimer) clearTimeout(flow.cleanupTimer);
        this.tcpFlows.delete(key);
      }
    }
    this.relayIdToFlow.clear();
  }

  async setMode(mode: NetBackendMode, customRelayUrl?: string): Promise<NetRouterStatus> {
    this.closeSockets();
    this.mode = mode;
    this.wsConnected = false;
    this.relayEngine = undefined;
    this.lastError = undefined;

    if (mode === 'wasm-nat') {
      if (customRelayUrl && customRelayUrl.trim()) {
        this.localRelayUrl = customRelayUrl.trim();
      }
      this.relayEngine = 'wasm-nat';
      this.notifyStatusChange();
      return this.getStatus();
    }

    if (mode === 'public-wss') {
      if (customRelayUrl && customRelayUrl.trim()) {
        this.publicWssUrl = customRelayUrl.trim();
      }
      await this.connectPublicWss(this.publicWssUrl);
      this.notifyStatusChange();
      return this.getStatus();
    }

    // mode === 'local-relay'
    if (customRelayUrl && customRelayUrl.trim()) {
      this.localRelayUrl = customRelayUrl.trim();
    }
    await this.connectLocalRelay(this.localRelayUrl);
    this.notifyStatusChange();
    return this.getStatus();
  }

  private connectPublicWss(url: string): Promise<void> {
    if (typeof WebSocket === 'undefined') {
      this.lastError = 'WebSocket runtime is not available in this environment';
      return Promise.resolve();
    }

    return new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const timer = setTimeout(() => {
        if (!this.wsConnected && !this.lastError) {
          this.lastError = `Connection timed out connecting to ${url}`;
        }
        finish();
      }, 3000);
      unrefIfPossible(timer);

      try {
        const ws = new WebSocket(url);
        ws.binaryType = 'arraybuffer';
        this.publicSocket = ws;

        ws.onopen = () => {
          if (this.publicSocket !== ws) return;
          this.wsConnected = true;
          this.relayEngine = 'public-wss-l2';
          this.lastError = undefined;
          for (const frame of this.publicSendQueue) {
            try {
              ws.send(frame);
            } catch {
              // Ignore
            }
          }
          this.publicSendQueue = [];
          this.notifyStatusChange();
          finish();
        };

        ws.onmessage = async (ev: MessageEvent) => {
          if (this.publicSocket !== ws) return;
          if (ev.data instanceof ArrayBuffer) {
            this.emitToVm(new Uint8Array(ev.data));
          } else if (ArrayBuffer.isView(ev.data)) {
            this.emitToVm(
              new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength)
            );
          } else if (typeof Blob !== 'undefined' && ev.data instanceof Blob) {
            const buf = await ev.data.arrayBuffer();
            if (this.publicSocket === ws) {
              this.emitToVm(new Uint8Array(buf));
            }
          }
        };

        ws.onerror = () => {
          if (this.publicSocket !== ws) return;
          this.wsConnected = false;
          this.lastError = `Failed to connect to public L2 relay ${url}`;
          this.notifyStatusChange();
          finish();
        };

        ws.onclose = () => {
          if (this.publicSocket !== ws) return;
          this.wsConnected = false;
          this.notifyStatusChange();
          finish();
        };
      } catch (err) {
        this.wsConnected = false;
        this.lastError = err instanceof Error ? err.message : String(err);
        finish();
      }
    });
  }

  private connectLocalRelay(url: string): Promise<void> {
    if (typeof WebSocket === 'undefined') {
      this.lastError = 'WebSocket runtime is not available in this environment';
      return Promise.resolve();
    }

    return new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const timer = setTimeout(() => {
        if (!this.wsConnected && !this.lastError) {
          this.lastError = `Relay unreachable at ${url} (Cyber Range NAT remains active)`;
        }
        finish();
      }, 2500);
      unrefIfPossible(timer);

      try {
        const ws = new WebSocket(url);
        this.relaySocket = ws;

        ws.onopen = () => {
          if (this.relaySocket !== ws) return;
          this.wsConnected = true;
          this.lastError = undefined;
          this.notifyStatusChange();
          // Give relay 150ms to send its initial 'hello' frame before resolving setMode()
          const helloWait = setTimeout(finish, 150);
          unrefIfPossible(helloWait);
        };

        ws.onmessage = (ev: MessageEvent) => {
          if (this.relaySocket !== ws) return;
          const text =
            typeof ev.data === 'string'
              ? ev.data
              : ev.data instanceof ArrayBuffer
                ? this.decoder.decode(new Uint8Array(ev.data))
                : '';
          if (!text) return;
          try {
            const msg = JSON.parse(text) as RelayToClientMsg;
            this.handleRelayMessage(msg);
            if (msg.type === 'hello') {
              finish();
            }
          } catch {
            // Ignore malformed relay frame
          }
        };

        ws.onerror = () => {
          if (this.relaySocket !== ws) return;
          this.wsConnected = false;
          this.lastError = `Kali-Net-Relay connection failed at ${url} — start kali-net-relay on host`;
          this.notifyStatusChange();
          finish();
        };

        ws.onclose = () => {
          if (this.relaySocket !== ws) return;
          this.wsConnected = false;
          this.notifyStatusChange();
          finish();
        };
      } catch (err) {
        this.wsConnected = false;
        this.lastError = err instanceof Error ? err.message : String(err);
        finish();
      }
    });
  }

  async testRelayHealth(
    relayWsUrl: string
  ): Promise<{ ok: boolean; engine?: string; latencyMs: number; error?: string }> {
    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      const parsed = new URL(relayWsUrl.trim());
      if (parsed.protocol === 'ws:') parsed.protocol = 'http:';
      else if (parsed.protocol === 'wss:') parsed.protocol = 'https:';

      if (/\/tunnel\/?$/.test(parsed.pathname)) {
        parsed.pathname = parsed.pathname.replace(/\/tunnel\/?$/, '/health');
      } else if (!parsed.pathname.endsWith('/health')) {
        parsed.pathname = parsed.pathname.replace(/\/$/, '') + '/health';
      }
      parsed.search = '';

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      unrefIfPossible(timer);

      try {
        const resp = await fetch(parsed.toString(), {
          method: 'GET',
          headers: { accept: 'application/json' },
          signal: controller.signal,
        });
        const latencyMs = Math.max(
          1,
          Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
        );
        if (!resp.ok) {
          return {
            ok: false,
            latencyMs,
            error: `HTTP ${resp.status} ${resp.statusText}`,
          };
        }
        const body = (await resp.json()) as {
          ok?: boolean;
          engine?: string;
          version?: string;
        };
        return {
          ok: Boolean(body.ok),
          engine: body.engine
            ? body.version
              ? `${body.engine} v${body.version}`
              : body.engine
            : 'relay',
          latencyMs,
        };
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      const latencyMs = Math.max(
        1,
        Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
      );
      return {
        ok: false,
        latencyMs,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private sendRelayJson(payload: Record<string, unknown>): boolean {
    if (
      this.mode !== 'local-relay' ||
      !this.relaySocket ||
      this.relaySocket.readyState !== 1
    ) {
      return false;
    }
    try {
      this.relaySocket.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  private emitToVm(frame: Uint8Array): void {
    this.rxFrames++;
    this.rxBytes += frame.length;
    this.sendFrameToVm(frame);
  }

  handleOutboundFrame(frame: Uint8Array): void {
    if (frame.length < 14) return;

    this.txFrames++;
    this.txBytes += frame.length;

    // Learn VM MAC dynamically from Ethernet source MAC (provided it's unicast)
    if ((frame[6] & 0x01) === 0 && !macEquals(frame.subarray(6, 12), this.vmMacBytes)) {
      this.vmMacBytes = new Uint8Array(frame.subarray(6, 12));
      this.vmMacStr = formatMac(this.vmMacBytes, 0);
    }

    // Multi-Tab L2 Mesh forwarding for LAN broadcast / peer-to-peer subnet frames
    this.forwardToL2MeshIfApplicable(frame);

    // Mode 2: Public binary L2 WebSocket switch
    if (this.mode === 'public-wss') {
      if (this.publicSocket && this.publicSocket.readyState === 1) {
        try {
          this.publicSocket.send(frame);
        } catch {
          // Ignore transient WS send error
        }
      } else if (this.publicSendQueue.length < 32) {
        this.publicSendQueue.push(new Uint8Array(frame));
      }
      return;
    }

    // Mode 1 (wasm-nat) & Mode 3 (local-relay): User-space L2/L3 Gateway & NAT
    const etherType = readU16BE(frame, 12);
    if (etherType === 0x0806) {
      this.handleArp(frame);
    } else if (etherType === 0x0800) {
      this.handleIpv4(frame);
    }
  }

  private forwardToL2MeshIfApplicable(frame: Uint8Array): void {
    if (!this.meshChannel) return;
    const isBroadcast = macEquals(frame, BROADCAST_MAC);
    // Do not echo gateway/DNS unicast traffic onto the L2 mesh
    if (macEquals(frame, GATEWAY_MAC) || macEquals(frame, DNS_MAC)) {
      return;
    }

    const etherType = readU16BE(frame, 12);
    if (etherType === 0x0806 && frame.length >= 42) {
      const tpa0 = frame[38];
      const tpa1 = frame[39];
      const tpa2 = frame[40];
      const tpa3 = frame[41];
      // Skip ARP requests specifically asking for Gateway (10.0.2.2), DNS (10.0.2.3), or Cyber Range (10.13.37.*)
      if (tpa0 === 10 && tpa1 === 0 && tpa2 === 2 && (tpa3 === 2 || tpa3 === 3)) return;
      if (tpa0 === 10 && tpa1 === 13 && tpa2 === 37) return;
      if ((tpa0 === 10 && tpa1 === 0 && tpa2 === 2) || (tpa0 === 10 && tpa1 === 5 && tpa2 === 0)) {
        this.postMeshMessage({ type: 'frame', peerId: this.peerId, frame: new Uint8Array(frame) });
      }
      return;
    }

    if (etherType === 0x0800 && frame.length >= 34) {
      const d0 = frame[30];
      const d1 = frame[31];
      const d2 = frame[32];
      const d3 = frame[33];
      if (d0 === 10 && d1 === 0 && d2 === 2 && (d3 === 2 || d3 === 3)) return;
      const inLan =
        isBroadcast ||
        (d0 === 10 && d1 === 0 && d2 === 2) ||
        (d0 === 10 && d1 === 5 && d2 === 0);
      if (inLan && this.meshPeers.size > 0) {
        this.postMeshMessage({ type: 'frame', peerId: this.peerId, frame: new Uint8Array(frame) });
      }
    }
  }

  // ============================================================================
  // Layer 2: ARP Responder (Gateway 10.0.2.2, DNS 10.0.2.3, Proxy-ARP 10.13.37.*)
  // ============================================================================
  private handleArp(frame: Uint8Array): void {
    if (frame.length < 42) return;
    const htype = readU16BE(frame, 14);
    const ptype = readU16BE(frame, 16);
    const oper = readU16BE(frame, 20);
    if (htype !== 1 || ptype !== 0x0800 || oper !== 1) return;

    const reqSha = frame.subarray(22, 28);
    const reqSpa = frame.subarray(28, 32);
    const reqTpa = frame.subarray(38, 42);

    let replyMac: Uint8Array | null = null;
    if (ipEquals(reqTpa, GATEWAY_IP)) {
      replyMac = GATEWAY_MAC;
    } else if (ipEquals(reqTpa, DNS_IP)) {
      replyMac = DNS_MAC;
    } else if (reqTpa[0] === 10 && reqTpa[1] === 13 && reqTpa[2] === 37) {
      // Proxy-ARP for local-subnet Cyber Range requests
      replyMac = GATEWAY_MAC;
    }

    if (!replyMac) return;

    const reply = new Uint8Array(42);
    // Ethernet header
    reply.set(reqSha, 0);
    reply.set(replyMac, 6);
    writeU16BE(reply, 12, 0x0806);
    // ARP payload
    writeU16BE(reply, 14, 1); // Ethernet
    writeU16BE(reply, 16, 0x0800); // IPv4
    reply[18] = 6;
    reply[19] = 4;
    writeU16BE(reply, 20, 2); // ARP Reply
    reply.set(replyMac, 22); // Sender MAC
    reply.set(reqTpa, 28); // Sender IP
    reply.set(reqSha, 32); // Target MAC
    reply.set(reqSpa, 38); // Target IP

    this.emitToVm(reply);
  }

  // ============================================================================
  // Layer 3: IPv4 Packet Builder & Dispatcher
  // ============================================================================
  private nextIpId(): number {
    this.ipIdCounter = (this.ipIdCounter + 1) & 0xffff;
    return this.ipIdCounter;
  }

  private buildIpv4EthernetFrame(
    srcMac: Uint8Array,
    dstMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    protocol: number,
    ttl: number,
    l4Payload: Uint8Array
  ): Uint8Array {
    const ipTotalLen = 20 + l4Payload.length;
    const frame = new Uint8Array(14 + ipTotalLen);

    // Ethernet II header
    frame.set(dstMac, 0);
    frame.set(srcMac, 6);
    writeU16BE(frame, 12, 0x0800);

    // IPv4 header (20 bytes)
    frame[14] = 0x45; // Version 4, IHL 5
    frame[15] = 0x00; // DSCP / ECN
    writeU16BE(frame, 16, ipTotalLen);
    writeU16BE(frame, 18, this.nextIpId());
    writeU16BE(frame, 20, 0x4000); // Don't Fragment
    frame[22] = ttl & 0xff;
    frame[23] = protocol & 0xff;
    writeU16BE(frame, 24, 0x0000); // Checksum placeholder
    frame.set(srcIp, 26);
    frame.set(dstIp, 30);

    const ipCsum = rfc1071Checksum(frame, 14, 20);
    writeU16BE(frame, 24, ipCsum);

    frame.set(l4Payload, 34);
    return frame;
  }

  private handleIpv4(frame: Uint8Array): void {
    if (frame.length < 34) return;
    const verIhl = frame[14];
    if (verIhl >>> 4 !== 4) return;
    const ihl = (verIhl & 0x0f) * 4;
    if (ihl < 20 || frame.length < 14 + ihl) return;

    const totalLen = readU16BE(frame, 16);
    if (totalLen < ihl) return;
    const ipEnd = Math.min(frame.length, 14 + totalLen);
    const ipProto = frame[23];
    const srcMac = new Uint8Array(frame.subarray(6, 12));
    const srcIp = new Uint8Array(frame.subarray(26, 30));
    const dstIp = new Uint8Array(frame.subarray(30, 34));
    const l4 = frame.subarray(14 + ihl, ipEnd);

    if (ipProto === 1) {
      this.handleIcmp(srcMac, srcIp, dstIp, l4);
    } else if (ipProto === 17) {
      this.handleUdp(srcMac, srcIp, dstIp, l4);
    } else if (ipProto === 6) {
      this.handleTcp(srcMac, srcIp, dstIp, l4);
    }
  }

  // ============================================================================
  // ICMP Echo Responder & Relay Tunnel Forwarder
  // ============================================================================
  private handleIcmp(
    vmMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    icmp: Uint8Array
  ): void {
    if (icmp.length < 8) return;
    const icmpType = icmp[0];
    const icmpCode = icmp[1];
    if (icmpType !== 8 || icmpCode !== 0) return; // Only Echo Request

    const id = readU16BE(icmp, 4);
    const seq = readU16BE(icmp, 6);
    const echoData = icmp.subarray(8);
    const dstIpStr = formatIpv4(dstIp, 0);

    const isLocalOrCyberRange =
      dstIpStr === GATEWAY_IP_STR ||
      dstIpStr === DNS_IP_STR ||
      dstIpStr === VM_IP_STR ||
      CYBER_RANGE_ICMP_HOSTS.has(dstIpStr);

    if (isLocalOrCyberRange) {
      const srcMac = dstIpStr === DNS_IP_STR ? DNS_MAC : GATEWAY_MAC;
      this.sendIcmpEchoReply(srcMac, vmMac, dstIp, srcIp, id, seq, 64, echoData);
      return;
    }

    if (this.mode === 'local-relay' && this.wsConnected) {
      const key = `${id}:${seq}:${dstIpStr}`;
      this.pendingIcmpPings.set(key, {
        id,
        seq,
        dstIp: new Uint8Array(dstIp),
        vmIp: new Uint8Array(srcIp),
        vmMac: new Uint8Array(vmMac),
        payload: new Uint8Array(echoData),
        createdAt: Date.now(),
      });
      this.sendRelayJson({
        type: 'icmp_ping',
        id,
        seq,
        host: dstIpStr,
      });
    }
  }

  private sendIcmpEchoReply(
    srcMac: Uint8Array,
    dstMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    id: number,
    seq: number,
    ttl: number,
    echoData: Uint8Array
  ): void {
    const reply = new Uint8Array(8 + echoData.length);
    reply[0] = 0; // Echo Reply
    reply[1] = 0; // Code 0
    writeU16BE(reply, 2, 0);
    writeU16BE(reply, 4, id);
    writeU16BE(reply, 6, seq);
    reply.set(echoData, 8);

    const csum = rfc1071Checksum(reply, 0, reply.length);
    writeU16BE(reply, 2, csum);

    const frame = this.buildIpv4EthernetFrame(srcMac, dstMac, srcIp, dstIp, 1, ttl, reply);
    this.emitToVm(frame);
  }

  // ============================================================================
  // UDP: DHCPv4 Server (67/68), DNS Resolver (53), SNMP (161), Relay UDP
  // ============================================================================
  private sendUdpFrame(
    srcMac: Uint8Array,
    dstMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    srcPort: number,
    dstPort: number,
    payload: Uint8Array,
    ttl = 64
  ): void {
    const udpLen = 8 + payload.length;
    const udp = new Uint8Array(udpLen);
    writeU16BE(udp, 0, srcPort);
    writeU16BE(udp, 2, dstPort);
    writeU16BE(udp, 4, udpLen);
    writeU16BE(udp, 6, 0);
    udp.set(payload, 8);

    const pseudo = ipv4PseudoHeaderSum(srcIp, dstIp, 17, udpLen);
    let csum = rfc1071Checksum(udp, 0, udpLen, pseudo);
    if (csum === 0) csum = 0xffff;
    writeU16BE(udp, 6, csum);

    const frame = this.buildIpv4EthernetFrame(srcMac, dstMac, srcIp, dstIp, 17, ttl, udp);
    this.emitToVm(frame);
  }

  private handleUdp(
    vmMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    udp: Uint8Array
  ): void {
    if (udp.length < 8) return;
    const srcPort = readU16BE(udp, 0);
    const dstPort = readU16BE(udp, 2);
    const declaredLen = readU16BE(udp, 4);
    const end = declaredLen >= 8 ? Math.min(udp.length, declaredLen) : udp.length;
    const payload = udp.subarray(8, end);

    // 1. DHCPv4 Server (UDP 68 -> 67)
    if (dstPort === 67 && (srcPort === 68 || srcPort === 0)) {
      this.handleDhcp(vmMac, payload);
      return;
    }

    // 2. DNS Resolver (UDP port 53)
    if (dstPort === 53) {
      void this.handleDnsQuery(vmMac, srcIp, dstIp, srcPort, payload);
      return;
    }

    // 3. Cyber Range Gateway UDP 161 (SNMP probe)
    const dstIpStr = formatIpv4(dstIp, 0);
    if (dstIpStr === '10.13.37.1' && dstPort === 161) {
      const snmpBanner = this.encoder.encode(
        'SNMPv2c public sysDescr="KaliCorp Edge Gateway Linux 6.8.12 gw.corp.local"'
      );
      this.sendUdpFrame(GATEWAY_MAC, vmMac, dstIp, srcIp, 161, srcPort, snmpBanner);
      return;
    }

    // 4. General UDP forwarding in local-relay mode
    if (this.mode === 'local-relay' && this.wsConnected && !dstIpStr.startsWith('10.13.37.')) {
      const natKey = `${srcPort}:${dstIpStr}:${dstPort}`;
      this.udpNatMap.set(natKey, {
        origDstIp: new Uint8Array(dstIp),
        origDstPort: dstPort,
        srcMac: GATEWAY_MAC,
        vmIp: new Uint8Array(srcIp),
        vmMac: new Uint8Array(vmMac),
        createdAt: Date.now(),
      });
      this.sendRelayJson({
        type: 'udp_send',
        srcPort,
        host: dstIpStr,
        port: dstPort,
        dataB64: toBase64(payload),
      });
    }
  }

  private handleDhcp(vmMac: Uint8Array, payload: Uint8Array): void {
    if (payload.length < 240) return;
    if (payload[0] !== 1) return; // BOOTREQUEST
    const magic = readU32BE(payload, 236);
    if (magic !== 0x63825363) return;

    let dhcpMsgType = 0;
    let idx = 240;
    while (idx < payload.length) {
      const opt = payload[idx++];
      if (opt === 255) break;
      if (opt === 0) continue;
      if (idx >= payload.length) break;
      const len = payload[idx++];
      if (opt === 53 && len >= 1 && idx < payload.length) {
        dhcpMsgType = payload[idx];
        break;
      }
      idx += len;
    }

    // 1 = DHCPDISCOVER -> 2 = DHCPOFFER; 3 = DHCPREQUEST -> 5 = DHCPACK
    const replyType = dhcpMsgType === 1 ? 2 : dhcpMsgType === 3 ? 5 : 0;
    if (replyType === 0) return;

    const flags = readU16BE(payload, 10);
    const clientChaddr = payload.subarray(28, 44);
    const clientMac =
      !macEquals(clientChaddr.subarray(0, 6), new Uint8Array(6))
        ? new Uint8Array(clientChaddr.subarray(0, 6))
        : vmMac;

    const resp = new Uint8Array(300);
    resp[0] = 2; // BOOTREPLY
    resp[1] = 1; // Ethernet
    resp[2] = 6; // Hardware addr len
    resp[3] = 0;
    resp.set(payload.subarray(4, 8), 4); // XID
    writeU16BE(resp, 8, 0);
    writeU16BE(resp, 10, flags);
    resp.set(VM_IP, 16); // yiaddr: 10.0.2.15
    resp.set(GATEWAY_IP, 20); // siaddr: 10.0.2.2
    resp.set(clientChaddr, 28); // chaddr (16 bytes)
    writeU32BE(resp, 236, 0x63825363); // DHCP magic cookie

    let o = 240;
    // Option 53: DHCP Message Type
    resp[o++] = 53;
    resp[o++] = 1;
    resp[o++] = replyType;
    // Option 54: DHCP Server Identifier (10.0.2.2)
    resp[o++] = 54;
    resp[o++] = 4;
    resp.set(GATEWAY_IP, o);
    o += 4;
    // Option 51: Lease Time (86400s)
    resp[o++] = 51;
    resp[o++] = 4;
    writeU32BE(resp, o, 86400);
    o += 4;
    // Option 1: Subnet Mask (255.255.255.0)
    resp[o++] = 1;
    resp[o++] = 4;
    resp.set(SUBNET_MASK, o);
    o += 4;
    // Option 3: Router (10.0.2.2)
    resp[o++] = 3;
    resp[o++] = 4;
    resp.set(GATEWAY_IP, o);
    o += 4;
    // Option 6: DNS Server (10.0.2.3)
    resp[o++] = 6;
    resp[o++] = 4;
    resp.set(DNS_IP, o);
    o += 4;
    // Option 12: Hostname ("kali")
    const hostBytes = this.encoder.encode('kali');
    resp[o++] = 12;
    resp[o++] = hostBytes.length;
    resp.set(hostBytes, o);
    o += hostBytes.length;
    // Option 255: End
    resp[o++] = 255;

    const broadcastBit = (flags & 0x8000) !== 0;
    const dstMac = broadcastBit ? BROADCAST_MAC : clientMac;
    const dstIp = broadcastBit ? BROADCAST_IP : VM_IP;

    this.sendUdpFrame(GATEWAY_MAC, dstMac, GATEWAY_IP, dstIp, 67, 68, resp.subarray(0, o));
  }

  private resolveLocalDnsWire(query: Uint8Array): {
    handled: boolean;
    reply?: Uint8Array;
    qname: string;
    qtype: number;
    questionEnd: number;
  } {
    if (query.length < 12) {
      return { handled: true, qname: '', qtype: 0, questionEnd: query.length };
    }
    const qdCount = readU16BE(query, 4);
    if (qdCount === 0) {
      return { handled: true, qname: '', qtype: 0, questionEnd: 12 };
    }

    const decoded = decodeDnsWireName(query, 12);
    const qname = decoded.name.replace(/\.$/, '').toLowerCase();
    const cursor = decoded.nextOffset;
    if (cursor + 4 > query.length) {
      return { handled: true, qname, qtype: 0, questionEnd: query.length };
    }
    const qtype = readU16BE(query, cursor);
    const questionEnd = cursor + 4;

    // Direct IPv4 literal queried via DNS
    const literalIp = parseIpv4Bytes(qname);
    if (literalIp) {
      const answers = qtype === 1 ? [{ type: 1, ttl: 300, rdata: literalIp }] : [];
      return {
        handled: true,
        reply: buildDnsWireReply(query, questionEnd, 0, answers),
        qname,
        qtype,
        questionEnd,
      };
    }

    // Local forward A/AAAA lookup
    const localIp = LOCAL_DNS_RECORDS[qname];
    if (localIp) {
      if (qtype === 1 || qtype === 255) {
        return {
          handled: true,
          reply: buildDnsWireReply(query, questionEnd, 0, [
            { type: 1, ttl: 300, rdata: localIp },
          ]),
          qname,
          qtype,
          questionEnd,
        };
      }
      // Return instant NOERROR + 0 answers (NODATA) for AAAA so musl dual-stack getaddrinfo resolves in <1ms
      return {
        handled: true,
        reply: buildDnsWireReply(query, questionEnd, 0, []),
        qname,
        qtype,
        questionEnd,
      };
    }

    // Local reverse PTR lookup
    const ptrHost = LOCAL_PTR_RECORDS[qname];
    if (ptrHost) {
      const answers =
        qtype === 12 || qtype === 255
          ? [{ type: 12, ttl: 300, rdata: encodeDnsName(ptrHost) }]
          : [];
      return {
        handled: true,
        reply: buildDnsWireReply(query, questionEnd, 0, answers),
        qname,
        qtype,
        questionEnd,
      };
    }

    // Authoritative NXDOMAIN for unknown *.corp.local / *.ctf.local names
    if (qname.endsWith('.corp.local') || qname.endsWith('.ctf.local')) {
      return {
        handled: true,
        reply: buildDnsWireReply(query, questionEnd, 3, []),
        qname,
        qtype,
        questionEnd,
      };
    }

    return { handled: false, qname, qtype, questionEnd };
  }

  private async resolveExternalDnsWire(
    query: Uint8Array,
    qname: string,
    qtype: number,
    questionEnd: number
  ): Promise<Uint8Array> {
    const txid = readU16BE(query, 0);

    // 1. Primary DoH wire format (Cloudflare application/dns-message)
    if (typeof fetch === 'function') {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3500);
        unrefIfPossible(t);
        try {
          const resp = await fetch('https://cloudflare-dns.com/dns-query', {
            method: 'POST',
            headers: {
              'content-type': 'application/dns-message',
              accept: 'application/dns-message',
            },
            body: new Uint8Array(query),
            signal: ctrl.signal,
          });
          if (resp.ok) {
            const wire = new Uint8Array(await resp.arrayBuffer());
            if (wire.length >= 12) {
              writeU16BE(wire, 0, txid);
              return wire;
            }
          }
        } finally {
          clearTimeout(t);
        }
      } catch {
        // Fallback to Google JSON DoH or offline NXDOMAIN/SERVFAIL
      }

      // 2. Fallback JSON DoH (dns.google/resolve)
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3500);
        unrefIfPossible(t);
        try {
          const url = `https://dns.google/resolve?name=${encodeURIComponent(qname)}&type=${qtype}`;
          const resp = await fetch(url, {
            headers: { accept: 'application/dns-json' },
            signal: ctrl.signal,
          });
          if (resp.ok) {
            const json = (await resp.json()) as {
              Status?: number;
              Answer?: Array<{ type: number; TTL?: number; data: string }>;
            };
            const rcode = typeof json.Status === 'number' ? json.Status & 0x0f : 0;
            const answers: Array<{ type: number; ttl: number; rdata: Uint8Array }> = [];
            for (const ans of json.Answer ?? []) {
              if (ans.type === 1) {
                const ip = parseIpv4Bytes(ans.data);
                if (ip) {
                  answers.push({ type: 1, ttl: ans.TTL ?? 300, rdata: ip });
                }
              }
            }
            return buildDnsWireReply(query, questionEnd, rcode, answers);
          }
        } finally {
          clearTimeout(t);
        }
      } catch {
        // Offline environment fallback below
      }
    }

    // 3. Clean SERVFAIL wire response when offline / sandboxed
    return buildDnsWireReply(query, questionEnd, 2, []);
  }

  private async handleDnsQuery(
    vmMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    srcPort: number,
    queryPayload: Uint8Array
  ): Promise<void> {
    const responderMac = ipEquals(dstIp, DNS_IP) ? DNS_MAC : GATEWAY_MAC;
    const local = this.resolveLocalDnsWire(queryPayload);
    if (local.handled) {
      if (local.reply) {
        this.sendUdpFrame(responderMac, vmMac, dstIp, srcIp, 53, srcPort, local.reply);
      }
      return;
    }

    // In local-relay mode (when connected), forward raw DNS wire UDP packet via kali-net-relay to 1.1.1.1:53
    if (this.mode === 'local-relay' && this.wsConnected) {
      const natKey = `${srcPort}:1.1.1.1:53`;
      this.udpNatMap.set(natKey, {
        origDstIp: new Uint8Array(dstIp),
        origDstPort: 53,
        srcMac: responderMac,
        vmIp: new Uint8Array(srcIp),
        vmMac: new Uint8Array(vmMac),
        createdAt: Date.now(),
      });
      if (
        this.sendRelayJson({
          type: 'udp_send',
          srcPort,
          host: '1.1.1.1',
          port: 53,
          dataB64: toBase64(queryPayload),
        })
      ) {
        return;
      }
    }

    // Serverless wasm-nat DoH resolution
    const wireAnswer = await this.resolveExternalDnsWire(
      new Uint8Array(queryPayload),
      local.qname,
      local.qtype,
      local.questionEnd
    );
    this.sendUdpFrame(responderMac, vmMac, dstIp, srcIp, 53, srcPort, wireAnswer);
  }

  // ============================================================================
  // TCP State Machine & 3-Route L4/L7 Multiplexer
  // ============================================================================
  private sendTcpSegment(
    srcMac: Uint8Array,
    dstMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    srcPort: number,
    dstPort: number,
    seq: number,
    ack: number,
    flags: number,
    payload: Uint8Array = new Uint8Array(0),
    includeMssOption = false
  ): void {
    const optionsLen = includeMssOption ? 4 : 0;
    const headerLen = 20 + optionsLen;
    const segLen = headerLen + payload.length;
    const seg = new Uint8Array(segLen);

    writeU16BE(seg, 0, srcPort);
    writeU16BE(seg, 2, dstPort);
    writeU32BE(seg, 4, u32(seq));
    writeU32BE(seg, 8, u32(ack));
    seg[12] = ((headerLen / 4) & 0x0f) << 4;
    seg[13] = flags & 0xff;
    writeU16BE(seg, 14, 65535); // Window size
    writeU16BE(seg, 16, 0); // Checksum placeholder
    writeU16BE(seg, 18, 0); // Urgent pointer

    if (includeMssOption) {
      // MSS = 1460 (0x05b4)
      seg[20] = 2;
      seg[21] = 4;
      writeU16BE(seg, 22, 1460);
    }

    if (payload.length > 0) {
      seg.set(payload, headerLen);
    }

    const pseudo = ipv4PseudoHeaderSum(srcIp, dstIp, 6, segLen);
    const csum = rfc1071Checksum(seg, 0, segLen, pseudo);
    writeU16BE(seg, 16, csum);

    const frame = this.buildIpv4EthernetFrame(srcMac, dstMac, srcIp, dstIp, 6, 64, seg);
    this.emitToVm(frame);
  }

  private sendFlowData(flow: TcpFlow, data: Uint8Array): void {
    if (data.length === 0 || flow.serverClosed) return;
    let offset = 0;
    while (offset < data.length) {
      const end = Math.min(data.length, offset + TCP_MSS);
      const chunk = data.subarray(offset, end);
      this.sendTcpSegment(
        flow.serverMac,
        flow.clientMac,
        flow.serverIp,
        flow.clientIp,
        flow.serverPort,
        flow.clientPort,
        flow.serverSeq,
        flow.clientNextSeq,
        TCP_PSH | TCP_ACK,
        chunk
      );
      flow.serverSeq = u32(flow.serverSeq + chunk.length);
      offset = end;
    }
  }

  private sendFlowClose(flow: TcpFlow): void {
    if (flow.serverClosed) return;
    flow.serverClosed = true;
    flow.state = 'LAST_ACK';
    this.sendTcpSegment(
      flow.serverMac,
      flow.clientMac,
      flow.serverIp,
      flow.clientIp,
      flow.serverPort,
      flow.clientPort,
      flow.serverSeq,
      flow.clientNextSeq,
      TCP_FIN | TCP_ACK
    );
    flow.serverSeq = u32(flow.serverSeq + 1);
    this.scheduleFlowCleanup(flow, 2500);
  }

  private sendFlowRst(flow: TcpFlow): void {
    this.sendTcpSegment(
      flow.serverMac,
      flow.clientMac,
      flow.serverIp,
      flow.clientIp,
      flow.serverPort,
      flow.clientPort,
      flow.serverSeq,
      flow.clientNextSeq,
      TCP_RST | TCP_ACK
    );
    this.deleteFlow(flow);
  }

  private scheduleFlowCleanup(flow: TcpFlow, delayMs: number): void {
    if (flow.cleanupTimer) clearTimeout(flow.cleanupTimer);
    flow.cleanupTimer = setTimeout(() => {
      this.deleteFlow(flow);
    }, delayMs);
    unrefIfPossible(flow.cleanupTimer);
  }

  private deleteFlow(flow: TcpFlow): void {
    if (flow.cleanupTimer) {
      clearTimeout(flow.cleanupTimer);
      flow.cleanupTimer = undefined;
    }
    const existed = this.tcpFlows.delete(flow.key);
    if (flow.relayFlowId !== undefined) {
      this.relayIdToFlow.delete(flow.relayFlowId);
    }
    if (existed) {
      this.notifyStatusChange();
    }
  }

  private handleTcp(
    vmMac: Uint8Array,
    srcIp: Uint8Array,
    dstIp: Uint8Array,
    tcp: Uint8Array
  ): void {
    if (tcp.length < 20) return;
    const srcPort = readU16BE(tcp, 0);
    const dstPort = readU16BE(tcp, 2);
    const seq = readU32BE(tcp, 4);
    const ack = readU32BE(tcp, 8);
    const dataOff = ((tcp[12] >>> 4) & 0x0f) * 4;
    if (dataOff < 20 || tcp.length < dataOff) return;
    const flags = tcp[13];
    const payload = tcp.subarray(dataOff);

    const srcIpStr = formatIpv4(srcIp, 0);
    const dstIpStr = formatIpv4(dstIp, 0);
    const key = `${srcIpStr}:${srcPort}-${dstIpStr}:${dstPort}`;
    const existing = this.tcpFlows.get(key);

    // 1. Incoming RST
    if ((flags & TCP_RST) !== 0) {
      if (existing) {
        if (existing.route === 'relay' && existing.relayFlowId !== undefined) {
          this.sendRelayJson({ type: 'tcp_close', flowId: existing.relayFlowId });
        }
        this.deleteFlow(existing);
      }
      return;
    }

    // 2. New connection SYN (without ACK)
    if ((flags & TCP_SYN) !== 0 && (flags & TCP_ACK) === 0) {
      if (existing) {
        if (existing.state === 'SYN_RECEIVED') {
          this.sendTcpSegment(
            existing.serverMac,
            existing.clientMac,
            existing.serverIp,
            existing.clientIp,
            existing.serverPort,
            existing.clientPort,
            u32(existing.serverSeq - 1),
            existing.clientNextSeq,
            TCP_SYN | TCP_ACK,
            new Uint8Array(0),
            true
          );
        } else if (existing.state === 'CONNECTING_RELAY') {
          // Wait for relay tcp_opened
        } else {
          // Port reuse for a closed flow
          this.deleteFlow(existing);
          this.openNewTcpFlow(key, vmMac, srcIp, srcIpStr, srcPort, dstIp, dstIpStr, dstPort, seq);
        }
        return;
      }

      this.openNewTcpFlow(key, vmMac, srcIp, srcIpStr, srcPort, dstIp, dstIpStr, dstPort, seq);
      return;
    }

    if (!existing) {
      // Unknown non-SYN segment -> reply with RFC 793 RST so guest cleans up stale socket
      const responderMac = dstIpStr === DNS_IP_STR ? DNS_MAC : GATEWAY_MAC;
      if ((flags & TCP_ACK) !== 0) {
        this.sendTcpSegment(responderMac, vmMac, dstIp, srcIp, dstPort, srcPort, ack, 0, TCP_RST);
      } else {
        const segLen = payload.length + ((flags & TCP_FIN) !== 0 ? 1 : 0);
        this.sendTcpSegment(
          responderMac,
          vmMac,
          dstIp,
          srcIp,
          dstPort,
          srcPort,
          0,
          u32(seq + segLen),
          TCP_RST | TCP_ACK
        );
      }
      return;
    }

    // 3. Handshake completion (SYN_RECEIVED -> ESTABLISHED)
    if (existing.state === 'SYN_RECEIVED' && (flags & TCP_ACK) !== 0) {
      existing.state = 'ESTABLISHED';
      this.onTcpFlowEstablished(existing);
    }

    // 4. Final ACK in LAST_ACK state
    if (existing.state === 'LAST_ACK' && payload.length === 0 && (flags & TCP_FIN) === 0) {
      if (u32(ack) === existing.serverSeq) {
        this.deleteFlow(existing);
      }
      return;
    }

    // 5. Payload processing
    let newPayload: Uint8Array | null = null;
    if (payload.length > 0 && !existing.clientClosed) {
      const diff = (seq - existing.clientNextSeq) | 0;
      if (diff === 0) {
        newPayload = payload;
        existing.clientNextSeq = u32(existing.clientNextSeq + payload.length);
        this.sendTcpSegment(
          existing.serverMac,
          existing.clientMac,
          existing.serverIp,
          existing.clientIp,
          existing.serverPort,
          existing.clientPort,
          existing.serverSeq,
          existing.clientNextSeq,
          TCP_ACK
        );
      } else if (diff < 0) {
        const overlap = -diff;
        if (overlap < payload.length) {
          newPayload = payload.subarray(overlap);
          existing.clientNextSeq = u32(existing.clientNextSeq + newPayload.length);
        }
        // Always ACK current clientNextSeq on retransmissions
        this.sendTcpSegment(
          existing.serverMac,
          existing.clientMac,
          existing.serverIp,
          existing.clientIp,
          existing.serverPort,
          existing.clientPort,
          existing.serverSeq,
          existing.clientNextSeq,
          TCP_ACK
        );
      } else {
        // Out-of-order future segment -> duplicate ACK
        this.sendTcpSegment(
          existing.serverMac,
          existing.clientMac,
          existing.serverIp,
          existing.clientIp,
          existing.serverPort,
          existing.clientPort,
          existing.serverSeq,
          existing.clientNextSeq,
          TCP_ACK
        );
      }
    }

    // 6. Client FIN processing (note: FIN may be piggybacked on a data segment!)
    const hasInOrderFin =
      (flags & TCP_FIN) !== 0 &&
      !existing.clientClosed &&
      u32(seq + payload.length) === existing.clientNextSeq;

    if (hasInOrderFin) {
      existing.clientClosed = true;
      existing.clientNextSeq = u32(existing.clientNextSeq + 1);
      // ACK the client's FIN immediately so half-close clients (nc / socat) enter FIN_WAIT_2 cleanly
      this.sendTcpSegment(
        existing.serverMac,
        existing.clientMac,
        existing.serverIp,
        existing.clientIp,
        existing.serverPort,
        existing.clientPort,
        existing.serverSeq,
        existing.clientNextSeq,
        TCP_ACK
      );
    }

    if (newPayload && newPayload.length > 0) {
      this.onTcpFlowData(existing, newPayload);
    }

    if (hasInOrderFin) {
      this.onTcpFlowClientFin(existing);
    }
  }

  private openNewTcpFlow(
    key: string,
    vmMac: Uint8Array,
    srcIp: Uint8Array,
    srcIpStr: string,
    srcPort: number,
    dstIp: Uint8Array,
    dstIpStr: string,
    dstPort: number,
    clientIsn: number
  ): void {
    const serverMac = dstIpStr === DNS_IP_STR ? DNS_MAC : GATEWAY_MAC;
    const isCyberRange = dstIpStr.startsWith('10.13.37.');
    const isDnsIp = dstIpStr === DNS_IP_STR;
    const isGatewayInNat =
      dstIpStr === GATEWAY_IP_STR && !(this.mode === 'local-relay' && this.wsConnected);

    // Route A: Built-in Cyber Range (10.13.37.*) + DNS TCP 53 on 10.0.2.3 (+ 10.0.2.2 when not in local-relay)
    if (isCyberRange || isDnsIp || isGatewayInNat) {
      const openPorts = isCyberRange
        ? CYBER_RANGE_OPEN_PORTS[dstIpStr]
        : isDnsIp
          ? new Set([53])
          : undefined;

      if (!openPorts || !openPorts.has(dstPort)) {
        // Immediate TCP RST+ACK so nmap inside Linux 6.8 sees exact open vs closed ports
        this.sendTcpSegment(
          serverMac,
          vmMac,
          dstIp,
          srcIp,
          dstPort,
          srcPort,
          0,
          u32(clientIsn + 1),
          TCP_RST | TCP_ACK
        );
        return;
      }

      const serverIsn = u32((Math.random() * 0x7fffffff) | 0x10200000);
      const flow: TcpFlow = {
        key,
        route: 'cyber-range',
        state: 'SYN_RECEIVED',
        clientIp: new Uint8Array(srcIp),
        clientIpStr: srcIpStr,
        clientPort: srcPort,
        clientMac: new Uint8Array(vmMac),
        serverIp: new Uint8Array(dstIp),
        serverIpStr: dstIpStr,
        serverPort: dstPort,
        serverMac,
        clientNextSeq: u32(clientIsn + 1),
        serverSeq: u32(serverIsn + 1),
        rxBuffer: new Uint8Array(0),
        greetingSent: false,
        clientClosed: false,
        serverClosed: false,
        pendingAsync: false,
        createdAt: Date.now(),
      };
      this.tcpFlows.set(key, flow);
      this.notifyStatusChange();

      this.sendTcpSegment(
        serverMac,
        vmMac,
        dstIp,
        srcIp,
        dstPort,
        srcPort,
        serverIsn,
        flow.clientNextSeq,
        TCP_SYN | TCP_ACK,
        new Uint8Array(0),
        true
      );
      return;
    }

    // Route B: local-relay mode (unrestricted outbound TCP over kali-net-relay WebSocket)
    if (this.mode === 'local-relay' && this.wsConnected) {
      const relayFlowId = this.nextRelayFlowId++;
      const serverIsn = u32((Math.random() * 0x7fffffff) | 0x20400000);
      const flow: TcpFlow = {
        key,
        route: 'relay',
        state: 'CONNECTING_RELAY',
        clientIp: new Uint8Array(srcIp),
        clientIpStr: srcIpStr,
        clientPort: srcPort,
        clientMac: new Uint8Array(vmMac),
        serverIp: new Uint8Array(dstIp),
        serverIpStr: dstIpStr,
        serverPort: dstPort,
        serverMac,
        clientNextSeq: u32(clientIsn + 1),
        serverSeq: serverIsn,
        rxBuffer: new Uint8Array(0),
        greetingSent: false,
        clientClosed: false,
        serverClosed: false,
        pendingAsync: false,
        relayFlowId,
        createdAt: Date.now(),
      };
      this.tcpFlows.set(key, flow);
      this.relayIdToFlow.set(relayFlowId, flow);
      this.notifyStatusChange();

      const relayTargetHost = dstIpStr === GATEWAY_IP_STR ? '127.0.0.1' : dstIpStr;
      const sent = this.sendRelayJson({
        type: 'tcp_open',
        flowId: relayFlowId,
        host: relayTargetHost,
        port: dstPort,
        timeoutMs: 3500,
      });
      if (!sent) {
        this.deleteFlow(flow);
        this.sendTcpSegment(
          serverMac,
          vmMac,
          dstIp,
          srcIp,
          dstPort,
          srcPort,
          0,
          u32(clientIsn + 1),
          TCP_RST | TCP_ACK
        );
      }
      return;
    }

    // Route C: wasm-nat Outbound HTTP Port 80 (wget / curl on serverless GitHub Pages)
    if (dstPort === 80) {
      const serverIsn = u32((Math.random() * 0x7fffffff) | 0x30800000);
      const flow: TcpFlow = {
        key,
        route: 'wasm-http80',
        state: 'SYN_RECEIVED',
        clientIp: new Uint8Array(srcIp),
        clientIpStr: srcIpStr,
        clientPort: srcPort,
        clientMac: new Uint8Array(vmMac),
        serverIp: new Uint8Array(dstIp),
        serverIpStr: dstIpStr,
        serverPort: dstPort,
        serverMac,
        clientNextSeq: u32(clientIsn + 1),
        serverSeq: u32(serverIsn + 1),
        rxBuffer: new Uint8Array(0),
        greetingSent: false,
        clientClosed: false,
        serverClosed: false,
        pendingAsync: false,
        createdAt: Date.now(),
      };
      this.tcpFlows.set(key, flow);
      this.notifyStatusChange();

      this.sendTcpSegment(
        serverMac,
        vmMac,
        dstIp,
        srcIp,
        dstPort,
        srcPort,
        serverIsn,
        flow.clientNextSeq,
        TCP_SYN | TCP_ACK,
        new Uint8Array(0),
        true
      );
      return;
    }

    // Non-80 external TCP port in serverless wasm-nat mode -> clean RST+ACK
    this.sendTcpSegment(
      serverMac,
      vmMac,
      dstIp,
      srcIp,
      dstPort,
      srcPort,
      0,
      u32(clientIsn + 1),
      TCP_RST | TCP_ACK
    );
  }

  private onTcpFlowEstablished(flow: TcpFlow): void {
    if (flow.route !== 'cyber-range' || flow.greetingSent) return;
    flow.greetingSent = true;

    const ip = flow.serverIpStr;
    const port = flow.serverPort;
    let banner: string | null = null;

    if (ip === '10.13.37.1') {
      if (port === 22) banner = 'SSH-2.0-Dropbear_2022.83\r\n';
      else if (port === 161) banner = 'SNMPv2c gw.corp.local KaliCorp-EdgeOS-6.8\r\n';
    } else if (ip === '10.13.37.20') {
      if (port === 22) banner = 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n';
      else if (port === 5432) {
        banner = 'NPostgreSQL 16.2 (Ubuntu 16.2-1ubuntu4) SCRAM-SHA-256 notice: ready\r\n';
      }
    } else if (ip === '10.13.37.30') {
      if (port === 88) banner = '[Kerberos v5 KDC] REALM=CORP.LOCAL Windows-Server-2022\r\n';
      else if (port === 135) {
        banner = '[MSRPC Endpoint Mapper] epmapper ncacn_ip_tcp:10.13.37.30[135]\r\n';
      } else if (port === 389) {
        banner = '[Active Directory LDAP] DC=corp,DC=local ForestFunctionalLevel=Win2022\r\n';
      } else if (port === 445) {
        banner = '[SMB 3.1.1] \\\\DC01.CORP.LOCAL\\IPC$ Signing:Required\r\n';
      } else if (port === 3389) {
        banner = '[MS-RDPBCGR v10.8] CredSSP/NLA TLS-Required DC01.CORP.LOCAL\r\n';
      }
    } else if (ip === '10.13.37.99') {
      if (port === 22) banner = 'SSH-2.0-OpenSSH_9.7p1 KaliVault\r\n';
      else if (port === 31337) banner = '[KaliVault v2.6] Enter authorization token:\n';
    }

    if (banner) {
      this.sendFlowData(flow, this.encoder.encode(banner));
    }
  }

  private onTcpFlowData(flow: TcpFlow, chunk: Uint8Array): void {
    if (flow.route === 'relay') {
      if (flow.relayFlowId !== undefined) {
        this.sendRelayJson({
          type: 'tcp_data',
          flowId: flow.relayFlowId,
          dataB64: toBase64(chunk),
        });
      }
      return;
    }

    flow.rxBuffer = concatBytes(flow.rxBuffer, chunk);

    if (flow.route === 'wasm-http80') {
      this.tryProcessOutboundHttp80(flow, false);
      return;
    }

    // Route A: Cyber Range L7 Daemons
    const ip = flow.serverIpStr;
    const port = flow.serverPort;

    // HTTP targets (10.13.37.1:80 and 10.13.37.10:{80, 443, 8080})
    if ((ip === '10.13.37.1' && port === 80) || (ip === '10.13.37.10' && (port === 80 || port === 443 || port === 8080))) {
      this.tryProcessCyberRangeHttp(flow, false);
      return;
    }

    // TCP DNS (port 53)
    if (port === 53) {
      void this.tryProcessTcpDns(flow);
      return;
    }

    // Redis RESP & inline daemon (10.13.37.20:6379)
    if (ip === '10.13.37.20' && port === 6379) {
      this.processRedisBuffer(flow);
      return;
    }

    // Postgres notice responder (10.13.37.20:5432)
    if (ip === '10.13.37.20' && port === 5432) {
      // Check SSLRequest (00 00 00 08 04 d2 16 2f)
      if (
        flow.rxBuffer.length >= 8 &&
        readU32BE(flow.rxBuffer, 0) === 8 &&
        readU32BE(flow.rxBuffer, 4) === 0x04d2162f
      ) {
        flow.rxBuffer = flow.rxBuffer.subarray(8);
        this.sendFlowData(flow, this.encoder.encode('N'));
      } else if (flow.rxBuffer.length > 0) {
        flow.rxBuffer = new Uint8Array(0);
        const pgErr =
          'E\x00\x00\x00\x58SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user "postgres" on db01.corp.local\x00\x00';
        this.sendFlowData(flow, this.encoder.encode(pgErr));
        this.sendFlowClose(flow);
      }
      return;
    }

    // KaliVault CTF Daemon (10.13.37.99:31337)
    if (ip === '10.13.37.99' && port === 31337) {
      this.processKaliVaultBuffer(flow, false);
      return;
    }

    // SSH version negotiation reply
    if (port === 22 && flow.rxBuffer.length > 0) {
      const text = this.decoder.decode(flow.rxBuffer);
      if (text.includes('\n')) {
        flow.rxBuffer = new Uint8Array(0);
        this.sendFlowData(
          flow,
          this.encoder.encode('Protocol mismatch or publickey authentication required.\r\n')
        );
        this.sendFlowClose(flow);
      }
    }
  }

  private onTcpFlowClientFin(flow: TcpFlow): void {
    if (flow.route === 'relay') {
      if (flow.relayFlowId !== undefined) {
        this.sendRelayJson({ type: 'tcp_close', flowId: flow.relayFlowId });
      }
      this.sendFlowClose(flow);
      return;
    }

    if (flow.route === 'wasm-http80') {
      this.tryProcessOutboundHttp80(flow, true);
      if (!flow.pendingAsync && !flow.serverClosed) {
        this.sendFlowClose(flow);
      }
      return;
    }

    const ip = flow.serverIpStr;
    const port = flow.serverPort;
    if ((ip === '10.13.37.1' && port === 80) || (ip === '10.13.37.10' && (port === 80 || port === 443 || port === 8080))) {
      this.tryProcessCyberRangeHttp(flow, true);
      if (!flow.pendingAsync && !flow.serverClosed) {
        this.sendFlowClose(flow);
      }
      return;
    }

    if (ip === '10.13.37.99' && port === 31337) {
      this.processKaliVaultBuffer(flow, true);
      if (!flow.serverClosed) {
        this.sendFlowClose(flow);
      } else {
        this.scheduleFlowCleanup(flow, 250);
      }
      return;
    }

    if (ip === '10.13.37.20' && port === 6379) {
      this.processRedisBuffer(flow, true);
      if (!flow.serverClosed) {
        this.sendFlowClose(flow);
      } else {
        this.scheduleFlowCleanup(flow, 250);
      }
      return;
    }

    if (!flow.pendingAsync && !flow.serverClosed) {
      this.sendFlowClose(flow);
    } else if (flow.serverClosed) {
      this.scheduleFlowCleanup(flow, 250);
    }
  }

  private async tryProcessTcpDns(flow: TcpFlow): Promise<void> {
    if (flow.rxBuffer.length < 2) return;
    const msgLen = readU16BE(flow.rxBuffer, 0);
    if (flow.rxBuffer.length < 2 + msgLen) return;
    const query = new Uint8Array(flow.rxBuffer.subarray(2, 2 + msgLen));
    flow.rxBuffer = flow.rxBuffer.subarray(2 + msgLen);

    const local = this.resolveLocalDnsWire(query);
    let reply = local.reply;
    if (!local.handled) {
      reply = await this.resolveExternalDnsWire(
        query,
        local.qname,
        local.qtype,
        local.questionEnd
      );
    }
    if (reply) {
      const framed = new Uint8Array(2 + reply.length);
      writeU16BE(framed, 0, reply.length);
      framed.set(reply, 2);
      this.sendFlowData(flow, framed);
    }
  }

  private parseBufferedHttpRequest(
    buf: Uint8Array,
    flushOnFin: boolean
  ): {
    method: string;
    path: string;
    headers: Record<string, string>;
    body: string;
  } | null {
    const raw = this.decoder.decode(buf);
    let headerEnd = raw.indexOf('\r\n\r\n');
    let sepLen = 4;
    if (headerEnd === -1) {
      headerEnd = raw.indexOf('\n\n');
      sepLen = 2;
    }
    if (headerEnd === -1) {
      if (!flushOnFin || raw.trim().length === 0) return null;
      headerEnd = raw.length;
      sepLen = 0;
    }

    const headerPart = raw.slice(0, headerEnd);
    const lines = headerPart.split(/\r?\n/);
    const reqLine = (lines[0] ?? 'GET / HTTP/1.1').trim();
    const parts = reqLine.split(/\s+/);
    const method = (parts[0] || 'GET').toUpperCase();
    const path = parts[1] || '/';

    const headers: Record<string, string> = {};
    for (let i = 1; i < lines.length; i++) {
      const colon = lines[i].indexOf(':');
      if (colon > 0) {
        const k = lines[i].slice(0, colon).trim();
        const v = lines[i].slice(colon + 1).trim();
        headers[k] = v;
      }
    }

    const contentLenKey = Object.keys(headers).find(
      (k) => k.toLowerCase() === 'content-length'
    );
    const expectedLen = contentLenKey ? parseInt(headers[contentLenKey], 10) || 0 : 0;

    // Measure body bytes accurately in raw buffer
    const headerBytesLen = this.encoder.encode(raw.slice(0, headerEnd + sepLen)).length;
    const availableBodyBytes = Math.max(0, buf.length - headerBytesLen);
    if (expectedLen > 0 && availableBodyBytes < expectedLen && !flushOnFin) {
      return null;
    }

    const bodySlice = buf.subarray(
      headerBytesLen,
      expectedLen > 0 ? Math.min(buf.length, headerBytesLen + expectedLen) : buf.length
    );
    const body = this.decoder.decode(bodySlice);
    return { method, path, headers, body };
  }

  private tryProcessCyberRangeHttp(flow: TcpFlow, flushOnFin: boolean): void {
    if (flow.pendingAsync || flow.serverClosed) return;

    // Handle binary TLS ClientHello cleanly on port 443 so https:// probes close cleanly
    if (
      flow.serverPort === 443 &&
      flow.rxBuffer.length >= 5 &&
      flow.rxBuffer[0] === 0x16 &&
      flow.rxBuffer[1] === 0x03
    ) {
      // TLS Alert: Level Fatal (2), Handshake Failure (40)
      this.sendFlowData(flow, new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]));
      this.sendFlowClose(flow);
      return;
    }

    const parsed = this.parseBufferedHttpRequest(flow.rxBuffer, flushOnFin);
    if (!parsed) return;

    flow.pendingAsync = true;
    flow.rxBuffer = new Uint8Array(0);

    const scheme = 'http';
    const portPart =
      flow.serverPort === 80 ? '' : `:${flow.serverPort}`;
    const pathPart = parsed.path.startsWith('http://') || parsed.path.startsWith('https://')
      ? new URL(parsed.path).pathname + new URL(parsed.path).search
      : parsed.path.startsWith('/')
        ? parsed.path
        : `/${parsed.path}`;
    const fullUrl = `${scheme}://${flow.serverIpStr}${portPart}${pathPart}`;

    const vreq: VirtualHttpRequest = {
      method: parsed.method,
      url: fullUrl,
      headers: parsed.headers,
      body: parsed.body || undefined,
    };

    void (async () => {
      try {
        const resp = await this.kernel.sendHttpRequest(vreq);
        const bodyBytes = this.encoder.encode(resp.body ?? '');
        const headerLines: string[] = [
          `HTTP/1.1 ${resp.status} ${resp.statusText || 'OK'}`,
        ];
        let hasContentLength = false;
        let hasConnection = false;
        for (const [k, v] of Object.entries(resp.headers ?? {})) {
          const kl = k.toLowerCase();
          if (kl === 'transfer-encoding') continue;
          if (kl === 'content-length') {
            hasContentLength = true;
            headerLines.push(`Content-Length: ${bodyBytes.length}`);
          } else if (kl === 'connection') {
            hasConnection = true;
            headerLines.push('Connection: close');
          } else {
            headerLines.push(`${k}: ${v}`);
          }
        }
        if (!hasContentLength) {
          headerLines.push(`Content-Length: ${bodyBytes.length}`);
        }
        if (!hasConnection) {
          headerLines.push('Connection: close');
        }
        const headBytes = this.encoder.encode(headerLines.join('\r\n') + '\r\n\r\n');
        const wireBytes =
          parsed.method === 'HEAD' ? headBytes : concatBytes(headBytes, bodyBytes);
        this.sendFlowData(flow, wireBytes);
      } catch (err) {
        const msg = `500 Virtual Cyber Range HTTP Error: ${err instanceof Error ? err.message : String(err)}\n`;
        const msgBytes = this.encoder.encode(msg);
        const head = this.encoder.encode(
          `HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: ${msgBytes.length}\r\nConnection: close\r\n\r\n`
        );
        this.sendFlowData(flow, concatBytes(head, msgBytes));
      } finally {
        flow.pendingAsync = false;
        this.sendFlowClose(flow);
      }
    })();
  }

  private tryProcessOutboundHttp80(flow: TcpFlow, flushOnFin: boolean): void {
    if (flow.pendingAsync || flow.serverClosed) return;
    const parsed = this.parseBufferedHttpRequest(flow.rxBuffer, flushOnFin);
    if (!parsed) return;

    flow.pendingAsync = true;
    flow.rxBuffer = new Uint8Array(0);

    const hostKey = Object.keys(parsed.headers).find((k) => k.toLowerCase() === 'host');
    const host = (hostKey ? parsed.headers[hostKey] : flow.serverIpStr).trim() || flow.serverIpStr;
    const pathPart = parsed.path.startsWith('http://') || parsed.path.startsWith('https://')
      ? new URL(parsed.path).pathname + new URL(parsed.path).search
      : parsed.path.startsWith('/')
        ? parsed.path
        : `/${parsed.path}`;

    void (async () => {
      const candidates = [`https://${host}${pathPart}`, `http://${host}${pathPart}`];
      let delivered = false;

      if (typeof fetch === 'function') {
        for (const targetUrl of candidates) {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 4500);
          unrefIfPossible(timer);
          try {
            const init: RequestInit = {
              method: parsed.method === 'HEAD' ? 'GET' : parsed.method,
              signal: ctrl.signal,
            };
            if (parsed.body && parsed.method !== 'GET' && parsed.method !== 'HEAD') {
              init.body = parsed.body;
            }
            const resp = await fetch(targetUrl, init);
            const bodyBuf = new Uint8Array(await resp.arrayBuffer());
            const contentType = resp.headers.get('content-type') || 'text/plain; charset=utf-8';
            const head = this.encoder.encode(
              `HTTP/1.1 ${resp.status} ${resp.statusText || 'OK'}\r\n` +
                `Server: KaliWasm-NAT/1.0\r\n` +
                `Content-Type: ${contentType}\r\n` +
                `Content-Length: ${bodyBuf.length}\r\n` +
                `Connection: close\r\n\r\n`
            );
            this.sendFlowData(
              flow,
              parsed.method === 'HEAD' ? head : concatBytes(head, bodyBuf)
            );
            delivered = true;
            break;
          } catch {
            // Try next candidate URL
          } finally {
            clearTimeout(timer);
          }
        }
      }

      if (!delivered) {
        const errBody = this.encoder.encode(
          `502 Bad Gateway (CORS blocked in serverless mode — connect Kali-Net-Relay for unrestricted TCP)\n` +
            `Requested: ${parsed.method} http://${host}${pathPart}\n`
        );
        const head = this.encoder.encode(
          `HTTP/1.1 502 Bad Gateway\r\n` +
            `Server: KaliWasm-NAT/1.0\r\n` +
            `Content-Type: text/plain; charset=utf-8\r\n` +
            `Content-Length: ${errBody.length}\r\n` +
            `Connection: close\r\n\r\n`
        );
        this.sendFlowData(flow, concatBytes(head, errBody));
      }

      flow.pendingAsync = false;
      this.sendFlowClose(flow);
    })();
  }

  private respBulkString(val: string | null): string {
    if (val === null) return '$-1\r\n';
    const byteLen = this.encoder.encode(val).length;
    return `$${byteLen}\r\n${val}\r\n`;
  }

  private processRedisBuffer(flow: TcpFlow, flushPartial = false): void {
    let text = this.decoder.decode(flow.rxBuffer);
    let consumedChars = 0;

    while (consumedChars < text.length) {
      const rest = text.slice(consumedChars);
      if (!rest.trim()) {
        if (rest.includes('\n') || flushPartial) {
          consumedChars = text.length;
        }
        break;
      }

      // RESP Array format: *<N>\r\n$<len>\r\n<arg>\r\n...
      if (rest.startsWith('*')) {
        const firstNl = rest.indexOf('\n');
        if (firstNl === -1) break;
        const count = parseInt(rest.slice(1, firstNl).trim(), 10);
        if (Number.isNaN(count) || count <= 0) {
          consumedChars += firstNl + 1;
          continue;
        }
        let cursor = firstNl + 1;
        const args: string[] = [];
        let incomplete = false;
        for (let i = 0; i < count; i++) {
          if (cursor >= rest.length) {
            incomplete = true;
            break;
          }
          if (rest[cursor] !== '$') {
            incomplete = true;
            break;
          }
          const lenNl = rest.indexOf('\n', cursor);
          if (lenNl === -1) {
            incomplete = true;
            break;
          }
          const argLen = parseInt(rest.slice(cursor + 1, lenNl).trim(), 10);
          const argStart = lenNl + 1;
          if (Number.isNaN(argLen) || argStart + argLen > rest.length) {
            incomplete = true;
            break;
          }
          const argVal = rest.slice(argStart, argStart + argLen);
          let afterArg = argStart + argLen;
          if (rest[afterArg] === '\r') afterArg++;
          if (afterArg >= rest.length && !flushPartial) {
            incomplete = true;
            break;
          }
          if (rest[afterArg] === '\n') afterArg++;
          args.push(argVal);
          cursor = afterArg;
        }
        if (incomplete) break;
        consumedChars += cursor;
        this.executeRedisCommand(flow, args);
      } else {
        // Inline Redis command (nc / socat / telnet)
        const nl = rest.indexOf('\n');
        if (nl === -1 && !flushPartial) break;
        const line = (nl === -1 ? rest : rest.slice(0, nl)).trim();
        consumedChars += nl === -1 ? rest.length : nl + 1;
        if (line.length > 0) {
          const args = line.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)?.map((t) =>
            t.replace(/^['"]|['"]$/g, '')
          ) ?? [line];
          this.executeRedisCommand(flow, args);
        }
      }
    }

    if (consumedChars > 0) {
      flow.rxBuffer = this.encoder.encode(text.slice(consumedChars));
    }
  }

  private executeRedisCommand(flow: TcpFlow, args: string[]): void {
    const cmd = (args[0] ?? '').toUpperCase();
    let reply = '';

    switch (cmd) {
      case 'PING':
        reply = args[1] ? this.respBulkString(args[1]) : '+PONG\r\n';
        break;
      case 'ECHO':
        reply = this.respBulkString(args[1] ?? '');
        break;
      case 'INFO': {
        const infoBody =
          '# Server\r\n' +
          'redis_version:7.2.4\r\n' +
          'os:Linux 6.8.0 x86_64\r\n' +
          'tcp_port:6379\r\n' +
          '# Keyspace\r\n' +
          `db0:keys=${Object.keys(REDIS_KV_STORE).length},expires=0,avg_ttl=0\r\n` +
          'vault_hint:KALI-VAULT-7F9A-2026\r\n';
        reply = this.respBulkString(infoBody);
        break;
      }
      case 'KEYS': {
        const keys = ['admin_hash', 'vault_hint'];
        reply =
          `*${keys.length}\r\n` + keys.map((k) => this.respBulkString(k)).join('');
        break;
      }
      case 'GET': {
        const key = args[1] ?? '';
        const val = Object.prototype.hasOwnProperty.call(REDIS_KV_STORE, key)
          ? REDIS_KV_STORE[key]
          : null;
        reply = this.respBulkString(val);
        break;
      }
      case 'SET': {
        if (args.length >= 3) {
          REDIS_KV_STORE[args[1]] = args[2];
          reply = '+OK\r\n';
        } else {
          reply = '-ERR wrong number of arguments for \'set\' command\r\n';
        }
        break;
      }
      case 'EXISTS': {
        const key = args[1] ?? '';
        reply = Object.prototype.hasOwnProperty.call(REDIS_KV_STORE, key) ? ':1\r\n' : ':0\r\n';
        break;
      }
      case 'DBSIZE':
        reply = `:${Object.keys(REDIS_KV_STORE).length}\r\n`;
        break;
      case 'SELECT':
      case 'COMMAND':
      case 'CLIENT':
        reply = '+OK\r\n';
        break;
      case 'QUIT':
        this.sendFlowData(flow, this.encoder.encode('+OK\r\n'));
        this.sendFlowClose(flow);
        return;
      default:
        reply = `-ERR unknown command '${args[0] ?? ''}'\r\n`;
        break;
    }

    this.sendFlowData(flow, this.encoder.encode(reply));
  }

  private processKaliVaultBuffer(flow: TcpFlow, flushOnFin: boolean): void {
    if (flow.serverClosed) return;
    const text = this.decoder.decode(flow.rxBuffer);
    const nlIdx = text.indexOf('\n');
    if (nlIdx === -1 && !flushOnFin) return;
    if (text.trim().length === 0) return;

    const line = nlIdx >= 0 ? text.slice(0, nlIdx) : text;
    flow.rxBuffer = nlIdx >= 0 ? this.encoder.encode(text.slice(nlIdx + 1)) : new Uint8Array(0);

    if (line.includes('KALI-VAULT-7F9A-2026')) {
      this.sendFlowData(
        flow,
        this.encoder.encode(
          '[+] VAULT UNLOCKED! Master Flag: FLAG{k4l1_w4sm_r00t_v4ult_pwn3d_2026}\n'
        )
      );
      this.sendFlowClose(flow);
    } else {
      this.sendFlowData(flow, this.encoder.encode('[-] ACCESS DENIED\n'));
      this.sendFlowClose(flow);
    }
  }

  // ============================================================================
  // Kali-Net-Relay WebSocket Inbound Frame Handlers
  // ============================================================================
  private handleRelayMessage(msg: RelayToClientMsg): void {
    switch (msg.type) {
      case 'hello': {
        this.relayEngine = msg.version ? `${msg.engine} (${msg.version})` : msg.engine;
        this.notifyStatusChange();
        break;
      }

      case 'tcp_opened': {
        const flow = this.relayIdToFlow.get(msg.flowId);
        if (!flow || flow.state !== 'CONNECTING_RELAY') break;
        const isn = flow.serverSeq;
        flow.state = 'SYN_RECEIVED';
        flow.serverSeq = u32(isn + 1);
        this.sendTcpSegment(
          flow.serverMac,
          flow.clientMac,
          flow.serverIp,
          flow.clientIp,
          flow.serverPort,
          flow.clientPort,
          isn,
          flow.clientNextSeq,
          TCP_SYN | TCP_ACK,
          new Uint8Array(0),
          true
        );
        break;
      }

      case 'tcp_error': {
        const flow = this.relayIdToFlow.get(msg.flowId);
        if (!flow) break;
        if (flow.state === 'CONNECTING_RELAY') {
          this.sendTcpSegment(
            flow.serverMac,
            flow.clientMac,
            flow.serverIp,
            flow.clientIp,
            flow.serverPort,
            flow.clientPort,
            0,
            flow.clientNextSeq,
            TCP_RST | TCP_ACK
          );
          this.deleteFlow(flow);
        } else {
          this.sendFlowRst(flow);
        }
        break;
      }

      case 'tcp_data': {
        const flow = this.relayIdToFlow.get(msg.flowId);
        if (!flow || flow.serverClosed) break;
        const bytes = fromBase64(msg.dataB64);
        this.sendFlowData(flow, bytes);
        break;
      }

      case 'tcp_closed': {
        const flow = this.relayIdToFlow.get(msg.flowId);
        if (!flow) break;
        if (msg.rst) {
          this.sendFlowRst(flow);
        } else {
          this.sendFlowClose(flow);
        }
        break;
      }

      case 'udp_recv': {
        const natKey = `${msg.srcPort}:${msg.host}:${msg.port}`;
        const entry = this.udpNatMap.get(natKey);
        const bytes = fromBase64(msg.dataB64);
        if (entry) {
          this.sendUdpFrame(
            entry.srcMac,
            entry.vmMac,
            entry.origDstIp,
            entry.vmIp,
            entry.origDstPort,
            msg.srcPort,
            bytes
          );
        } else {
          const srcIp = parseIpv4Bytes(msg.host) ?? DNS_IP;
          this.sendUdpFrame(
            GATEWAY_MAC,
            this.vmMacBytes,
            srcIp,
            VM_IP,
            msg.port,
            msg.srcPort,
            bytes
          );
        }
        break;
      }

      case 'icmp_pong': {
        const key = `${msg.id}:${msg.seq}:${msg.host}`;
        const pending = this.pendingIcmpPings.get(key);
        this.pendingIcmpPings.delete(key);
        if (!msg.alive) break;
        const srcIp = pending?.dstIp ?? parseIpv4Bytes(msg.host);
        if (!srcIp) break;
        this.sendIcmpEchoReply(
          GATEWAY_MAC,
          pending?.vmMac ?? this.vmMacBytes,
          srcIp,
          pending?.vmIp ?? VM_IP,
          msg.id,
          msg.seq,
          msg.ttl || 56,
          pending?.payload ?? new Uint8Array(56)
        );
        break;
      }
    }
  }
}
