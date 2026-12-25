import type {
  CyberHostInfo,
  DesktopActionEvent,
  KernelClientInterface,
  KernelStats,
  NetPacket,
  ProcessInfo,
  ShellExecResult,
  VfsEntry,
  VirtualHttpRequest,
  VirtualHttpResponse,
  WasiRunnerFn,
} from '../types/os';

interface KaliKernelWasmExports {
  memory: WebAssembly.Memory;
  kernel_alloc(len: number): number;
  kernel_dealloc(ptr: number, len: number): void;
  kernel_init(nowUnixSec: bigint): void;
  kernel_call(reqPtr: number, reqLen: number): bigint;
  kernel_write_bytes(
    pathPtr: number,
    pathLen: number,
    dataPtr: number,
    dataLen: number,
    mode: number
  ): number;
  kernel_read_bytes(pathPtr: number, pathLen: number): bigint;
}

interface RpcEnvelope<T> {
  ok: boolean;
  data: T;
  error?: string;
  vfsChanged?: string;
  packetsEmitted: number;
}

const IDB_DB_NAME = 'kali-wasm-os';
const IDB_STORE_NAME = 'vfs';
const IDB_SNAPSHOT_KEY = 'snapshot-v1';

const ELF_SAMPLES = ['vault_auth.elf', 'crackme_xor.elf', 'vuln_stack.elf'] as const;
const X86_ELF_SAMPLES = ['crackme_x86.elf', 'vault_auth_x86.elf'] as const;
const WASI_BINARIES = [
  'wasi-sysinfo.wasm',
  'wasi-hash.wasm',
  'wasi-xor.wasm',
  'wasi-ctf.wasm',
] as const;

function openVfsIndexedDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === 'undefined') {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
          db.createObjectStore(IDB_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function loadSnapshotFromIdb(): Promise<string | null> {
  const db = await openVfsIndexedDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, 'readonly');
      const store = tx.objectStore(IDB_STORE_NAME);
      const getReq = store.get(IDB_SNAPSHOT_KEY);
      getReq.onsuccess = () => {
        db.close();
        resolve(typeof getReq.result === 'string' ? getReq.result : null);
      };
      getReq.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
}

async function saveSnapshotToIdb(snapshotJson: string): Promise<void> {
  const db = await openVfsIndexedDb();
  if (!db) return;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, 'readwrite');
      const store = tx.objectStore(IDB_STORE_NAME);
      store.put(snapshotJson, IDB_SNAPSHOT_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

async function clearSnapshotFromIdb(): Promise<void> {
  const db = await openVfsIndexedDb();
  if (!db) return;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, 'readwrite');
      const store = tx.objectStore(IDB_STORE_NAME);
      store.delete(IDB_SNAPSHOT_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

function isElfMagic(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  );
}

function isWasmMagic(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x61 &&
    bytes[2] === 0x73 &&
    bytes[3] === 0x6d
  );
}

async function fetchBinaryWithMagic(
  urls: string[],
  validate: (bytes: Uint8Array) => boolean
): Promise<Uint8Array | null> {
  for (const url of urls) {
    try {
      const resp = await fetch(url);
      if (!resp.ok) continue;
      const buf = new Uint8Array(await resp.arrayBuffer());
      if (validate(buf)) {
        return buf;
      }
    } catch {
      // Ignore missing or offline optional assets
    }
  }
  return null;
}

async function instantiateKernelWasm(url: string): Promise<KaliKernelWasmExports> {
  if (typeof WebAssembly.instantiateStreaming === 'function') {
    try {
      const streamed = await WebAssembly.instantiateStreaming(fetch(url), {});
      return streamed.instance.exports as unknown as KaliKernelWasmExports;
    } catch {
      // Fallback to ArrayBuffer instantiation if MIME header isn't application/wasm
    }
  }
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to fetch ${url}: HTTP ${resp.status} ${resp.statusText}`);
  }
  const bytes = await resp.arrayBuffer();
  const instantiated = await WebAssembly.instantiate(bytes, {});
  return instantiated.instance.exports as unknown as KaliKernelWasmExports;
}

export class KernelClient implements KernelClientInterface {
  private readonly exports: KaliKernelWasmExports;
  private readonly encoder = new TextEncoder();
  private readonly decoder = new TextDecoder('utf-8');

  private _ready = false;
  private booting = true;
  private wasiRunner: WasiRunnerFn | null = null;
  private packetListeners = new Set<(packets: NetPacket[]) => void>();
  private vfsListeners = new Set<(path: string) => void>();
  private saveDebounceTimer: ReturnType<typeof setTimeout> | null = null;
  private externalPackets: NetPacket[] = [];
  private nextExternalPacketId = 100000;

  constructor(exports: KaliKernelWasmExports) {
    this.exports = exports;
  }

  get ready(): boolean {
    return this._ready;
  }

  setWasiRunner(runner: WasiRunnerFn): void {
    this.wasiRunner = runner;
  }

  async initialize(): Promise<void> {
    this.booting = true;
    const nowUnixSec = BigInt(Math.floor(Date.now() / 1000));
    this.exports.kernel_init(nowUnixSec);

    // 1. Restore saved VFS snapshot from IndexedDB if present
    const savedSnapshot = await loadSnapshotFromIdb();
    if (savedSnapshot) {
      this.rpcCall<boolean>({ op: 'importSnapshot', json: savedSnapshot }, true);
    }

    // 2 & 3. Mount ELF reverse-engineering samples & WASI userland binaries
    await this.mountBuiltInBinaries();

    this.booting = false;
    this._ready = true;
  }

  private async mountBuiltInBinaries(): Promise<void> {
    await Promise.all([
      ...ELF_SAMPLES.map(async (name) => {
        const bytes = await fetchBinaryWithMagic(
          [`./samples/${name}`, `/samples/${name}`],
          isElfMagic
        );
        if (bytes) {
          this.rawWriteBytes(`/opt/samples/${name}`, bytes, 0o755);
        }
      }),
      ...X86_ELF_SAMPLES.map(async (name) => {
        const bytes = await fetchBinaryWithMagic(
          [`./vm/bin/${name}`, `/vm/bin/${name}`],
          isElfMagic
        );
        if (bytes) {
          this.rawWriteBytes(`/opt/samples/${name}`, bytes, 0o755);
        }
      }),
      ...WASI_BINARIES.map(async (name) => {
        const snake = name.replace(/-/g, '_');
        const bytes = await fetchBinaryWithMagic(
          [
            `./wasm/bin/${name}`,
            `./wasm/bin/${snake}`,
            `/wasm/bin/${name}`,
            `/wasm/bin/${snake}`,
          ],
          isWasmMagic
        );
        if (bytes) {
          this.rawWriteBytes(`/usr/local/bin/${name}`, bytes, 0o755);
        }
      }),
    ]);
  }

  private nowSec(): number {
    return Math.floor(Date.now() / 1000);
  }

  private unpackPtrLen(packed: bigint): { ptr: number; len: number } {
    const unsigned = BigInt.asUintN(64, packed);
    const ptr = Number((unsigned >> 32n) & 0xffffffffn);
    const len = Number(unsigned & 0xffffffffn);
    return { ptr, len };
  }

  private rpcCall<T>(payload: Record<string, unknown>, suppressSideEffects = false): RpcEnvelope<T> {
    const reqJson = JSON.stringify({
      ...payload,
      nowSec: this.nowSec(),
    });
    const reqBytes = this.encoder.encode(reqJson);
    const reqPtr = this.exports.kernel_alloc(reqBytes.length);
    if (reqPtr === 0 && reqBytes.length > 0) {
      throw new Error('KaliKernel Wasm out of linear memory during RPC alloc');
    }

    try {
      if (reqBytes.length > 0) {
        new Uint8Array(this.exports.memory.buffer, reqPtr, reqBytes.length).set(reqBytes);
      }
      const packed = this.exports.kernel_call(reqPtr, reqBytes.length);
      const { ptr: outPtr, len: outLen } = this.unpackPtrLen(packed);
      if (outPtr === 0 || outLen === 0) {
        throw new Error('KaliKernel returned empty RPC response');
      }
      try {
        const respSlice = new Uint8Array(this.exports.memory.buffer, outPtr, outLen);
        const respText = this.decoder.decode(respSlice);
        const envelope = JSON.parse(respText) as RpcEnvelope<T>;

        if (!suppressSideEffects && !this.booting) {
          if (envelope.vfsChanged) {
            this.handleVfsMutated(envelope.vfsChanged);
          }
          if (envelope.packetsEmitted > 0) {
            this.notifyPacketsChanged();
          }
        }
        return envelope;
      } finally {
        this.exports.kernel_dealloc(outPtr, outLen);
      }
    } finally {
      if (reqBytes.length > 0) {
        this.exports.kernel_dealloc(reqPtr, reqBytes.length);
      }
    }
  }

  private rawWriteBytes(path: string, data: Uint8Array, mode: number): boolean {
    const pathBytes = this.encoder.encode(path);
    if (pathBytes.length === 0) return false;

    const pathPtr = this.exports.kernel_alloc(pathBytes.length);
    const dataPtr = data.length > 0 ? this.exports.kernel_alloc(data.length) : 1;

    if (pathPtr === 0 || (data.length > 0 && dataPtr === 0)) {
      if (pathPtr !== 0) this.exports.kernel_dealloc(pathPtr, pathBytes.length);
      if (data.length > 0 && dataPtr !== 0) this.exports.kernel_dealloc(dataPtr, data.length);
      return false;
    }

    try {
      // Create memory views AFTER both allocations so buffer cannot detach mid-copy
      new Uint8Array(this.exports.memory.buffer, pathPtr, pathBytes.length).set(pathBytes);
      if (data.length > 0) {
        new Uint8Array(this.exports.memory.buffer, dataPtr, data.length).set(data);
      }
      const rc = this.exports.kernel_write_bytes(
        pathPtr,
        pathBytes.length,
        dataPtr,
        data.length,
        mode >>> 0
      );
      return rc === 1;
    } finally {
      this.exports.kernel_dealloc(pathPtr, pathBytes.length);
      if (data.length > 0) {
        this.exports.kernel_dealloc(dataPtr, data.length);
      }
    }
  }

  private handleVfsMutated(changedPath: string): void {
    if (this.booting) return;
    this.scheduleSnapshotSave();
    for (const listener of this.vfsListeners) {
      try {
        listener(changedPath);
      } catch {
        // Isolate listener errors
      }
    }
  }

  private scheduleSnapshotSave(): void {
    if (this.saveDebounceTimer !== null) {
      clearTimeout(this.saveDebounceTimer);
    }
    this.saveDebounceTimer = setTimeout(() => {
      this.saveDebounceTimer = null;
      try {
        const snapshot = this.exportSnapshot();
        void saveSnapshotToIdb(snapshot);
      } catch {
        // Ignore snapshot serialization issues
      }
    }, 300);
  }

  private notifyPacketsChanged(): void {
    if (this.packetListeners.size === 0) return;
    const packets = this.getPackets();
    for (const listener of this.packetListeners) {
      try {
        listener(packets);
      } catch {
        // Isolate listener errors
      }
    }
  }

  async exec(commandLine: string, sessionId = 'default'): Promise<ShellExecResult> {
    const env = this.rpcCall<ShellExecResult>({
      op: 'exec',
      commandLine,
      sessionId,
    });

    const result: ShellExecResult = env.ok && env.data
      ? env.data
      : {
          stdout: '',
          stderr: env.error ?? 'Kernel execution error\n',
          exitCode: 1,
          ...this.getPromptInfo(sessionId),
          packetsEmitted: 0,
        };

    if (result.actions && result.actions.length > 0) {
      const remainingActions: DesktopActionEvent[] = [];

      for (const action of result.actions) {
        if (action.type === 'run-wasi') {
          if (this.wasiRunner) {
            try {
              const wasiOut = await this.wasiRunner(
                action.wasmPath,
                action.args,
                action.stdin,
                action.cwd,
                action.env
              );
              result.stdout += wasiOut.stdout;
              result.stderr += wasiOut.stderr;
              result.exitCode = wasiOut.exitCode;
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              result.stderr += `wasi runtime error (${action.wasmPath}): ${msg}\n`;
              result.exitCode = 1;
            }
          } else {
            result.stderr += `wasi: userland runner is not initialized for ${action.wasmPath}\n`;
            result.exitCode = 127;
          }
        } else if (action.type === 'fetch-external') {
          const ext = await this.performExternalFetch(
            action.url,
            action.method,
            action.headers,
            action.body
          );
          result.stdout += ext.stdout;
          result.stderr += ext.stderr;
          result.exitCode = ext.exitCode;
        } else {
          remainingActions.push(action);
        }
      }

      result.actions = remainingActions.length > 0 ? remainingActions : undefined;
    }

    return result;
  }

  private async performExternalFetch(
    url: string,
    method: string,
    headers: Record<string, string>,
    body?: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const init: RequestInit = {
        method,
        headers,
        signal: controller.signal,
      };
      if (body !== undefined && method !== 'GET' && method !== 'HEAD') {
        init.body = body;
      }
      const resp = await fetch(url, init);
      const text = await resp.text();
      return {
        stdout: text.endsWith('\n') ? text : `${text}\n`,
        stderr: '',
        exitCode: resp.ok ? 0 : 22,
      };
    } catch (err) {
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      const detail = isTimeout
        ? `Operation timed out after 6000ms connecting to ${url}`
        : `Browser sandbox fetch blocked by target origin's CORS policy or network restriction (${url}). Tip: Internal Cyber Range hosts (10.13.37.0/24, *.corp.local, *.ctf.local) support unrestricted raw HTTP/SQLi/TCP inside KaliWasm!`;
      return {
        stdout: '',
        stderr: `curl: (7) ${detail}\n`,
        exitCode: isTimeout ? 28 : 7,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  complete(partialLine: string, sessionId = 'default'): string[] {
    const env = this.rpcCall<string[]>({
      op: 'complete',
      partialLine,
      sessionId,
    });
    return env.ok && Array.isArray(env.data) ? env.data : [];
  }

  getPromptInfo(sessionId = 'default'): {
    user: string;
    uid: number;
    hostname: string;
    cwd: string;
  } {
    const env = this.rpcCall<{ user: string; uid: number; hostname: string; cwd: string }>({
      op: 'getPromptInfo',
      sessionId,
    });
    return env.ok && env.data
      ? env.data
      : { user: 'kali', uid: 1000, hostname: 'kali', cwd: '/home/kali' };
  }

  listDir(path: string): VfsEntry[] {
    const env = this.rpcCall<VfsEntry[]>({ op: 'listDir', path });
    return env.ok && Array.isArray(env.data) ? env.data : [];
  }

  stat(path: string): VfsEntry | null {
    const env = this.rpcCall<VfsEntry | null>({ op: 'stat', path });
    return env.ok ? (env.data ?? null) : null;
  }

  readFileText(path: string): string | null {
    const env = this.rpcCall<string | null>({ op: 'readFileText', path });
    return env.ok ? (env.data ?? null) : null;
  }

  readFileBytes(path: string): Uint8Array | null {
    const pathBytes = this.encoder.encode(path);
    if (pathBytes.length === 0) return null;

    const pathPtr = this.exports.kernel_alloc(pathBytes.length);
    if (pathPtr === 0) return null;

    try {
      new Uint8Array(this.exports.memory.buffer, pathPtr, pathBytes.length).set(pathBytes);
      const packed = this.exports.kernel_read_bytes(pathPtr, pathBytes.length);
      if (packed === 0n) {
        return null;
      }
      const { ptr: outPtr, len: outLen } = this.unpackPtrLen(packed);
      if (outPtr === 0) {
        return null;
      }
      try {
        if (outLen === 0) {
          return new Uint8Array(0);
        }
        return new Uint8Array(this.exports.memory.buffer, outPtr, outLen).slice();
      } finally {
        if (outLen > 0) {
          this.exports.kernel_dealloc(outPtr, outLen);
        }
      }
    } finally {
      this.exports.kernel_dealloc(pathPtr, pathBytes.length);
    }
  }

  writeFileText(path: string, content: string, mode?: number): boolean {
    const env = this.rpcCall<boolean>({
      op: 'writeFileText',
      path,
      content,
      mode,
    });
    return Boolean(env.ok && env.data);
  }

  writeFileBytes(path: string, data: Uint8Array, mode = 0o644): boolean {
    const ok = this.rawWriteBytes(path, data, mode);
    if (ok) {
      this.handleVfsMutated(path);
    }
    return ok;
  }

  mkdir(path: string): boolean {
    const env = this.rpcCall<boolean>({ op: 'mkdir', path });
    return Boolean(env.ok && env.data);
  }

  remove(path: string): boolean {
    const env = this.rpcCall<boolean>({ op: 'remove', path });
    return Boolean(env.ok && env.data);
  }

  rename(oldPath: string, newPath: string): boolean {
    const env = this.rpcCall<boolean>({ op: 'rename', oldPath, newPath });
    return Boolean(env.ok && env.data);
  }

  chmod(path: string, mode: number): boolean {
    const env = this.rpcCall<boolean>({ op: 'chmod', path, mode });
    return Boolean(env.ok && env.data);
  }

  listProcesses(): ProcessInfo[] {
    const env = this.rpcCall<ProcessInfo[]>({ op: 'listProcesses' });
    return env.ok && Array.isArray(env.data) ? env.data : [];
  }

  killProcess(pid: number, _sig = 15): boolean {
    const env = this.rpcCall<boolean>({ op: 'killProcess', pid });
    return Boolean(env.ok && env.data);
  }

  getDmesg(): string[] {
    const env = this.rpcCall<string[]>({ op: 'getDmesg' });
    return env.ok && Array.isArray(env.data) ? env.data : [];
  }

  getStats(): KernelStats {
    const env = this.rpcCall<KernelStats>({ op: 'getStats' });
    const wasmMemoryBytes = this.exports.memory.buffer.byteLength;
    const wasmPages = Math.floor(wasmMemoryBytes / 65536);
    if (env.ok && env.data) {
      return {
        ...env.data,
        packetCount: (env.data.packetCount || 0) + this.externalPackets.length,
        wasmMemoryBytes,
        wasmPages,
      };
    }
    return {
      kernelVersion: '6.12.8-kali-wasm',
      arch: 'wasm32',
      uptimeSec: 1,
      wasmMemoryBytes,
      wasmPages,
      vfsTotalNodes: 0,
      vfsUsedBytes: 0,
      processCount: 0,
      packetCount: this.externalPackets.length,
      currentUser: 'kali',
      currentUid: 1000,
      cwd: '/home/kali',
    };
  }

  getPackets(sinceId?: number): NetPacket[] {
    const env = this.rpcCall<NetPacket[]>({
      op: 'getPackets',
      sinceId,
    });
    const base = env.ok && Array.isArray(env.data) ? env.data : [];
    const ext =
      typeof sinceId === 'number'
        ? this.externalPackets.filter((p) => p.id > sinceId)
        : this.externalPackets;
    if (ext.length === 0) return base;
    return [...base, ...ext].sort((a, b) => a.timestamp - b.timestamp || a.id - b.id);
  }

  injectPacket(pkt: Omit<NetPacket, 'id'>): NetPacket {
    const full: NetPacket = {
      ...pkt,
      id: ++this.nextExternalPacketId,
    };
    this.externalPackets.push(full);
    if (this.externalPackets.length > 512) {
      this.externalPackets.splice(0, this.externalPackets.length - 512);
    }
    this.notifyPacketsChanged();
    return full;
  }

  clearPackets(): void {
    this.externalPackets = [];
    this.rpcCall<boolean>({ op: 'clearPackets' });
    this.notifyPacketsChanged();
  }

  onPacketsChanged(listener: (packets: NetPacket[]) => void): () => void {
    this.packetListeners.add(listener);
    return () => {
      this.packetListeners.delete(listener);
    };
  }

  onVfsChanged(listener: (path: string) => void): () => void {
    this.vfsListeners.add(listener);
    return () => {
      this.vfsListeners.delete(listener);
    };
  }

  async scanNetwork(
    target: string,
    profile: string
  ): Promise<{ output: string; hosts: CyberHostInfo[] }> {
    const env = this.rpcCall<{ output: string; hosts: CyberHostInfo[] }>({
      op: 'scanNetwork',
      target,
      profile,
    });
    return env.ok && env.data ? env.data : { output: '', hosts: [] };
  }

  async sendHttpRequest(req: VirtualHttpRequest): Promise<VirtualHttpResponse> {
    const internalCheck = this.rpcCall<boolean>(
      { op: 'isInternalUrl', url: req.url },
      true
    );

    if (internalCheck.ok && internalCheck.data) {
      const env = this.rpcCall<VirtualHttpResponse>({
        op: 'sendHttpRequest',
        req,
      });
      if (env.ok && env.data) {
        return env.data;
      }
    }

    // External URL via browser fetch() with 6s timeout
    const started = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const method = (req.method || 'GET').toUpperCase();
      const init: RequestInit = {
        method,
        headers: req.headers,
        signal: controller.signal,
      };
      if (req.body && method !== 'GET' && method !== 'HEAD') {
        init.body = req.body;
      }
      const resp = await fetch(req.url, init);
      const body = await resp.text();
      const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
      const headers: Record<string, string> = {};
      resp.headers.forEach((v, k) => {
        headers[k] = v;
      });
      const headerLines = Object.entries(headers)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\r\n');
      const rawHttp = `HTTP/1.1 ${resp.status} ${resp.statusText || 'OK'}\r\n${headerLines}\r\n\r\n${body}`;
      return {
        status: resp.status,
        statusText: resp.statusText || 'OK',
        headers,
        body,
        rawHttp,
        elapsedMs,
      };
    } catch (err) {
      const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      const body = isTimeout
        ? `Request timed out after 6000ms (${req.url})\n`
        : `CORS / Browser Sandbox Policy blocked cross-origin access to ${req.url}.\nUse internal Cyber Range targets (http://10.13.37.10, http://web01.corp.local, http://gw.corp.local) for full raw HTTP repeater & SQLi testing.\n`;
      const headers = { 'Content-Type': 'text/plain; charset=utf-8' };
      return {
        status: isTimeout ? 504 : 502,
        statusText: isTimeout ? 'Gateway Timeout' : 'CORS Blocked',
        headers,
        body,
        rawHttp: `HTTP/1.1 ${isTimeout ? '504 Gateway Timeout' : '502 CORS Blocked'}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`,
        elapsedMs,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async runWasiBinary(
    wasmPath: string,
    args: string[] = [],
    stdin = '',
    cwd?: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    if (!this.wasiRunner) {
      return {
        stdout: '',
        stderr: `wasi: WASI runtime not registered for ${wasmPath}\n`,
        exitCode: 127,
      };
    }
    const prompt = this.getPromptInfo();
    const effectiveCwd = cwd ?? prompt.cwd;
    const env: Record<string, string> = {
      USER: prompt.user,
      HOME: prompt.uid === 0 ? '/root' : '/home/kali',
      PWD: effectiveCwd,
      HOSTNAME: prompt.hostname,
      PATH: '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
      TERM: 'xterm-256color',
    };
    return this.wasiRunner(wasmPath, args, stdin, effectiveCwd, env);
  }

  exportSnapshot(): string {
    const env = this.rpcCall<string>({ op: 'exportSnapshot' }, true);
    return env.ok && typeof env.data === 'string' ? env.data : '{}';
  }

  importSnapshot(json: string): boolean {
    const env = this.rpcCall<boolean>({ op: 'importSnapshot', json });
    return Boolean(env.ok && env.data);
  }

  async resetVfs(): Promise<void> {
    if (this.saveDebounceTimer !== null) {
      clearTimeout(this.saveDebounceTimer);
      this.saveDebounceTimer = null;
    }
    await clearSnapshotFromIdb();
    this.booting = true;
    this.rpcCall<boolean>({ op: 'resetVfs' }, true);
    await this.mountBuiltInBinaries();
    this.booting = false;
    for (const listener of this.vfsListeners) {
      try {
        listener('/');
      } catch {
        // Ignore listener error
      }
    }
  }
}

export async function createKernelClient(): Promise<KernelClient> {
  const exports = await instantiateKernelWasm('./wasm/kali_kernel.wasm');
  const client = new KernelClient(exports);
  await client.initialize();
  return client;
}
