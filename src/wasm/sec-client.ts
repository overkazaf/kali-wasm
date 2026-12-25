import type {
  BinaryAnalysisReport,
  DisasmInstruction,
  HashCrackResult,
  SecWasmClientInterface,
  XorBruteCandidate,
} from '../types/os';

interface KaliSecWasmExports {
  memory: WebAssembly.Memory;
  sec_alloc(len: number): number;
  sec_dealloc(ptr: number, len: number): void;
  sec_analyze_binary(ptr: number, len: number): bigint;
  sec_disasm_x64(ptr: number, len: number, baseAddr: bigint): bigint;
  sec_hash_bytes(ptr: number, len: number): bigint;
  sec_xor_bytes(dataPtr: number, dataLen: number, keyPtr: number, keyLen: number): bigint;
  sec_xor_brute_single(dataPtr: number, dataLen: number, topN: number): bigint;
  sec_rc4_transform(dataPtr: number, dataLen: number, keyPtr: number, keyLen: number): bigint;
  sec_call_json(ptr: number, len: number): bigint;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class SecWasmClient implements SecWasmClientInterface {
  private readonly exports: KaliSecWasmExports;
  public readonly ready: boolean = true;

  constructor(instance: WebAssembly.Instance) {
    this.exports = instance.exports as unknown as KaliSecWasmExports;
  }

  public get wasmMemoryBytes(): number {
    return this.exports.memory.buffer.byteLength;
  }

  private writeToWasm(bytes: Uint8Array): { ptr: number; len: number } {
    const len = bytes.byteLength;
    if (len === 0) {
      return { ptr: 0, len: 0 };
    }
    const ptr = this.exports.sec_alloc(len) >>> 0;
    const mem = new Uint8Array(this.exports.memory.buffer);
    mem.set(bytes, ptr);
    return { ptr, len };
  }

  private readAndFreePackedBytes(packed: bigint): Uint8Array {
    if (packed === 0n) {
      return new Uint8Array(0);
    }
    const ptr = Number((packed >> 32n) & 0xffffffffn) >>> 0;
    const len = Number(packed & 0xffffffffn) >>> 0;
    if (ptr === 0 || len === 0) {
      return new Uint8Array(0);
    }
    try {
      const mem = new Uint8Array(this.exports.memory.buffer, ptr, len);
      return new Uint8Array(mem);
    } finally {
      this.exports.sec_dealloc(ptr, len);
    }
  }

  private readAndFreePackedJson<T>(packed: bigint): T {
    const bytes = this.readAndFreePackedBytes(packed);
    const jsonText = textDecoder.decode(bytes);
    return JSON.parse(jsonText) as T;
  }

  private callJsonRpc<T>(payload: Record<string, unknown>): T {
    const encoded = textEncoder.encode(JSON.stringify(payload));
    const { ptr, len } = this.writeToWasm(encoded);
    try {
      const packed = this.exports.sec_call_json(ptr, len);
      return this.readAndFreePackedJson<T>(packed);
    } finally {
      if (ptr !== 0 && len > 0) {
        this.exports.sec_dealloc(ptr, len);
      }
    }
  }

  public analyzeBinary(bytes: Uint8Array, _filename?: string): BinaryAnalysisReport {
    const { ptr, len } = this.writeToWasm(bytes);
    try {
      const packed = this.exports.sec_analyze_binary(ptr, len);
      return this.readAndFreePackedJson<BinaryAnalysisReport>(packed);
    } finally {
      if (ptr !== 0 && len > 0) {
        this.exports.sec_dealloc(ptr, len);
      }
    }
  }

  public disassembleRawX64(bytes: Uint8Array, baseAddr = 0): DisasmInstruction[] {
    const { ptr, len } = this.writeToWasm(bytes);
    try {
      const base = BigInt(Math.max(0, Math.trunc(baseAddr)));
      const packed = this.exports.sec_disasm_x64(ptr, len, base);
      return this.readAndFreePackedJson<DisasmInstruction[]>(packed);
    } finally {
      if (ptr !== 0 && len > 0) {
        this.exports.sec_dealloc(ptr, len);
      }
    }
  }

  public hashBytes(bytes: Uint8Array): {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
    ntlm: string;
  } {
    const { ptr, len } = this.writeToWasm(bytes);
    try {
      const packed = this.exports.sec_hash_bytes(ptr, len);
      return this.readAndFreePackedJson<{
        md5: string;
        sha1: string;
        sha256: string;
        sha512: string;
        ntlm: string;
      }>(packed);
    } finally {
      if (ptr !== 0 && len > 0) {
        this.exports.sec_dealloc(ptr, len);
      }
    }
  }

  public hashText(text: string): {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
    ntlm: string;
  } {
    return this.callJsonRpc({
      cmd: 'hashText',
      text,
    });
  }

  public identifyHash(hash: string): string[] {
    return this.callJsonRpc<string[]>({
      cmd: 'identifyHash',
      hash,
    });
  }

  public crackHash(hash: string, wordlist: string[], algorithm?: string): HashCrackResult {
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const res = this.callJsonRpc<HashCrackResult>({
      cmd: 'crackHash',
      hash,
      wordlist,
      algorithm: algorithm ?? null,
    });
    const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const elapsedMs = Math.max(0.01, Math.round((t1 - t0) * 1000) / 1000);
    const hashesPerSec = Math.round(res.attempts / Math.max(elapsedMs / 1000, 0.000001));
    return {
      ...res,
      elapsedMs,
      hashesPerSec,
    };
  }

  public transformText(
    op:
      | 'base64-encode'
      | 'base64-decode'
      | 'hex-encode'
      | 'hex-decode'
      | 'url-encode'
      | 'url-decode'
      | 'rot13',
    input: string
  ): string {
    const out = this.callJsonRpc<{ result: string }>({
      cmd: 'transformText',
      op,
      input,
    });
    return out.result;
  }

  public xorBytes(data: Uint8Array, key: Uint8Array): Uint8Array {
    const dBuf = this.writeToWasm(data);
    const kBuf = this.writeToWasm(key);
    try {
      const packed = this.exports.sec_xor_bytes(dBuf.ptr, dBuf.len, kBuf.ptr, kBuf.len);
      return this.readAndFreePackedBytes(packed);
    } finally {
      if (dBuf.ptr !== 0 && dBuf.len > 0) {
        this.exports.sec_dealloc(dBuf.ptr, dBuf.len);
      }
      if (kBuf.ptr !== 0 && kBuf.len > 0) {
        this.exports.sec_dealloc(kBuf.ptr, kBuf.len);
      }
    }
  }

  public xorBruteSingleByte(data: Uint8Array, topN = 10): XorBruteCandidate[] {
    const { ptr, len } = this.writeToWasm(data);
    try {
      const packed = this.exports.sec_xor_brute_single(ptr, len, Math.max(1, Math.trunc(topN)));
      return this.readAndFreePackedJson<XorBruteCandidate[]>(packed);
    } finally {
      if (ptr !== 0 && len > 0) {
        this.exports.sec_dealloc(ptr, len);
      }
    }
  }

  public rc4Transform(data: Uint8Array, key: Uint8Array): Uint8Array {
    const dBuf = this.writeToWasm(data);
    const kBuf = this.writeToWasm(key);
    try {
      const packed = this.exports.sec_rc4_transform(dBuf.ptr, dBuf.len, kBuf.ptr, kBuf.len);
      return this.readAndFreePackedBytes(packed);
    } finally {
      if (dBuf.ptr !== 0 && dBuf.len > 0) {
        this.exports.sec_dealloc(dBuf.ptr, dBuf.len);
      }
      if (kBuf.ptr !== 0 && kBuf.len > 0) {
        this.exports.sec_dealloc(kBuf.ptr, kBuf.len);
      }
    }
  }

  public decodeJwt(
    token: string,
    secretToVerify?: string
  ): {
    validFormat: boolean;
    header: string;
    payload: string;
    signatureValid?: boolean;
    crackedSecret?: string;
  } {
    return this.callJsonRpc({
      cmd: 'decodeJwt',
      token,
      secretToVerify: secretToVerify ?? null,
    });
  }
}

export async function createSecWasmClient(
  wasmSource: string | BufferSource = './wasm/kali_sec_wasm.wasm'
): Promise<SecWasmClient> {
  if (typeof wasmSource !== 'string') {
    const { instance } = await WebAssembly.instantiate(wasmSource, {});
    return new SecWasmClient(instance);
  }

  if (typeof WebAssembly.instantiateStreaming === 'function') {
    try {
      const resp = await fetch(wasmSource);
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} loading ${wasmSource}`);
      }
      const { instance } = await WebAssembly.instantiateStreaming(resp, {});
      return new SecWasmClient(instance);
    } catch {
      // Fall back to ArrayBuffer instantiation when MIME type isn't application/wasm
    }
  }

  const resp = await fetch(wasmSource);
  if (!resp.ok) {
    throw new Error(`Failed to fetch ${wasmSource}: HTTP ${resp.status}`);
  }
  const buf = await resp.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(buf, {});
  return new SecWasmClient(instance);
}
