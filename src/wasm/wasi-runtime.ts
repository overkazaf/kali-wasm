import type { KernelClientInterface, VfsEntry, WasiRunnerFn } from '../types/os';

// WASI Preview 1 (wasi_snapshot_preview1) Errno constants
const ESUCCESS = 0;
const EACCES = 2;
const EBADF = 8;
const EEXIST = 20;
const EFAULT = 21;
const EINVAL = 28;
const EIO = 29;
const EISDIR = 31;
const ENOENT = 44;
const ENOSYS = 52;
const ENOTDIR = 54;
const ESPIPE = 70;

// WASI Filetypes
const FILETYPE_UNKNOWN = 0;
const FILETYPE_CHARACTER_DEVICE = 2;
const FILETYPE_DIRECTORY = 3;
const FILETYPE_REGULAR_FILE = 4;
const FILETYPE_SYMBOLIC_LINK = 7;

// WASI Open Flags (oflags)
const OFLAGS_CREAT = 1 << 0;
const OFLAGS_DIRECTORY = 1 << 1;
const OFLAGS_EXCL = 1 << 2;
const OFLAGS_TRUNC = 1 << 3;

// WASI FD Flags
const FDFLAGS_APPEND = 1 << 0;

const ALL_RIGHTS = 0xffffffffffffffffn;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

class WasiProcExit extends Error {
  public readonly exitCode: number;
  constructor(exitCode: number) {
    super(`WASI proc_exit(${exitCode})`);
    this.exitCode = exitCode;
  }
}

interface WasiFdEntry {
  kind: 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'dir' | 'file';
  vfsPath: string;
  preopenName?: string;
  flags: number;
  offset: number;
  data: Uint8Array;
  writable: boolean;
  dirty: boolean;
  inode: bigint;
  mtimeNs: bigint;
}

function normalizePosixPath(path: string, baseDir = '/'): string {
  const raw = path.startsWith('/') ? path : `${baseDir}/${path}`;
  const segments = raw.split('/');
  const resolved: string[] = [];
  for (const seg of segments) {
    if (!seg || seg === '.') {
      continue;
    }
    if (seg === '..') {
      resolved.pop();
    } else {
      resolved.push(seg);
    }
  }
  return '/' + resolved.join('/');
}

function vfsKindToWasiFiletype(kind: VfsEntry['kind']): number {
  switch (kind) {
    case 'dir':
      return FILETYPE_DIRECTORY;
    case 'file':
    case 'proc':
      return FILETYPE_REGULAR_FILE;
    case 'device':
      return FILETYPE_CHARACTER_DEVICE;
    case 'symlink':
      return FILETYPE_SYMBOLIC_LINK;
    default:
      return FILETYPE_UNKNOWN;
  }
}

function readVfsBytes(kernel: KernelClientInterface, vfsPath: string): Uint8Array | null {
  const bytes = kernel.readFileBytes(vfsPath);
  if (bytes !== null) {
    return new Uint8Array(bytes);
  }
  const text = kernel.readFileText(vfsPath);
  if (text !== null) {
    return encoder.encode(text);
  }
  return null;
}

async function resolveWasmBinaryBytes(
  kernel: KernelClientInterface,
  wasmPath: string,
  cwd: string
): Promise<{ resolvedPath: string; bytes: Uint8Array } | null> {
  const candidates: string[] = [];
  if (wasmPath.startsWith('/')) {
    candidates.push(normalizePosixPath(wasmPath));
    if (!wasmPath.endsWith('.wasm')) {
      candidates.push(normalizePosixPath(`${wasmPath}.wasm`));
    }
  } else if (wasmPath.includes('/')) {
    candidates.push(normalizePosixPath(wasmPath, cwd));
    if (!wasmPath.endsWith('.wasm')) {
      candidates.push(normalizePosixPath(`${wasmPath}.wasm`, cwd));
    }
  } else {
    const names = wasmPath.endsWith('.wasm') ? [wasmPath] : [wasmPath, `${wasmPath}.wasm`];
    for (const name of names) {
      candidates.push(normalizePosixPath(name, cwd));
      candidates.push(`/usr/local/bin/${name}`);
      candidates.push(`/usr/bin/${name}`);
      candidates.push(`/bin/${name}`);
    }
  }

  for (const candidate of candidates) {
    const stat = kernel.stat(candidate);
    if (stat && stat.kind === 'file') {
      const data = kernel.readFileBytes(candidate);
      if (data && data.byteLength >= 8) {
        return { resolvedPath: candidate, bytes: data };
      }
    }
  }

  // Fallback lazy fetch from ./wasm/bin/<name>.wasm if running in browser before mount finishes
  if (typeof fetch === 'function') {
    const base = (wasmPath.split('/').pop() ?? wasmPath).replace(/\.wasm$/, '') + '.wasm';
    try {
      const resp = await fetch(`./wasm/bin/${base}`);
      if (resp.ok) {
        const buf = new Uint8Array(await resp.arrayBuffer());
        if (
          buf.byteLength >= 8 &&
          buf[0] === 0x00 &&
          buf[1] === 0x61 &&
          buf[2] === 0x73 &&
          buf[3] === 0x6d
        ) {
          const targetPath = `/usr/local/bin/${base}`;
          kernel.writeFileBytes(targetPath, buf, 0o755);
          return { resolvedPath: targetPath, bytes: buf };
        }
      }
    } catch {
      // Network fetch unavailable
    }
  }

  return null;
}

export function createWasiRunner(kernel: KernelClientInterface): WasiRunnerFn {
  return async (
    wasmPath: string,
    args: string[],
    stdin: string,
    cwd: string,
    env: Record<string, string>
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> => {
    const normalizedCwd = normalizePosixPath(cwd || '/root');
    const resolvedBin = await resolveWasmBinaryBytes(kernel, wasmPath, normalizedCwd);

    if (!resolvedBin) {
      return {
        stdout: '',
        stderr: `wasi-runtime: ${wasmPath}: No such WASI WebAssembly binary\n`,
        exitCode: 127,
      };
    }

    const { resolvedPath, bytes: wasmBytes } = resolvedBin;
    if (
      wasmBytes.byteLength < 8 ||
      wasmBytes[0] !== 0x00 ||
      wasmBytes[1] !== 0x61 ||
      wasmBytes[2] !== 0x73 ||
      wasmBytes[3] !== 0x6d
    ) {
      return {
        stdout: '',
        stderr: `wasi-runtime: ${resolvedPath}: Exec format error (invalid \\0asm magic)\n`,
        exitCode: 126,
      };
    }

    // Build argv ensuring argv[0] is always the program name without duplicating it
    const binBase = resolvedPath.split('/').pop() ?? 'wasi.wasm';
    const binStem = binBase.replace(/\.wasm$/, '');
    const fullArgs =
      args.length > 0 &&
      (args[0] === resolvedPath ||
        args[0] === wasmPath ||
        args[0] === binBase ||
        args[0] === binStem)
        ? [...args]
        : [binStem, ...args];

    const mergedEnv: Record<string, string> = {
      PATH: '/usr/local/bin:/usr/bin:/bin:/sbin',
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8',
      PWD: normalizedCwd,
      ...env,
    };

    const argBytesList = fullArgs.map((a) => encoder.encode(`${a}\0`));
    const envBytesList = Object.entries(mergedEnv).map(([k, v]) => encoder.encode(`${k}=${v}\0`));

    const stdinBytes = encoder.encode(stdin ?? '');
    const stdoutChunks: Uint8Array[] = [];
    const stderrChunks: Uint8Array[] = [];

    const fds = new Map<number, WasiFdEntry>();
    const nowNs = BigInt(Date.now()) * 1_000_000n;

    fds.set(0, {
      kind: 'stdin',
      vfsPath: '/dev/stdin',
      flags: 0,
      offset: 0,
      data: stdinBytes,
      writable: false,
      dirty: false,
      inode: 1n,
      mtimeNs: nowNs,
    });
    fds.set(1, {
      kind: 'stdout',
      vfsPath: '/dev/stdout',
      flags: FDFLAGS_APPEND,
      offset: 0,
      data: new Uint8Array(0),
      writable: true,
      dirty: false,
      inode: 2n,
      mtimeNs: nowNs,
    });
    fds.set(2, {
      kind: 'stderr',
      vfsPath: '/dev/stderr',
      flags: FDFLAGS_APPEND,
      offset: 0,
      data: new Uint8Array(0),
      writable: true,
      dirty: false,
      inode: 3n,
      mtimeNs: nowNs,
    });
    // Preopen fd 3 -> "/" (root VFS). Note: wasi-libc maps virtual paths relative to "/";
    // resolveDirPath transparently falls back to normalizedCwd for relative paths.
    fds.set(3, {
      kind: 'preopen',
      vfsPath: '/',
      preopenName: '/',
      flags: 0,
      offset: 0,
      data: new Uint8Array(0),
      writable: false,
      dirty: false,
      inode: 4n,
      mtimeNs: nowNs,
    });

    let nextFd = 4;
    let wasmMemory: WebAssembly.Memory | null = null;

    const getMem = (): Uint8Array => {
      if (!wasmMemory) {
        throw new Error('WASI module memory not initialized');
      }
      return new Uint8Array(wasmMemory.buffer);
    };

    const getView = (): DataView => {
      if (!wasmMemory) {
        throw new Error('WASI module memory not initialized');
      }
      return new DataView(wasmMemory.buffer);
    };

    const flushFd = (entry: WasiFdEntry): boolean => {
      if (entry.kind === 'file' && entry.dirty) {
        const ok = kernel.writeFileBytes(entry.vfsPath, entry.data);
        if (ok) {
          entry.dirty = false;
        }
        return ok;
      }
      return true;
    };

    const writeFilestatStruct = (
      ptr: number,
      filetype: number,
      inode: bigint,
      size: bigint,
      mtimeNs: bigint
    ): void => {
      const mem = getMem();
      mem.fill(0, ptr, ptr + 64);
      const view = getView();
      view.setBigUint64(ptr + 0, 1n, true); // dev
      view.setBigUint64(ptr + 8, inode, true); // ino
      view.setUint8(ptr + 16, filetype); // filetype
      view.setBigUint64(ptr + 24, 1n, true); // nlink
      view.setBigUint64(ptr + 32, size, true); // size
      view.setBigUint64(ptr + 40, mtimeNs, true); // atim
      view.setBigUint64(ptr + 48, mtimeNs, true); // mtim
      view.setBigUint64(ptr + 56, mtimeNs, true); // ctim
    };

    const resolveDirPath = (
      dirFd: number,
      pathPtr: number,
      pathLen: number,
      preferCwdForNew = false
    ): string | number => {
      const dirEntry = fds.get(dirFd);
      if (!dirEntry || (dirEntry.kind !== 'preopen' && dirEntry.kind !== 'dir')) {
        return EBADF;
      }
      const mem = getMem();
      if (pathPtr < 0 || pathLen < 0 || pathPtr + pathLen > mem.byteLength) {
        return EFAULT;
      }
      const relPath = decoder.decode(mem.subarray(pathPtr, pathPtr + pathLen));
      if (!relPath || relPath === '.') {
        return dirEntry.vfsPath;
      }
      const primary = normalizePosixPath(relPath, dirEntry.vfsPath);
      if (dirEntry.vfsPath === '/' && normalizedCwd !== '/') {
        if (kernel.stat(primary)) {
          return primary;
        }
        const cwdCandidate = normalizePosixPath(relPath, normalizedCwd);
        if (kernel.stat(cwdCandidate)) {
          return cwdCandidate;
        }
        if (preferCwdForNew && !relPath.includes('/')) {
          return cwdCandidate;
        }
      }
      return primary;
    };

    const wasiImports: Record<string, WebAssembly.ExportValue> = {
      args_sizes_get(argcPtr: number, argvBufSizePtr: number): number {
        const view = getView();
        const totalBytes = argBytesList.reduce((acc, b) => acc + b.byteLength, 0);
        view.setUint32(argcPtr, argBytesList.length, true);
        view.setUint32(argvBufSizePtr, totalBytes, true);
        return ESUCCESS;
      },

      args_get(argvPtr: number, argvBufPtr: number): number {
        const view = getView();
        const mem = getMem();
        let bufCursor = argvBufPtr;
        for (let i = 0; i < argBytesList.length; i++) {
          const b = argBytesList[i];
          view.setUint32(argvPtr + i * 4, bufCursor, true);
          mem.set(b, bufCursor);
          bufCursor += b.byteLength;
        }
        return ESUCCESS;
      },

      environ_sizes_get(environCountPtr: number, environBufSizePtr: number): number {
        const view = getView();
        const totalBytes = envBytesList.reduce((acc, b) => acc + b.byteLength, 0);
        view.setUint32(environCountPtr, envBytesList.length, true);
        view.setUint32(environBufSizePtr, totalBytes, true);
        return ESUCCESS;
      },

      environ_get(environPtr: number, environBufPtr: number): number {
        const view = getView();
        const mem = getMem();
        let bufCursor = environBufPtr;
        for (let i = 0; i < envBytesList.length; i++) {
          const b = envBytesList[i];
          view.setUint32(environPtr + i * 4, bufCursor, true);
          mem.set(b, bufCursor);
          bufCursor += b.byteLength;
        }
        return ESUCCESS;
      },

      clock_res_get(clockId: number, resPtr: number): number {
        if (clockId < 0 || clockId > 3) {
          return EINVAL;
        }
        getView().setBigUint64(resPtr, 1_000n, true); // 1 microsecond resolution
        return ESUCCESS;
      },

      clock_time_get(clockId: number, _precision: bigint, timePtr: number): number {
        const view = getView();
        if (clockId === 0) {
          // CLOCK_REALTIME
          const ns = BigInt(Date.now()) * 1_000_000n;
          view.setBigUint64(timePtr, ns, true);
          return ESUCCESS;
        }
        if (clockId >= 1 && clockId <= 3) {
          // CLOCK_MONOTONIC / PROCESS / THREAD
          const perfMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
          const ns = BigInt(Math.floor(perfMs * 1_000_000));
          view.setBigUint64(timePtr, ns, true);
          return ESUCCESS;
        }
        return EINVAL;
      },

      random_get(bufPtr: number, bufLen: number): number {
        const mem = getMem();
        if (bufPtr < 0 || bufLen < 0 || bufPtr + bufLen > mem.byteLength) {
          return EFAULT;
        }
        const target = mem.subarray(bufPtr, bufPtr + bufLen);
        if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
          for (let off = 0; off < bufLen; off += 65536) {
            crypto.getRandomValues(target.subarray(off, Math.min(bufLen, off + 65536)));
          }
        } else {
          for (let i = 0; i < bufLen; i++) {
            target[i] = (Math.random() * 256) | 0;
          }
        }
        return ESUCCESS;
      },

      fd_prestat_get(fd: number, bufPtr: number): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'preopen' || entry.preopenName === undefined) {
          return EBADF;
        }
        const nameBytes = encoder.encode(entry.preopenName);
        const view = getView();
        view.setUint8(bufPtr, 0); // PREOPENTYPE_DIR
        view.setUint32(bufPtr + 4, nameBytes.byteLength, true);
        return ESUCCESS;
      },

      fd_prestat_dir_name(fd: number, pathPtr: number, pathLen: number): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'preopen' || entry.preopenName === undefined) {
          return EBADF;
        }
        const nameBytes = encoder.encode(entry.preopenName);
        const copyLen = Math.min(pathLen, nameBytes.byteLength);
        getMem().set(nameBytes.subarray(0, copyLen), pathPtr);
        return ESUCCESS;
      },

      fd_fdstat_get(fd: number, bufPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        const mem = getMem();
        mem.fill(0, bufPtr, bufPtr + 24);
        const view = getView();
        const filetype =
          entry.kind === 'preopen' || entry.kind === 'dir'
            ? FILETYPE_DIRECTORY
            : entry.kind === 'file'
              ? FILETYPE_REGULAR_FILE
              : FILETYPE_CHARACTER_DEVICE;
        view.setUint8(bufPtr, filetype);
        view.setUint16(bufPtr + 2, entry.flags, true);
        view.setBigUint64(bufPtr + 8, ALL_RIGHTS, true);
        view.setBigUint64(bufPtr + 16, ALL_RIGHTS, true);
        return ESUCCESS;
      },

      fd_fdstat_set_flags(fd: number, flags: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        entry.flags = flags & 0xffff;
        return ESUCCESS;
      },

      fd_fdstat_set_rights(fd: number, _base: bigint, _inheriting: bigint): number {
        return fds.has(fd) ? ESUCCESS : EBADF;
      },

      fd_filestat_get(fd: number, bufPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        const filetype =
          entry.kind === 'preopen' || entry.kind === 'dir'
            ? FILETYPE_DIRECTORY
            : entry.kind === 'file'
              ? FILETYPE_REGULAR_FILE
              : FILETYPE_CHARACTER_DEVICE;
        writeFilestatStruct(
          bufPtr,
          filetype,
          entry.inode,
          BigInt(entry.data.byteLength),
          entry.mtimeNs
        );
        return ESUCCESS;
      },

      fd_filestat_set_size(fd: number, newSize: bigint): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'file' || !entry.writable) {
          return EBADF;
        }
        const sz = Number(newSize);
        if (sz < 0) {
          return EINVAL;
        }
        const resized = new Uint8Array(sz);
        resized.set(entry.data.subarray(0, Math.min(sz, entry.data.byteLength)));
        entry.data = resized;
        if (entry.offset > sz) {
          entry.offset = sz;
        }
        entry.dirty = true;
        flushFd(entry);
        return ESUCCESS;
      },

      fd_filestat_set_times(fd: number, _atim: bigint, mtim: bigint, _fstFlags: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        entry.mtimeNs = mtim;
        return ESUCCESS;
      },

      fd_advise(fd: number, _offset: bigint, _len: bigint, _advice: number): number {
        return fds.has(fd) ? ESUCCESS : EBADF;
      },

      fd_allocate(fd: number, offset: bigint, len: bigint): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'file' || !entry.writable) {
          return EBADF;
        }
        const targetEnd = Number(offset + len);
        if (targetEnd > entry.data.byteLength) {
          const grown = new Uint8Array(targetEnd);
          grown.set(entry.data);
          entry.data = grown;
          entry.dirty = true;
          flushFd(entry);
        }
        return ESUCCESS;
      },

      fd_read(fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        if (entry.kind === 'dir' || entry.kind === 'preopen') {
          return EISDIR;
        }
        if (entry.kind === 'stdout' || entry.kind === 'stderr') {
          return EBADF;
        }
        const view = getView();
        const mem = getMem();
        let totalRead = 0;

        for (let i = 0; i < iovsLen; i++) {
          const bufPtr = view.getUint32(iovsPtr + i * 8, true);
          const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
          if (bufLen === 0) {
            continue;
          }
          const avail = entry.data.byteLength - entry.offset;
          if (avail <= 0) {
            break;
          }
          const toCopy = Math.min(bufLen, avail);
          mem.set(entry.data.subarray(entry.offset, entry.offset + toCopy), bufPtr);
          entry.offset += toCopy;
          totalRead += toCopy;
          if (toCopy < bufLen) {
            break;
          }
        }

        view.setUint32(nreadPtr, totalRead, true);
        return ESUCCESS;
      },

      fd_pread(
        fd: number,
        iovsPtr: number,
        iovsLen: number,
        offset: bigint,
        nreadPtr: number
      ): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'file') {
          return EBADF;
        }
        let pos = Number(offset);
        if (pos < 0) {
          return EINVAL;
        }
        const view = getView();
        const mem = getMem();
        let totalRead = 0;

        for (let i = 0; i < iovsLen; i++) {
          const bufPtr = view.getUint32(iovsPtr + i * 8, true);
          const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
          const avail = entry.data.byteLength - pos;
          if (avail <= 0) {
            break;
          }
          const toCopy = Math.min(bufLen, avail);
          mem.set(entry.data.subarray(pos, pos + toCopy), bufPtr);
          pos += toCopy;
          totalRead += toCopy;
          if (toCopy < bufLen) {
            break;
          }
        }

        view.setUint32(nreadPtr, totalRead, true);
        return ESUCCESS;
      },

      fd_write(fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        if (entry.kind === 'dir' || entry.kind === 'preopen') {
          return EISDIR;
        }
        if (!entry.writable && entry.kind !== 'stdout' && entry.kind !== 'stderr') {
          return EBADF;
        }

        const view = getView();
        const mem = getMem();
        let totalWritten = 0;

        if (entry.kind === 'stdout' || entry.kind === 'stderr') {
          const sink = entry.kind === 'stdout' ? stdoutChunks : stderrChunks;
          for (let i = 0; i < iovsLen; i++) {
            const bufPtr = view.getUint32(iovsPtr + i * 8, true);
            const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
            if (bufLen > 0) {
              sink.push(new Uint8Array(mem.subarray(bufPtr, bufPtr + bufLen)));
              totalWritten += bufLen;
            }
          }
          view.setUint32(nwrittenPtr, totalWritten, true);
          return ESUCCESS;
        }

        if ((entry.flags & FDFLAGS_APPEND) !== 0) {
          entry.offset = entry.data.byteLength;
        }

        for (let i = 0; i < iovsLen; i++) {
          const bufPtr = view.getUint32(iovsPtr + i * 8, true);
          const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
          if (bufLen === 0) {
            continue;
          }
          const endPos = entry.offset + bufLen;
          if (endPos > entry.data.byteLength) {
            const next = new Uint8Array(endPos);
            next.set(entry.data);
            entry.data = next;
          }
          entry.data.set(mem.subarray(bufPtr, bufPtr + bufLen), entry.offset);
          entry.offset = endPos;
          totalWritten += bufLen;
        }

        if (totalWritten > 0) {
          entry.dirty = true;
          flushFd(entry);
        }
        view.setUint32(nwrittenPtr, totalWritten, true);
        return ESUCCESS;
      },

      fd_pwrite(
        fd: number,
        iovsPtr: number,
        iovsLen: number,
        offset: bigint,
        nwrittenPtr: number
      ): number {
        const entry = fds.get(fd);
        if (!entry || entry.kind !== 'file' || !entry.writable) {
          return EBADF;
        }
        let pos = Number(offset);
        if (pos < 0) {
          return EINVAL;
        }
        const view = getView();
        const mem = getMem();
        let totalWritten = 0;

        for (let i = 0; i < iovsLen; i++) {
          const bufPtr = view.getUint32(iovsPtr + i * 8, true);
          const bufLen = view.getUint32(iovsPtr + i * 8 + 4, true);
          if (bufLen === 0) {
            continue;
          }
          const endPos = pos + bufLen;
          if (endPos > entry.data.byteLength) {
            const next = new Uint8Array(endPos);
            next.set(entry.data);
            entry.data = next;
          }
          entry.data.set(mem.subarray(bufPtr, bufPtr + bufLen), pos);
          pos = endPos;
          totalWritten += bufLen;
        }

        if (totalWritten > 0) {
          entry.dirty = true;
          flushFd(entry);
        }
        view.setUint32(nwrittenPtr, totalWritten, true);
        return ESUCCESS;
      },

      fd_seek(fd: number, offset: bigint, whence: number, newoffsetPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        if (entry.kind === 'stdin' || entry.kind === 'stdout' || entry.kind === 'stderr') {
          return ESPIPE;
        }
        if (entry.kind !== 'file') {
          return EBADF;
        }

        const delta = Number(offset);
        let nextPos: number;
        if (whence === 0) {
          // SET
          nextPos = delta;
        } else if (whence === 1) {
          // CUR
          nextPos = entry.offset + delta;
        } else if (whence === 2) {
          // END
          nextPos = entry.data.byteLength + delta;
        } else {
          return EINVAL;
        }

        if (nextPos < 0) {
          return EINVAL;
        }
        entry.offset = nextPos;
        getView().setBigUint64(newoffsetPtr, BigInt(nextPos), true);
        return ESUCCESS;
      },

      fd_tell(fd: number, offsetPtr: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        if (entry.kind === 'stdin' || entry.kind === 'stdout' || entry.kind === 'stderr') {
          return ESPIPE;
        }
        getView().setBigUint64(offsetPtr, BigInt(entry.offset), true);
        return ESUCCESS;
      },

      fd_sync(fd: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        return flushFd(entry) ? ESUCCESS : EIO;
      },

      fd_datasync(fd: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        return flushFd(entry) ? ESUCCESS : EIO;
      },

      fd_renumber(fromFd: number, toFd: number): number {
        const fromEntry = fds.get(fromFd);
        if (!fromEntry) {
          return EBADF;
        }
        const existing = fds.get(toFd);
        if (existing) {
          flushFd(existing);
        }
        fds.set(toFd, fromEntry);
        if (fromFd !== toFd) {
          fds.delete(fromFd);
        }
        return ESUCCESS;
      },

      fd_close(fd: number): number {
        const entry = fds.get(fd);
        if (!entry) {
          return EBADF;
        }
        flushFd(entry);
        fds.delete(fd);
        return ESUCCESS;
      },

      path_open(
        dirFd: number,
        _dirflags: number,
        pathPtr: number,
        pathLen: number,
        oflags: number,
        _fsRightsBase: bigint,
        _fsRightsInheriting: bigint,
        fdflags: number,
        openedFdPtr: number
      ): number {
        const wantCreat = (oflags & OFLAGS_CREAT) !== 0;
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen, wantCreat);
        if (typeof resolved === 'number') {
          return resolved;
        }

        const existing = kernel.stat(resolved);
        const wantDir = (oflags & OFLAGS_DIRECTORY) !== 0;
        const wantExcl = (oflags & OFLAGS_EXCL) !== 0;
        const wantTrunc = (oflags & OFLAGS_TRUNC) !== 0;

        if (existing && wantCreat && wantExcl) {
          return EEXIST;
        }

        if (!existing) {
          if (!wantCreat || wantDir) {
            return ENOENT;
          }
          const empty = new Uint8Array(0);
          if (!kernel.writeFileBytes(resolved, empty)) {
            return EACCES;
          }
          const newStat = kernel.stat(resolved);
          const fd = nextFd++;
          fds.set(fd, {
            kind: 'file',
            vfsPath: resolved,
            flags: fdflags,
            offset: 0,
            data: empty,
            writable: true,
            dirty: false,
            inode: BigInt(newStat?.inode ?? fd),
            mtimeNs: BigInt((newStat?.mtime ?? Date.now()) * 1_000_000),
          });
          getView().setUint32(openedFdPtr, fd, true);
          return ESUCCESS;
        }

        if (existing.kind === 'dir') {
          if (wantTrunc) {
            return EISDIR;
          }
          const fd = nextFd++;
          fds.set(fd, {
            kind: 'dir',
            vfsPath: resolved,
            flags: fdflags,
            offset: 0,
            data: new Uint8Array(0),
            writable: false,
            dirty: false,
            inode: BigInt(existing.inode),
            mtimeNs: BigInt(existing.mtime * 1_000_000),
          });
          getView().setUint32(openedFdPtr, fd, true);
          return ESUCCESS;
        }

        if (wantDir) {
          return ENOTDIR;
        }

        let fileBytes: Uint8Array;
        let dirty = false;
        if (wantTrunc) {
          fileBytes = new Uint8Array(0);
          dirty = true;
        } else {
          fileBytes = readVfsBytes(kernel, resolved) ?? new Uint8Array(0);
        }

        const fd = nextFd++;
        const fdEntry: WasiFdEntry = {
          kind: 'file',
          vfsPath: resolved,
          flags: fdflags,
          offset: (fdflags & FDFLAGS_APPEND) !== 0 ? fileBytes.byteLength : 0,
          data: fileBytes,
          writable: true,
          dirty,
          inode: BigInt(existing.inode),
          mtimeNs: BigInt(existing.mtime * 1_000_000),
        };
        if (dirty) {
          flushFd(fdEntry);
        }
        fds.set(fd, fdEntry);
        getView().setUint32(openedFdPtr, fd, true);
        return ESUCCESS;
      },

      path_filestat_get(
        dirFd: number,
        _flags: number,
        pathPtr: number,
        pathLen: number,
        bufPtr: number
      ): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        const st = kernel.stat(resolved);
        if (!st) {
          return ENOENT;
        }
        let actualSize = st.size;
        if (st.kind === 'proc' && actualSize === 0) {
          const procBytes = readVfsBytes(kernel, resolved);
          if (procBytes) {
            actualSize = procBytes.byteLength;
          }
        }
        writeFilestatStruct(
          bufPtr,
          vfsKindToWasiFiletype(st.kind),
          BigInt(st.inode),
          BigInt(actualSize),
          BigInt(st.mtime * 1_000_000)
        );
        return ESUCCESS;
      },

      path_filestat_set_times(
        dirFd: number,
        _flags: number,
        pathPtr: number,
        pathLen: number,
        _atim: bigint,
        _mtim: bigint,
        _fstFlags: number
      ): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        return kernel.stat(resolved) ? ESUCCESS : ENOENT;
      },

      path_create_directory(dirFd: number, pathPtr: number, pathLen: number): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        if (kernel.stat(resolved)) {
          return EEXIST;
        }
        return kernel.mkdir(resolved) ? ESUCCESS : EACCES;
      },

      path_unlink_file(dirFd: number, pathPtr: number, pathLen: number): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        const st = kernel.stat(resolved);
        if (!st) {
          return ENOENT;
        }
        if (st.kind === 'dir') {
          return EISDIR;
        }
        return kernel.remove(resolved) ? ESUCCESS : EACCES;
      },

      path_remove_directory(dirFd: number, pathPtr: number, pathLen: number): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        const st = kernel.stat(resolved);
        if (!st) {
          return ENOENT;
        }
        if (st.kind !== 'dir') {
          return ENOTDIR;
        }
        return kernel.remove(resolved) ? ESUCCESS : EACCES;
      },

      path_rename(
        oldFd: number,
        oldPathPtr: number,
        oldPathLen: number,
        newFd: number,
        newPathPtr: number,
        newPathLen: number
      ): number {
        const oldPath = resolveDirPath(oldFd, oldPathPtr, oldPathLen);
        if (typeof oldPath === 'number') {
          return oldPath;
        }
        const newPath = resolveDirPath(newFd, newPathPtr, newPathLen);
        if (typeof newPath === 'number') {
          return newPath;
        }
        if (!kernel.stat(oldPath)) {
          return ENOENT;
        }
        return kernel.rename(oldPath, newPath) ? ESUCCESS : EACCES;
      },

      path_readlink(
        dirFd: number,
        pathPtr: number,
        pathLen: number,
        bufPtr: number,
        bufLen: number,
        bufusedPtr: number
      ): number {
        const resolved = resolveDirPath(dirFd, pathPtr, pathLen);
        if (typeof resolved === 'number') {
          return resolved;
        }
        const st = kernel.stat(resolved);
        if (!st) {
          return ENOENT;
        }
        if (!st.symlinkTarget) {
          return EINVAL;
        }
        const targetBytes = encoder.encode(st.symlinkTarget);
        const copyLen = Math.min(bufLen, targetBytes.byteLength);
        getMem().set(targetBytes.subarray(0, copyLen), bufPtr);
        getView().setUint32(bufusedPtr, copyLen, true);
        return ESUCCESS;
      },

      path_symlink(): number {
        return ENOSYS;
      },

      path_link(): number {
        return ENOSYS;
      },

      fd_readdir(
        fd: number,
        bufPtr: number,
        bufLen: number,
        cookie: bigint,
        bufusedPtr: number
      ): number {
        const entry = fds.get(fd);
        if (!entry || (entry.kind !== 'dir' && entry.kind !== 'preopen')) {
          return EBADF;
        }
        const listing = kernel.listDir(entry.vfsPath);
        const allEntries: Array<{ name: string; inode: bigint; filetype: number }> = [
          { name: '.', inode: entry.inode, filetype: FILETYPE_DIRECTORY },
          { name: '..', inode: entry.inode, filetype: FILETYPE_DIRECTORY },
          ...listing.map((item) => ({
            name: item.name,
            inode: BigInt(item.inode),
            filetype: vfsKindToWasiFiletype(item.kind),
          })),
        ];

        const mem = getMem();
        const view = getView();
        const scratch = new Uint8Array(24);
        const scratchView = new DataView(scratch.buffer);
        let used = 0;
        const startIdx = Number(cookie);

        for (let idx = startIdx; idx < allEntries.length; idx++) {
          if (used >= bufLen) {
            break;
          }
          const item = allEntries[idx];
          const nameBytes = encoder.encode(item.name);

          scratch.fill(0);
          scratchView.setBigUint64(0, BigInt(idx + 1), true); // d_next
          scratchView.setBigUint64(8, item.inode, true); // d_ino
          scratchView.setUint32(16, nameBytes.byteLength, true); // d_namlen
          scratchView.setUint8(20, item.filetype); // d_type

          const hdrCopy = Math.min(24, bufLen - used);
          mem.set(scratch.subarray(0, hdrCopy), bufPtr + used);
          used += hdrCopy;

          if (used < bufLen) {
            const nameCopy = Math.min(nameBytes.byteLength, bufLen - used);
            mem.set(nameBytes.subarray(0, nameCopy), bufPtr + used);
            used += nameCopy;
          }
        }

        view.setUint32(bufusedPtr, used, true);
        return ESUCCESS;
      },

      sched_yield(): number {
        return ESUCCESS;
      },

      poll_oneoff(
        inPtr: number,
        outPtr: number,
        nsubscriptions: number,
        neventsPtr: number
      ): number {
        const view = getView();
        const mem = getMem();
        // Each subscription is 48 bytes; each event is 32 bytes
        let count = 0;
        for (let i = 0; i < nsubscriptions; i++) {
          const subOff = inPtr + i * 48;
          const userdata = view.getBigUint64(subOff, true);
          const tag = view.getUint8(subOff + 8);
          const evOff = outPtr + count * 32;
          mem.fill(0, evOff, evOff + 32);
          view.setBigUint64(evOff, userdata, true);
          view.setUint16(evOff + 8, ESUCCESS, true);
          view.setUint8(evOff + 10, tag);
          count++;
        }
        view.setUint32(neventsPtr, count, true);
        return ESUCCESS;
      },

      proc_exit(rval: number): void {
        throw new WasiProcExit(rval | 0);
      },

      proc_raise(_sig: number): number {
        return ENOSYS;
      },

      sock_accept(): number {
        return ENOSYS;
      },
      sock_recv(): number {
        return ENOSYS;
      },
      sock_send(): number {
        return ENOSYS;
      },
      sock_shutdown(): number {
        return ENOSYS;
      },
    };

    const concatText = (chunks: Uint8Array[]): string => {
      if (chunks.length === 0) {
        return '';
      }
      const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let pos = 0;
      for (const c of chunks) {
        merged.set(c, pos);
        pos += c.byteLength;
      }
      return decoder.decode(merged);
    };

    let exitCode = 0;
    try {
      const wasmBuffer = new Uint8Array(wasmBytes);
      const { instance } = await WebAssembly.instantiate(wasmBuffer, {
        wasi_snapshot_preview1: wasiImports,
      });

      const exports = instance.exports as Record<string, unknown>;
      if (exports.memory instanceof WebAssembly.Memory) {
        wasmMemory = exports.memory;
      }

      const startFn =
        typeof exports._start === 'function'
          ? (exports._start as () => void)
          : typeof exports.main === 'function'
            ? (exports.main as () => number | void)
            : null;

      if (!startFn) {
        return {
          stdout: '',
          stderr: `wasi-runtime: ${resolvedPath}: Missing WASI _start entry point\n`,
          exitCode: 126,
        };
      }

      const ret = startFn();
      if (typeof ret === 'number') {
        exitCode = ret | 0;
      }
    } catch (err) {
      if (err instanceof WasiProcExit) {
        exitCode = err.exitCode;
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        stderrChunks.push(encoder.encode(`wasi-runtime trap: ${msg}\n`));
        exitCode = 134;
      }
    } finally {
      for (const fdEntry of fds.values()) {
        flushFd(fdEntry);
      }
    }

    return {
      stdout: concatText(stdoutChunks),
      stderr: concatText(stderrChunks),
      exitCode,
    };
  };
}
