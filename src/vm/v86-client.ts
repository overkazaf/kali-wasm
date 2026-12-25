import type {
  HardwareVmClientInterface,
  HardwareVmState,
  KernelClientInterface,
  NetBackendMode,
  NetRouterStatus,
} from '../types/os';
import { EthDissector } from './eth-dissector';
import { NetRouter } from './net-router';

interface V86Fs9pSearchResult {
  id: number;
  parentid: number;
  name: string;
}

interface V86Fs9pInode {
  mode: number;
  size: number;
  uid: number;
  gid: number;
}

interface V86Fs9p {
  inodes: V86Fs9pInode[];
  SearchPath(path: string): V86Fs9pSearchResult;
  CreateDirectory(name: string, parentId: number): number;
  CreateBinaryFile(name: string, parentId: number, data: Uint8Array): Promise<number>;
  Unlink(parentId: number, name: string): number;
  read_file(path: string): Promise<Uint8Array | null>;
}

interface V86Instance {
  bus: {
    send(event: string, payload?: unknown): void;
  };
  fs9p?: V86Fs9p;
  add_listener(event: string, cb: (data: unknown) => void): void;
  remove_listener(event: string, cb: (data: unknown) => void): void;
  serial0_send(text: string): void;
  serial_send_bytes?(uart: number, bytes: Uint8Array): void;
  keyboard_set_enabled?(enabled: boolean): void;
  create_file(path: string, data: Uint8Array): Promise<void>;
  read_file(path: string): Promise<Uint8Array>;
  stop(): Promise<void>;
  destroy(): Promise<void>;
  restart(): void;
}

type V86Constructor = new (options: Record<string, unknown>) => V86Instance;

interface VmAssetPaths {
  libv86ImportUrl: string;
  wasmPath: string;
  biosUrl: string;
  vgaBiosUrl: string;
  bzimageUrl: string;
  binBaseUrlOrDir: string;
  isNode: boolean;
}

interface ActiveExecCapture {
  startMarker: string;
  endMarker: string;
  buffer: string;
  resolve: (output: string) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const MAX_BOOT_LOG_CHARS = 65536;
const NATIVE_VM_BINARIES: Array<{ assetName: string; vm9pPath: string }> = [
  { assetName: 'kali-box', vm9pPath: '/bin/kali-box' },
  { assetName: 'crackme_x86.elf', vm9pPath: '/samples/crackme_x86.elf' },
  { assetName: 'vault_auth_x86.elf', vm9pPath: '/samples/vault_auth_x86.elf' },
];

const dynamicImport = new Function('u', 'return import(u)') as (
  url: string
) => Promise<Record<string, unknown>>;

function isElfMagic(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  );
}

function normalize9pPath(relPath: string): string {
  let clean = relPath.trim().replace(/\\/g, '/').replace(/\/+/g, '/');
  if (clean.startsWith('/mnt/')) {
    clean = clean.slice(4);
  } else if (clean.startsWith('mnt/')) {
    clean = clean.slice(3);
  }
  if (!clean.startsWith('/')) {
    clean = '/' + clean;
  }
  if (clean.length > 1 && clean.endsWith('/')) {
    clean = clean.slice(0, -1);
  }
  return clean;
}

async function resolveVmAssetPaths(): Promise<VmAssetPaths> {
  const isBrowser =
    typeof window !== 'undefined' &&
    typeof document !== 'undefined' &&
    typeof window.location !== 'undefined';

  if (isBrowser) {
    const vmBase = new URL('./vm/', window.location.href).href;
    return {
      libv86ImportUrl: new URL('libv86.js', vmBase).href,
      wasmPath: new URL('v86.wasm', vmBase).href,
      biosUrl: new URL('seabios.bin', vmBase).href,
      vgaBiosUrl: new URL('vgabios.bin', vmBase).href,
      bzimageUrl: new URL('buildroot-bzimage68.bin', vmBase).href,
      binBaseUrlOrDir: new URL('bin/', vmBase).href,
      isNode: false,
    };
  }

  // Node.js runtime (used by automated Linux 6.8 integration tests)
  let vmDirUrl = new URL('../../public/vm/', import.meta.url);
  let vmDirPath = decodeURIComponent(vmDirUrl.pathname);

  try {
    const fsMod = (await dynamicImport('node:fs/promises')) as {
      access(p: string): Promise<void>;
    };
    await fsMod.access(`${vmDirPath}v86.wasm`);
  } catch {
    const proc = (globalThis as unknown as { process?: { cwd?: () => string } }).process;
    const cwd = typeof proc?.cwd === 'function' ? proc.cwd() : '';
    if (cwd) {
      const normalizedCwd = cwd.endsWith('/') ? cwd : `${cwd}/`;
      vmDirPath = `${normalizedCwd}public/vm/`;
      vmDirUrl = new URL(`file://${vmDirPath}`);
    }
  }

  return {
    libv86ImportUrl: new URL('libv86.mjs', vmDirUrl).href,
    wasmPath: `${vmDirPath}v86.wasm`,
    biosUrl: `${vmDirPath}seabios.bin`,
    vgaBiosUrl: `${vmDirPath}vgabios.bin`,
    bzimageUrl: `${vmDirPath}buildroot-bzimage68.bin`,
    binBaseUrlOrDir: `${vmDirPath}bin/`,
    isNode: true,
  };
}

export class HardwareVmClient implements HardwareVmClientInterface {
  private readonly kernel: KernelClientInterface;
  private readonly ethDissector: EthDissector;
  private readonly netRouter: NetRouter;
  private readonly encoder = new TextEncoder();

  private vm: V86Instance | null = null;
  private _state: HardwareVmState = 'stopped';
  private _bootLog = '';
  private bootPromise: Promise<void> | null = null;

  private serialDecoder = new TextDecoder('utf-8');
  private readonly singleByteBuf = new Uint8Array(1);
  private muteSerialToUi = false;
  private bootStageBuffer = '';

  private readonly serialListeners = new Set<(chunk: string) => void>();
  private readonly stateListeners = new Set<(state: HardwareVmState) => void>();
  private readonly stagedPreBootFiles = new Map<string, Uint8Array>();

  private activeExec: ActiveExecCapture | null = null;
  private execQueue: Promise<unknown> = Promise.resolve();

  private mountedHostEl: HTMLElement | null = null;
  private screenBackingEl: HTMLDivElement | null = null;
  private readonly unsubVfs: () => void;

  constructor(kernel: KernelClientInterface) {
    this.kernel = kernel;
    this.ethDissector = new EthDissector(kernel);
    this.netRouter = new NetRouter((frame) => this.injectInboundFrameToVm(frame), kernel);

    this.unsubVfs = this.kernel.onVfsChanged((changedPath: string) => {
      if (this._state !== 'running') return;
      void this.handleKernelVfsChanged(changedPath);
    });
  }

  get state(): HardwareVmState {
    return this._state;
  }

  get bootLog(): string {
    return this._bootLog;
  }

  private setState(next: HardwareVmState): void {
    if (this._state === next) return;
    this._state = next;
    for (const listener of this.stateListeners) {
      try {
        listener(next);
      } catch {
        // Ignore UI listener errors
      }
    }
  }

  private emitSerialChunk(chunk: string): void {
    if (!chunk) return;
    for (const listener of this.serialListeners) {
      try {
        listener(chunk);
      } catch {
        // Ignore UI listener errors
      }
    }
  }

  private appendBootLog(chunk: string): void {
    this._bootLog += chunk;
    if (this._bootLog.length > MAX_BOOT_LOG_CHARS) {
      this._bootLog = this._bootLog.slice(this._bootLog.length - MAX_BOOT_LOG_CHARS);
    }
  }

  private injectInboundFrameToVm(frame: Uint8Array): void {
    const copy = new Uint8Array(frame);
    this.ethDissector.dissectAndInject(copy, 'rx');
    if (!this.vm) return;
    const targetVm = this.vm;
    // Dispatch asynchronously on microtask so virtio-net RX never re-enters an in-flight TX port write
    queueMicrotask(() => {
      if (this.vm === targetVm) {
        targetVm.bus.send('net0-receive', copy);
      }
    });
  }

  private ensureScreenBackingElement(): HTMLDivElement | null {
    if (typeof document === 'undefined') return null;
    if (this.screenBackingEl) return this.screenBackingEl;

    const root = document.createElement('div');
    root.className = 'v86-screen-backing';
    root.tabIndex = 0;
    root.style.position = 'relative';
    root.style.width = '100%';
    root.style.height = '100%';
    root.style.outline = 'none';
    root.style.overflow = 'auto';
    root.style.backgroundColor = '#05070c';

    const textDiv = document.createElement('div');
    textDiv.style.whiteSpace = 'pre';
    textDiv.style.fontFamily = "'JetBrains Mono', monospace";
    textDiv.style.fontSize = '13px';
    textDiv.style.lineHeight = '15px';
    textDiv.style.color = '#d8e2f0';

    const canvas = document.createElement('canvas');
    canvas.style.display = 'none';

    root.appendChild(textDiv);
    root.appendChild(canvas);

    root.addEventListener('focus', () => {
      this.vm?.keyboard_set_enabled?.(true);
    });
    root.addEventListener('blur', () => {
      this.vm?.keyboard_set_enabled?.(false);
    });
    root.addEventListener('mousedown', () => {
      root.focus();
    });

    this.screenBackingEl = root;
    if (this.mountedHostEl) {
      this.mountedHostEl.innerHTML = '';
      this.mountedHostEl.appendChild(root);
    }
    return root;
  }

  attachScreenContainer(el: HTMLElement | null): void {
    this.mountedHostEl = el;
    if (typeof document === 'undefined') return;

    if (!el) {
      this.vm?.keyboard_set_enabled?.(false);
      this.screenBackingEl?.remove();
      return;
    }

    const backing = this.ensureScreenBackingElement();
    if (backing && backing.parentElement !== el) {
      el.innerHTML = '';
      el.appendChild(backing);
    }
  }

  private async loadV86Constructor(importUrl: string): Promise<V86Constructor> {
    if (typeof window !== 'undefined' && typeof document !== 'undefined') {
      const win = window as unknown as { V86?: V86Constructor };
      if (typeof win.V86 === 'function') {
        return win.V86;
      }
      await new Promise<void>((resolve, reject) => {
        const script = document.createElement('script');
        script.src = importUrl;
        script.async = true;
        script.onload = () => resolve();
        script.onerror = () => reject(new Error(`Failed to load script ${importUrl}`));
        document.head.appendChild(script);
      }).catch(async () => {
        const resp = await fetch(importUrl);
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status} loading ${importUrl}`);
        }
        const src = await resp.text();
        new Function(src)();
      });
      if (typeof win.V86 === 'function') {
        return win.V86;
      }
    }

    const mod = await dynamicImport(importUrl);
    const ctor = (mod.V86 ?? mod.default) as V86Constructor | undefined;
    if (typeof ctor !== 'function') {
      throw new Error(`libv86 did not export V86 constructor from ${importUrl}`);
    }
    return ctor;
  }

  private async loadOptionalNativeElf(
    assets: VmAssetPaths,
    assetName: string
  ): Promise<Uint8Array | null> {
    if (assets.isNode) {
      try {
        const fsMod = (await dynamicImport('node:fs/promises')) as {
          readFile(p: string): Promise<Uint8Array>;
        };
        const buf = await fsMod.readFile(`${assets.binBaseUrlOrDir}${assetName}`);
        const u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        return isElfMagic(u8) ? new Uint8Array(u8) : null;
      } catch {
        return null;
      }
    }

    try {
      const resp = await fetch(`${assets.binBaseUrlOrDir}${assetName}`);
      if (!resp.ok) return null;
      const u8 = new Uint8Array(await resp.arrayBuffer());
      return isElfMagic(u8) ? u8 : null;
    } catch {
      return null;
    }
  }

  private async write9pFileInternal(
    vm: V86Instance,
    rawRelPath: string,
    data: Uint8Array
  ): Promise<void> {
    const fullPath = normalize9pPath(rawRelPath);
    const fs9p = vm.fs9p;
    if (!fs9p) {
      await vm.create_file(fullPath, new Uint8Array(data));
      return;
    }

    const parts = fullPath.split('/').filter(Boolean);
    if (parts.length === 0) return;

    // Ensure every ancestor directory exists in fs9p
    let parentId = 0;
    let currentPrefix = '';
    for (let i = 0; i < parts.length - 1; i++) {
      currentPrefix += '/' + parts[i];
      const search = fs9p.SearchPath(currentPrefix);
      if (search.id === -1) {
        parentId = fs9p.CreateDirectory(parts[i], parentId);
      } else {
        parentId = search.id;
      }
    }

    const fileName = parts[parts.length - 1];
    const existing = fs9p.SearchPath(fullPath);
    if (existing.id !== -1) {
      fs9p.Unlink(parentId, fileName);
    }

    const inodeId = await fs9p.CreateBinaryFile(fileName, parentId, new Uint8Array(data));
    const shouldBeExecutable =
      isElfMagic(data) ||
      fullPath.startsWith('/bin/') ||
      fileName.endsWith('.elf') ||
      fileName.endsWith('.sh') ||
      fileName.startsWith('.kali-init');

    if (shouldBeExecutable && fs9p.inodes[inodeId]) {
      // S_IFREG (0o100000) | 0o755 = 33261
      fs9p.inodes[inodeId].mode = 0o100755;
    }
  }

  private delete9pFileInternal(vm: V86Instance, rawRelPath: string): void {
    const fullPath = normalize9pPath(rawRelPath);
    const fs9p = vm.fs9p;
    if (!fs9p) return;
    const parts = fullPath.split('/').filter(Boolean);
    if (parts.length === 0) return;
    const fileName = parts[parts.length - 1];
    const found = fs9p.SearchPath(fullPath);
    if (found.id !== -1 && found.parentid !== -1) {
      fs9p.Unlink(found.parentid, fileName);
    }
  }

  private async handleKernelVfsChanged(changedPath: string): Promise<void> {
    if (!this.vm) return;

    if (changedPath === '/home/kali/Desktop' || changedPath === '/opt/samples' || changedPath === '/') {
      await this.syncDesktopToVm();
      return;
    }

    if (changedPath.startsWith('/home/kali/Desktop/')) {
      const rel = changedPath.slice('/home/kali/Desktop/'.length);
      if (!rel || rel.includes('/')) {
        await this.syncDesktopToVm();
        return;
      }
      const stat = this.kernel.stat(changedPath);
      if (!stat) {
        this.delete9pFileInternal(this.vm, `/desktop/${rel}`);
        return;
      }
      if (stat.kind === 'file') {
        const bytes = this.kernel.readFileBytes(changedPath);
        if (bytes) {
          await this.write9pFileInternal(this.vm, `/desktop/${rel}`, bytes);
        }
      }
      return;
    }

    if (changedPath.startsWith('/opt/samples/')) {
      const rel = changedPath.slice('/opt/samples/'.length);
      if (!rel || rel.includes('/')) return;
      const stat = this.kernel.stat(changedPath);
      if (stat && stat.kind === 'file') {
        const bytes = this.kernel.readFileBytes(changedPath);
        if (bytes) {
          await this.write9pFileInternal(this.vm, `/samples/${rel}`, bytes);
        }
      }
    }
  }

  async syncFileToVm(relPath: string, data: Uint8Array): Promise<void> {
    const norm = normalize9pPath(relPath);
    const copy = new Uint8Array(data);
    this.stagedPreBootFiles.set(norm, copy);
    if (this.vm) {
      await this.write9pFileInternal(this.vm, norm, copy);
    }
  }

  async syncDesktopToVm(): Promise<number> {
    let syncedCount = 0;

    const syncVfsDir = async (vfsDir: string, vm9pDir: string) => {
      const entries = this.kernel.listDir(vfsDir);
      for (const entry of entries) {
        if (entry.kind !== 'file') continue;
        const bytes = this.kernel.readFileBytes(entry.path);
        if (!bytes) continue;
        await this.syncFileToVm(`${vm9pDir}/${entry.name}`, bytes);
        syncedCount++;
      }
    };

    await syncVfsDir('/home/kali/Desktop', '/desktop');
    await syncVfsDir('/opt/samples', '/samples');
    return syncedCount;
  }

  async readFileFromVm(relPath: string): Promise<Uint8Array | null> {
    const norm = normalize9pPath(relPath);
    if (!this.vm) {
      const staged = this.stagedPreBootFiles.get(norm);
      return staged ? new Uint8Array(staged) : null;
    }
    try {
      if (this.vm.fs9p) {
        const bytes = await this.vm.fs9p.read_file(norm);
        return bytes ? new Uint8Array(bytes) : null;
      }
      const bytes = await this.vm.read_file(norm);
      return bytes ? new Uint8Array(bytes) : null;
    } catch {
      return null;
    }
  }

  private async preparePostBoot9pFilesystem(
    vm: V86Instance,
    assets: VmAssetPaths
  ): Promise<void> {
    // Ensure base directories exist in 9P (/mnt/{bin,desktop,samples})
    if (vm.fs9p) {
      for (const dir of ['bin', 'desktop', 'samples']) {
        if (vm.fs9p.SearchPath(`/${dir}`).id === -1) {
          vm.fs9p.CreateDirectory(dir, 0);
        }
      }
    }

    // 1. Sync current KaliWasm VFS /home/kali/Desktop/* and /opt/samples/*
    await this.syncDesktopToVm();

    // 2. Apply any pre-staged files
    for (const [path9p, bytes] of this.stagedPreBootFiles) {
      await this.write9pFileInternal(vm, path9p, bytes);
    }

    // 3. Fetch and inject native i686 Linux ELF binaries (kali-box, crackme_x86.elf, vault_auth_x86.elf)
    await Promise.all(
      NATIVE_VM_BINARIES.map(async ({ assetName, vm9pPath }) => {
        const elfBytes = await this.loadOptionalNativeElf(assets, assetName);
        if (elfBytes) {
          await this.write9pFileInternal(vm, vm9pPath, elfBytes);
        }
      })
    );

    // 4. Write post-boot initialization script into 9P (/.kali-init.sh -> /mnt/.kali-init.sh)
    const initScript = [
      'stty rows 32 cols 110 2>/dev/null || true',
      'hostname kali 2>/dev/null || true',
      'ip link set lo up 2>/dev/null || true',
      'ip addr flush dev eth0 2>/dev/null || true',
      'ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true',
      'ip link set eth0 up 2>/dev/null || true',
      'ip route replace default via 10.0.2.2 2>/dev/null || true',
      'echo "nameserver 10.0.2.3" > /etc/resolv.conf',
      'grep -q "gw.corp.local" /etc/hosts 2>/dev/null || cat <<\'EOF\' >> /etc/hosts',
      '10.0.2.15 kali kali.corp.local',
      '10.0.2.2 host.kali.internal host.docker.internal gateway.local',
      '10.13.37.1 gw.corp.local',
      '10.13.37.10 web01.corp.local',
      '10.13.37.20 db01.corp.local',
      '10.13.37.30 dc01.corp.local',
      '10.13.37.99 vault.ctf.local',
      'EOF',
      'mkdir -p /usr/local/bin /mnt/desktop /mnt/samples 2>/dev/null || true',
      'rm -rf /root/desktop 2>/dev/null || true',
      'ln -sfn /mnt/desktop /root/desktop 2>/dev/null || true',
      'if [ -f /mnt/bin/kali-box ]; then',
      '  chmod +x /mnt/bin/kali-box /mnt/samples/*.elf 2>/dev/null || true',
      '  for t in nmap curl nc gobuster redis-cli checksec readelf kalifetch; do',
      '    ln -sf /mnt/bin/kali-box "/usr/local/bin/$t"',
      '  done',
      'fi',
      'chmod +x /mnt/samples/*.elf 2>/dev/null || true',
      'export PATH="/usr/local/bin:/mnt/bin:$PATH"',
      'export PS1=\'\\[\\033[1;34m\\]kali@x86-vm\\[\\033[0m\\]:\\[\\033[1;36m\\]\\w\\[\\033[0m\\]# \'',
      'printf "\\n__KALI_UNMUTE__\\n"',
      'if [ -x /usr/local/bin/kalifetch ]; then',
      '  /usr/local/bin/kalifetch',
      'else',
      '  printf "\\033[1;36m[KaliWasm x86 Hardware VM]\\033[0m Linux $(uname -r) ($(uname -m)) • eth0 10.0.2.15/24 • 9P /mnt ready\\n"',
      'fi',
      'printf "__KALI_BOOT_READY__\\n"',
      '',
    ].join('\n');

    await this.write9pFileInternal(vm, '/.kali-init.sh', this.encoder.encode(initScript));
  }

  boot(): Promise<void> {
    if (this._state === 'running' && this.vm) {
      return Promise.resolve();
    }
    if (this._state === 'booting' && this.bootPromise) {
      return this.bootPromise;
    }

    this.bootPromise = this.performBoot();
    return this.bootPromise;
  }

  private async performBoot(): Promise<void> {
    this.setState('booting');
    this._bootLog = '';
    this.bootStageBuffer = '';
    this.muteSerialToUi = false;
    this.serialDecoder = new TextDecoder('utf-8');

    const assets = await resolveVmAssetPaths();
    let vmInstance: V86Instance;

    try {
      const V86 = await this.loadV86Constructor(assets.libv86ImportUrl);
      const screenEl = assets.isNode ? null : this.ensureScreenBackingElement();

      const options: Record<string, unknown> = {
        wasm_path: assets.wasmPath,
        memory_size: 128 * 1024 * 1024,
        vga_memory_size: 8 * 1024 * 1024,
        bios: { url: assets.biosUrl },
        vga_bios: { url: assets.vgaBiosUrl },
        bzimage: { url: assets.bzimageUrl },
        filesystem: {},
        net_device: { type: 'virtio' },
        cmdline: 'tsc=reliable mitigations=off random.trust_cpu=on',
        autostart: true,
        disable_speaker: true,
        disable_mouse: true,
      };

      if (screenEl) {
        options.screen_container = screenEl;
      } else {
        options.disable_keyboard = true;
      }

      vmInstance = new V86(options);
      // Do not capture global window keystrokes unless user explicitly clicks the VGA canvas
      vmInstance.keyboard_set_enabled?.(false);
      this.vm = vmInstance;
    } catch (err) {
      this.setState('error');
      this.bootPromise = null;
      throw err;
    }

    return new Promise<void>((resolve, reject) => {
      let promptDetected = false;
      let bootCompleted = false;

      const bootTimeout = setTimeout(() => {
        if (!bootCompleted && this.vm === vmInstance) {
          this.setState('error');
          this.bootPromise = null;
          reject(new Error('Timed out booting Linux 6.8 x86 Hardware VM'));
        }
      }, 45000);
      if (typeof (bootTimeout as unknown as { unref?: () => void }).unref === 'function') {
        (bootTimeout as unknown as { unref: () => void }).unref();
      }

      vmInstance.add_listener('net0-mac', (mac: unknown) => {
        if (typeof mac === 'string') {
          this.netRouter.setVmMac(mac);
        }
      });

      vmInstance.add_listener('net0-send', (rawFrame: unknown) => {
        if (this.vm !== vmInstance) return;
        const bytes =
          rawFrame instanceof Uint8Array
            ? new Uint8Array(rawFrame)
            : ArrayBuffer.isView(rawFrame)
              ? new Uint8Array(rawFrame.buffer, rawFrame.byteOffset, rawFrame.byteLength)
              : null;
        if (!bytes) return;
        this.ethDissector.dissectAndInject(bytes, 'tx');
        this.netRouter.handleOutboundFrame(bytes);
      });

      vmInstance.add_listener('serial0-output-byte', (rawByte: unknown) => {
        if (this.vm !== vmInstance || typeof rawByte !== 'number') return;

        this.singleByteBuf[0] = rawByte & 0xff;
        const chunk = this.serialDecoder.decode(this.singleByteBuf, { stream: true });
        if (!chunk) return;

        this.appendBootLog(chunk);

        // Feed active execCommand capture if running
        if (this.activeExec) {
          this.processExecCaptureChunk(chunk);
        }

        // Boot state machine: detect initial Buildroot shell prompt `~% `
        if (!bootCompleted) {
          this.bootStageBuffer += chunk;
          if (this.bootStageBuffer.length > 4096) {
            this.bootStageBuffer = this.bootStageBuffer.slice(-2048);
          }

          if (!promptDetected) {
            this.emitSerialChunk(chunk);
            if (this.bootStageBuffer.endsWith('~% ')) {
              promptDetected = true;
              this.muteSerialToUi = true;
              this.bootStageBuffer = '';

              void (async () => {
                try {
                  await this.preparePostBoot9pFilesystem(vmInstance, assets);
                  if (this.vm === vmInstance) {
                    this.sendRawSerial(' . /mnt/.kali-init.sh\n');
                  }
                } catch (initErr) {
                  clearTimeout(bootTimeout);
                  this.muteSerialToUi = false;
                  this.setState('error');
                  this.bootPromise = null;
                  reject(
                    initErr instanceof Error ? initErr : new Error(String(initErr))
                  );
                }
              })();
            }
            return;
          }

          // Wait for /.kali-init.sh to emit __KALI_UNMUTE__ ... <kalifetch> ... __KALI_BOOT_READY__
          const readyIdx = this.bootStageBuffer.indexOf('__KALI_BOOT_READY__');
          if (readyIdx !== -1) {
            const unmuteToken = '__KALI_UNMUTE__';
            const unmuteIdx = this.bootStageBuffer.indexOf(unmuteToken);
            let visibleBanner =
              unmuteIdx !== -1 && unmuteIdx < readyIdx
                ? this.bootStageBuffer.slice(unmuteIdx + unmuteToken.length, readyIdx)
                : '';
            visibleBanner = visibleBanner.replace(/^\r?\n/, '');
            const trailing = this.bootStageBuffer
              .slice(readyIdx + '__KALI_BOOT_READY__'.length)
              .replace(/^\r?\n/, '');

            this.muteSerialToUi = false;
            this.bootStageBuffer = '';
            bootCompleted = true;
            clearTimeout(bootTimeout);

            if (visibleBanner) {
              this.emitSerialChunk(visibleBanner);
            }
            if (trailing) {
              this.emitSerialChunk(trailing);
            }

            this.setState('running');
            resolve();
          }
          return;
        }

        // Normal running state: stream serial output directly to terminal listeners
        this.emitSerialChunk(chunk);
      });
    });
  }

  private sendRawSerial(data: string): void {
    if (!this.vm || !data) return;
    if (typeof this.vm.serial_send_bytes === 'function') {
      this.vm.serial_send_bytes(0, this.encoder.encode(data));
    } else {
      this.vm.serial0_send(data);
    }
  }

  sendSerial(data: string): void {
    this.sendRawSerial(data);
  }

  private processExecCaptureChunk(chunk: string): void {
    const active = this.activeExec;
    if (!active) return;
    active.buffer += chunk;

    const doneIdx = active.buffer.indexOf(active.endMarker);
    if (doneIdx === -1) return;

    const startIdx = active.buffer.indexOf(active.startMarker);
    let extracted: string;
    if (startIdx !== -1 && startIdx < doneIdx) {
      extracted = active.buffer.slice(startIdx + active.startMarker.length, doneIdx);
    } else {
      extracted = active.buffer.slice(0, doneIdx);
    }

    // Normalize TTY CRLF -> LF and strip surrounding marker newlines
    const cleaned = extracted
      .replace(/\r\n/g, '\n')
      .replace(/^\n+/, '')
      .replace(/\n+$/, '');

    clearTimeout(active.timer);
    this.activeExec = null;
    active.resolve(cleaned);
  }

  execCommand(cmd: string, timeoutMs = 20000): Promise<string> {
    const runNext = async (): Promise<string> => {
      if (this._state === 'stopped') {
        await this.boot();
      } else if (this._state === 'booting' && this.bootPromise) {
        await this.bootPromise;
      }

      if (!this.vm || this._state !== 'running') {
        throw new Error(`Hardware VM is not running (state: ${this._state})`);
      }

      const token =
        Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
      const startMarker = `__KALI_VM_START_${token}__`;
      const endMarker = `__KALI_VM_DONE_${token}__`;

      return new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.activeExec && this.activeExec.endMarker === endMarker) {
            const partial = this.activeExec.buffer;
            this.activeExec = null;
            reject(
              new Error(
                `VM command timed out after ${timeoutMs}ms: ${cmd}\nPartial output: ${partial.slice(-400)}`
              )
            );
          }
        }, timeoutMs);
        if (typeof (timer as unknown as { unref?: () => void }).unref === 'function') {
          (timer as unknown as { unref: () => void }).unref();
        }

        this.activeExec = {
          startMarker,
          endMarker,
          buffer: '',
          resolve,
          reject,
          timer,
        };

        // Split quotes inside echo prevent TTY input echo from containing literal marker strings!
        const wrapped =
          `echo "__KALI_VM_START_""${token}""__"; ${cmd}; echo "__KALI_VM_DONE_""${token}""__"\n`;
        this.sendRawSerial(wrapped);
      });
    };

    const queued = this.execQueue.then(runNext, runNext);
    this.execQueue = queued.catch(() => undefined);
    return queued;
  }

  async stop(): Promise<void> {
    if (this.activeExec) {
      clearTimeout(this.activeExec.timer);
      const pending = this.activeExec;
      this.activeExec = null;
      pending.reject(new Error('Hardware VM stopped'));
    }

    const currentVm = this.vm;
    this.vm = null;
    this.bootPromise = null;
    this.muteSerialToUi = false;

    if (currentVm) {
      try {
        await currentVm.destroy();
      } catch {
        // Ignore v86 teardown errors
      }
    }

    this.setState('stopped');
  }

  async reboot(): Promise<void> {
    await this.stop();
    await this.boot();
  }

  onSerialOutput(listener: (chunk: string) => void): () => void {
    this.serialListeners.add(listener);
    return () => {
      this.serialListeners.delete(listener);
    };
  }

  onStateChange(listener: (state: HardwareVmState) => void): () => void {
    this.stateListeners.add(listener);
    return () => {
      this.stateListeners.delete(listener);
    };
  }

  getNetStatus(): NetRouterStatus {
    return this.netRouter.getStatus();
  }

  setNetMode(mode: NetBackendMode, customRelayUrl?: string): Promise<NetRouterStatus> {
    return this.netRouter.setMode(mode, customRelayUrl);
  }

  testRelayHealth(
    relayWsUrl: string
  ): Promise<{ ok: boolean; engine?: string; latencyMs: number; error?: string }> {
    return this.netRouter.testRelayHealth(relayWsUrl);
  }

  onNetStatusChange(listener: (status: NetRouterStatus) => void): () => void {
    return this.netRouter.onStatusChange(listener);
  }

  dispose(): void {
    this.unsubVfs();
    this.netRouter.destroy();
    void this.stop();
  }
}

export function createHardwareVmClient(kernel: KernelClientInterface): HardwareVmClient {
  return new HardwareVmClient(kernel);
}
