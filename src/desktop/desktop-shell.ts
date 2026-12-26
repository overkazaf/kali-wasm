import '../styles/desktop.css';
import type {
  AppDefinition,
  AppId,
  HardwareVmClientInterface,
  KaliOSContext,
  KernelClientInterface,
  LocalAiClientInterface,
  SecWasmClientInterface,
} from '../types/os';
import { runKaliBootSequence } from './boot-screen';
import { KALI_ICONS } from './icons';
import { TopPanel } from './top-panel';
import { UndercoverController } from './undercover';
import { WhiskerMenu } from './whisker-menu';
import { WindowManager } from './window-manager';

type WallpaperTheme = 'dragon-dark' | 'obsidian-carbon' | 'deep-navy';

interface DesktopShortcut {
  id: string;
  label: string;
  iconSvg: string;
  activate: (os: KaliOSContext) => void;
}

const WALLPAPER_THEMES: Array<{ id: WallpaperTheme; name: string }> = [
  { id: 'dragon-dark', name: 'Kali Dragon Dark' },
  { id: 'obsidian-carbon', name: 'Kali Obsidian Carbon' },
  { id: 'deep-navy', name: 'Kali Deep Navy' },
];

export class KaliDesktopShell {
  private shellEl!: HTMLElement;
  private wallpaperEl!: HTMLElement;
  private iconsGridEl!: HTMLElement;
  private contextMenuEl!: HTMLElement;
  private dropOverlayEl!: HTMLElement;
  private toastContainerEl!: HTMLElement;
  private lockScreenEl!: HTMLElement;
  private scriptModalEl!: HTMLElement;
  private hostUploadInputEl!: HTMLInputElement;

  private wm!: WindowManager;
  private whisker!: WhiskerMenu;
  private topPanel!: TopPanel;
  private undercover!: UndercoverController;
  private osContext!: KaliOSContext;

  private wallpaperIndex = 0;
  private selectedDesktopIconId: string | null = null;
  private dragDepth = 0;

  constructor(
    private rootEl: HTMLElement,
    private kernel: KernelClientInterface,
    private sec: SecWasmClientInterface,
    private hwVm: HardwareVmClientInterface,
    private ai: LocalAiClientInterface,
    private apps: AppDefinition[]
  ) {}

  public async boot(options?: { skipBootAnimation?: boolean }): Promise<KaliOSContext> {
    this.rootEl.innerHTML = '';

    this.shellEl = document.createElement('div');
    this.shellEl.className = 'kali-desktop-shell';
    this.shellEl.id = 'kali-desktop-shell';
    this.rootEl.appendChild(this.shellEl);

    // Build OS Context object first so components can reference it safely
    this.osContext = {
      kernel: this.kernel,
      sec: this.sec,
      hwVm: this.hwVm,
      ai: this.ai,
      openApp: (appId: AppId, args?: Record<string, unknown>) => {
        const winId = this.wm.openApp(appId, args);
        if (appId === 'kali-ai' && args?.prompt) {
          window.setTimeout(() => {
            window.dispatchEvent(new CustomEvent('kali-ai:prompt', { detail: args }));
          }, 30);
        }
        return winId;
      },
      openFileInApp: (filePath: string) => this.handleOpenFileInApp(filePath),
      runInTerminal: (command: string) => this.handleRunInTerminal(command),
      notify: (title: string, message: string, level = 'info') =>
        this.pushNotification(title, message, level),
      toggleUndercover: () => {
        this.undercover.toggle();
      },
      isUndercover: () => this.undercover.isUndercover(),
    };

    // 1. Wallpaper surface & subtle watermark
    this.wallpaperEl = document.createElement('div');
    this.wallpaperEl.className = 'kali-desktop-wallpaper';
    this.wallpaperEl.id = 'kali-desktop-wallpaper';
    this.applyWallpaperTheme(0);
    this.shellEl.appendChild(this.wallpaperEl);

    const watermarkEl = document.createElement('div');
    watermarkEl.className = 'kali-desktop-watermark';
    watermarkEl.innerHTML = `
      <div class="kali-desktop-watermark-title" data-role="watermark-title">KALI LINUX ROLLING • WASM32 + x86 RING-0 + WEBGPU AI</div>
      <div class="kali-desktop-watermark-sub" data-role="watermark-sub">eth0: 10.13.37.2/24 • Wasm 6.12.8 &amp; x86 Linux 6.8.12</div>
    `;
    this.shellEl.appendChild(watermarkEl);

    // 2. Desktop Icons Grid on the left
    this.iconsGridEl = document.createElement('div');
    this.iconsGridEl.id = 'kali-desktop-icons';
    this.iconsGridEl.setAttribute('role', 'region');
    this.iconsGridEl.setAttribute('aria-label', 'Desktop Shortcuts');
    this.shellEl.appendChild(this.iconsGridEl);
    this.renderDesktopIcons();

    // 3. Undercover Disguise Controller
    this.undercover = new UndercoverController(this.shellEl, (title, msg) => {
      this.pushNotification(title, msg, 'info');
    });

    // 4. Window Manager
    this.wm = new WindowManager(this.shellEl, this.apps, () => this.osContext);

    // 5. Whisker Menu & Top Panel
    this.whisker = new WhiskerMenu(
      this.shellEl,
      this.apps,
      () => this.osContext,
      () => this.showLockScreen(),
      (open) => this.topPanel?.setAppMenuActive(open)
    );

    this.topPanel = new TopPanel(
      this.shellEl,
      this.kernel,
      this.sec,
      this.hwVm,
      this.ai,
      this.wm,
      this.whisker,
      this.undercover,
      () => this.osContext,
      () => this.showLockScreen()
    );

    // 6. Auxiliary Desktop Overlays (Context Menu, Host Drag & Drop, Toasts, Script Modal, Lock Screen)
    this.buildContextMenu();
    this.buildDropOverlay();
    this.buildToastContainer();
    this.buildCreateScriptModal();
    this.buildLockScreen();
    this.buildHostUploadInput();
    this.wireGlobalDesktopEvents();

    // 7. Run Boot Sequence (fast ~1.1s GRUB + dmesg, skippable via Skip [Enter])
    await runKaliBootSequence(
      this.shellEl,
      this.kernel,
      this.sec,
      Boolean(options?.skipBootAnimation)
    );

    // 8. Open welcoming QTerminal window running kalifetch
    if (this.wm.getApp('qterminal')) {
      this.wm.openApp('qterminal', { initialCommand: 'kalifetch', command: 'kalifetch' });
    }

    return this.osContext;
  }

  private applyWallpaperTheme(index: number): void {
    this.wallpaperIndex = ((index % WALLPAPER_THEMES.length) + WALLPAPER_THEMES.length) % WALLPAPER_THEMES.length;
    const theme = WALLPAPER_THEMES[this.wallpaperIndex];

    this.wallpaperEl.classList.remove(
      'wallpaper-dragon-dark',
      'wallpaper-obsidian-carbon',
      'wallpaper-deep-navy'
    );
    this.wallpaperEl.classList.add(`wallpaper-${theme.id}`);

    if (theme.id === 'dragon-dark') {
      this.wallpaperEl.style.backgroundImage = `url('./wallpapers/kali-dragon-dark.jpg')`;
    } else {
      this.wallpaperEl.style.backgroundImage = '';
    }
  }

  private renderDesktopIcons(): void {
    const getAppIcon = (appId: AppId, fallbackSvg: string): string => {
      const found = this.apps.find((a) => a.id === appId);
      return found ? found.iconSvg : fallbackSvg;
    };

    const shortcuts: DesktopShortcut[] = [
      {
        id: 'desk-qterminal',
        label: 'QTerminal',
        iconSvg: getAppIcon('qterminal', KALI_ICONS.qterminal),
        activate: (os) => os.openApp('qterminal'),
      },
      {
        id: 'desk-kali-ai',
        label: 'KaliAI WebGPU',
        iconSvg: getAppIcon('kali-ai', KALI_ICONS.kaliAi),
        activate: (os) => os.openApp('kali-ai'),
      },
      {
        id: 'desk-linux-vm',
        label: 'x86 Linux 6.8 VM',
        iconSvg: getAppIcon('linux-vm', KALI_ICONS.linuxVm),
        activate: (os) => os.openApp('linux-vm'),
      },
      {
        id: 'desk-net-hub',
        label: 'Network Hub',
        iconSvg: getAppIcon('net-hub', KALI_ICONS.netHub),
        activate: (os) => os.openApp('net-hub'),
      },
      {
        id: 'desk-cyber-guide',
        label: 'Cyber Range Guide',
        iconSvg: KALI_ICONS.guideDoc,
        activate: (os) => this.openCyberRangeGuide(os),
      },
      {
        id: 'desk-kali-re',
        label: 'KaliRE ELF Lab',
        iconSvg: getAppIcon('kali-re', KALI_ICONS.kaliRe),
        activate: (os) => os.openApp('kali-re'),
      },
      {
        id: 'desk-kali-shark',
        label: 'KaliShark',
        iconSvg: getAppIcon('kali-shark', KALI_ICONS.kaliShark),
        activate: (os) => os.openApp('kali-shark'),
      },
      {
        id: 'desk-zenmap',
        label: 'Zenmap',
        iconSvg: getAppIcon('zenmap', KALI_ICONS.zenmap),
        activate: (os) => os.openApp('zenmap'),
      },
      {
        id: 'desk-web-proxy',
        label: 'KaliProxy',
        iconSvg: getAppIcon('web-proxy', KALI_ICONS.webProxy),
        activate: (os) => os.openApp('web-proxy'),
      },
      {
        id: 'desk-cyber-crypt',
        label: 'KaliCrypt',
        iconSvg: getAppIcon('cyber-crypt', KALI_ICONS.cyberCrypt),
        activate: (os) => os.openApp('cyber-crypt'),
      },
      {
        id: 'desk-thunar',
        label: 'Thunar Files',
        iconSvg: getAppIcon('thunar', KALI_ICONS.thunar),
        activate: (os) => os.openApp('thunar'),
      },
      {
        id: 'desk-task-manager',
        label: 'Task Manager',
        iconSvg: getAppIcon('task-manager', KALI_ICONS.taskManager),
        activate: (os) => os.openApp('task-manager'),
      },
    ];

    this.iconsGridEl.innerHTML = '';

    for (const sc of shortcuts) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'kali-desktop-icon';
      btn.id = sc.id;
      btn.dataset.desktopShortcut = sc.id;
      btn.innerHTML = `
        <span class="kali-desktop-icon-glyph">${sc.iconSvg}</span>
        <span class="kali-desktop-icon-label"></span>
      `;
      btn.querySelector<HTMLElement>('.kali-desktop-icon-label')!.textContent = sc.label;

      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        this.selectDesktopIcon(sc.id);
      });

      btn.addEventListener('dblclick', (e) => {
        e.stopPropagation();
        this.selectDesktopIcon(sc.id);
        sc.activate(this.osContext);
      });

      btn.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          sc.activate(this.osContext);
        }
      });

      this.iconsGridEl.appendChild(btn);
    }
  }

  private selectDesktopIcon(id: string | null): void {
    this.selectedDesktopIconId = id;
    this.iconsGridEl.querySelectorAll<HTMLElement>('.kali-desktop-icon').forEach((el) => {
      el.classList.toggle('is-selected', el.id === id);
    });
  }

  private openCyberRangeGuide(os: KaliOSContext): void {
    const candidates = [
      '/home/kali/Desktop/README-CYBER-RANGE.md',
      '/home/kali/README-CYBER-RANGE.md',
      '/root/README-CYBER-RANGE.md',
    ];
    for (const p of candidates) {
      if (this.kernel.stat(p)) {
        os.openFileInApp(p);
        return;
      }
    }
    const guidePath = '/home/kali/Desktop/README-CYBER-RANGE.md';
    this.kernel.mkdir('/home/kali/Desktop');
    this.kernel.writeFileText(
      guidePath,
      [
        '# KaliWasm Cyber Range Lab Guide',
        '',
        '## Virtual Subnet: 10.13.37.0/24 (eth0 = 10.13.37.2)',
        '- `10.13.37.1`  — KaliWasm Perimeter Gateway',
        '- `10.13.37.10` — VulnShop E-Commerce Web App (SQLi & Hidden Admin Endpoints)',
        '- `10.13.37.20` — VaultDB Redis & SSH Server',
        '- `10.13.37.30` — Corp-DC Internal Directory Server',
        '- `10.13.37.99` — CTF Vault Challenge Host',
        '',
        '## Quick Commands to Try in QTerminal',
        '- `nmap -sV 10.13.37.0/24`',
        '- `sqlmap -u "http://10.13.37.10/products?id=1" --dump`',
        '- `checksec --file=/opt/samples/vuln_stack.elf`',
        '- `wasi-sysinfo`',
      ].join('\n')
    );
    os.openFileInApp(guidePath);
  }

  private handleOpenFileInApp(filePath: string): void {
    const lower = filePath.toLowerCase();
    const args = { filePath, path: filePath };

    if (
      lower.endsWith('.elf') ||
      lower.endsWith('.wasm') ||
      lower.endsWith('.bin') ||
      lower.endsWith('.so') ||
      lower.endsWith('.o')
    ) {
      if (this.wm.getApp('kali-re')) {
        this.wm.openApp('kali-re', args);
        return;
      }
    }

    if (lower.endsWith('.pcap') || lower.endsWith('.pcapng') || lower.endsWith('.cap')) {
      if (this.wm.getApp('kali-shark')) {
        this.wm.openApp('kali-shark', args);
        return;
      }
    }

    // Also inspect magic bytes for extensionless ELF or Wasm binaries
    const entry = this.kernel.stat(filePath);
    if (entry && entry.kind === 'file') {
      const bytes = this.kernel.readFileBytes(filePath);
      if (bytes && bytes.length >= 4) {
        const isElf =
          bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46;
        const isWasm =
          bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d;
        if ((isElf || isWasm) && this.wm.getApp('kali-re')) {
          this.wm.openApp('kali-re', args);
          return;
        }
      }
    }

    this.wm.openApp('mousepad', args);
  }

  private handleRunInTerminal(command: string): void {
    const ranInExisting = this.wm.executeInExistingTerminal(command);
    if (!ranInExisting) {
      this.wm.openApp('qterminal', { initialCommand: command, command });
    }
  }

  private buildContextMenu(): void {
    this.contextMenuEl = document.createElement('div');
    this.contextMenuEl.id = 'kali-desktop-context-menu';
    this.contextMenuEl.hidden = true;
    this.contextMenuEl.setAttribute('role', 'menu');

    this.contextMenuEl.innerHTML = `
      <div class="kali-menu-list">
        <button type="button" class="kali-menu-item" data-ctx-action="open-terminal">
          ${KALI_ICONS.qterminal}
          <span>Open Terminal Here</span>
        </button>
        <button type="button" class="kali-menu-item" data-ctx-action="create-script">
          ${KALI_ICONS.scriptFile}
          <span>Create Shell Script</span>
        </button>
        <button type="button" class="kali-menu-item" data-ctx-action="upload-file">
          ${KALI_ICONS.upload}
          <span>Upload Host File to Desktop</span>
        </button>
        <div class="kali-menu-sep"></div>
        <button type="button" class="kali-menu-item" data-ctx-action="cyber-scanner">
          ${KALI_ICONS.zenmap}
          <span>Launch Cyber Range Scanner</span>
        </button>
        <button type="button" class="kali-menu-item" data-ctx-action="cycle-wallpaper">
          ${KALI_ICONS.kaliDragon}
          <span>Cycle Wallpaper Style</span>
        </button>
        <button type="button" class="kali-menu-item" data-ctx-action="toggle-undercover">
          ${KALI_ICONS.undercover}
          <span>Toggle Kali Undercover</span>
        </button>
        <div class="kali-menu-sep"></div>
        <button type="button" class="kali-menu-item" data-ctx-action="task-manager">
          ${KALI_ICONS.taskManager}
          <span>Task Manager</span>
        </button>
      </div>
    `;

    this.contextMenuEl.querySelectorAll<HTMLButtonElement>('[data-ctx-action]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const action = btn.dataset.ctxAction;
        this.contextMenuEl.hidden = true;

        switch (action) {
          case 'open-terminal':
            this.handleRunInTerminal('cd /home/kali/Desktop && ls -la');
            break;
          case 'create-script':
            this.openCreateScriptModal();
            break;
          case 'upload-file':
            this.hostUploadInputEl.value = '';
            this.hostUploadInputEl.click();
            break;
          case 'cyber-scanner':
            if (this.wm.getApp('zenmap')) {
              this.wm.openApp('zenmap');
            } else {
              this.handleRunInTerminal('nmap -sV 10.13.37.0/24');
            }
            break;
          case 'cycle-wallpaper': {
            this.applyWallpaperTheme(this.wallpaperIndex + 1);
            const theme = WALLPAPER_THEMES[this.wallpaperIndex];
            this.pushNotification('Wallpaper Updated', `Switched desktop theme to ${theme.name}.`, 'info');
            break;
          }
          case 'toggle-undercover':
            this.undercover.toggle();
            break;
          case 'task-manager':
            this.wm.openApp('task-manager');
            break;
        }
      });
    });

    this.shellEl.appendChild(this.contextMenuEl);
  }

  private buildDropOverlay(): void {
    this.dropOverlayEl = document.createElement('div');
    this.dropOverlayEl.id = 'kali-drop-overlay';
    this.dropOverlayEl.hidden = true;
    this.dropOverlayEl.innerHTML = `
      <div class="kali-drop-card">
        <div class="kali-drop-card-title">Drop Host Files or .gguf Models into KaliWasm OS</div>
        <div class="kali-drop-card-sub">
          Streams <span class="mono">.gguf</span> weights directly onto KaliAI WebGPU / Wasm SIMD, or writes files to <span class="mono">/home/kali/Desktop/</span> &amp; <span class="mono">/mnt/desktop/</span>
        </div>
      </div>
    `;
    this.shellEl.appendChild(this.dropOverlayEl);
  }

  private buildToastContainer(): void {
    this.toastContainerEl = document.createElement('div');
    this.toastContainerEl.id = 'kali-toast-container';
    this.toastContainerEl.setAttribute('aria-live', 'polite');
    this.shellEl.appendChild(this.toastContainerEl);
  }

  private pushNotification(
    title: string,
    message: string,
    level: 'info' | 'success' | 'warn' | 'error' = 'info'
  ): void {
    const toast = document.createElement('div');
    toast.className = `kali-toast level-${level}`;
    toast.innerHTML = `
      <div class="kali-toast-content">
        <div class="kali-toast-title"></div>
        <div class="kali-toast-msg"></div>
      </div>
      <button type="button" class="kali-toast-close" aria-label="Dismiss notification">×</button>
    `;
    toast.querySelector<HTMLElement>('.kali-toast-title')!.textContent = title;
    toast.querySelector<HTMLElement>('.kali-toast-msg')!.textContent = message;

    const remove = () => {
      toast.remove();
    };
    const timer = window.setTimeout(remove, 4400);
    toast.querySelector<HTMLButtonElement>('.kali-toast-close')!.addEventListener('click', () => {
      window.clearTimeout(timer);
      remove();
    });

    this.toastContainerEl.appendChild(toast);
    while (this.toastContainerEl.children.length > 4) {
      this.toastContainerEl.firstElementChild?.remove();
    }
  }

  private buildCreateScriptModal(): void {
    this.scriptModalEl = document.createElement('div');
    this.scriptModalEl.className = 'kali-modal-backdrop';
    this.scriptModalEl.id = 'kali-create-script-modal';
    this.scriptModalEl.hidden = true;
    this.scriptModalEl.innerHTML = `
      <div class="kali-modal-dialog" role="dialog" aria-label="Create Shell Script">
        <div class="kali-modal-title">Create Executable Shell Script on Desktop</div>
        <input
          type="text"
          id="kali-new-script-name"
          class="kali-input mono"
          style="width: 100%;"
          value="cyber-recon.sh"
          placeholder="script-name.sh"
        />
        <div class="kali-modal-actions">
          <button type="button" class="kali-btn" data-script-modal="cancel">Cancel</button>
          <button type="button" class="kali-btn kali-btn-primary" data-script-modal="create">Create & Edit</button>
        </div>
      </div>
    `;

    const inputEl = this.scriptModalEl.querySelector<HTMLInputElement>('#kali-new-script-name')!;

    const submit = () => {
      const rawName = inputEl.value.trim() || 'cyber-recon.sh';
      const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_');
      const finalName = safeName.endsWith('.sh') ? safeName : `${safeName}.sh`;
      const fullPath = `/home/kali/Desktop/${finalName}`;
      this.kernel.mkdir('/home/kali/Desktop');
      const content = [
        '#!/bin/sh',
        '# KaliWasm Automation Script',
        'echo "[*] Probing Cyber Range 10.13.37.0/24..."',
        'nmap -sV 10.13.37.10',
        '',
      ].join('\n');
      this.kernel.writeFileText(fullPath, content, 0o755);
      this.kernel.chmod(fullPath, 0o755);
      this.scriptModalEl.hidden = true;
      this.pushNotification('Shell Script Created', `Created ${fullPath} (mode 0755).`, 'success');
      this.wm.openApp('mousepad', { filePath: fullPath, path: fullPath });
    };

    this.scriptModalEl
      .querySelector<HTMLButtonElement>('[data-script-modal="cancel"]')!
      .addEventListener('click', () => {
        this.scriptModalEl.hidden = true;
      });
    this.scriptModalEl
      .querySelector<HTMLButtonElement>('[data-script-modal="create"]')!
      .addEventListener('click', submit);
    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        submit();
      } else if (e.key === 'Escape') {
        this.scriptModalEl.hidden = true;
      }
    });

    this.shellEl.appendChild(this.scriptModalEl);
  }

  private openCreateScriptModal(): void {
    this.scriptModalEl.hidden = false;
    const input = this.scriptModalEl.querySelector<HTMLInputElement>('#kali-new-script-name')!;
    window.setTimeout(() => {
      input.focus();
      input.select();
    }, 20);
  }

  private buildLockScreen(): void {
    this.lockScreenEl = document.createElement('div');
    this.lockScreenEl.id = 'kali-lock-screen';
    this.lockScreenEl.hidden = true;
    this.lockScreenEl.innerHTML = `
      <div class="kali-lock-card">
        <div class="kali-lock-avatar">${KALI_ICONS.kaliDragon}</div>
        <div style="font-size:15px;font-weight:700;margin-bottom:4px;">kali@kali</div>
        <div style="font-size:11.5px;color:var(--kali-text-secondary);margin-bottom:16px;">
          KaliWasm Session Locked • eth0 10.13.37.2
        </div>
        <input
          type="password"
          id="kali-unlock-input"
          class="kali-input"
          style="width:100%;margin-bottom:12px;text-align:center;"
          placeholder="Press Enter or click Unlock (kali)"
          value="kali"
        />
        <div style="display:flex;gap:8px;justify-content:center;">
          <button type="button" class="kali-btn kali-btn-primary" id="kali-unlock-btn">Unlock Session</button>
          <button type="button" class="kali-btn kali-btn-danger" id="kali-reboot-btn">Reboot OS</button>
        </div>
      </div>
    `;

    const unlock = () => {
      this.lockScreenEl.hidden = true;
    };

    this.lockScreenEl.querySelector<HTMLButtonElement>('#kali-unlock-btn')!.addEventListener('click', unlock);
    this.lockScreenEl.querySelector<HTMLInputElement>('#kali-unlock-input')!.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        unlock();
      }
    });
    this.lockScreenEl.querySelector<HTMLButtonElement>('#kali-reboot-btn')!.addEventListener('click', () => {
      window.location.reload();
    });

    this.shellEl.appendChild(this.lockScreenEl);
  }

  private showLockScreen(): void {
    this.lockScreenEl.hidden = false;
    window.setTimeout(() => {
      this.lockScreenEl.querySelector<HTMLInputElement>('#kali-unlock-input')?.focus();
    }, 20);
  }

  private buildHostUploadInput(): void {
    this.hostUploadInputEl = document.createElement('input');
    this.hostUploadInputEl.type = 'file';
    this.hostUploadInputEl.multiple = true;
    this.hostUploadInputEl.hidden = true;
    this.hostUploadInputEl.addEventListener('change', async () => {
      const files = this.hostUploadInputEl.files;
      if (files && files.length > 0) {
        await this.ingestHostFiles(Array.from(files));
      }
    });
    this.shellEl.appendChild(this.hostUploadInputEl);
  }

  private async ingestHostFiles(files: File[]): Promise<void> {
    this.kernel.mkdir('/home/kali/Desktop');
    let lastDestPath = '';

    for (const file of files) {
      if (file.name.toLowerCase().endsWith('.gguf')) {
        this.osContext.openApp('kali-ai');
        this.pushNotification(
          'KaliAI Local GGUF Model',
          'Loading local GGUF model onto WebGPU / Wasm SIMD...',
          'info'
        );
        void this.ai.loadLocalGgufFile(file).catch((err) => {
          this.pushNotification('GGUF Load Error', String(err), 'error');
        });
        continue;
      }

      try {
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        const cleanName = file.name.replace(/\//g, '_');
        const destPath = `/home/kali/Desktop/${cleanName}`;
        const ok = this.kernel.writeFileBytes(destPath, bytes, 0o755);
        if (ok) {
          lastDestPath = destPath;
          if (this.hwVm.state === 'running') {
            void this.hwVm.syncFileToVm(`desktop/${cleanName}`, bytes);
            this.pushNotification(
              'Host File Imported & Synced to x86 VM',
              `Saved ${destPath} (${bytes.byteLength} bytes) and synced to /mnt/desktop/${cleanName} in the x86 VM.`,
              'success'
            );
          } else {
            this.pushNotification(
              'Host File Imported to VFS',
              `Saved ${destPath} (${bytes.byteLength} bytes).`,
              'success'
            );
          }
        } else {
          this.pushNotification('VFS Write Failed', `Could not write ${destPath}.`, 'error');
        }
      } catch (err) {
        this.pushNotification('File Upload Error', String(err), 'error');
      }
    }

    if (lastDestPath) {
      this.handleOpenFileInApp(lastDestPath);
    }
  }

  private wireGlobalDesktopEvents(): void {
    // Deselect desktop icon & close popovers when clicking empty desktop background
    this.shellEl.addEventListener('pointerdown', (e) => {
      const target = e.target as HTMLElement;
      if (!this.whisker.containsTarget(target) && !target.closest('#kali-app-menu-btn')) {
        this.whisker.close();
      }
      if (!this.topPanel.containsPopoverTarget(target)) {
        this.topPanel.closePopovers();
      }
      if (!this.contextMenuEl.contains(target)) {
        this.contextMenuEl.hidden = true;
      }
      if (target === this.wallpaperEl || target === this.iconsGridEl) {
        this.selectDesktopIcon(null);
      }
    });

    // Right-Click Desktop Context Menu (only on desktop background / icons grid, not inside app windows)
    this.shellEl.addEventListener('contextmenu', (e) => {
      const target = e.target as HTMLElement;
      if (
        target.closest('.kali-window') ||
        target.closest('#kali-top-panel') ||
        target.closest('.kali-popover')
      ) {
        return;
      }
      e.preventDefault();
      this.whisker.close();
      this.topPanel.closePopovers();

      this.contextMenuEl.hidden = false;
      const menuW = 242;
      const menuH = 250;
      const x = Math.min(e.clientX, Math.max(8, window.innerWidth - menuW - 8));
      const y = Math.max(38, Math.min(e.clientY, window.innerHeight - menuH - 8));
      this.contextMenuEl.style.left = `${x}px`;
      this.contextMenuEl.style.top = `${y}px`;
    });

    // Host OS File Drag & Drop onto Desktop
    this.shellEl.addEventListener('dragenter', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      this.dragDepth++;
      this.dropOverlayEl.hidden = false;
    });

    this.shellEl.addEventListener('dragover', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
    });

    this.shellEl.addEventListener('dragleave', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      this.dragDepth = Math.max(0, this.dragDepth - 1);
      if (this.dragDepth === 0) {
        this.dropOverlayEl.hidden = true;
      }
    });

    this.shellEl.addEventListener('drop', async (e) => {
      if (!e.dataTransfer?.files || e.dataTransfer.files.length === 0) return;
      e.preventDefault();
      this.dragDepth = 0;
      this.dropOverlayEl.hidden = true;
      await this.ingestHostFiles(Array.from(e.dataTransfer.files));
    });
  }
}
