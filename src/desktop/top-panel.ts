import type {
  AiRuntimeStatus,
  AppId,
  HardwareVmClientInterface,
  KaliOSContext,
  KernelClientInterface,
  LocalAiClientInterface,
  NetBackendMode,
  NetRouterStatus,
  SecWasmClientInterface,
} from '../types/os';
import { KALI_ICONS } from './icons';
import type { UndercoverController } from './undercover';
import type { WhiskerMenu } from './whisker-menu';
import type { WindowManager, WorkspaceId } from './window-manager';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatUptime(sec: number): string {
  const mins = Math.floor(sec / 60);
  const rem = Math.floor(sec % 60);
  const hrs = Math.floor(mins / 60);
  if (hrs > 0) return `${hrs}h ${mins % 60}m ${rem}s`;
  return `${mins}m ${rem}s`;
}

function formatEth0TrayLabel(mode: NetBackendMode): string {
  switch (mode) {
    case 'wasm-nat':
      return 'eth0: NAT';
    case 'public-wss':
      return 'eth0: WSS';
    case 'local-relay':
      return 'eth0: RELAY';
  }
}

function formatNetBackendFull(mode: NetBackendMode): string {
  switch (mode) {
    case 'wasm-nat':
      return 'Wasm NAT + DoH + L2 Mesh';
    case 'public-wss':
      return 'Public WSS L2 Switch';
    case 'local-relay':
      return 'Kali-Net-Relay Sidecar';
  }
}

function formatAiTrayLabel(status: AiRuntimeStatus): string {
  switch (status.state) {
    case 'idle':
      return 'AI: IDLE';
    case 'probing':
      return 'AI: PROBING';
    case 'downloading':
    case 'loading': {
      const pct = Math.max(0, Math.min(100, Math.round(status.progressPct || 0)));
      return `AI: LOADING ${pct}%`;
    }
    case 'ready':
    case 'generating': {
      const isGpu =
        status.activeEngine === 'webllm-webgpu' ||
        (status.computeBackendLabel || '').toLowerCase().includes('webgpu') ||
        status.gpuLayersOffloaded > 0;
      const prefix = isGpu ? 'GPU AI' : 'SIMD AI';
      if (status.decodeTokensPerSec > 0) {
        return `${prefix} • ${Math.round(status.decodeTokensPerSec)} t/s`;
      }
      if (status.state === 'generating') {
        return `${prefix} • GEN`;
      }
      return `${prefix}: READY`;
    }
    case 'error':
      return 'AI: ERR';
  }
}

export class TopPanel {
  private el: HTMLElement;
  private appMenuBtnEl: HTMLButtonElement;
  private taskbarEl: HTMLElement;
  private wsBtns: Map<WorkspaceId, HTMLButtonElement> = new Map();
  private sparkCanvasEl: HTMLCanvasElement;
  private sparkLabelEl: HTMLElement;
  private aiBtnEl: HTMLButtonElement;
  private aiLedEl: HTMLElement;
  private aiLabelEl: HTMLElement;
  private netBtnEl: HTMLButtonElement;
  private netLabelEl: HTMLElement;
  private kernelBtnEl: HTMLButtonElement;
  private undercoverBtnEl: HTMLButtonElement;
  private clockBtnEl: HTMLButtonElement;

  private netPopoverEl: HTMLElement;
  private kernelPopoverEl: HTMLElement;
  private sessionPopoverEl: HTMLElement;
  private snapshotInputEl: HTMLInputElement;

  private cpuHistory: number[] = Array(26).fill(8);
  private memHistory: number[] = Array(26).fill(22);
  private blinkTimer: number | null = null;
  private pollTimer: number | null = null;
  private clockTimer: number | null = null;
  private unsubPackets: (() => void) | null = null;
  private unsubNetStatus: (() => void) | null = null;
  private unsubAiStatus: (() => void) | null = null;

  constructor(
    hostEl: HTMLElement,
    private kernel: KernelClientInterface,
    private sec: SecWasmClientInterface,
    private hwVm: HardwareVmClientInterface,
    private ai: LocalAiClientInterface,
    private wm: WindowManager,
    private whisker: WhiskerMenu,
    private undercover: UndercoverController,
    private osGetter: () => KaliOSContext,
    private onLockRequest: () => void
  ) {
    this.el = document.createElement('header');
    this.el.id = 'kali-top-panel';
    this.el.setAttribute('role', 'banner');
    this.el.setAttribute('aria-label', 'Xfce4 Top Panel');

    const initNetStatus = this.hwVm.getNetStatus();
    const initAiStatus = this.ai.getStatus();

    this.el.innerHTML = `
      <div class="kali-panel-cluster" id="kali-panel-left">
        <button type="button" id="kali-app-menu-btn" aria-haspopup="true" aria-expanded="false" title="Open Kali Linux Applications Menu">
          <span class="kali-app-menu-icon">${KALI_ICONS.kaliDragon}</span>
          <span class="kali-app-menu-label">Applications</span>
        </button>

        <div class="kali-panel-divider"></div>

        <div class="kali-quick-launch-group" aria-label="Quick Launchers">
          <button type="button" class="kali-quick-btn" id="kali-ql-show-desktop" data-quick-launch="show-desktop" title="Show Desktop">
            ${KALI_ICONS.showDesktop}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-qterminal" data-quick-launch="qterminal" title="Launch QTerminal">
            ${KALI_ICONS.qterminal}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-ai" data-quick-launch="kali-ai" title="KaliAI WebGPU Copilot">
            ${KALI_ICONS.kaliAi}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-linux-vm" data-quick-launch="linux-vm" title="Launch x86 Linux 6.8 VM">
            ${KALI_ICONS.linuxVm}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-thunar" data-quick-launch="thunar" title="Launch Thunar Files">
            ${KALI_ICONS.thunar}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-kali-re" data-quick-launch="kali-re" title="Launch KaliRE Binary Lab">
            ${KALI_ICONS.kaliRe}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-kali-shark" data-quick-launch="kali-shark" title="Launch KaliShark Sniffer">
            ${KALI_ICONS.kaliShark}
          </button>
          <button type="button" class="kali-quick-btn" id="kali-ql-web-proxy" data-quick-launch="web-proxy" title="Launch KaliProxy">
            ${KALI_ICONS.webProxy}
          </button>
        </div>

        <div class="kali-panel-divider"></div>

        <div id="kali-workspace-switcher" role="tablist" aria-label="Virtual Workspaces">
          <button type="button" class="kali-ws-btn is-active" id="kali-ws-btn-1" data-workspace="1" title="Workspace 1">1</button>
          <button type="button" class="kali-ws-btn" id="kali-ws-btn-2" data-workspace="2" title="Workspace 2">2</button>
          <button type="button" class="kali-ws-btn" id="kali-ws-btn-3" data-workspace="3" title="Workspace 3">3</button>
          <button type="button" class="kali-ws-btn" id="kali-ws-btn-4" data-workspace="4" title="Workspace 4">4</button>
        </div>
      </div>

      <div class="kali-panel-cluster" id="kali-panel-taskbar" aria-label="Active Windows"></div>

      <div class="kali-panel-cluster" id="kali-panel-tray">
        <button type="button" class="kali-tray-pill" id="kali-tray-sparkline-btn" title="CPU & Wasm Linear Memory — Click for Task Manager">
          <canvas id="kali-tray-sparkline" width="52" height="18"></canvas>
          <span id="kali-tray-mem-label">384K</span>
        </button>

        <button type="button" class="kali-tray-pill" id="kali-tray-ai" title="KaliAI WebGPU / Wasm SIMD Copilot — Click to Open">
          <span id="kali-tray-ai-led" style="width:7px;height:7px;border-radius:50%;background:#60738e;flex-shrink:0;transition:background 120ms ease,box-shadow 120ms ease;"></span>
          <span id="kali-tray-ai-label">${formatAiTrayLabel(initAiStatus)}</span>
        </button>

        <button type="button" class="kali-tray-pill" id="kali-tray-net" title="eth0 Virtual NIC & Tunnel Status — Click for Network Status (Shift+Click for Network Hub)">
          <span class="kali-net-led"></span>
          <span id="kali-tray-net-label">${formatEth0TrayLabel(initNetStatus.mode)}</span>
        </button>

        <button type="button" class="kali-tray-pill" id="kali-tray-kernel" title="Linux 6.12.8-kali-wasm & x86 Linux 6.8 Telemetry">
          <span>WASM32</span>
        </button>

        <button type="button" id="kali-undercover-btn" aria-pressed="false" title="Toggle Kali Undercover Mode">
          ${KALI_ICONS.undercover}
        </button>

        <button type="button" class="kali-tray-pill" id="kali-tray-clock" title="System Clock & VFS Session Menu">
          --:--
        </button>
      </div>
    `;

    hostEl.appendChild(this.el);

    // Build eth0 Network & Tunnel Status Popover
    this.netPopoverEl = document.createElement('div');
    this.netPopoverEl.id = 'kali-net-popover';
    this.netPopoverEl.className = 'kali-popover';
    this.netPopoverEl.hidden = true;
    hostEl.appendChild(this.netPopoverEl);

    // Build Kernel Status Popover
    this.kernelPopoverEl = document.createElement('div');
    this.kernelPopoverEl.id = 'kali-kernel-popover';
    this.kernelPopoverEl.className = 'kali-popover';
    this.kernelPopoverEl.hidden = true;
    hostEl.appendChild(this.kernelPopoverEl);

    // Build Clock & Session Menu Popover
    this.sessionPopoverEl = document.createElement('div');
    this.sessionPopoverEl.id = 'kali-session-popover';
    this.sessionPopoverEl.className = 'kali-popover';
    this.sessionPopoverEl.hidden = true;
    this.sessionPopoverEl.innerHTML = `
      <div class="kali-popover-title">
        <span>KaliWasm Session & VFS</span>
        <span class="kali-badge kali-badge-cyan">kali</span>
      </div>
      <div class="kali-menu-list">
        <button type="button" class="kali-menu-item" id="kali-session-export" data-session-action="export-vfs">
          ${KALI_ICONS.download}
          <span>Export VFS Snapshot (.json)</span>
        </button>
        <button type="button" class="kali-menu-item" id="kali-session-import" data-session-action="import-vfs">
          ${KALI_ICONS.upload}
          <span>Import VFS Snapshot</span>
        </button>
        <button type="button" class="kali-menu-item" id="kali-session-reset" data-session-action="reset-vfs">
          ${KALI_ICONS.reset}
          <span>Reset VFS to Factory</span>
        </button>
        <div class="kali-menu-sep"></div>
        <button type="button" class="kali-menu-item is-danger" id="kali-session-lock" data-session-action="lock-reboot">
          ${KALI_ICONS.lock}
          <span>Lock / Reboot</span>
        </button>
      </div>
    `;
    hostEl.appendChild(this.sessionPopoverEl);

    this.snapshotInputEl = document.createElement('input');
    this.snapshotInputEl.type = 'file';
    this.snapshotInputEl.accept = '.json,application/json';
    this.snapshotInputEl.hidden = true;
    hostEl.appendChild(this.snapshotInputEl);

    this.appMenuBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-app-menu-btn')!;
    this.taskbarEl = this.el.querySelector<HTMLElement>('#kali-panel-taskbar')!;
    this.sparkCanvasEl = this.el.querySelector<HTMLCanvasElement>('#kali-tray-sparkline')!;
    this.sparkLabelEl = this.el.querySelector<HTMLElement>('#kali-tray-mem-label')!;
    this.aiBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-tray-ai')!;
    this.aiLedEl = this.el.querySelector<HTMLElement>('#kali-tray-ai-led')!;
    this.aiLabelEl = this.el.querySelector<HTMLElement>('#kali-tray-ai-label')!;
    this.netBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-tray-net')!;
    this.netLabelEl = this.el.querySelector<HTMLElement>('#kali-tray-net-label')!;
    this.kernelBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-tray-kernel')!;
    this.undercoverBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-undercover-btn')!;
    this.clockBtnEl = this.el.querySelector<HTMLButtonElement>('#kali-tray-clock')!;

    ([1, 2, 3, 4] as WorkspaceId[]).forEach((ws) => {
      const btn = this.el.querySelector<HTMLButtonElement>(`#kali-ws-btn-${ws}`)!;
      this.wsBtns.set(ws, btn);
    });

    this.updateAiTrayPill(initAiStatus);
    this.wireEvents();
    this.startTelemetryLoops();
    this.renderWindowTabs();
  }

  public setAppMenuActive(open: boolean): void {
    this.appMenuBtnEl.classList.toggle('is-active', open);
    this.appMenuBtnEl.setAttribute('aria-expanded', String(open));
  }

  public closePopovers(): void {
    this.netPopoverEl.hidden = true;
    this.kernelPopoverEl.hidden = true;
    this.sessionPopoverEl.hidden = true;
    this.netBtnEl.classList.remove('is-active');
    this.kernelBtnEl.classList.remove('is-active');
    this.clockBtnEl.classList.remove('is-active');
  }

  public containsPopoverTarget(target: Node | null): boolean {
    if (!target) return false;
    return (
      this.el.contains(target) ||
      this.netPopoverEl.contains(target) ||
      this.kernelPopoverEl.contains(target) ||
      this.sessionPopoverEl.contains(target)
    );
  }

  private wireEvents(): void {
    // Applications Menu Toggle
    this.appMenuBtnEl.addEventListener('click', (e) => {
      e.stopPropagation();
      this.closePopovers();
      this.whisker.toggle();
    });

    // Quick-Launch buttons
    this.el.querySelectorAll<HTMLButtonElement>('[data-quick-launch]').forEach((btn) => {
      btn.addEventListener('click', () => {
        this.whisker.close();
        this.closePopovers();
        const target = btn.dataset.quickLaunch;
        if (target === 'show-desktop') {
          this.wm.toggleShowDesktop();
        } else if (target) {
          this.osGetter().openApp(target as AppId);
        }
      });
    });

    // Workspace Switcher
    this.wsBtns.forEach((btn, ws) => {
      btn.addEventListener('click', () => {
        this.whisker.close();
        this.closePopovers();
        this.wm.setWorkspace(ws);
      });
    });

    // Sparkline -> Open Task Manager
    this.el.querySelector<HTMLButtonElement>('#kali-tray-sparkline-btn')!.addEventListener('click', () => {
      this.whisker.close();
      this.closePopovers();
      this.osGetter().openApp('task-manager');
    });

    // KaliAI Status Pill -> Open KaliAI WebGPU Copilot
    this.aiBtnEl.addEventListener('click', () => {
      this.whisker.close();
      this.closePopovers();
      this.osGetter().openApp('kali-ai');
    });

    // Network Activity Indicator -> Toggle Quick Network Status Popover (Shift+Click opens Network Hub)
    this.netBtnEl.addEventListener('click', (e) => {
      e.stopPropagation();
      this.whisker.close();
      if (e.shiftKey) {
        this.closePopovers();
        this.osGetter().openApp('net-hub');
        return;
      }
      const willOpen = this.netPopoverEl.hidden;
      this.closePopovers();
      if (willOpen) {
        this.renderNetPopover();
        this.netPopoverEl.hidden = false;
        this.netBtnEl.classList.add('is-active');
      }
    });
    this.netBtnEl.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      this.whisker.close();
      this.closePopovers();
      this.osGetter().openApp('net-hub');
    });

    // Kernel Status Pill -> Toggle Kernel Telemetry Popover
    this.kernelBtnEl.addEventListener('click', (e) => {
      e.stopPropagation();
      this.whisker.close();
      const willOpen = this.kernelPopoverEl.hidden;
      this.closePopovers();
      if (willOpen) {
        this.renderKernelPopover();
        this.kernelPopoverEl.hidden = false;
        this.kernelBtnEl.classList.add('is-active');
      }
    });

    // Kali Undercover Toggle
    this.undercoverBtnEl.addEventListener('click', () => {
      this.whisker.close();
      this.closePopovers();
      this.undercover.toggle();
    });

    this.undercover.onChange((isUnder) => {
      this.undercoverBtnEl.classList.toggle('is-active', isUnder);
      this.undercoverBtnEl.setAttribute('aria-pressed', String(isUnder));
      const iconEl = this.appMenuBtnEl.querySelector<HTMLElement>('.kali-app-menu-icon')!;
      const labelEl = this.appMenuBtnEl.querySelector<HTMLElement>('.kali-app-menu-label')!;
      if (isUnder) {
        iconEl.innerHTML = KALI_ICONS.officeGrid;
        labelEl.textContent = 'Office Apps';
      } else {
        iconEl.innerHTML = KALI_ICONS.kaliDragon;
        labelEl.textContent = 'Applications';
      }
      this.drawSparkline();
    });

    // Clock & Session Menu
    this.clockBtnEl.addEventListener('click', (e) => {
      e.stopPropagation();
      this.whisker.close();
      const willOpen = this.sessionPopoverEl.hidden;
      this.closePopovers();
      if (willOpen) {
        this.sessionPopoverEl.hidden = false;
        this.clockBtnEl.classList.add('is-active');
      }
    });

    this.sessionPopoverEl.querySelectorAll<HTMLButtonElement>('[data-session-action]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const action = btn.dataset.sessionAction;
        this.closePopovers();
        if (action === 'export-vfs') {
          this.exportVfsSnapshot();
        } else if (action === 'import-vfs') {
          this.snapshotInputEl.value = '';
          this.snapshotInputEl.click();
        } else if (action === 'reset-vfs') {
          await this.kernel.resetVfs();
          this.osGetter().notify('VFS Factory Reset', 'In-memory POSIX filesystem restored to default Kali state.', 'success');
        } else if (action === 'lock-reboot') {
          this.onLockRequest();
        }
      });
    });

    this.snapshotInputEl.addEventListener('change', async () => {
      const file = this.snapshotInputEl.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const ok = this.kernel.importSnapshot(text);
        if (ok) {
          this.osGetter().notify('Snapshot Imported', `Restored VFS snapshot from ${file.name}.`, 'success');
        } else {
          this.osGetter().notify('Import Failed', 'Invalid VFS snapshot format.', 'error');
        }
      } catch (err) {
        this.osGetter().notify('Import Error', String(err), 'error');
      }
    });

    // Listen to WindowManager changes
    this.wm.onChange(() => {
      this.renderWindowTabs();
    });

    // Listen to Network Packets & x86 VM Net Router Status for live cyan blink & eth0 mode label
    this.unsubPackets = this.kernel.onPacketsChanged(() => {
      this.triggerNetworkBlink();
    });

    this.unsubNetStatus = this.hwVm.onNetStatusChange((status: NetRouterStatus) => {
      this.netLabelEl.textContent = formatEth0TrayLabel(status.mode);
      this.triggerNetworkBlink();
      if (!this.netPopoverEl.hidden) {
        this.renderNetPopover();
      }
    });

    this.unsubAiStatus = this.ai.onStatusChange((status: AiRuntimeStatus) => {
      this.updateAiTrayPill(status);
      if (!this.kernelPopoverEl.hidden) {
        this.renderKernelPopover();
      }
    });
  }

  private updateAiTrayPill(status: AiRuntimeStatus): void {
    this.aiLabelEl.textContent = formatAiTrayLabel(status);

    switch (status.state) {
      case 'idle':
        this.aiLedEl.style.background = '#60738e';
        this.aiLedEl.style.boxShadow = 'none';
        this.aiBtnEl.style.borderColor = '';
        this.aiBtnEl.style.color = '';
        break;
      case 'probing':
      case 'downloading':
      case 'loading':
        this.aiLedEl.style.background = '#f5a623';
        this.aiLedEl.style.boxShadow = '0 0 6px rgba(245, 166, 35, 0.75)';
        this.aiBtnEl.style.borderColor = 'rgba(245, 166, 35, 0.45)';
        this.aiBtnEl.style.color = '#ffc25c';
        break;
      case 'ready':
        this.aiLedEl.style.background = '#2ec27e';
        this.aiLedEl.style.boxShadow = '0 0 6px rgba(46, 194, 126, 0.75)';
        this.aiBtnEl.style.borderColor = 'rgba(24, 196, 230, 0.38)';
        this.aiBtnEl.style.color = '#7be8ff';
        break;
      case 'generating':
        this.aiLedEl.style.background = '#18c4e6';
        this.aiLedEl.style.boxShadow = '0 0 8px #18c4e6';
        this.aiBtnEl.style.borderColor = 'rgba(24, 196, 230, 0.65)';
        this.aiBtnEl.style.color = '#9bf0ff';
        break;
      case 'error':
        this.aiLedEl.style.background = '#e04f5f';
        this.aiLedEl.style.boxShadow = '0 0 6px rgba(224, 79, 95, 0.75)';
        this.aiBtnEl.style.borderColor = 'rgba(224, 79, 95, 0.45)';
        this.aiBtnEl.style.color = '#ff7a88';
        break;
    }

    const modelDesc = status.loadedModelLabel || status.loadedModelId || 'No model loaded';
    const backendDesc = status.computeBackendLabel || 'WebGPU / Wasm SIMD';
    const speedDesc =
      status.decodeTokensPerSec > 0 ? ` • ${status.decodeTokensPerSec.toFixed(1)} tok/s` : '';
    this.aiBtnEl.title = `KaliAI (${backendDesc}) — ${modelDesc}${speedDesc} — Click to Open`;
  }

  private triggerNetworkBlink(): void {
    this.netBtnEl.classList.add('is-blinking');
    if (this.blinkTimer !== null) {
      window.clearTimeout(this.blinkTimer);
    }
    this.blinkTimer = window.setTimeout(() => {
      this.netBtnEl.classList.remove('is-blinking');
      this.blinkTimer = null;
    }, 420);
  }

  private exportVfsSnapshot(): void {
    try {
      const json = this.kernel.exportSnapshot();
      const blob = new Blob([json], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      a.href = url;
      a.download = `kali-wasm-vfs-${stamp}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      this.osGetter().notify('VFS Snapshot Exported', `Saved ${formatBytes(json.length)} JSON snapshot.`, 'success');
    } catch (err) {
      this.osGetter().notify('Snapshot Failed', String(err), 'error');
    }
  }

  private renderNetPopover(): void {
    const net = this.hwVm.getNetStatus();
    const vmIpDisplay = net.vmIp?.includes('/') ? net.vmIp : `${net.vmIp || '10.0.2.15'}/24`;
    const badgeClass = net.connected ? 'kali-badge-green' : 'kali-badge-amber';
    const stateLabel = net.connected
      ? net.relayEngine
        ? `ONLINE (${net.relayEngine})`
        : 'ONLINE'
      : 'OFFLINE';

    this.netPopoverEl.innerHTML = `
      <div class="kali-popover-title">
        <span>eth0 Virtual NIC &amp; Tunnel</span>
        <span class="kali-badge ${badgeClass}">${stateLabel}</span>
      </div>
      <div class="kali-kv-grid">
        <span class="kali-kv-key">Active Backend</span>
        <span class="kali-kv-val">${formatNetBackendFull(net.mode)}</span>
        <span class="kali-kv-key">x86 VM IP (eth0)</span>
        <span class="kali-kv-val">${vmIpDisplay}</span>
        <span class="kali-kv-key">Gateway / DNS</span>
        <span class="kali-kv-val">${net.gatewayIp || '10.0.2.2'} • ${net.dnsIp || '10.0.2.3'}</span>
        <span class="kali-kv-key">Cyber Range L3</span>
        <span class="kali-kv-val">10.13.37.2/24</span>
        <span class="kali-kv-key">TX / RX Frames</span>
        <span class="kali-kv-val">${net.txFrames} / ${net.rxFrames} (${formatBytes(net.txBytes + net.rxBytes)})</span>
        <span class="kali-kv-key">Flows / L2 Peers</span>
        <span class="kali-kv-val">${net.activeTcpFlows} TCP • ${net.broadcastPeers} peers</span>
      </div>
      <div class="kali-net-popover-actions">
        <button type="button" class="kali-btn kali-btn-sm" id="kali-net-open-shark">
          KaliShark
        </button>
        <button type="button" class="kali-btn kali-btn-sm" id="kali-net-open-vm">
          x86 VM
        </button>
        <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" id="kali-net-open-hub">
          Network Hub
        </button>
      </div>
    `;

    this.netPopoverEl.querySelector<HTMLButtonElement>('#kali-net-open-shark')?.addEventListener('click', () => {
      this.closePopovers();
      this.osGetter().openApp('kali-shark');
    });
    this.netPopoverEl.querySelector<HTMLButtonElement>('#kali-net-open-vm')?.addEventListener('click', () => {
      this.closePopovers();
      this.osGetter().openApp('linux-vm');
    });
    this.netPopoverEl.querySelector<HTMLButtonElement>('#kali-net-open-hub')?.addEventListener('click', () => {
      this.closePopovers();
      this.osGetter().openApp('net-hub');
    });
  }

  private renderKernelPopover(): void {
    const stats = this.kernel.getStats();
    const totalWasmBytes = (stats.wasmMemoryBytes || 0) + (this.sec.wasmMemoryBytes || 0);
    const secPages = Math.ceil((this.sec.wasmMemoryBytes || 0) / 65536);
    const vmState = this.hwVm.state.toUpperCase();

    this.kernelPopoverEl.innerHTML = `
      <div class="kali-popover-title">
        <span>Microkernel Telemetry</span>
        <span class="kali-badge kali-badge-cyan">${stats.arch || 'wasm32'}</span>
      </div>
      <div class="kali-kv-grid">
        <span class="kali-kv-key">Kernel Release</span>
        <span class="kali-kv-val">${stats.kernelVersion || '6.12.8-kali-wasm'}</span>
        <span class="kali-kv-key">Hardware x86 VM</span>
        <span class="kali-kv-val">Linux 6.8.12 (${vmState})</span>
        <span class="kali-kv-key">VFS Inodes</span>
        <span class="kali-kv-val">${stats.vfsTotalNodes} nodes (${formatBytes(stats.vfsUsedBytes)})</span>
        <span class="kali-kv-key">Wasm Linear Pages</span>
        <span class="kali-kv-val">${stats.wasmPages + secPages} pages (64 KiB/pg)</span>
        <span class="kali-kv-key">Total Wasm Heap</span>
        <span class="kali-kv-val">${formatBytes(totalWasmBytes)}</span>
        <span class="kali-kv-key">Active Tasks</span>
        <span class="kali-kv-val">${stats.processCount} procs • ${stats.packetCount} pkts</span>
        <span class="kali-kv-key">Uptime</span>
        <span class="kali-kv-val">${formatUptime(stats.uptimeSec)}</span>
      </div>
      <div style="margin-top: 10px; display: flex; gap: 6px; justify-content: flex-end;">
        <button type="button" class="kali-btn kali-btn-sm" id="kali-kernel-open-vm">
          x86 Linux VM
        </button>
        <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" id="kali-kernel-open-tm">
          Open Task Manager
        </button>
      </div>
    `;

    this.kernelPopoverEl.querySelector<HTMLButtonElement>('#kali-kernel-open-vm')?.addEventListener('click', () => {
      this.closePopovers();
      this.osGetter().openApp('linux-vm');
    });
    this.kernelPopoverEl.querySelector<HTMLButtonElement>('#kali-kernel-open-tm')?.addEventListener('click', () => {
      this.closePopovers();
      this.osGetter().openApp('task-manager');
    });
  }

  private renderWindowTabs(): void {
    const activeWs = this.wm.getActiveWorkspace();
    const snapshots = this.wm.getSnapshots();

    // Update Workspace buttons
    this.wsBtns.forEach((btn, ws) => {
      btn.classList.toggle('is-active', ws === activeWs);
      const hasWins = snapshots.some((w) => w.workspace === ws);
      btn.classList.toggle('has-windows', hasWins);
    });

    // Render Taskbar Tabs for current workspace
    this.taskbarEl.innerHTML = '';
    const wsWindows = snapshots.filter((w) => w.workspace === activeWs);

    for (const win of wsWindows) {
      const tab = document.createElement('div');
      tab.className = 'kali-taskbar-tab';
      if (win.focused) tab.classList.add('is-focused');
      if (win.minimized) tab.classList.add('is-minimized');
      tab.dataset.taskbarWindowId = win.id;
      tab.setAttribute('role', 'button');
      tab.tabIndex = 0;
      tab.title = win.title;

      tab.innerHTML = `
        <span class="kali-taskbar-tab-icon">${win.iconSvg}</span>
        <span class="kali-taskbar-tab-title"></span>
        <button type="button" class="kali-taskbar-tab-close" aria-label="Close ${win.title}" title="Close">×</button>
      `;
      tab.querySelector<HTMLElement>('.kali-taskbar-tab-title')!.textContent = win.title;

      tab.addEventListener('click', (e) => {
        if ((e.target as HTMLElement).closest('.kali-taskbar-tab-close')) return;
        this.wm.toggleTaskbarWindow(win.id);
      });

      tab.addEventListener('auxclick', (e) => {
        if (e.button === 1) {
          e.preventDefault();
          this.wm.closeWindow(win.id);
        }
      });

      tab.querySelector<HTMLButtonElement>('.kali-taskbar-tab-close')!.addEventListener('click', (e) => {
        e.stopPropagation();
        this.wm.closeWindow(win.id);
      });

      this.taskbarEl.appendChild(tab);
    }
  }

  private startTelemetryLoops(): void {
    const updateClock = () => {
      const now = new Date();
      const timeStr = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
      const dateStr = now.toLocaleDateString([], { month: 'short', day: 'numeric' });
      this.clockBtnEl.textContent = `${dateStr}  ${timeStr}`;
    };
    updateClock();
    this.clockTimer = window.setInterval(updateClock, 10000);

    const sampleTelemetry = () => {
      try {
        const stats = this.kernel.getStats();
        const procs = this.kernel.listProcesses();
        const cpuSum = procs.reduce((acc, p) => acc + (p.cpuPct || 0), 0);
        const cpuNormalized = Math.min(96, Math.max(5, cpuSum + ((stats.uptimeSec % 3) * 1.5)));

        const totalMemBytes = (stats.wasmMemoryBytes || 0) + (this.sec.wasmMemoryBytes || 0);
        const memNormalized = Math.min(95, Math.max(12, (totalMemBytes / (8 * 1024 * 1024)) * 100));

        this.cpuHistory.push(cpuNormalized);
        if (this.cpuHistory.length > 26) this.cpuHistory.shift();

        this.memHistory.push(memNormalized);
        if (this.memHistory.length > 26) this.memHistory.shift();

        if (totalMemBytes >= 1024 * 1024) {
          this.sparkLabelEl.textContent = `${(totalMemBytes / (1024 * 1024)).toFixed(1)}M`;
        } else {
          this.sparkLabelEl.textContent = `${Math.round(totalMemBytes / 1024)}K`;
        }

        const netStatus = this.hwVm.getNetStatus();
        this.netLabelEl.textContent = formatEth0TrayLabel(netStatus.mode);

        this.drawSparkline();
        if (!this.kernelPopoverEl.hidden) {
          this.renderKernelPopover();
        }
        if (!this.netPopoverEl.hidden) {
          this.renderNetPopover();
        }
      } catch {
        // Ignore transient polling error
      }
    };

    sampleTelemetry();
    this.pollTimer = window.setInterval(sampleTelemetry, 1200);
  }

  private drawSparkline(): void {
    const ctx = this.sparkCanvasEl.getContext('2d');
    if (!ctx) return;
    const w = this.sparkCanvasEl.width;
    const h = this.sparkCanvasEl.height;
    ctx.clearRect(0, 0, w, h);

    const isUnder = this.undercover.isUndercover();

    // Subtle grid line
    ctx.strokeStyle = isUnder ? 'rgba(15, 108, 189, 0.14)' : 'rgba(148, 173, 209, 0.12)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, Math.round(h / 2));
    ctx.lineTo(w, Math.round(h / 2));
    ctx.stroke();

    // Draw Wasm Heap Area (Kali Blue)
    this.plotSeries(
      ctx,
      this.memHistory,
      w,
      h,
      isUnder ? '#0f6cbd' : '#2b7de9',
      isUnder ? 'rgba(15, 108, 189, 0.18)' : 'rgba(43, 125, 233, 0.24)'
    );

    // Draw CPU Activity Line (Kali Cyan / Emerald)
    this.plotSeries(
      ctx,
      this.cpuHistory,
      w,
      h,
      isUnder ? '#038387' : '#18c4e6',
      null
    );
  }

  private plotSeries(
    ctx: CanvasRenderingContext2D,
    values: number[],
    w: number,
    h: number,
    stroke: string,
    fill: string | null
  ): void {
    if (values.length < 2) return;
    const step = w / (values.length - 1);

    ctx.beginPath();
    values.forEach((v, i) => {
      const x = i * step;
      const y = h - 2 - (Math.min(100, Math.max(0, v)) / 100) * (h - 4);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });

    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.3;
    ctx.stroke();

    if (fill) {
      ctx.lineTo(w, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    }
  }

  public destroy(): void {
    if (this.pollTimer !== null) window.clearInterval(this.pollTimer);
    if (this.clockTimer !== null) window.clearInterval(this.clockTimer);
    if (this.blinkTimer !== null) window.clearTimeout(this.blinkTimer);
    this.unsubPackets?.();
    this.unsubNetStatus?.();
    this.unsubAiStatus?.();
  }
}
