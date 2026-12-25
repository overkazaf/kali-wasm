import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  VfsEntry,
} from '../../types/os';
import { renderAnsiToHtml } from './qterminal';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatUptime(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${rem}s`;
  return `${mins}m ${rem}s`;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function parseCliArgs(raw: string): string[] {
  const args: string[] = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(raw)) !== null) {
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
}

export const taskManagerApp: AppDefinition = {
  id: 'task-manager',
  name: 'Task Manager',
  genericName: 'Xfce Task Manager & Wasm Kernel Monitor',
  description: 'Monitor Wasm linear memory, POSIX processes, WASI userland binaries & kernel dmesg ring buffer',
  categories: ['favorites', '10-system-utilities'],
  iconSvg: KALI_ICONS.taskManager,
  defaultWidth: 860,
  defaultHeight: 540,
  minWidth: 560,
  minHeight: 360,
  singleton: true,

  mount(ctx: AppLaunchContext): AppInstanceHandle {
    const { os, container } = ctx;

    let activeTab: 'processes' | 'wasi' | 'dmesg' =
      ctx.args?.tab === 'wasi'
        ? 'wasi'
        : ctx.args?.tab === 'dmesg'
          ? 'dmesg'
          : 'processes';

    let selectedWasmPath = '';
    let dmesgFilter = '';

    container.innerHTML = `
      <div class="tm-root">
        <section class="tm-metrics-grid" aria-label="Live Kernel Metrics">
          <div class="tm-metric-card">
            <span class="tm-metric-label">Kernel &amp; Uptime</span>
            <span class="tm-metric-value" data-metric="kernel-ver">6.12.8-kali-wasm</span>
            <span class="tm-metric-sub" data-metric="uptime">wasm32 • up 0m 0s</span>
          </div>

          <div class="tm-metric-card">
            <span class="tm-metric-label">Wasm Linear Memory</span>
            <span class="tm-metric-value" data-metric="wasm-mem">0 KB</span>
            <span class="tm-metric-sub" data-metric="wasm-pages">0 pages (Kernel + SecWasm)</span>
            <div class="tm-meter"><div class="tm-meter-fill" data-metric="wasm-bar" style="width:24%;"></div></div>
          </div>

          <div class="tm-metric-card">
            <span class="tm-metric-label">VFS Nodes &amp; Storage</span>
            <span class="tm-metric-value" data-metric="vfs-nodes">0 inodes</span>
            <span class="tm-metric-sub" data-metric="vfs-bytes">0 KB used in RAM</span>
          </div>

          <div class="tm-metric-card">
            <span class="tm-metric-label">Captured eth0 Packets</span>
            <span class="tm-metric-value" style="color:var(--kali-cyan);" data-metric="pkt-count">0 pkts</span>
            <span class="tm-metric-sub">10.13.37.2/24 Cyber Range</span>
          </div>
        </section>

        <nav class="kali-tabs" role="tablist">
          <button type="button" class="kali-tab is-active" data-tm-tab="processes" role="tab">
            Processes
          </button>
          <button type="button" class="kali-tab" data-tm-tab="wasi" role="tab">
            WASI Userland Launcher
          </button>
          <button type="button" class="kali-tab" data-tm-tab="dmesg" role="tab">
            Kernel dmesg
          </button>
        </nav>

        <div class="tm-view-container">
          <!-- Tab 1: Processes -->
          <div class="tm-pane" data-tm-pane="processes">
            <table class="kali-table">
              <thead>
                <tr>
                  <th>PID</th>
                  <th>USER</th>
                  <th>STATE</th>
                  <th>CPU%</th>
                  <th>MEM</th>
                  <th>COMMAND</th>
                  <th style="text-align:right;">ACTION</th>
                </tr>
              </thead>
              <tbody data-role="proc-tbody"></tbody>
            </table>
          </div>

          <!-- Tab 2: WASI Userland Launcher -->
          <div class="tm-pane" data-tm-pane="wasi" hidden>
            <div class="tm-wasi-layout">
              <aside class="tm-wasi-sidebar">
                <div style="font-size:11px;font-weight:700;color:var(--kali-text-secondary);text-transform:uppercase;">
                  Discovered WASI Binaries
                </div>
                <div data-role="wasi-list" style="display:flex;flex-direction:column;gap:6px;"></div>
              </aside>
              <div class="tm-wasi-main">
                <div class="tm-field">
                  <label for="tm-wasi-path">WASI Binary VFS Path (.wasm)</label>
                  <input type="text" id="tm-wasi-path" class="kali-input mono" data-role="wasi-path" placeholder="/usr/local/bin/wasi-sysinfo.wasm" />
                </div>
                <div class="tm-form-grid">
                  <div class="tm-field">
                    <label for="tm-wasi-args">CLI Arguments</label>
                    <input type="text" id="tm-wasi-args" class="kali-input mono" data-role="wasi-args" placeholder="--verbose --flag" />
                  </div>
                  <div class="tm-field">
                    <label for="tm-wasi-stdin">Standard Input (stdin)</label>
                    <input type="text" id="tm-wasi-stdin" class="kali-input mono" data-role="wasi-stdin" placeholder="Optional stdin payload..." />
                  </div>
                </div>
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
                  <button type="button" class="kali-btn kali-btn-primary" id="tm-exec-wasi-btn" data-action="exec-wasi">
                    Execute WASI Binary
                  </button>
                  <span class="kali-badge" data-role="wasi-exit-badge">Ready (wasi_snapshot_preview1)</span>
                </div>
                <div class="tm-console-box" data-role="wasi-output">Select a compiled .wasm binary on the left and click "Execute WASI Binary".</div>
              </div>
            </div>
          </div>

          <!-- Tab 3: Kernel dmesg -->
          <div class="tm-pane" data-tm-pane="dmesg" hidden>
            <div class="kali-toolbar">
              <input
                type="search"
                class="kali-input mono"
                data-role="dmesg-filter"
                style="flex:1;height:26px;"
                placeholder="Filter kernel ring buffer (wasm, eth0, vfs, wasi...)"
              />
              <button type="button" class="kali-btn kali-btn-sm" data-action="refresh-dmesg">Refresh</button>
            </div>
            <div class="tm-dmesg-view" data-role="dmesg-box"></div>
          </div>
        </div>
      </div>
    `;

    const kernelVerEl = container.querySelector<HTMLElement>('[data-metric="kernel-ver"]')!;
    const uptimeEl = container.querySelector<HTMLElement>('[data-metric="uptime"]')!;
    const wasmMemEl = container.querySelector<HTMLElement>('[data-metric="wasm-mem"]')!;
    const wasmPagesEl = container.querySelector<HTMLElement>('[data-metric="wasm-pages"]')!;
    const wasmBarEl = container.querySelector<HTMLElement>('[data-metric="wasm-bar"]')!;
    const vfsNodesEl = container.querySelector<HTMLElement>('[data-metric="vfs-nodes"]')!;
    const vfsBytesEl = container.querySelector<HTMLElement>('[data-metric="vfs-bytes"]')!;
    const pktCountEl = container.querySelector<HTMLElement>('[data-metric="pkt-count"]')!;

    const procTbodyEl = container.querySelector<HTMLElement>('[data-role="proc-tbody"]')!;
    const wasiListEl = container.querySelector<HTMLElement>('[data-role="wasi-list"]')!;
    const wasiPathInputEl = container.querySelector<HTMLInputElement>('[data-role="wasi-path"]')!;
    const wasiArgsInputEl = container.querySelector<HTMLInputElement>('[data-role="wasi-args"]')!;
    const wasiStdinInputEl = container.querySelector<HTMLInputElement>('[data-role="wasi-stdin"]')!;
    const wasiExecBtnEl = container.querySelector<HTMLButtonElement>('[data-action="exec-wasi"]')!;
    const wasiExitBadgeEl = container.querySelector<HTMLElement>('[data-role="wasi-exit-badge"]')!;
    const wasiOutputEl = container.querySelector<HTMLElement>('[data-role="wasi-output"]')!;
    const dmesgFilterEl = container.querySelector<HTMLInputElement>('[data-role="dmesg-filter"]')!;
    const dmesgBoxEl = container.querySelector<HTMLElement>('[data-role="dmesg-box"]')!;

    const switchTab = (next: 'processes' | 'wasi' | 'dmesg') => {
      activeTab = next;
      container.querySelectorAll<HTMLButtonElement>('[data-tm-tab]').forEach((btn) => {
        btn.classList.toggle('is-active', btn.dataset.tmTab === next);
      });
      container.querySelectorAll<HTMLElement>('[data-tm-pane]').forEach((pane) => {
        pane.hidden = pane.dataset.tmPane !== next;
      });

      if (next === 'processes') renderProcesses();
      else if (next === 'wasi') discoverWasiBinaries();
      else if (next === 'dmesg') renderDmesg();
    };

    const updateMetrics = () => {
      const stats = os.kernel.getStats();
      const kernBytes = stats.wasmMemoryBytes || 0;
      const secBytes = os.sec.wasmMemoryBytes || 0;
      const totalWasm = kernBytes + secBytes;
      const kernPages = stats.wasmPages || Math.ceil(kernBytes / 65536);
      const secPages = Math.ceil(secBytes / 65536);
      const totalPages = kernPages + secPages;

      kernelVerEl.textContent = stats.kernelVersion || '6.12.8-kali-wasm';
      uptimeEl.textContent = `${stats.arch || 'wasm32'} • up ${formatUptime(stats.uptimeSec)}`;
      wasmMemEl.textContent = `${Math.round(totalWasm / 1024)} KB (${formatBytes(totalWasm)})`;
      wasmPagesEl.textContent = `${totalPages} pages (${kernPages} kern + ${secPages} sec)`;
      wasmBarEl.style.width = `${Math.min(96, Math.max(12, Math.round((totalWasm / (8 * 1024 * 1024)) * 100)))}%`;
      vfsNodesEl.textContent = `${stats.vfsTotalNodes} inodes`;
      vfsBytesEl.textContent = `${formatBytes(stats.vfsUsedBytes)} stored in VFS`;
      pktCountEl.textContent = `${stats.packetCount} packets`;
    };

    const renderProcesses = () => {
      const procs = os.kernel.listProcesses() || [];
      procTbodyEl.innerHTML = '';

      for (const p of procs) {
        const tr = document.createElement('tr');
        const stateBadge =
          p.state === 'R'
            ? '<span class="kali-badge kali-badge-green">R (Run)</span>'
            : p.state === 'Z'
              ? '<span class="kali-badge kali-badge-red">Z (Zomb)</span>'
              : '<span class="kali-badge kali-badge-blue">S (Sleep)</span>';

        const isInit = p.pid <= 1;
        tr.innerHTML = `
          <td class="mono">${p.pid}</td>
          <td class="mono" style="color:${p.uid === 0 ? '#ff7a88' : 'var(--kali-cyan)'};">${escapeHtml(p.user)}</td>
          <td>${stateBadge}</td>
          <td class="mono">${p.cpuPct.toFixed(1)}%</td>
          <td class="mono">${p.memKb} KB</td>
          <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(p.command)}</td>
          <td style="text-align:right;">
            <button
              type="button"
              class="kali-btn kali-btn-sm kali-btn-danger"
              data-kill-pid="${p.pid}"
              ${isInit ? 'disabled title="PID 1 init cannot be killed"' : `title="Send SIGKILL to PID ${p.pid}"`}
            >
              Kill
            </button>
          </td>
        `;

        const killBtn = tr.querySelector<HTMLButtonElement>('[data-kill-pid]');
        killBtn?.addEventListener('click', () => {
          const ok = os.kernel.killProcess(p.pid, 9);
          if (ok) {
            os.notify('Process Terminated', `Sent SIGKILL (9) to PID ${p.pid} (${p.command}).`, 'info');
            renderProcesses();
            updateMetrics();
          } else {
            os.notify('Operation Denied', `Kernel protected process PID ${p.pid}.`, 'warn');
          }
        });

        procTbodyEl.appendChild(tr);
      }
    };

    const discoverWasiBinaries = () => {
      const scanDirs = ['/usr/local/bin', '/opt/samples', '/home/kali/Desktop', '/home/kali'];
      const found: VfsEntry[] = [];
      const seen = new Set<string>();

      for (const dir of scanDirs) {
        const items = os.kernel.listDir(dir) || [];
        for (const item of items) {
          if (item.kind === 'file' && item.name.toLowerCase().endsWith('.wasm') && !seen.has(item.path)) {
            seen.add(item.path);
            found.push(item);
          }
        }
      }

      if (!selectedWasmPath && found.length > 0) {
        selectedWasmPath = found[0].path;
        wasiPathInputEl.value = selectedWasmPath;
      }

      wasiListEl.innerHTML = '';
      if (found.length === 0) {
        wasiListEl.innerHTML = `<div style="font-size:11.5px;color:var(--kali-text-muted);">No .wasm files found in /usr/local/bin or Desktop. Drop any WASI .wasm binary onto the Desktop!</div>`;
        return;
      }

      for (const entry of found) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'tm-wasi-item';
        if (entry.path === selectedWasmPath) btn.classList.add('is-selected');
        btn.dataset.wasmPath = entry.path;
        btn.innerHTML = `
          <span class="tm-wasi-item-name">${escapeHtml(entry.name)}</span>
          <span class="tm-wasi-item-path">${escapeHtml(entry.path)} (${formatBytes(entry.size)})</span>
        `;
        btn.addEventListener('click', () => {
          selectedWasmPath = entry.path;
          wasiPathInputEl.value = entry.path;
          discoverWasiBinaries();
        });
        wasiListEl.appendChild(btn);
      }
    };

    const executeSelectedWasi = async () => {
      const wasmPath = wasiPathInputEl.value.trim();
      if (!wasmPath) {
        os.notify('Missing Binary Path', 'Select or enter a VFS .wasm binary path.', 'warn');
        return;
      }

      const args = parseCliArgs(wasiArgsInputEl.value.trim());
      const stdin = wasiStdinInputEl.value;

      wasiExecBtnEl.disabled = true;
      wasiExitBadgeEl.className = 'kali-badge kali-badge-cyan';
      wasiExitBadgeEl.textContent = 'Running WASI...';
      wasiOutputEl.textContent = `[*] Spawning WASI instance: ${wasmPath} ${args.join(' ')} ...\n`;

      try {
        const res = await os.kernel.runWasiBinary(wasmPath, args, stdin, '/home/kali');
        const ok = res.exitCode === 0;
        wasiExitBadgeEl.className = ok
          ? 'kali-badge kali-badge-green'
          : 'kali-badge kali-badge-red';
        wasiExitBadgeEl.textContent = `Exit Code: ${res.exitCode}`;

        let html = '';
        if (res.stdout) {
          html += `<div>${renderAnsiToHtml(res.stdout)}</div>`;
        }
        if (res.stderr) {
          html += `<div style="color:var(--kali-red);margin-top:4px;">${renderAnsiToHtml(res.stderr)}</div>`;
        }
        if (!res.stdout && !res.stderr) {
          html = `<span style="color:var(--kali-text-muted);">(WASI process completed with no stdout/stderr output)</span>`;
        }
        wasiOutputEl.innerHTML = html;
      } catch (err) {
        wasiExitBadgeEl.className = 'kali-badge kali-badge-red';
        wasiExitBadgeEl.textContent = 'Trap / Error';
        wasiOutputEl.innerHTML = `<span style="color:var(--kali-red);">WASI Execution Error: ${escapeHtml(String(err))}</span>`;
      } finally {
        wasiExecBtnEl.disabled = false;
        updateMetrics();
      }
    };

    const renderDmesg = () => {
      const lines = os.kernel.getDmesg() || [];
      const filtered = dmesgFilter
        ? lines.filter((l) => l.toLowerCase().includes(dmesgFilter))
        : lines;

      if (filtered.length === 0) {
        dmesgBoxEl.innerHTML = `<div style="color:var(--kali-text-muted);">No dmesg entries match filter "${escapeHtml(dmesgFilter)}".</div>`;
        return;
      }

      dmesgBoxEl.innerHTML = filtered
        .map((line) => {
          const m = line.match(/^(\[\s*[0-9.]+\])(.*)$/);
          if (m) {
            const ts = escapeHtml(m[1]);
            const body = renderAnsiToHtml(m[2]);
            return `<div class="tm-dmesg-line"><span style="color:var(--kali-green);">${ts}</span>${body}</div>`;
          }
          return `<div class="tm-dmesg-line">${renderAnsiToHtml(line)}</div>`;
        })
        .join('');
      dmesgBoxEl.scrollTop = dmesgBoxEl.scrollHeight;
    };

    // Wire Tab Switchers
    container.querySelectorAll<HTMLButtonElement>('[data-tm-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const next = btn.dataset.tmTab as 'processes' | 'wasi' | 'dmesg';
        switchTab(next);
      });
    });

    wasiExecBtnEl.addEventListener('click', () => {
      void executeSelectedWasi();
    });

    dmesgFilterEl.addEventListener('input', () => {
      dmesgFilter = dmesgFilterEl.value.trim().toLowerCase();
      renderDmesg();
    });

    container.querySelector<HTMLButtonElement>('[data-action="refresh-dmesg"]')!.addEventListener('click', () => {
      renderDmesg();
    });

    // Live polling & VFS watcher
    updateMetrics();
    switchTab(activeTab);

    const timer = window.setInterval(() => {
      updateMetrics();
      if (activeTab === 'processes') {
        renderProcesses();
      }
    }, 1500);

    const unsubVfs = os.kernel.onVfsChanged(() => {
      updateMetrics();
      if (activeTab === 'wasi') {
        discoverWasiBinaries();
      }
    });

    return {
      destroy() {
        window.clearInterval(timer);
        unsubVfs();
      },
    };
  },
};
