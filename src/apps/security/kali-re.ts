import type {
  AppDefinition,
  AppLaunchContext,
  BinaryAnalysisReport,
  BinarySymbolInfo,
  DisasmInstruction,
} from '../../types/os';
import {
  KALI_RE_ICON,
  UI_ICONS,
  copyTextToClipboard,
  escapeHtml,
  formatByteSize,
  hexStringToBytes,
  renderHexRowsHtml,
} from './icons';

type ReTabId = 'disasm' | 'sections' | 'strings' | 'hex';
type DisasmQuickFilter = 'all' | 'calls' | 'jumps' | 'xrefs';

const HEX_ROWS_PER_PAGE = 256; // 4,096 bytes per page for instant 60fps DOM updates
const DISASM_PAGE_LIMIT = 1500;

function normalizeHexAddr(addr: string): string {
  const stripped = addr.trim().toLowerCase().replace(/^0x/, '').replace(/^0+/, '');
  return stripped || '0';
}

function parseHexOrDecOffset(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const val = trimmed.toLowerCase().startsWith('0x')
    ? parseInt(trimmed.slice(2), 16)
    : /^[0-9a-fA-F]+$/.test(trimmed) && /[a-fA-F]/.test(trimmed)
      ? parseInt(trimmed, 16)
      : parseInt(trimmed, 10);
  return Number.isFinite(val) && val >= 0 ? val : null;
}

function classifyMnemonic(mnemonic: string): string {
  const m = mnemonic.trim().toLowerCase();
  if (m.startsWith('call')) return 'mnem-call';
  if (m.startsWith('j') || m.startsWith('loop')) return 'mnem-jump';
  if (
    m.startsWith('ret') ||
    m === 'leave' ||
    m === 'syscall' ||
    m === 'sysenter' ||
    m === 'int' ||
    m === 'int3' ||
    m === 'ud2' ||
    m === 'hlt'
  ) {
    return 'mnem-ret';
  }
  if (
    m.startsWith('xor') ||
    m.startsWith('cmp') ||
    m.startsWith('test') ||
    m.startsWith('and') ||
    m.startsWith('or') ||
    m.startsWith('add') ||
    m.startsWith('sub') ||
    m.startsWith('shl') ||
    m.startsWith('shr') ||
    m.startsWith('sar') ||
    m.startsWith('imul') ||
    m.startsWith('idiv')
  ) {
    return 'mnem-alu';
  }
  if (
    m.startsWith('lea') ||
    m.startsWith('mov') ||
    m.startsWith('push') ||
    m.startsWith('pop') ||
    m === 'nop' ||
    m === 'endbr64' ||
    m.startsWith('cmov')
  ) {
    return 'mnem-data';
  }
  return 'mnem-other';
}

interface DiscoveredTargets {
  samples: string[];
  wasi: string[];
  desktop: string[];
}

export function createKaliReApp(): AppDefinition {
  return {
    id: 'kali-re',
    name: 'KaliRE Binary Lab',
    genericName: 'ELF64 & Wasm Reverse Engineering Suite',
    description:
      'Inspect ELF64 & WebAssembly binaries: x86_64 disassembly, checksec hardening, section entropy, strings & synchronized hex viewer.',
    categories: ['favorites', '07-reverse-engineering'],
    iconSvg: KALI_RE_ICON,
    defaultWidth: 980,
    defaultHeight: 620,
    minWidth: 740,
    minHeight: 460,

    mount(ctx: AppLaunchContext) {
      const { os, container, setTitle } = ctx;
      let destroyed = false;

      const initialArgPath =
        typeof ctx.args?.filePath === 'string'
          ? ctx.args.filePath
          : typeof ctx.args?.path === 'string'
            ? ctx.args.path
            : '/opt/samples/vault_auth.elf';

      let currentPath = initialArgPath;
      let currentBytes: Uint8Array = new Uint8Array(0);
      let report: BinaryAnalysisReport | null = null;

      let activeTab: ReTabId = 'disasm';
      let symbolFilter = '';
      let selectedSymbolAddr = '';
      let selectedInstAddr = '';
      let selectedInstOffset = -1;

      let disasmSearch = '';
      let disasmQuickFilter: DisasmQuickFilter = 'all';
      let disasmShowAll = false;

      let stringFilter = '';
      let hexPage = 0;
      let hexHighlightOffset = -1;
      let hexHighlightLen = 1;
      let hexLastSearchIdx = -1;

      let wasiArgsInput = '';
      let wasiStdinInput = '';
      let wasiOutputText = '';
      let wasiRunning = false;

      container.innerHTML = `
        <div class="sec-workbench kalire-root">
          <div class="sec-toolbar">
            <span class="sec-label">Target</span>
            <select class="kali-select mono" data-role="target-select" style="min-width:255px;max-width:340px;"></select>
            <button class="kali-btn kali-btn-sm" data-role="reload-btn" title="Re-read & analyze from VFS">Reload</button>
            <div class="sec-toolbar-divider"></div>
            <button class="kali-btn kali-btn-primary kali-btn-sm" data-role="upload-btn">
              ${UI_ICONS.upload}
              <span>Upload Host Binary (.elf/.wasm)</span>
            </button>
            <button
              type="button"
              id="kalire-ask-ai-btn"
              class="kali-btn kali-btn-sm sec-btn-cyan"
              data-role="ask-ai-btn"
              title="Decompile &amp; audit loaded binary with local WebGPU / Wasm SIMD AI"
              style="border-color:rgba(24,196,230,0.55);background:linear-gradient(180deg,rgba(24,196,230,0.2) 0%,rgba(43,125,233,0.16) 100%);color:#7be8ff;font-weight:600;"
            >
              ${UI_ICONS.bolt}
              <span>Explain with WebGPU AI</span>
            </button>
            <input type="file" class="sr-only" data-role="file-input" accept=".elf,.wasm,.bin,.so,.o,*/*" />
            <div class="sec-spacer"></div>
            <button class="kali-btn kali-btn-sm sec-btn-cyan" data-role="open-terminal-checksec" title="Run checksec & strings in QTerminal">
              ${UI_ICONS.terminal}
              <span>CLI Inspect</span>
            </button>
          </div>

          <div class="sec-body-row">
            <!-- Left 250px Inspection Rail -->
            <aside class="kalire-rail">
              <div class="kalire-rail-block" data-role="summary-card"></div>
              <div class="kalire-rail-block" data-role="checksec-card"></div>
              <div class="kalire-symbols-wrap">
                <div class="sec-section-title" style="margin-bottom:5px;">
                  <span>Functions &amp; Symbols</span>
                  <span class="kali-badge" data-role="sym-count">0</span>
                </div>
                <input
                  type="text"
                  class="kali-input mono"
                  data-role="sym-filter"
                  placeholder="Filter symbols..."
                  style="width:100%;padding:4px 7px;font-size:11px;"
                />
                <div class="kalire-symbols-list" data-role="sym-list"></div>
              </div>
            </aside>

            <!-- Right Main Workspace -->
            <section class="sec-body-col">
              <div class="kali-tabs" data-role="tabs-bar">
                <button class="kali-tab is-active" data-tab="disasm">Disassembly (.text / Wasm)</button>
                <button class="kali-tab" data-tab="sections">Sections &amp; Entropy</button>
                <button class="kali-tab" data-tab="strings">Strings</button>
                <button class="kali-tab" data-tab="hex">Hex View</button>
              </div>
              <div class="sec-body-col" data-role="main-pane"></div>
            </section>
          </div>

          <div class="sec-statusbar" data-role="statusbar">
            <div class="sec-statusbar-items" data-role="status-left">Ready</div>
            <div class="sec-statusbar-items" data-role="status-right">KaliRE Engine • Rust Wasm</div>
          </div>
        </div>
      `;

      const targetSelect = container.querySelector('[data-role="target-select"]') as HTMLSelectElement;
      const reloadBtn = container.querySelector('[data-role="reload-btn"]') as HTMLButtonElement;
      const uploadBtn = container.querySelector('[data-role="upload-btn"]') as HTMLButtonElement;
      const askAiBtn = container.querySelector('#kalire-ask-ai-btn') as HTMLButtonElement;
      const fileInput = container.querySelector('[data-role="file-input"]') as HTMLInputElement;
      const cliInspectBtn = container.querySelector('[data-role="open-terminal-checksec"]') as HTMLButtonElement;
      const summaryCard = container.querySelector('[data-role="summary-card"]') as HTMLElement;
      const checksecCard = container.querySelector('[data-role="checksec-card"]') as HTMLElement;
      const symCountEl = container.querySelector('[data-role="sym-count"]') as HTMLElement;
      const symFilterInput = container.querySelector('[data-role="sym-filter"]') as HTMLInputElement;
      const symListEl = container.querySelector('[data-role="sym-list"]') as HTMLElement;
      const tabsBar = container.querySelector('[data-role="tabs-bar"]') as HTMLElement;
      const mainPane = container.querySelector('[data-role="main-pane"]') as HTMLElement;
      const statusLeft = container.querySelector('[data-role="status-left"]') as HTMLElement;
      const statusRight = container.querySelector('[data-role="status-right"]') as HTMLElement;

      function discoverBinaries(): DiscoveredTargets {
        const samplesSet = new Set<string>([
          '/opt/samples/vault_auth.elf',
          '/opt/samples/crackme_xor.elf',
          '/opt/samples/vuln_stack.elf',
        ]);
        try {
          for (const entry of os.kernel.listDir('/opt/samples')) {
            if (entry.kind === 'file') samplesSet.add(entry.path);
          }
        } catch {
          // Directory may not exist yet
        }

        const wasiList: string[] = [];
        try {
          for (const entry of os.kernel.listDir('/usr/local/bin')) {
            if (entry.kind === 'file' && (entry.name.endsWith('.wasm') || entry.isBinary)) {
              wasiList.push(entry.path);
            }
          }
        } catch {
          // Ignore
        }

        const desktopList: string[] = [];
        try {
          for (const entry of os.kernel.listDir('/home/kali/Desktop')) {
            if (
              entry.kind === 'file' &&
              (entry.isBinary || /\.(elf|wasm|bin|so|o|exe|out)$/i.test(entry.name))
            ) {
              desktopList.push(entry.path);
            }
          }
        } catch {
          // Ignore
        }

        return {
          samples: Array.from(samplesSet).sort(),
          wasi: wasiList.sort(),
          desktop: desktopList.sort(),
        };
      }

      function refreshTargetSelector(): void {
        const discovered = discoverBinaries();
        const allKnown = new Set([
          ...discovered.samples,
          ...discovered.wasi,
          ...discovered.desktop,
        ]);

        let html = '';
        if (!allKnown.has(currentPath) && currentPath) {
          html += `<optgroup label="Active Path"><option value="${escapeHtml(currentPath)}">${escapeHtml(currentPath)}</option></optgroup>`;
        }
        if (discovered.samples.length > 0) {
          html += `<optgroup label="ELF64 Targets (/opt/samples)">${discovered.samples
            .map((p) => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`)
            .join('')}</optgroup>`;
        }
        if (discovered.wasi.length > 0) {
          html += `<optgroup label="WASI Modules (/usr/local/bin)">${discovered.wasi
            .map((p) => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`)
            .join('')}</optgroup>`;
        }
        if (discovered.desktop.length > 0) {
          html += `<optgroup label="Desktop Binaries (/home/kali/Desktop)">${discovered.desktop
            .map((p) => `<option value="${escapeHtml(p)}">${escapeHtml(p)}</option>`)
            .join('')}</optgroup>`;
        }
        targetSelect.innerHTML = html;
        targetSelect.value = currentPath;
      }

      async function readBinaryWithFallback(vfsPath: string): Promise<Uint8Array | null> {
        const vfsBytes = os.kernel.readFileBytes(vfsPath);
        if (vfsBytes && vfsBytes.length > 0) {
          return vfsBytes;
        }
        // Seamless public asset fallback if a sample ELF or WASI binary wasn't mounted yet
        if (vfsPath.startsWith('/opt/samples/')) {
          const base = vfsPath.slice('/opt/samples/'.length);
          try {
            const resp = await fetch(`./samples/${base}`);
            if (resp.ok) {
              const arr = new Uint8Array(await resp.arrayBuffer());
              os.kernel.mkdir('/opt/samples');
              os.kernel.writeFileBytes(vfsPath, arr, 0o755);
              return arr;
            }
          } catch {
            // Ignore fetch fallback errors
          }
        }
        return null;
      }

      async function loadTargetPath(vfsPath: string): Promise<void> {
        currentPath = vfsPath;
        refreshTargetSelector();
        const bytes = await readBinaryWithFallback(vfsPath);
        if (destroyed) return;

        if (!bytes || bytes.length === 0) {
          currentBytes = new Uint8Array(0);
          report = null;
          renderAll();
          statusLeft.textContent = `Failed to read binary: ${vfsPath}`;
          return;
        }

        analyzeLoadedBytes(bytes, vfsPath);
      }

      function analyzeLoadedBytes(bytes: Uint8Array, pathLabel: string): void {
        currentPath = pathLabel;
        currentBytes = bytes;
        const filename = pathLabel.split('/').pop() || 'binary.bin';
        report = os.sec.analyzeBinary(bytes, filename);

        selectedSymbolAddr = '';
        selectedInstAddr = '';
        selectedInstOffset = -1;
        hexPage = 0;
        hexHighlightOffset = -1;
        hexHighlightLen = 1;
        hexLastSearchIdx = -1;
        disasmShowAll = false;
        wasiOutputText = '';

        // Update tab title dynamically for Wasm vs ELF
        const disasmTabBtn = tabsBar.querySelector('[data-tab="disasm"]');
        if (disasmTabBtn) {
          disasmTabBtn.textContent =
            report.format === 'WASM'
              ? 'Wasm Module & WASI'
              : `Disassembly (${report.instructions.length})`;
        }
        const sectionsTabBtn = tabsBar.querySelector('[data-tab="sections"]');
        if (sectionsTabBtn) {
          sectionsTabBtn.textContent = `Sections & Entropy (${report.sections.length})`;
        }
        const stringsTabBtn = tabsBar.querySelector('[data-tab="strings"]');
        if (stringsTabBtn) {
          stringsTabBtn.textContent = `Strings (${report.strings.length})`;
        }

        setTitle(`KaliRE Binary Lab — ${filename}`);
        refreshTargetSelector();
        renderAll();
      }

      function entropyToneClass(ent: number): { barClass: string; badgeClass: string; label: string } {
        if (ent > 7.2) {
          return { barClass: 'is-high', badgeClass: 'kali-badge-red', label: 'Packed/Enc' };
        }
        if (ent >= 6.2) {
          return { barClass: 'is-med', badgeClass: 'kali-badge-amber', label: 'Compressed' };
        }
        return { barClass: 'is-low', badgeClass: 'kali-badge-green', label: 'Normal' };
      }

      function renderSummaryCard(): void {
        if (!report) {
          summaryCard.innerHTML = `
            <div class="sec-section-title">Binary Summary</div>
            <div style="color:var(--kali-text-muted);font-size:11px;">No binary loaded</div>
          `;
          return;
        }
        const fmtBadge =
          report.format === 'WASM'
            ? 'kali-badge-cyan'
            : report.format === 'RAW'
              ? 'kali-badge-amber'
              : 'kali-badge-blue';
        const entMeta = entropyToneClass(report.overallEntropy);

        summaryCard.innerHTML = `
          <div class="sec-section-title">
            <span>Binary Summary</span>
            <span class="kali-badge ${fmtBadge}">${escapeHtml(report.format)}</span>
          </div>
          <div class="kalire-kv-grid">
            <span class="kalire-kv-key">Arch</span>
            <span class="kalire-kv-val">${escapeHtml(report.arch)} (${escapeHtml(report.endian)})</span>
            <span class="kalire-kv-key">Entry Point</span>
            <span class="kalire-kv-val">
              <a href="#" data-action="jump-entry" style="color:var(--kali-cyan);text-decoration:none;" title="Jump to entry point">
                ${escapeHtml(report.entryPoint)}
              </a>
            </span>
            <span class="kalire-kv-key">File Size</span>
            <span class="kalire-kv-val">${escapeHtml(formatByteSize(report.fileSize))}</span>
            <span class="kalire-kv-key">Entropy</span>
            <span class="kalire-kv-val">
              ${report.overallEntropy.toFixed(2)} b/B
              <span class="kali-badge ${entMeta.badgeClass}" style="padding:0 5px;font-size:9.5px;margin-left:3px;">${entMeta.label}</span>
            </span>
          </div>
          <div class="kalire-digest-row" title="MD5: ${escapeHtml(report.hashes.md5)}">
            <span class="kalire-digest-tag">MD5</span>
            <span class="kalire-digest-val selectable">${escapeHtml(report.hashes.md5)}</span>
            <button class="kalire-copy-mini" data-copy="${escapeHtml(report.hashes.md5)}" title="Copy MD5">Copy</button>
          </div>
          <div class="kalire-digest-row" title="SHA-256: ${escapeHtml(report.hashes.sha256)}">
            <span class="kalire-digest-tag">SHA256</span>
            <span class="kalire-digest-val selectable">${escapeHtml(report.hashes.sha256)}</span>
            <button class="kalire-copy-mini" data-copy="${escapeHtml(report.hashes.sha256)}" title="Copy SHA-256">Copy</button>
          </div>
        `;
      }

      function renderChecksecCard(): void {
        if (!report) {
          checksecCard.innerHTML = `<div class="sec-section-title">checksec Hardening</div>`;
          return;
        }
        const cs = report.checksec;
        const relroClass =
          cs.relro === 'Full' ? 'is-good' : cs.relro === 'Partial' ? 'is-warn' : 'is-bad';
        const relroText = cs.relro === 'None' ? 'No RELRO' : `${cs.relro} RELRO`;

        checksecCard.innerHTML = `
          <div class="sec-section-title">
            <span>checksec Hardening</span>
            <span style="color:var(--kali-text-muted);font-size:10px;font-family:var(--font-mono);">
              ${report.format === 'WASM' ? 'WASM VM' : 'ELF'}
            </span>
          </div>
          <div class="kalire-checksec-grid">
            <div class="kalire-checksec-item">
              <span class="kalire-checksec-name">NX</span>
              <span class="kalire-checksec-state ${cs.nx ? 'is-good' : 'is-bad'}">${cs.nx ? 'Enabled' : 'Disabled'}</span>
            </div>
            <div class="kalire-checksec-item">
              <span class="kalire-checksec-name">PIE</span>
              <span class="kalire-checksec-state ${cs.pie ? 'is-good' : 'is-bad'}">${cs.pie ? 'Enabled' : 'No PIE'}</span>
            </div>
            <div class="kalire-checksec-item">
              <span class="kalire-checksec-name">Canary</span>
              <span class="kalire-checksec-state ${cs.canary ? 'is-good' : 'is-bad'}">${cs.canary ? 'Found' : 'None'}</span>
            </div>
            <div class="kalire-checksec-item">
              <span class="kalire-checksec-name">Stripped</span>
              <span class="kalire-checksec-state ${cs.stripped ? 'is-warn' : 'is-info'}">${cs.stripped ? 'Yes' : 'Symbols'}</span>
            </div>
            <div class="kalire-checksec-item span-2">
              <span class="kalire-checksec-name">RELRO</span>
              <span class="kalire-checksec-state ${relroClass}">${escapeHtml(relroText)}</span>
            </div>
          </div>
        `;
      }

      function renderSymbolsList(): void {
        if (!report) {
          symCountEl.textContent = '0';
          symListEl.innerHTML = `<div class="sec-empty-state" style="padding:16px 8px;">No symbols</div>`;
          return;
        }
        const q = symbolFilter.trim().toLowerCase();
        const filtered = report.symbols.filter(
          (s) =>
            !q ||
            s.name.toLowerCase().includes(q) ||
            s.addr.toLowerCase().includes(q) ||
            s.kind.toLowerCase().includes(q)
        );
        symCountEl.textContent = `${filtered.length}`;

        if (filtered.length === 0) {
          symListEl.innerHTML = `<div class="sec-empty-state" style="padding:16px 8px;">No matching symbols</div>`;
          return;
        }

        symListEl.innerHTML = filtered
          .map((sym, idx) => {
            const isFunc = sym.kind.toLowerCase().includes('func') || sym.kind.toLowerCase() === 'export';
            const isSel =
              selectedSymbolAddr && normalizeHexAddr(selectedSymbolAddr) === normalizeHexAddr(sym.addr);
            return `
              <div class="kalire-sym-row${isSel ? ' is-selected' : ''}" data-sym-idx="${idx}" data-sym-addr="${escapeHtml(sym.addr)}" data-sym-name="${escapeHtml(sym.name)}" title="${escapeHtml(sym.kind)} ${escapeHtml(sym.bind)} • ${escapeHtml(sym.name)} @ ${escapeHtml(sym.addr)}">
                <span class="kalire-sym-name${isFunc ? ' is-func' : ''}">${escapeHtml(sym.name)}</span>
                <span class="kalire-sym-addr">${escapeHtml(sym.addr)}</span>
              </div>
            `;
          })
          .join('');
      }

      function resolveSymbolToFileOffset(sym: { addr: string; name: string }): number | null {
        if (!report) return null;
        const normTarget = normalizeHexAddr(sym.addr);
        // 1. Check matching disassembled instruction offset
        const instMatch = report.instructions.find(
          (ins) =>
            normalizeHexAddr(ins.addr) === normTarget ||
            (ins.symbolLabel && ins.symbolLabel === sym.name)
        );
        if (instMatch) return instMatch.offset;

        // 2. Map virtual address through section headers
        const symVal = parseHexOrDecOffset(sym.addr);
        if (symVal !== null) {
          for (const sec of report.sections) {
            const secAddr = parseHexOrDecOffset(sec.addr);
            if (secAddr !== null && sec.size > 0 && symVal >= secAddr && symVal < secAddr + sec.size) {
              return sec.offset + (symVal - secAddr);
            }
          }
          if (symVal < currentBytes.length) {
            return symVal;
          }
        }
        return null;
      }

      function jumpToAddressOrSymbol(addr: string, symName?: string): void {
        if (!report) return;
        selectedSymbolAddr = addr;
        renderSymbolsList();

        if (activeTab === 'hex') {
          const fileOff = resolveSymbolToFileOffset({ addr, name: symName || '' });
          if (fileOff !== null && fileOff >= 0 && fileOff < currentBytes.length) {
            jumpToHexOffset(fileOff, 4);
            return;
          }
        }

        // Switch to Disassembly tab and scroll to matching instruction
        if (activeTab !== 'disasm') {
          setActiveTab('disasm', false);
        }

        const norm = normalizeHexAddr(addr);
        // Clear filter if target instruction would be hidden
        const matchInst =
          report.instructions.find((i) => normalizeHexAddr(i.addr) === norm) ||
          (symName ? report.instructions.find((i) => i.symbolLabel === symName) : undefined);

        if (matchInst) {
          selectedInstAddr = matchInst.addr;
          selectedInstOffset = matchInst.offset;
          if (disasmSearch || disasmQuickFilter !== 'all') {
            disasmSearch = '';
            disasmQuickFilter = 'all';
          }
          const idx = report.instructions.indexOf(matchInst);
          if (idx >= DISASM_PAGE_LIMIT) {
            disasmShowAll = true;
          }
          renderMainPane();
          requestAnimationFrame(() => {
            const rowEl = mainPane.querySelector(
              `[data-inst-norm="${normalizeHexAddr(matchInst.addr)}"]`
            ) as HTMLElement | null;
            if (rowEl) {
              rowEl.scrollIntoView({ block: 'center', behavior: 'smooth' });
            }
          });
          updateStatusBar();
        } else if (report.format === 'WASM') {
          renderMainPane();
        }
      }

      function jumpToHexOffset(offset: number, length = 1): void {
        if (currentBytes.length === 0) return;
        const clamped = Math.max(0, Math.min(currentBytes.length - 1, offset));
        hexHighlightOffset = clamped;
        hexHighlightLen = length;
        hexPage = Math.floor(clamped / (HEX_ROWS_PER_PAGE * 16));
        setActiveTab('hex', true);
        requestAnimationFrame(() => {
          const rowOff = Math.floor(clamped / 16) * 16;
          const rowEl = mainPane.querySelector(`[data-row-offset="${rowOff}"]`) as HTMLElement | null;
          if (rowEl) {
            rowEl.scrollIntoView({ block: 'center' });
          }
        });
        updateStatusBar();
      }

      function setActiveTab(tab: ReTabId, shouldRender = true): void {
        activeTab = tab;
        tabsBar.querySelectorAll('.kali-tab').forEach((btn) => {
          const t = (btn as HTMLElement).dataset.tab;
          btn.classList.toggle('is-active', t === tab);
        });
        if (shouldRender) {
          renderMainPane();
        }
      }

      function buildSymbolBannerMap(symbols: BinarySymbolInfo[]): Map<string, string> {
        const map = new Map<string, string>();
        for (const sym of symbols) {
          const norm = normalizeHexAddr(sym.addr);
          if (norm !== '0' && sym.name) {
            if (!map.has(norm) || sym.kind.toLowerCase().includes('func')) {
              map.set(norm, sym.name);
            }
          }
        }
        return map;
      }

      function renderDisasmTab(): void {
        if (!report) {
          mainPane.innerHTML = `<div class="sec-empty-state">Select or upload an ELF64 or Wasm binary to disassemble.</div>`;
          return;
        }

        if (report.format === 'WASM' && report.wasmInfo) {
          const wi = report.wasmInfo;
          const memPages = wi.memoryPages ?? 1;
          mainPane.innerHTML = `
            <div class="sec-subtoolbar">
              <span class="kali-badge kali-badge-cyan">WebAssembly Binary Module (v${wi.version})</span>
              <input
                type="text"
                class="kali-input mono"
                data-role="wasi-args"
                value="${escapeHtml(wasiArgsInput)}"
                placeholder="CLI args (optional, e.g. --help)"
                style="width:190px;padding:3px 8px;"
              />
              <input
                type="text"
                class="kali-input mono"
                data-role="wasi-stdin"
                value="${escapeHtml(wasiStdinInput)}"
                placeholder="stdin (optional)"
                style="width:140px;padding:3px 8px;"
              />
              <button class="kali-btn kali-btn-sm sec-btn-emerald" data-action="exec-wasi" ${wasiRunning ? 'disabled' : ''}>
                ${UI_ICONS.play}
                <span>${wasiRunning ? 'Executing...' : 'Execute in WASI Sandbox'}</span>
              </button>
              <button class="kali-btn kali-btn-sm" data-action="term-wasi">
                ${UI_ICONS.terminal}
                <span>Run in QTerminal</span>
              </button>
            </div>
            <div class="kalire-wasm-pane">
              <div class="kalire-wasm-metrics">
                <div class="kalire-metric-box">
                  <div class="kalire-metric-label">Wasm Binary Version</div>
                  <div class="kalire-metric-val">v${wi.version}</div>
                </div>
                <div class="kalire-metric-box">
                  <div class="kalire-metric-label">Linear Memory</div>
                  <div class="kalire-metric-val">${memPages} pg (${memPages * 64} KiB)</div>
                </div>
                <div class="kalire-metric-box">
                  <div class="kalire-metric-label">Defined Functions</div>
                  <div class="kalire-metric-val">${wi.functionCount}</div>
                </div>
                <div class="kalire-metric-box">
                  <div class="kalire-metric-label">Imports / Exports</div>
                  <div class="kalire-metric-val">${wi.imports.length} / ${wi.exports.length}</div>
                </div>
              </div>

              ${
                wasiOutputText
                  ? `
                <div class="sec-card">
                  <div class="sec-section-title">
                    <span>WASI Preview 1 Sandbox Output (${escapeHtml(currentPath)})</span>
                    <button class="kali-btn kali-btn-sm" data-action="clear-wasi-out">Clear</button>
                  </div>
                  <div class="kalire-wasi-console selectable">${escapeHtml(wasiOutputText)}</div>
                </div>
              `
                  : ''
              }

              <div class="kalire-wasm-cols">
                <div class="sec-card" style="display:flex;flex-direction:column;">
                  <div class="sec-section-title">
                    <span>Wasm Host Imports</span>
                    <span class="kali-badge kali-badge-cyan">${wi.imports.length}</span>
                  </div>
                  <div class="kalire-wasm-list selectable">
                    ${
                      wi.imports.length > 0
                        ? wi.imports
                            .map((imp) => {
                              const parts = imp.split('::');
                              if (parts.length === 2) {
                                return `<div class="kalire-wasm-item"><span style="color:var(--kali-text-secondary);">${escapeHtml(parts[0])}::</span><span style="color:var(--kali-cyan);font-weight:600;">${escapeHtml(parts[1])}</span></div>`;
                              }
                              return `<div class="kalire-wasm-item">${escapeHtml(imp)}</div>`;
                            })
                            .join('')
                        : `<div class="sec-empty-state">No external imports</div>`
                    }
                  </div>
                </div>

                <div class="sec-card" style="display:flex;flex-direction:column;">
                  <div class="sec-section-title">
                    <span>Wasm Module Exports</span>
                    <span class="kali-badge kali-badge-green">${wi.exports.length}</span>
                  </div>
                  <div class="kalire-wasm-list selectable">
                    ${
                      wi.exports.length > 0
                        ? wi.exports
                            .map(
                              (exp) =>
                                `<div class="kalire-wasm-item"><span style="color:#4ce09b;font-weight:600;">${escapeHtml(exp)}</span></div>`
                            )
                            .join('')
                        : `<div class="sec-empty-state">No exports declared</div>`
                    }
                  </div>
                </div>
              </div>
            </div>
          `;
          return;
        }

        const instructions = report.instructions;
        const symBannerMap = buildSymbolBannerMap(report.symbols);
        const q = disasmSearch.trim().toLowerCase();

        const filtered: DisasmInstruction[] = instructions.filter((ins) => {
          if (disasmQuickFilter === 'calls' && !ins.mnemonic.toLowerCase().startsWith('call')) {
            return false;
          }
          if (disasmQuickFilter === 'jumps' && !ins.mnemonic.toLowerCase().startsWith('j')) {
            return false;
          }
          if (disasmQuickFilter === 'xrefs' && !ins.comment) {
            return false;
          }
          if (!q) return true;
          const fnBanner = ins.symbolLabel || symBannerMap.get(normalizeHexAddr(ins.addr)) || '';
          return (
            ins.addr.toLowerCase().includes(q) ||
            ins.mnemonic.toLowerCase().includes(q) ||
            ins.operands.toLowerCase().includes(q) ||
            (ins.comment && ins.comment.toLowerCase().includes(q)) ||
            fnBanner.toLowerCase().includes(q)
          );
        });

        const visible = disasmShowAll ? filtered : filtered.slice(0, DISASM_PAGE_LIMIT);
        const rowsHtml: string[] = [];

        for (const ins of visible) {
          const norm = normalizeHexAddr(ins.addr);
          const label = ins.symbolLabel || symBannerMap.get(norm);
          if (label) {
            rowsHtml.push(
              `<div class="kalire-fn-banner"><span class="kalire-fn-banner-addr">${escapeHtml(ins.addr)}</span><span>&lt;${escapeHtml(label)}&gt;:</span></div>`
            );
          }
          const isSel = selectedInstAddr && normalizeHexAddr(selectedInstAddr) === norm;
          const mnemCls = classifyMnemonic(ins.mnemonic);
          const commentHtml = ins.comment
            ? `<span class="kalire-inst-comment" title="${escapeHtml(ins.comment)}">; ${escapeHtml(ins.comment)}</span>`
            : `<span></span>`;

          rowsHtml.push(
            `<div class="kalire-inst-row${isSel ? ' is-selected' : ''}" data-inst-addr="${escapeHtml(ins.addr)}" data-inst-norm="${escapeHtml(norm)}" data-inst-off="${ins.offset}">` +
              `<span class="kalire-inst-addr">${escapeHtml(ins.addr)}</span>` +
              `<span class="kalire-inst-bytes">${escapeHtml(ins.bytesHex)}</span>` +
              `<span class="kalire-inst-mnem ${mnemCls}">${escapeHtml(ins.mnemonic)}</span>` +
              `<span class="kalire-inst-ops">${escapeHtml(ins.operands)}</span>` +
              commentHtml +
              `</div>`
          );
        }

        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            <input
              type="text"
              class="kali-input mono"
              data-role="disasm-search"
              value="${escapeHtml(disasmSearch)}"
              placeholder="Search address (0x...), mnemonic (call, jne), symbol, or string xref..."
              style="flex:1 1 240px;padding:4px 8px;"
            />
            <button class="sec-chip ${disasmQuickFilter === 'all' ? 'is-active' : ''}" data-qfilter="all">All (${instructions.length})</button>
            <button class="sec-chip ${disasmQuickFilter === 'calls' ? 'is-active' : ''}" data-qfilter="calls">Calls</button>
            <button class="sec-chip ${disasmQuickFilter === 'jumps' ? 'is-active' : ''}" data-qfilter="jumps">Branches</button>
            <button class="sec-chip ${disasmQuickFilter === 'xrefs' ? 'is-active' : ''}" data-qfilter="xrefs">String Xrefs</button>
            <button class="kali-btn kali-btn-sm" data-action="jump-entry">Entry</button>
            ${
              selectedInstOffset >= 0
                ? `<button class="kali-btn kali-btn-sm sec-btn-cyan" data-action="inst-to-hex">Hex @ 0x${selectedInstOffset.toString(16)}</button>`
                : ''
            }
          </div>
          <div class="kalire-disasm-scroll selectable" data-role="disasm-scroll">
            ${
              rowsHtml.length > 0
                ? rowsHtml.join('')
                : `<div class="sec-empty-state">No instructions match the active filter.</div>`
            }
            ${
              !disasmShowAll && filtered.length > DISASM_PAGE_LIMIT
                ? `<div style="padding:10px;text-align:center;"><button class="kali-btn kali-btn-sm" data-action="show-all-disasm">Show all ${filtered.length.toLocaleString()} instructions</button></div>`
                : ''
            }
          </div>
        `;
      }

      function renderSectionsTab(): void {
        if (!report || report.sections.length === 0) {
          mainPane.innerHTML = `<div class="sec-empty-state">No section headers found in binary.</div>`;
          return;
        }

        const rows = report.sections
          .map((sec) => {
            const pct = Math.max(2, Math.min(100, (sec.entropy / 8.0) * 100));
            const tone = entropyToneClass(sec.entropy);
            return `
              <tr>
                <td class="mono" style="color:var(--kali-cyan);font-weight:600;">${escapeHtml(sec.name)}</td>
                <td class="mono">${escapeHtml(sec.addr)}</td>
                <td class="mono">0x${sec.offset.toString(16).padStart(6, '0')}</td>
                <td class="mono">${sec.size.toLocaleString()} B</td>
                <td><span class="kali-badge">${escapeHtml(sec.flags || '-')}</span></td>
                <td>
                  <div class="kalire-entropy-cell">
                    <div class="kalire-entropy-track">
                      <div class="kalire-entropy-fill ${tone.barClass}" style="width:${pct.toFixed(1)}%;"></div>
                    </div>
                    <span class="mono" style="width:42px;text-align:right;">${sec.entropy.toFixed(2)}</span>
                    <span class="kali-badge ${tone.badgeClass}" style="font-size:10px;padding:1px 5px;">${tone.label}</span>
                  </div>
                </td>
                <td>
                  <button class="kali-btn kali-btn-sm" data-jump-hex="${sec.offset}">Inspect Hex</button>
                </td>
              </tr>
            `;
          })
          .join('');

        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            <span style="color:var(--kali-text-secondary);font-size:11px;">
              Shannon Entropy Scale (0–8 bits/byte):
              <span class="kali-badge kali-badge-green">&lt; 6.2 Normal</span>
              <span class="kali-badge kali-badge-amber">6.2–7.2 Compressed</span>
              <span class="kali-badge kali-badge-red">&gt; 7.2 Packed / Encrypted</span>
            </span>
          </div>
          <div class="sec-scroll selectable">
            <table class="kali-table">
              <thead>
                <tr>
                  <th>Section</th>
                  <th>Virt Addr</th>
                  <th>File Offset</th>
                  <th>Size</th>
                  <th>Flags</th>
                  <th>Shannon Entropy (0–8 b/B)</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        `;
      }

      function renderStringsTab(): void {
        if (!report) {
          mainPane.innerHTML = `<div class="sec-empty-state">No binary loaded.</div>`;
          return;
        }
        const q = stringFilter.trim().toLowerCase();
        const filtered = report.strings.filter(
          (s) =>
            !q ||
            s.value.toLowerCase().includes(q) ||
            s.section.toLowerCase().includes(q) ||
            s.addr.toLowerCase().includes(q)
        );

        const rows = filtered
          .slice(0, 1000)
          .map(
            (st, idx) => `
              <tr>
                <td class="mono" style="color:#6babff;">${escapeHtml(st.addr)}</td>
                <td class="mono">
                  <a href="#" data-jump-hex="${st.offset}" style="color:var(--kali-text-secondary);text-decoration:none;" title="Jump in Hex View">
                    0x${st.offset.toString(16).padStart(6, '0')}
                  </a>
                </td>
                <td><span class="kali-badge">${escapeHtml(st.section)}</span></td>
                <td class="mono selectable" style="color:#d8e6f8;word-break:break-all;max-width:390px;">${escapeHtml(st.value)}</td>
                <td style="white-space:nowrap;">
                  <button class="kali-btn kali-btn-sm" data-str-copy="${idx}">Copy</button>
                  <button class="kali-btn kali-btn-sm sec-btn-cyan" data-str-crypt="${idx}">Open in KaliCrypt</button>
                </td>
              </tr>
            `
          )
          .join('');

        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            <input
              type="text"
              class="kali-input mono"
              data-role="strings-filter"
              value="${escapeHtml(stringFilter)}"
              placeholder="Filter extracted strings (e.g. KALI, VAULT, FLAG, password, /bin)..."
              style="flex:1 1 260px;padding:4px 8px;"
            />
            <span class="kali-badge kali-badge-blue">${filtered.length} / ${report.strings.length} strings</span>
          </div>
          <div class="sec-scroll selectable" data-role="strings-table-wrap">
            ${
              filtered.length > 0
                ? `
                <table class="kali-table">
                  <thead>
                    <tr>
                      <th>Virt Addr</th>
                      <th>Offset</th>
                      <th>Section</th>
                      <th>String Value</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>${rows}</tbody>
                </table>
              `
                : `<div class="sec-empty-state">No extracted strings match "${escapeHtml(stringFilter)}".</div>`
            }
          </div>
        `;

        // Bind direct string index actions safely without embedding untrusted string literals in attributes
        mainPane.querySelectorAll('[data-str-copy]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const idx = Number((btn as HTMLElement).dataset.strCopy);
            const item = filtered[idx];
            if (item) {
              void copyTextToClipboard(item.value);
              os.notify('KaliRE Strings', `Copied string (${item.value.length} chars)`, 'info');
            }
          });
        });
        mainPane.querySelectorAll('[data-str-crypt]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const idx = Number((btn as HTMLElement).dataset.strCrypt);
            const item = filtered[idx];
            if (item) {
              os.openApp('cyber-crypt', { input: item.value, tab: 'codec' });
            }
          });
        });
      }

      function findByteSequence(needle: Uint8Array, fromIdx: number): number {
        if (needle.length === 0 || currentBytes.length < needle.length) return -1;
        const start = Math.max(0, fromIdx);
        for (let i = start; i <= currentBytes.length - needle.length; i++) {
          let ok = true;
          for (let j = 0; j < needle.length; j++) {
            if (currentBytes[i + j] !== needle[j]) {
              ok = false;
              break;
            }
          }
          if (ok) return i;
        }
        // Wrap around
        if (start > 0) {
          for (let i = 0; i < Math.min(start, currentBytes.length - needle.length + 1); i++) {
            let ok = true;
            for (let j = 0; j < needle.length; j++) {
              if (currentBytes[i + j] !== needle[j]) {
                ok = false;
                break;
              }
            }
            if (ok) return i;
          }
        }
        return -1;
      }

      function renderHexTab(): void {
        const totalPages = Math.max(1, Math.ceil(currentBytes.length / (HEX_ROWS_PER_PAGE * 16)));
        hexPage = Math.max(0, Math.min(totalPages - 1, hexPage));
        const startOffset = hexPage * HEX_ROWS_PER_PAGE * 16;

        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            <span class="sec-label">Offset</span>
            <input
              type="text"
              class="kali-input mono"
              data-role="hex-jump-input"
              placeholder="0x0000"
              style="width:98px;padding:4px 7px;"
            />
            <button class="kali-btn kali-btn-sm" data-action="hex-jump-go">Jump</button>
            <div class="sec-toolbar-divider"></div>
            <input
              type="text"
              class="kali-input mono"
              data-role="hex-search-input"
              placeholder="Search hex (7f 45 4c 46) or ASCII (KALI)..."
              style="flex:1 1 200px;padding:4px 8px;"
            />
            <button class="kali-btn kali-btn-sm sec-btn-cyan" data-action="hex-find-next">Find Next</button>
            <div class="sec-toolbar-divider"></div>
            <button class="kali-btn kali-btn-sm" data-action="hex-prev" ${hexPage <= 0 ? 'disabled' : ''}>◀</button>
            <span class="kali-badge mono">Page ${hexPage + 1} / ${totalPages}</span>
            <button class="kali-btn kali-btn-sm" data-action="hex-next" ${hexPage >= totalPages - 1 ? 'disabled' : ''}>▶</button>
          </div>
          <div class="sec-hex-dump" data-role="hex-dump">
            ${renderHexRowsHtml(
              currentBytes,
              startOffset,
              HEX_ROWS_PER_PAGE,
              hexHighlightOffset,
              hexHighlightLen
            )}
          </div>
        `;
      }

      function renderMainPane(): void {
        if (activeTab === 'disasm') {
          renderDisasmTab();
        } else if (activeTab === 'sections') {
          renderSectionsTab();
        } else if (activeTab === 'strings') {
          renderStringsTab();
        } else {
          renderHexTab();
        }
        bindMainPaneInputs();
      }

      function bindMainPaneInputs(): void {
        const disasmSearchEl = mainPane.querySelector(
          '[data-role="disasm-search"]'
        ) as HTMLInputElement | null;
        if (disasmSearchEl) {
          disasmSearchEl.addEventListener('input', () => {
            const pos = disasmSearchEl.selectionStart ?? disasmSearchEl.value.length;
            disasmSearch = disasmSearchEl.value;
            renderDisasmTab();
            bindMainPaneInputs();
            const nextInput = mainPane.querySelector(
              '[data-role="disasm-search"]'
            ) as HTMLInputElement | null;
            if (nextInput) {
              nextInput.focus();
              nextInput.setSelectionRange(pos, pos);
            }
          });
        }

        const stringsFilterEl = mainPane.querySelector(
          '[data-role="strings-filter"]'
        ) as HTMLInputElement | null;
        if (stringsFilterEl) {
          stringsFilterEl.addEventListener('input', () => {
            const pos = stringsFilterEl.selectionStart ?? stringsFilterEl.value.length;
            stringFilter = stringsFilterEl.value;
            renderStringsTab();
            bindMainPaneInputs();
            const nextInput = mainPane.querySelector(
              '[data-role="strings-filter"]'
            ) as HTMLInputElement | null;
            if (nextInput) {
              nextInput.focus();
              nextInput.setSelectionRange(pos, pos);
            }
          });
        }

        const wasiArgsEl = mainPane.querySelector('[data-role="wasi-args"]') as HTMLInputElement | null;
        if (wasiArgsEl) {
          wasiArgsEl.addEventListener('input', () => {
            wasiArgsInput = wasiArgsEl.value;
          });
        }

        const wasiStdinEl = mainPane.querySelector('[data-role="wasi-stdin"]') as HTMLInputElement | null;
        if (wasiStdinEl) {
          wasiStdinEl.addEventListener('input', () => {
            wasiStdinInput = wasiStdinEl.value;
          });
        }

        const hexJumpInput = mainPane.querySelector(
          '[data-role="hex-jump-input"]'
        ) as HTMLInputElement | null;
        if (hexJumpInput) {
          hexJumpInput.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') {
              const off = parseHexOrDecOffset(hexJumpInput.value);
              if (off !== null) jumpToHexOffset(off, 1);
            }
          });
        }

        const hexSearchInput = mainPane.querySelector(
          '[data-role="hex-search-input"]'
        ) as HTMLInputElement | null;
        if (hexSearchInput) {
          hexSearchInput.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') {
              runHexSearch(hexSearchInput.value);
            }
          });
        }
      }

      function runHexSearch(query: string): void {
        const trimmed = query.trim();
        if (!trimmed || currentBytes.length === 0) return;

        let needle: Uint8Array;
        const looksLikeHex = /^([0-9a-fA-F]{2}(\s+|$))+/.test(trimmed) || /^0x[0-9a-fA-F]+$/i.test(trimmed);
        if (looksLikeHex) {
          needle = hexStringToBytes(trimmed);
        } else {
          needle = new TextEncoder().encode(trimmed);
        }

        const foundIdx = findByteSequence(needle, hexLastSearchIdx + 1);
        if (foundIdx >= 0) {
          hexLastSearchIdx = foundIdx;
          const savedQuery = trimmed;
          jumpToHexOffset(foundIdx, needle.length);
          const nextSearchInput = mainPane.querySelector(
            '[data-role="hex-search-input"]'
          ) as HTMLInputElement | null;
          if (nextSearchInput) nextSearchInput.value = savedQuery;
          statusLeft.textContent = `Match found at file offset 0x${foundIdx.toString(16).padStart(6, '0')} (${needle.length} bytes)`;
        } else {
          os.notify('KaliRE Hex Search', `Pattern "${trimmed}" not found in binary`, 'warn');
        }
      }

      function updateStatusBar(): void {
        if (!report) {
          statusLeft.textContent = currentPath;
          return;
        }
        const parts = [
          `${currentPath}`,
          `${report.format} • ${report.arch}`,
          `${report.symbols.length} symbols`,
          `${report.strings.length} strings`,
        ];
        if (selectedInstAddr) {
          parts.push(`Cursor: ${selectedInstAddr} (off 0x${Math.max(0, selectedInstOffset).toString(16)})`);
        } else if (hexHighlightOffset >= 0) {
          parts.push(`Hex Offset: 0x${hexHighlightOffset.toString(16)}`);
        }
        statusLeft.textContent = parts.join('  │  ');
        statusRight.textContent = `Rust Wasm RE (${(os.sec.wasmMemoryBytes / 1024).toFixed(0)} KiB VM)`;
      }

      function renderAll(): void {
        renderSummaryCard();
        renderChecksecCard();
        renderSymbolsList();
        renderMainPane();
        updateStatusBar();
      }

      async function handleUploadedFile(file: File): Promise<void> {
        const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'uploaded.elf';
        const destPath = `/home/kali/Desktop/${safeName}`;
        const buf = new Uint8Array(await file.arrayBuffer());
        if (destroyed) return;
        os.kernel.mkdir('/home/kali/Desktop');
        os.kernel.writeFileBytes(destPath, buf, 0o755);
        os.notify(
          'KaliRE Binary Lab',
          `Saved ${safeName} (${formatByteSize(buf.length)}) to /home/kali/Desktop/ and analyzed.`,
          'success'
        );
        analyzeLoadedBytes(buf, destPath);
      }

      async function executeWasiModule(): Promise<void> {
        if (wasiRunning) return;
        wasiRunning = true;
        renderMainPane();
        try {
          const parsedArgs = wasiArgsInput
            .trim()
            .split(/\s+/)
            .filter(Boolean);
          const res = await os.kernel.runWasiBinary(currentPath, parsedArgs, wasiStdinInput, '/home/kali');
          if (destroyed) return;
          const lines: string[] = [];
          if (res.stdout) lines.push(res.stdout.trimEnd());
          if (res.stderr) lines.push(`[stderr]\n${res.stderr.trimEnd()}`);
          lines.push(`\n[process exited with status ${res.exitCode}]`);
          wasiOutputText = lines.join('\n');
        } catch (err) {
          wasiOutputText = `[WASI runtime error] ${err instanceof Error ? err.message : String(err)}`;
        } finally {
          wasiRunning = false;
          if (!destroyed) renderMainPane();
        }
      }

      function buildAiReverseEngineeringPrompt(rep: BinaryAnalysisReport): string {
        const cs = rep.checksec;
        const crtNoiseRe =
          /^(_init|_fini|_start|__libc_|_ITM_|__gmon_|deregister_tm_clones|register_tm_clones|__do_global_dtors_aux|frame_dummy|__cxa_|_dl_|_edata|_end|__bss_start|__data_start|__dso_handle)$/;
        const highValueNames = new Set([
          'main',
          'verify_access_token',
          'check_xor_flag',
          'check_serial',
          'legacy_echo',
          'win_shell',
        ]);

        const sortedSymbols = [...rep.symbols]
          .filter((s) => Boolean(s.name))
          .sort((a, b) => {
            const aRank = highValueNames.has(a.name) ? 2 : !crtNoiseRe.test(a.name) ? 1 : 0;
            const bRank = highValueNames.has(b.name) ? 2 : !crtNoiseRe.test(b.name) ? 1 : 0;
            if (bRank !== aRank) return bRank - aRank;
            const aFn = a.kind.toLowerCase().includes('func') || a.kind.toLowerCase() === 'export' ? 1 : 0;
            const bFn = b.kind.toLowerCase().includes('func') || b.kind.toLowerCase() === 'export' ? 1 : 0;
            return bFn - aFn;
          })
          .slice(0, 14);

        const symLines =
          sortedSymbols.length > 0
            ? sortedSymbols.map((s) => `  - ${s.name} @ ${s.addr} (${s.kind || 'SYM'})`).join('\n')
            : '  (stripped / no symbol table)';

        const linkerNoiseRe = /^(\/lib64\/ld-linux|GLIBC_|libc\.so|__gmon_start__|_ITM_)/;
        const orderedStrings = [
          ...rep.strings.filter((s) => s.section.includes('rodata') && !linkerNoiseRe.test(s.value)),
          ...rep.strings.filter((s) => !s.section.includes('rodata') && !linkerNoiseRe.test(s.value)),
          ...rep.strings.filter((s) => linkerNoiseRe.test(s.value)),
        ];
        const topStrings = orderedStrings
          .slice(0, 15)
          .map((s) => `  [${s.section || '.rodata'} @ ${s.addr}] ${JSON.stringify(s.value.slice(0, 96))}`);

        let disasmSection = '';
        if (rep.format === 'WASM' && rep.wasmInfo && rep.instructions.length === 0) {
          const wi = rep.wasmInfo;
          disasmSection = [
            `## Wasm Module Structure`,
            `  Functions: ${wi.functionCount} • Linear Memory: ${wi.memoryPages ?? 1} pages`,
            `  Imports: ${wi.imports.slice(0, 15).join(', ') || '(none)'}`,
            `  Exports: ${wi.exports.slice(0, 15).join(', ') || '(none)'}`,
          ].join('\n');
        } else {
          const symBannerMap = buildSymbolBannerMap(rep.symbols);
          let startIdx = 0;
          let focusLabel = 'entry / .text';

          if (rep.instructions.length > 0) {
            if (selectedSymbolAddr) {
              const normSym = normalizeHexAddr(selectedSymbolAddr);
              const found = rep.instructions.findIndex((i) => normalizeHexAddr(i.addr) === normSym);
              if (found >= 0) {
                startIdx = found;
                focusLabel = symBannerMap.get(normSym) || selectedSymbolAddr;
              }
            } else if (selectedInstAddr) {
              const normInst = normalizeHexAddr(selectedInstAddr);
              const found = rep.instructions.findIndex((i) => normalizeHexAddr(i.addr) === normInst);
              if (found >= 0) {
                startIdx = Math.max(0, found - 4);
                focusLabel = selectedInstAddr;
              }
            } else {
              const preferredSym =
                sortedSymbols.find((s) => highValueNames.has(s.name) && s.name !== 'main') ||
                sortedSymbols.find((s) => highValueNames.has(s.name)) ||
                sortedSymbols.find(
                  (s) =>
                    !crtNoiseRe.test(s.name) &&
                    (s.kind.toLowerCase().includes('func') || normalizeHexAddr(s.addr) !== '0')
                );
              if (preferredSym) {
                const normPref = normalizeHexAddr(preferredSym.addr);
                const found = rep.instructions.findIndex(
                  (i) => normalizeHexAddr(i.addr) === normPref || i.symbolLabel === preferredSym.name
                );
                if (found >= 0) {
                  startIdx = found;
                  focusLabel = preferredSym.name;
                }
              } else {
                const labelledIdx = rep.instructions.findIndex(
                  (i) => i.symbolLabel && !crtNoiseRe.test(i.symbolLabel)
                );
                if (labelledIdx >= 0) {
                  startIdx = labelledIdx;
                  focusLabel = rep.instructions[labelledIdx].symbolLabel || focusLabel;
                }
              }
            }
          }

          const slice = rep.instructions.slice(startIdx, startIdx + 45);
          const instLines: string[] = [];
          for (const ins of slice) {
            const lbl = ins.symbolLabel || symBannerMap.get(normalizeHexAddr(ins.addr));
            if (lbl) {
              instLines.push(`<${lbl}>:`);
            }
            const cmt = ins.comment ? `  ; ${ins.comment}` : '';
            instLines.push(`  ${ins.addr}: ${ins.mnemonic} ${ins.operands}${cmt}`);
          }

          disasmSection = [
            `## Active Disassembly (${slice.length} instructions around ${focusLabel})`,
            '```asm',
            instLines.length > 0 ? instLines.join('\n') : '  (no instructions decoded)',
            '```',
          ].join('\n');
        }

        return [
          `Reverse-engineer and audit this binary loaded in KaliRE Binary Lab:`,
          ``,
          `## Binary Metadata & checksec Hardening`,
          `- Path: ${currentPath}`,
          `- Format / Arch: ${rep.format} (${rep.arch}, ${rep.endian}-endian) • Entry Point: ${rep.entryPoint}`,
          `- checksec: NX=${cs.nx ? 'Enabled' : 'Disabled'}, PIE=${cs.pie ? 'Enabled' : 'No PIE'}, Canary=${cs.canary ? 'Found' : 'None'}, RELRO=${cs.relro}, Stripped=${cs.stripped ? 'Yes' : 'No'}`,
          ``,
          `## Top User Symbols`,
          symLines,
          ``,
          `## Key .rodata Strings (First 15)`,
          topStrings.length > 0 ? topStrings.join('\n') : '  (no printable strings extracted)',
          ``,
          disasmSection,
          ``,
          `## Decompilation & Audit Request`,
          `1. Decompile the disassembled function(s) into clean, readable C / pseudocode.`,
          `2. Identify any hardcoded access tokens, XOR keys/flags, win functions, or memory-safety vulnerabilities (buffer overflows, unsafe calls, checksec weaknesses).`,
          `3. Suggest the exact QTerminal verification or test command for \`${currentPath}\`.`,
        ].join('\n');
      }

      // Event Listeners
      targetSelect.addEventListener('change', () => {
        if (targetSelect.value) {
          void loadTargetPath(targetSelect.value);
        }
      });

      reloadBtn.addEventListener('click', () => {
        void loadTargetPath(currentPath);
      });

      uploadBtn.addEventListener('click', () => {
        fileInput.value = '';
        fileInput.click();
      });

      askAiBtn.addEventListener('click', () => {
        if (!report) {
          os.notify(
            'KaliRE Binary Lab',
            'Load an ELF or Wasm binary first to run WebGPU AI decompilation.',
            'warn'
          );
          return;
        }
        const prompt = buildAiReverseEngineeringPrompt(report);
        os.openApp('kali-ai', { prompt, autoSend: true, enableTools: false });
      });

      fileInput.addEventListener('change', () => {
        const f = fileInput.files?.[0];
        if (f) void handleUploadedFile(f);
      });

      cliInspectBtn.addEventListener('click', () => {
        if (report?.format === 'WASM') {
          os.runInTerminal(`file ${currentPath} && ${currentPath}`);
        } else {
          os.runInTerminal(`file ${currentPath} && checksec ${currentPath}`);
        }
      });

      symFilterInput.addEventListener('input', () => {
        symbolFilter = symFilterInput.value;
        renderSymbolsList();
      });

      symListEl.addEventListener('click', (ev) => {
        const row = (ev.target as HTMLElement).closest('.kalire-sym-row') as HTMLElement | null;
        if (!row) return;
        const addr = row.dataset.symAddr || '';
        const name = row.dataset.symName || '';
        if (addr) jumpToAddressOrSymbol(addr, name);
      });

      tabsBar.addEventListener('click', (ev) => {
        const tabBtn = (ev.target as HTMLElement).closest('.kali-tab') as HTMLElement | null;
        if (!tabBtn) return;
        const tab = tabBtn.dataset.tab as ReTabId | undefined;
        if (tab) setActiveTab(tab);
      });

      // Delegated clicks inside summary card & main pane
      container.addEventListener('click', (ev) => {
        const target = ev.target as HTMLElement;

        const copyBtn = target.closest('[data-copy]') as HTMLElement | null;
        if (copyBtn) {
          const val = copyBtn.dataset.copy || '';
          void copyTextToClipboard(val);
          copyBtn.textContent = '✓';
          setTimeout(() => {
            if (!destroyed) copyBtn.textContent = 'Copy';
          }, 900);
          return;
        }

        const jumpEntryEl = target.closest('[data-action="jump-entry"]');
        if (jumpEntryEl && report) {
          ev.preventDefault();
          jumpToAddressOrSymbol(report.entryPoint, '_start');
          return;
        }

        const qfilterEl = target.closest('[data-qfilter]') as HTMLElement | null;
        if (qfilterEl) {
          disasmQuickFilter = (qfilterEl.dataset.qfilter as DisasmQuickFilter) || 'all';
          renderMainPane();
          return;
        }

        const showAllBtn = target.closest('[data-action="show-all-disasm"]');
        if (showAllBtn) {
          disasmShowAll = true;
          renderMainPane();
          return;
        }

        const instToHexBtn = target.closest('[data-action="inst-to-hex"]');
        if (instToHexBtn && selectedInstOffset >= 0) {
          jumpToHexOffset(selectedInstOffset, 4);
          return;
        }

        const instRow = target.closest('.kalire-inst-row') as HTMLElement | null;
        if (instRow) {
          selectedInstAddr = instRow.dataset.instAddr || '';
          selectedInstOffset = Number(instRow.dataset.instOff ?? -1);
          mainPane.querySelectorAll('.kalire-inst-row.is-selected').forEach((el) => {
            el.classList.remove('is-selected');
          });
          instRow.classList.add('is-selected');
          renderMainPane();
          return;
        }

        const jumpHexEl = target.closest('[data-jump-hex]') as HTMLElement | null;
        if (jumpHexEl) {
          ev.preventDefault();
          const off = Number(jumpHexEl.dataset.jumpHex ?? 0);
          jumpToHexOffset(off, 8);
          return;
        }

        if (target.closest('[data-action="hex-prev"]')) {
          hexPage = Math.max(0, hexPage - 1);
          renderHexTab();
          bindMainPaneInputs();
          return;
        }

        if (target.closest('[data-action="hex-next"]')) {
          hexPage += 1;
          renderHexTab();
          bindMainPaneInputs();
          return;
        }

        if (target.closest('[data-action="hex-jump-go"]')) {
          const inp = mainPane.querySelector('[data-role="hex-jump-input"]') as HTMLInputElement | null;
          if (inp) {
            const off = parseHexOrDecOffset(inp.value);
            if (off !== null) jumpToHexOffset(off, 1);
          }
          return;
        }

        if (target.closest('[data-action="hex-find-next"]')) {
          const inp = mainPane.querySelector('[data-role="hex-search-input"]') as HTMLInputElement | null;
          if (inp) runHexSearch(inp.value);
          return;
        }

        if (target.closest('[data-action="exec-wasi"]')) {
          void executeWasiModule();
          return;
        }

        if (target.closest('[data-action="term-wasi"]')) {
          const cli = [currentPath, wasiArgsInput.trim()].filter(Boolean).join(' ');
          os.runInTerminal(cli);
          return;
        }

        if (target.closest('[data-action="clear-wasi-out"]')) {
          wasiOutputText = '';
          renderMainPane();
        }
      });

      // Drag & Drop Host Binary support right onto KaliRE window
      container.addEventListener('dragover', (ev) => {
        ev.preventDefault();
      });
      container.addEventListener('drop', (ev) => {
        ev.preventDefault();
        const file = ev.dataTransfer?.files?.[0];
        if (file) {
          void handleUploadedFile(file);
        }
      });

      const unsubVfs = os.kernel.onVfsChanged(() => {
        if (!destroyed) refreshTargetSelector();
      });

      void loadTargetPath(initialArgPath);

      return {
        destroy() {
          destroyed = true;
          unsubVfs();
        },
      };
    },
  };
}
