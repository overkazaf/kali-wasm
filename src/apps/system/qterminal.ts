import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  HardwareVmState,
  ShellExecResult,
} from '../../types/os';
import { NATIVE_X86_QUICK_COMMANDS, SerialPtyTerminal } from '../vm/linux-vm-app';

interface TerminalTabState {
  id: string;
  kind: 'wasm-shell' | 'hw-vm';
  sessionId: string;
  user: string;
  uid: number;
  hostname: string;
  cwd: string;
  historyHtml: string[];
  cmdHistory: string[];
  historyIndex: number;
  draftInput: string;
  busy: boolean;
  queue: string[];
  pty?: SerialPtyTerminal;
  abortActiveTask?: () => void;
}

const QUICK_COMMANDS: Array<{ label: string; cmd: string }> = [
  { label: 'kalifetch', cmd: 'kalifetch' },
  { label: 'ai --status', cmd: 'ai --status' },
  { label: 'nmap 10.13.37.0/24', cmd: 'nmap -sV 10.13.37.0/24' },
  {
    label: 'sqlmap --dump',
    cmd: 'sqlmap -u "http://10.13.37.10/products?id=1" --dump',
  },
  { label: 'wasi-sysinfo', cmd: 'wasi-sysinfo' },
  { label: 'ls /opt/samples', cmd: 'ls -la /opt/samples' },
  { label: 'Cyber Range Guide', cmd: 'cat ~/Desktop/README-CYBER-RANGE.md' },
];

function tokenizeShellWords(line: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let quote: "'" | '"' | null = null;
  let hasToken = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < line.length) {
        cur += line[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      hasToken = true;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
    } else if (ch === '\\' && i + 1 < line.length) {
      cur += line[++i];
      hasToken = true;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
    } else {
      cur += ch;
      hasToken = true;
    }
  }
  if (hasToken) {
    tokens.push(cur);
  }
  return tokens;
}

function padRight(str: string, len: number): string {
  return str.length >= len ? str : str + ' '.repeat(len - str.length);
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Converts xterm 256-color index (0..255) to CSS hex/rgb color.
 * Strictly avoids purple/violet hues by mapping violet cube indices toward tactical Kali Blue/Cyan.
 */
function xterm256ToCss(idx: number): string {
  const n = Math.max(0, Math.min(255, idx | 0));
  const std16 = [
    '#3b4659', '#e04f5f', '#2ec27e', '#f5a623',
    '#3b8eea', '#22b8cf', '#18c4e6', '#d5e0f0',
    '#697a92', '#ff7382', '#4ce09b', '#ffc25c',
    '#58a6ff', '#5ce1e6', '#63e6ff', '#ffffff',
  ];
  if (n < 16) return std16[n];

  if (n >= 232) {
    const level = 8 + (n - 232) * 10;
    return `rgb(${level}, ${level}, ${level})`;
  }

  const cube = n - 16;
  const rIdx = Math.floor(cube / 36);
  let gIdx = Math.floor((cube % 36) / 6);
  const bIdx = cube % 6;

  // Remap violet/purple region (high R & high B with very low G) into Kali Blue/Cyan
  if (rIdx >= 2 && bIdx >= 3 && gIdx <= 1) {
    gIdx = Math.min(5, Math.max(2, bIdx - 1));
  }

  const steps = [0, 95, 135, 175, 215, 255];
  const r = rIdx >= 2 && bIdx >= 3 ? Math.min(steps[rIdx], 75) : steps[rIdx];
  const g = steps[gIdx];
  const b = steps[bIdx];
  return `rgb(${r}, ${g}, ${b})`;
}

function clampSafeRgb(r: number, g: number, b: number): string {
  let cr = Math.max(0, Math.min(255, r | 0));
  let cg = Math.max(0, Math.min(255, g | 0));
  const cb = Math.max(0, Math.min(255, b | 0));
  // Shift purple/violet TrueColor values toward Kali Blue/Cyan
  if (cr > 110 && cb > 130 && cg < Math.min(cr, cb) * 0.55) {
    cg = Math.round(cb * 0.68);
    cr = Math.round(cr * 0.35);
  }
  return `rgb(${cr}, ${cg}, ${cb})`;
}

/**
 * Full ANSI SGR Escape Sequence Renderer -> Safe HTML string
 */
export function renderAnsiToHtml(raw: string): string {
  if (!raw) return '';

  interface StyleState {
    bold: boolean;
    dim: boolean;
    italic: boolean;
    underline: boolean;
    fgClass: string;
    bgClass: string;
    fgColor: string;
    bgColor: string;
  }

  const state: StyleState = {
    bold: false,
    dim: false,
    italic: false,
    underline: false,
    fgClass: '',
    bgClass: '',
    fgColor: '',
    bgColor: '',
  };

  const resetState = () => {
    state.bold = false;
    state.dim = false;
    state.italic = false;
    state.underline = false;
    state.fgClass = '';
    state.bgClass = '';
    state.fgColor = '';
    state.bgColor = '';
  };

  const hasActiveStyle = (): boolean =>
    Boolean(
      state.bold ||
        state.dim ||
        state.italic ||
        state.underline ||
        state.fgClass ||
        state.bgClass ||
        state.fgColor ||
        state.bgColor
    );

  const openSpan = (): string => {
    const classes: string[] = [];
    if (state.bold) classes.push('ansi-bold');
    if (state.dim) classes.push('ansi-dim');
    if (state.italic) classes.push('ansi-italic');
    if (state.underline) classes.push('ansi-underline');
    if (state.fgClass) classes.push(state.fgClass);
    if (state.bgClass) classes.push(state.bgClass);

    const styles: string[] = [];
    if (state.fgColor) styles.push(`color:${state.fgColor}`);
    if (state.bgColor) styles.push(`background-color:${state.bgColor}`);

    const classAttr = classes.length > 0 ? ` class="${classes.join(' ')}"` : '';
    const styleAttr = styles.length > 0 ? ` style="${styles.join(';')}"` : '';
    return `<span${classAttr}${styleAttr}>`;
  };

  // Match CSI escape sequences: \x1b[ ... <finalByte>
  const csiRegex = /\x1b\[([0-9;]*)([A-Za-z])/g;
  let out = '';
  let lastIdx = 0;
  let spanOpen = false;
  let match: RegExpExecArray | null;

  const appendText = (chunk: string) => {
    if (!chunk) return;
    const escaped = escapeHtml(chunk);
    if (hasActiveStyle()) {
      if (!spanOpen) {
        out += openSpan();
        spanOpen = true;
      }
      out += escaped;
    } else {
      if (spanOpen) {
        out += '</span>';
        spanOpen = false;
      }
      out += escaped;
    }
  };

  while ((match = csiRegex.exec(raw)) !== null) {
    if (match.index > lastIdx) {
      appendText(raw.slice(lastIdx, match.index));
    }
    lastIdx = csiRegex.lastIndex;

    const paramsStr = match[1];
    const cmd = match[2];

    if (cmd !== 'm') {
      // Ignore non-SGR cursor/erase CSI sequences in inline text
      continue;
    }

    if (spanOpen) {
      out += '</span>';
      spanOpen = false;
    }

    const codes = paramsStr === '' ? [0] : paramsStr.split(';').map((s) => Number(s || '0'));
    for (let i = 0; i < codes.length; i++) {
      const code = codes[i];
      if (code === 0) {
        resetState();
      } else if (code === 1) {
        state.bold = true;
      } else if (code === 2) {
        state.dim = true;
      } else if (code === 3) {
        state.italic = true;
      } else if (code === 4) {
        state.underline = true;
      } else if (code === 22) {
        state.bold = false;
        state.dim = false;
      } else if (code === 23) {
        state.italic = false;
      } else if (code === 24) {
        state.underline = false;
      } else if ((code >= 30 && code <= 37) || (code >= 90 && code <= 97)) {
        state.fgClass = `ansi-fg-${code}`;
        state.fgColor = '';
      } else if (code === 39) {
        state.fgClass = '';
        state.fgColor = '';
      } else if (code >= 40 && code <= 47) {
        state.bgClass = `ansi-bg-${code}`;
        state.bgColor = '';
      } else if (code >= 100 && code <= 107) {
        state.bgClass = `ansi-bg-${code - 60}`;
        state.bgColor = '';
      } else if (code === 49) {
        state.bgClass = '';
        state.bgColor = '';
      } else if (code === 38 || code === 48) {
        const isFg = code === 38;
        const mode = codes[i + 1];
        if (mode === 5 && i + 2 < codes.length) {
          const cssColor = xterm256ToCss(codes[i + 2]);
          if (isFg) {
            state.fgClass = '';
            state.fgColor = cssColor;
          } else {
            state.bgClass = '';
            state.bgColor = cssColor;
          }
          i += 2;
        } else if (mode === 2 && i + 4 < codes.length) {
          const cssColor = clampSafeRgb(codes[i + 2], codes[i + 3], codes[i + 4]);
          if (isFg) {
            state.fgClass = '';
            state.fgColor = cssColor;
          } else {
            state.bgClass = '';
            state.bgColor = cssColor;
          }
          i += 4;
        }
      }
    }
  }

  if (lastIdx < raw.length) {
    appendText(raw.slice(lastIdx));
  }
  if (spanOpen) {
    out += '</span>';
  }
  return out;
}

function formatDisplayCwd(cwd: string, uid: number): string {
  if (uid !== 0) {
    if (cwd === '/home/kali') return '~';
    if (cwd.startsWith('/home/kali/')) return `~/${cwd.slice('/home/kali/'.length)}`;
  }
  return cwd || '/';
}

function buildKaliPromptTopHtml(user: string, uid: number, hostname: string, cwd: string): string {
  const isRoot = uid === 0;
  const frameCls = isRoot ? 'qt-p-frame is-root' : 'qt-p-frame is-user';
  const identCls = isRoot ? 'qt-p-ident-root' : 'qt-p-ident-user';
  const displayPath = escapeHtml(formatDisplayCwd(cwd, uid));
  const ident = `${escapeHtml(user)}㉿${escapeHtml(hostname || 'kali')}`;
  return `<span class="${frameCls}">┌──(</span><span class="${identCls}">${ident}</span><span class="${frameCls}">)-[</span><span class="qt-p-cwd">${displayPath}</span><span class="${frameCls}">]</span>`;
}

function buildKaliPromptBottomPrefixHtml(uid: number): string {
  const isRoot = uid === 0;
  const frameCls = isRoot ? 'qt-p-frame is-root' : 'qt-p-frame is-user';
  const symCls = isRoot ? 'qt-p-sym-root' : 'qt-p-sym-user';
  const sym = isRoot ? '#' : '$';
  return `<span class="${frameCls}">└─</span><span class="${symCls}">${sym}</span>`;
}

function longestCommonPrefix(items: string[]): string {
  if (items.length === 0) return '';
  let prefix = items[0];
  for (let i = 1; i < items.length; i++) {
    while (!items[i].startsWith(prefix) && prefix.length > 0) {
      prefix = prefix.slice(0, -1);
    }
  }
  return prefix;
}

export const qterminalApp: AppDefinition = {
  id: 'qterminal',
  name: 'QTerminal',
  genericName: 'Kali Linux Terminal Emulator',
  description: 'Multi-tab Kali Zsh shell with Wasm microkernel syscalls, WASI execution & ANSI colors',
  categories: ['favorites', '10-system-utilities'],
  iconSvg: KALI_ICONS.qterminal,
  defaultWidth: 850,
  defaultHeight: 530,
  minWidth: 460,
  minHeight: 300,
  singleton: false,

  mount(ctx: AppLaunchContext): AppInstanceHandle & { executeCommand: (cmd: string) => void } {
    const { os, container, windowId, setTitle, close } = ctx;

    let tabSeq = 1;
    let quickBarVisible = true;
    const tabs: TerminalTabState[] = [];
    let activeTabId = '';
    const queuedVmCommands: string[] = [];

    container.innerHTML = `
      <div class="qt-root">
        <div class="qt-tabbar">
          <div class="qt-tabs-list" data-role="tabs-list" role="tablist"></div>
          <div class="qt-tabbar-actions">
            <button type="button" class="qt-icon-btn" data-action="new-tab" title="Open New Wasm Shell Tab">+ Tab</button>
            <button type="button" class="qt-icon-btn qt-icon-btn-vm" data-action="new-vm-tab" title="Open Embedded [x86 Linux 6.8] Hardware PTY Tab (ttyS0)">+ x86 VM</button>
            <button type="button" class="qt-icon-btn" data-action="toggle-quickbar" title="Toggle Quick Cyber Range Commands">Snippets</button>
            <button type="button" class="qt-icon-btn" data-action="clear-term" title="Clear Terminal (Ctrl+L)">Clear</button>
          </div>
        </div>
        <div class="qt-quickbar" data-role="quickbar"></div>
        <div class="qt-viewport" data-role="viewport">
          <div class="qt-history" data-role="history"></div>
          <div class="qt-prompt-block" data-role="prompt-block">
            <div class="qt-prompt-line1" data-role="prompt-line1"></div>
            <div class="qt-prompt-line2">
              <span data-role="prompt-line2-prefix"></span>
              <input
                type="text"
                class="qt-input"
                data-role="cmd-input"
                aria-label="Terminal Command Input"
                autocomplete="off"
                autocorrect="off"
                autocapitalize="off"
                spellcheck="false"
              />
            </div>
          </div>
          <div class="qt-completions" data-role="completions" hidden></div>
        </div>
        <div class="qt-vm-pane" data-role="vm-pane" hidden>
          <div class="qt-vm-subbar">
            <div class="qt-vm-subbar-left">
              <span class="kali-badge kali-badge-cyan" data-role="qt-vm-badge">STOPPED</span>
              <span>Linux 6.8.12 i686 • ttyS0 • 9P /mnt</span>
            </div>
            <div class="qt-vm-subbar-right">
              <button type="button" class="qt-icon-btn" data-action="qt-vm-sync" title="Sync /home/kali/Desktop to /mnt/desktop">Sync /mnt</button>
              <button type="button" class="qt-icon-btn" data-action="qt-vm-open-full" title="Open Dedicated x86 Linux 6.8 VM Workbench">VM Window</button>
            </div>
          </div>
          <div class="lvm-pane" data-role="qt-vm-pty-host"></div>
        </div>
      </div>
    `;

    const tabsListEl = container.querySelector<HTMLElement>('[data-role="tabs-list"]')!;
    const quickBarEl = container.querySelector<HTMLElement>('[data-role="quickbar"]')!;
    const viewportEl = container.querySelector<HTMLElement>('[data-role="viewport"]')!;
    const vmPaneEl = container.querySelector<HTMLElement>('[data-role="vm-pane"]')!;
    const vmBadgeEl = container.querySelector<HTMLElement>('[data-role="qt-vm-badge"]')!;
    const vmPtyHostEl = container.querySelector<HTMLElement>('[data-role="qt-vm-pty-host"]')!;
    const historyEl = container.querySelector<HTMLElement>('[data-role="history"]')!;
    const promptLine1El = container.querySelector<HTMLElement>('[data-role="prompt-line1"]')!;
    const promptPrefixEl = container.querySelector<HTMLElement>('[data-role="prompt-line2-prefix"]')!;
    const inputEl = container.querySelector<HTMLInputElement>('[data-role="cmd-input"]')!;
    const completionsEl = container.querySelector<HTMLElement>('[data-role="completions"]')!;

    const getActiveTab = (): TerminalTabState => {
      return tabs.find((t) => t.id === activeTabId) || tabs[0];
    };

    const focusActiveInput = () => {
      const tab = getActiveTab();
      if (!tab) return;
      if (tab.kind === 'hw-vm') {
        tab.pty?.focus();
      } else {
        inputEl.focus();
      }
    };

    const sendVmQuickCommand = async (cmd: string) => {
      const tab = getActiveTab();
      tab?.pty?.focus();
      if (os.hwVm.state === 'running') {
        os.hwVm.sendSerial(`${cmd}\r`);
      } else {
        queuedVmCommands.push(cmd);
        if (os.hwVm.state === 'stopped' || os.hwVm.state === 'error') {
          await os.hwVm.boot();
        }
      }
    };

    const renderQuickBar = () => {
      quickBarEl.innerHTML = '';
      const active = getActiveTab();
      const isVm = active?.kind === 'hw-vm';

      const quickLabel = document.createElement('span');
      quickLabel.className = 'qt-quick-label';
      quickLabel.textContent = isVm ? 'x86 Exec:' : 'Quick:';
      quickBarEl.appendChild(quickLabel);

      const items = isVm ? NATIVE_X86_QUICK_COMMANDS : QUICK_COMMANDS;
      for (const qc of items) {
        const pill = document.createElement('button');
        pill.type = 'button';
        pill.className = 'qt-quick-pill';
        pill.dataset.quickCmd = qc.cmd;
        pill.title = qc.cmd;
        pill.textContent = isVm ? qc.cmd : qc.label;
        pill.addEventListener('click', () => {
          if (isVm) {
            void sendVmQuickCommand(qc.cmd);
          } else {
            runCommandInActiveTab(qc.cmd);
          }
        });
        quickBarEl.appendChild(pill);
      }
    };

    const updateVmSubbarState = (st: HardwareVmState) => {
      vmBadgeEl.textContent =
        st === 'running'
          ? 'RUNNING (v86 JIT)'
          : st === 'booting'
            ? 'BOOTING Linux 6.8...'
            : st.toUpperCase();
      vmBadgeEl.className =
        st === 'running'
          ? 'kali-badge kali-badge-green'
          : st === 'booting'
            ? 'kali-badge kali-badge-amber'
            : st === 'error'
              ? 'kali-badge kali-badge-red'
              : 'kali-badge kali-badge-cyan';

      if (st === 'running' && queuedVmCommands.length > 0) {
        const pending = queuedVmCommands.splice(0);
        for (const cmd of pending) {
          os.hwVm.sendSerial(`${cmd}\r`);
        }
      }
    };

    const syncPromptInfo = (tab: TerminalTabState) => {
      try {
        const info = os.kernel.getPromptInfo(tab.sessionId);
        tab.user = info.user || 'kali';
        tab.uid = info.uid ?? 1000;
        tab.hostname = info.hostname || 'kali';
        tab.cwd = info.cwd || '/home/kali';
      } catch {
        // Fallback defaults
      }
    };

    const scrollToBottom = () => {
      viewportEl.scrollTop = viewportEl.scrollHeight;
    };

    const renderTabsBar = () => {
      tabsListEl.innerHTML = '';
      const active = getActiveTab();
      const vmState = os.hwVm.state;

      for (const tab of tabs) {
        const tabBtn = document.createElement('div');
        tabBtn.className = 'qt-tab';
        if (tab.id === activeTabId) tabBtn.classList.add('is-active');
        if (tab.kind === 'hw-vm') {
          tabBtn.classList.add('is-vm');
        } else if (tab.uid === 0) {
          tabBtn.classList.add('is-root');
        }
        tabBtn.setAttribute('role', 'tab');
        tabBtn.dataset.tabId = tab.id;

        if (tab.kind === 'hw-vm') {
          const dotCls =
            vmState === 'running'
              ? 'qt-tab-vm-dot is-running'
              : vmState === 'booting'
                ? 'qt-tab-vm-dot is-booting'
                : 'qt-tab-vm-dot';
          tabBtn.innerHTML = `
            <span class="${dotCls}"></span>
            <span class="qt-tab-title">[x86 Linux 6.8]</span>
            <button type="button" class="qt-tab-close" aria-label="Close tab" title="Close Tab">×</button>
          `;
        } else {
          const shortCwd = formatDisplayCwd(tab.cwd, tab.uid);
          const label = `${tab.user}@${tab.hostname}: ${shortCwd}`;
          tabBtn.innerHTML = `
            <span class="qt-tab-title"></span>
            <button type="button" class="qt-tab-close" aria-label="Close tab" title="Close Tab">×</button>
          `;
          tabBtn.querySelector<HTMLElement>('.qt-tab-title')!.textContent = label;
        }

        tabBtn.addEventListener('click', (e) => {
          if ((e.target as HTMLElement).closest('.qt-tab-close')) return;
          switchTab(tab.id);
        });

        tabBtn.querySelector<HTMLButtonElement>('.qt-tab-close')!.addEventListener('click', (e) => {
          e.stopPropagation();
          closeTab(tab.id);
        });

        tabsListEl.appendChild(tabBtn);
      }

      if (active) {
        if (active.kind === 'hw-vm') {
          setTitle(`QTerminal — [x86 Linux 6.8] ttyS0 (${vmState.toUpperCase()})`);
        } else {
          const displayCwd = formatDisplayCwd(active.cwd, active.uid);
          setTitle(`QTerminal — ${active.user}㉿${active.hostname}: ${displayCwd}`);
        }
      }
    };

    const renderActiveTerminal = () => {
      const tab = getActiveTab();
      if (!tab) return;

      renderQuickBar();

      if (tab.kind === 'hw-vm') {
        viewportEl.hidden = true;
        vmPaneEl.hidden = false;
        updateVmSubbarState(os.hwVm.state);
        renderTabsBar();
        return;
      }

      vmPaneEl.hidden = true;
      viewportEl.hidden = false;
      historyEl.innerHTML = tab.historyHtml.join('');
      promptLine1El.innerHTML = buildKaliPromptTopHtml(tab.user, tab.uid, tab.hostname, tab.cwd);
      promptPrefixEl.innerHTML = buildKaliPromptBottomPrefixHtml(tab.uid);
      inputEl.disabled = tab.busy;
      completionsEl.hidden = true;
      renderTabsBar();
      scrollToBottom();
    };

    const createTab = (makeActive = true): TerminalTabState => {
      const num = tabSeq++;
      const sessionId = `qterm-${windowId}-s${num}-${Date.now().toString(36)}`;
      const tab: TerminalTabState = {
        id: `tab-${num}`,
        kind: 'wasm-shell',
        sessionId,
        user: 'kali',
        uid: 1000,
        hostname: 'kali',
        cwd: '/home/kali',
        historyHtml: [],
        cmdHistory: [],
        historyIndex: -1,
        draftInput: '',
        busy: false,
        queue: [],
      };
      syncPromptInfo(tab);
      tabs.push(tab);
      if (makeActive) {
        activeTabId = tab.id;
        inputEl.value = '';
        renderActiveTerminal();
        inputEl.focus();
      } else {
        renderTabsBar();
      }
      return tab;
    };

    const createOrFocusVmTab = (): TerminalTabState => {
      const existing = tabs.find((t) => t.kind === 'hw-vm');
      if (existing) {
        switchTab(existing.id);
        if (os.hwVm.state === 'stopped' || os.hwVm.state === 'error') {
          void os.hwVm.boot().catch((err) => {
            os.notify('x86 Kernel Boot Error', String(err), 'error');
          });
        }
        return existing;
      }

      const current = getActiveTab();
      if (current && current.kind === 'wasm-shell') {
        current.draftInput = inputEl.value;
      }

      const num = tabSeq++;
      vmPtyHostEl.innerHTML = '';
      const pty = new SerialPtyTerminal(vmPtyHostEl, os.hwVm);
      const tab: TerminalTabState = {
        id: `tab-vm-${num}`,
        kind: 'hw-vm',
        sessionId: `qterm-hwvm-${windowId}`,
        user: 'root',
        uid: 0,
        hostname: 'kali-x86',
        cwd: '/root',
        historyHtml: [],
        cmdHistory: [],
        historyIndex: -1,
        draftInput: '',
        busy: false,
        queue: [],
        pty,
      };
      tabs.push(tab);
      activeTabId = tab.id;
      renderActiveTerminal();
      pty.focus();

      if (os.hwVm.state === 'stopped' || os.hwVm.state === 'error') {
        void os.hwVm.boot().catch((err) => {
          os.notify('x86 Kernel Boot Error', String(err), 'error');
        });
      }

      return tab;
    };

    const switchTab = (tabId: string) => {
      const current = getActiveTab();
      if (current && current.kind === 'wasm-shell') {
        current.draftInput = inputEl.value;
      }
      const next = tabs.find((t) => t.id === tabId);
      if (!next) return;
      activeTabId = next.id;
      if (next.kind === 'wasm-shell') {
        inputEl.value = next.draftInput;
      }
      renderActiveTerminal();
      focusActiveInput();
    };

    const closeTab = (tabId: string) => {
      if (tabs.length <= 1) {
        const last = tabs[0];
        last?.pty?.destroy();
        close();
        return;
      }
      const idx = tabs.findIndex((t) => t.id === tabId);
      if (idx === -1) return;
      const [removed] = tabs.splice(idx, 1);
      if (removed.kind === 'hw-vm') {
        removed.pty?.destroy();
        vmPtyHostEl.innerHTML = '';
      }
      if (activeTabId === tabId) {
        const nextTab = tabs[Math.max(0, idx - 1)];
        activeTabId = nextTab.id;
        if (nextTab.kind === 'wasm-shell') {
          inputEl.value = nextTab.draftInput;
        }
      }
      renderActiveTerminal();
      focusActiveInput();
    };

    const appendEntryToTab = (tab: TerminalTabState, htmlBlock: string) => {
      tab.historyHtml.push(`<div class="qt-entry">${htmlBlock}</div>`);
      if (tab.historyHtml.length > 400) {
        tab.historyHtml.shift();
      }
      if (tab.id === activeTabId) {
        const div = document.createElement('div');
        div.className = 'qt-entry';
        div.innerHTML = htmlBlock;
        historyEl.appendChild(div);
        while (historyEl.children.length > 400) {
          historyEl.firstElementChild?.remove();
        }
        scrollToBottom();
      }
    };

    const clearTab = (tab: TerminalTabState) => {
      tab.historyHtml = [];
      if (tab.id === activeTabId) {
        historyEl.innerHTML = '';
        completionsEl.hidden = true;
      }
    };

    const handleExecActions = (tab: TerminalTabState, res: ShellExecResult) => {
      if (!res.actions || res.actions.length === 0) return;
      for (const act of res.actions) {
        if (act.type === 'clear') {
          clearTab(tab);
        } else if (act.type === 'toggle-undercover') {
          os.toggleUndercover();
        } else if (act.type === 'open-app') {
          os.openApp(act.appId, act.args);
        }
      }
    };

    const createLiveEntry = (tab: TerminalTabState) => {
      const entryEl = document.createElement('div');
      entryEl.className = 'qt-entry';
      if (tab.historyHtml.length >= 400) {
        tab.historyHtml.shift();
        if (tab.id === activeTabId) {
          historyEl.firstElementChild?.remove();
        }
      }
      const entryIdx = tab.historyHtml.length;
      tab.historyHtml.push('<div class="qt-entry"></div>');
      if (tab.id === activeTabId) {
        historyEl.appendChild(entryEl);
        scrollToBottom();
      }
      const sync = () => {
        if (entryIdx < tab.historyHtml.length) {
          tab.historyHtml[entryIdx] = `<div class="qt-entry">${entryEl.innerHTML}</div>`;
        }
        if (tab.id === activeTabId) {
          if (!entryEl.isConnected) {
            const existing = historyEl.children[entryIdx];
            if (existing) {
              historyEl.replaceChild(entryEl, existing);
            } else {
              historyEl.appendChild(entryEl);
            }
          }
          scrollToBottom();
        }
      };
      return { entryEl, sync };
    };

    const runBuiltinAiCommand = async (tab: TerminalTabState, trimmedCmd: string): Promise<void> => {
      const words = tokenizeShellWords(trimmedCmd);
      const args = words.slice(1);
      const firstArg = args[0] || '';

      // 1. ai / ai --help
      if (args.length === 0 || firstArg === '--help' || firstArg === '-h' || firstArg === 'help') {
        const hw = await os.ai.probeHardware();
        const st = os.ai.getStatus();
        const gpuSummary =
          hw.supported && hw.adapterFound
            ? `\x1b[92mWebGPU Ready\x1b[0m (${hw.vendor || 'GPU'}${hw.architecture ? ` / ${hw.architecture}` : ''}, shader-f16: ${hw.hasShaderF16 ? '\x1b[92mYES\x1b[0m' : '\x1b[93mFP32\x1b[0m'})`
            : `\x1b[93mWebGPU Unavailable\x1b[0m (Fallback: llama.cpp Wasm SIMD)`;
        const modelSummary = st.loadedModelId
          ? `\x1b[96m${st.loadedModelLabel || st.loadedModelId}\x1b[0m [\x1b[92m${st.state.toUpperCase()}\x1b[0m on ${st.computeBackendLabel}]`
          : `\x1b[2mNone loaded (auto-loads starter model on first prompt)\x1b[0m`;

        const lines = [
          `\x1b[1;96mKaliAI Local WebGPU & Wasm SIMD Copilot\x1b[0m \x1b[2m(100% In-Browser • Zero Cloud API)\x1b[0m`,
          `  Hardware : ${gpuSummary} • Wasm SIMD: ${hw.wasmSimdSupported ? '\x1b[92mYES\x1b[0m' : '\x1b[91mNO\x1b[0m'}`,
          `  Engine   : \x1b[94m${hw.recommendedEngine}\x1b[0m`,
          `  Model    : ${modelSummary}`,
          ``,
          `\x1b[1;94mUsage & Examples:\x1b[0m`,
          `  \x1b[96mai --status\x1b[0m                                           Probe GPU adapter, shader-f16, SIMD & live tok/s`,
          `  \x1b[96mai --models\x1b[0m                                           List local WebLLM & GGUF model catalog`,
          `  \x1b[96mai --load <model-id>\x1b[0m                                  Download/load a model into WebGPU or Wasm SIMD`,
          `  \x1b[96mai "解释 ELF checksec NX/PIE/RELRO"\x1b[0m                   Stream technical Q&A tokens in terminal`,
          `  \x1b[96mai --tools "反汇编分析 /opt/samples/vault_auth.elf"\x1b[0m   Run autonomous OS Agent tool calls + analysis`,
          `  \x1b[96mai --gui\x1b[0m                                              Open KaliAI WebGPU Copilot desktop window`,
        ];
        appendEntryToTab(tab, `<div class="qt-output">${renderAnsiToHtml(lines.join('\n'))}</div>`);
        return;
      }

      // 2. ai --status
      if (firstArg === '--status' || firstArg === 'status') {
        const hw = await os.ai.probeHardware();
        const st = os.ai.getStatus();
        const webgpuTag =
          hw.supported && hw.adapterFound
            ? hw.isFallbackAdapter
              ? '\x1b[93mSUPPORTED (Software Fallback Adapter)\x1b[0m'
              : '\x1b[92mSUPPORTED (Hardware GPU Adapter)\x1b[0m'
            : '\x1b[93mUNAVAILABLE (Using Wasm SIMD Engine)\x1b[0m';
        const adapterDesc = [hw.vendor, hw.architecture, hw.device || hw.description]
          .filter(Boolean)
          .join(' • ') || 'Browser Default Adapter';

        const lines = [
          `\x1b[1;96m┌── KaliAI Local Compute & Hardware Telemetry ──────────────────────────\x1b[0m`,
          `\x1b[96m│\x1b[0m WebGPU Status    : ${webgpuTag}`,
          `\x1b[96m│\x1b[0m GPU Adapter      : \x1b[1m${adapterDesc}\x1b[0m`,
          `\x1b[96m│\x1b[0m Shader Features  : shader-f16=${hw.hasShaderF16 ? '\x1b[92mENABLED\x1b[0m' : '\x1b[93mNO (auto-FP32)\x1b[0m'} • subgroups=${hw.hasSubgroups ? '\x1b[92mYES\x1b[0m' : '\x1b[2mNO\x1b[0m'}`,
          `\x1b[96m│\x1b[0m GPU Memory Cap   : MaxBuffer ${hw.maxBufferSizeMB} MB • StorageBind ${hw.maxStorageBufferBindingSizeMB} MB • Est. VRAM ~${hw.estimatedVramMB} MB`,
          `\x1b[96m│\x1b[0m Wasm CPU Engine  : SIMD128=${hw.wasmSimdSupported ? '\x1b[92mENABLED\x1b[0m' : '\x1b[91mNO\x1b[0m'} • MultiThread=${hw.wasmThreadsSupported ? '\x1b[92mENABLED\x1b[0m' : '\x1b[2mSINGLE-THREAD\x1b[0m'}`,
          `\x1b[96m│\x1b[0m Recommended      : \x1b[94m${hw.recommendedEngine}\x1b[0m \x1b[2m(${hw.reason})\x1b[0m`,
          `\x1b[96m├───────────────────────────────────────────────────────────────────────\x1b[0m`,
          `\x1b[96m│\x1b[0m Lifecycle State  : \x1b[1;92m${st.state.toUpperCase()}\x1b[0m`,
          `\x1b[96m│\x1b[0m Active Model     : ${st.loadedModelLabel || st.loadedModelId || '\x1b[2m(none loaded)\x1b[0m'}`,
          `\x1b[96m│\x1b[0m Compute Backend  : ${st.computeBackendLabel || 'Idle'}${st.cachedInBrowser ? ' \x1b[92m[Cached]\x1b[0m' : ''}`,
          `\x1b[96m│\x1b[0m Throughput       : Decode \x1b[96m${st.decodeTokensPerSec.toFixed(1)} tok/s\x1b[0m • Prefill \x1b[94m${st.prefillTokensPerSec.toFixed(1)} tok/s\x1b[0m • Total ${st.totalTokensGenerated} tok`,
          ...(st.lastError ? [`\x1b[96m│\x1b[0m Last Error       : \x1b[91m${st.lastError}\x1b[0m`] : []),
          `\x1b[1;96m└───────────────────────────────────────────────────────────────────────\x1b[0m`,
        ];
        appendEntryToTab(tab, `<div class="qt-output">${renderAnsiToHtml(lines.join('\n'))}</div>`);
        return;
      }

      // 3. ai --models
      if (firstArg === '--models' || firstArg === 'models') {
        const catalog = os.ai.getCatalog();
        const st = os.ai.getStatus();
        const cachedList = await Promise.all(
          catalog.map((m) => os.ai.isModelCached(m.id).catch(() => false))
        );

        const header =
          `\x1b[1;96m${padRight('ID', 25)}${padRight('Engine', 15)}${padRight('Params', 8)}${padRight('Quant', 10)}${padRight('Download MB', 13)}${padRight('VRAM MB', 9)}State\x1b[0m`;
        const sep = `\x1b[2m${'─'.repeat(88)}\x1b[0m`;
        const rows = catalog.map((m, idx) => {
          const isLoaded = st.loadedModelId === m.id && (st.state === 'ready' || st.state === 'generating');
          const stateBadge = isLoaded
            ? '\x1b[1;92m* ACTIVE\x1b[0m'
            : cachedList[idx]
              ? '\x1b[96mCACHED\x1b[0m'
              : '\x1b[2mremote\x1b[0m';
          const engColor = m.engine === 'webllm-webgpu' ? '\x1b[94m' : '\x1b[36m';
          return (
            `\x1b[1m${padRight(m.id, 25)}\x1b[0m` +
            `${engColor}${padRight(m.engine, 15)}\x1b[0m` +
            `${padRight(m.params, 8)}` +
            `${padRight(m.quantization, 10)}` +
            `${padRight(`${m.downloadSizeMB} MB`, 13)}` +
            `${padRight(`${m.vramRequiredMB} MB`, 9)}` +
            stateBadge
          );
        });

        const footer = `\n\x1b[2mLoad a model directly in terminal:\x1b[0m \x1b[96mai --load <model-id>\x1b[0m`;
        appendEntryToTab(
          tab,
          `<div class="qt-output">${renderAnsiToHtml([header, sep, ...rows, footer].join('\n'))}</div>`
        );
        return;
      }

      // 4. ai --load <model-id>
      if (firstArg === '--load') {
        const targetId = (args[1] || '').trim();
        const catalog = os.ai.getCatalog();
        if (!targetId) {
          const ids = catalog.map((m) => m.id).join(', ');
          appendEntryToTab(
            tab,
            `<div class="qt-output-stderr">${renderAnsiToHtml(
              `Usage: ai --load <model-id>\nAvailable models: ${ids}`
            )}</div>`
          );
          return;
        }
        const spec = catalog.find((m) => m.id === targetId);
        if (!spec) {
          const ids = catalog.map((m) => m.id).join(', ');
          appendEntryToTab(
            tab,
            `<div class="qt-output-stderr">${renderAnsiToHtml(
              `[KaliAI] Unknown model ID "${targetId}".\nAvailable models: ${ids}`
            )}</div>`
          );
          return;
        }

        const { entryEl, sync } = createLiveEntry(tab);
        const wrapEl = document.createElement('div');
        wrapEl.className = 'qt-output';
        const progressEl = document.createElement('div');
        progressEl.style.color = '#7be8ff';
        const backendLabel = spec.engine === 'webllm-webgpu' ? 'WebGPU' : 'Wasm SIMD (llama.cpp)';
        progressEl.textContent = `[KaliAI] Loading local model ${spec.id} onto ${backendLabel}...`;
        wrapEl.appendChild(progressEl);
        entryEl.appendChild(wrapEl);
        sync();

        let aborted = false;
        tab.abortActiveTask = () => {
          aborted = true;
          os.ai.abortGeneration();
        };

        const unsub = os.ai.onStatusChange((s) => {
          if (s.state === 'downloading' || s.state === 'loading' || s.state === 'probing') {
            const pct = Math.max(0, Math.min(100, Math.round(s.progressPct || 0)));
            progressEl.textContent = `[KaliAI] Loading ${spec.id} onto ${backendLabel}... ${pct}% ${s.progressText ? `— ${s.progressText}` : ''}`;
            sync();
          }
        });

        try {
          await os.ai.loadModel(spec.id);
          const after = os.ai.getStatus();
          progressEl.style.color = '#4ce09b';
          progressEl.textContent = `[KaliAI] Ready: ${after.loadedModelLabel || spec.label} (${after.computeBackendLabel})`;
          sync();
        } catch (err) {
          const errEl = document.createElement('div');
          errEl.style.color = '#ff7a88';
          errEl.textContent = aborted
            ? '^C [Model Load Aborted]'
            : `[KaliAI Load Error] ${err instanceof Error ? err.message : String(err)}`;
          wrapEl.appendChild(errEl);
          sync();
        } finally {
          unsub();
          tab.abortActiveTask = undefined;
        }
        return;
      }

      // 5. ai --unload / ai --gui
      if (firstArg === '--unload') {
        await os.ai.unloadModel();
        appendEntryToTab(
          tab,
          `<div class="qt-output">${renderAnsiToHtml('\x1b[92m[KaliAI]\x1b[0m Unloaded active model from browser memory.')}</div>`
        );
        return;
      }

      if (firstArg === '--gui' || firstArg === '--open') {
        os.openApp('kali-ai');
        appendEntryToTab(
          tab,
          `<div class="qt-output">${renderAnsiToHtml('\x1b[96m[KaliAI]\x1b[0m Opened KaliAI WebGPU Copilot window.')}</div>`
        );
        return;
      }

      // 6. ai [--tools] <prompt>
      let hasToolsFlag = false;
      const promptTokens: string[] = [];
      for (let i = 0; i < args.length; i++) {
        if ((args[i] === '--tools' || args[i] === '-t') && promptTokens.length === 0) {
          hasToolsFlag = true;
        } else {
          promptTokens.push(args[i]);
        }
      }
      const promptText = promptTokens.join(' ').trim();
      if (!promptText) {
        appendEntryToTab(
          tab,
          `<div class="qt-output-stderr">Usage: ai [--tools] "&lt;prompt&gt;"</div>`
        );
        return;
      }

      const { entryEl, sync } = createLiveEntry(tab);
      const outWrap = document.createElement('div');
      outWrap.className = 'qt-output';
      entryEl.appendChild(outWrap);

      const abortCtrl = new AbortController();
      let aborted = false;
      tab.abortActiveTask = () => {
        if (aborted) return;
        aborted = true;
        abortCtrl.abort();
        os.ai.abortGeneration();
      };

      try {
        if (os.ai.getStatus().state !== 'ready') {
          const hw = os.ai.getHardwareInfo() ?? (await os.ai.probeHardware());
          const preferredStarter =
            hw.recommendedEngine === 'webllm-webgpu'
              ? 'webllm-smollm2-360m'
              : 'gguf-smollm2-135m';
          const catalog = os.ai.getCatalog();
          const starterId = catalog.some((m) => m.id === preferredStarter)
            ? preferredStarter
            : (catalog.find((m) => m.engine === hw.recommendedEngine)?.id ?? preferredStarter);
          const backendName =
            hw.recommendedEngine === 'webllm-webgpu' ? 'WebGPU' : 'Wasm SIMD (llama.cpp)';

          const loadBannerEl = document.createElement('div');
          loadBannerEl.style.color = '#7be8ff';
          loadBannerEl.textContent = `[KaliAI] Loading local model ${starterId} onto ${backendName}...`;
          outWrap.appendChild(loadBannerEl);

          const loadProgEl = document.createElement('div');
          loadProgEl.style.color = '#8fa6c4';
          loadProgEl.style.fontSize = '11.5px';
          outWrap.appendChild(loadProgEl);
          sync();

          const unsubLoad = os.ai.onStatusChange((s) => {
            if (s.state === 'downloading' || s.state === 'loading' || s.state === 'probing') {
              const pct = Math.max(0, Math.min(100, Math.round(s.progressPct || 0)));
              loadProgEl.textContent = `  ↳ ${pct}% ${s.progressText || s.state}`;
              sync();
            }
          });

          try {
            await os.ai.loadModel(starterId);
            loadProgEl.style.color = '#4ce09b';
            loadProgEl.textContent = `  ↳ Ready (${os.ai.getStatus().computeBackendLabel || backendName})`;
            sync();
          } finally {
            unsubLoad();
          }
        }

        if (aborted) {
          const abortEl = document.createElement('div');
          abortEl.style.color = '#ff7a88';
          abortEl.textContent = '^C [Aborted]';
          outWrap.appendChild(abortEl);
          sync();
          return;
        }

        const toolsBoxEl = document.createElement('div');
        outWrap.appendChild(toolsBoxEl);

        const streamSpan = document.createElement('span');
        streamSpan.className = 'qt-ai-stream';
        streamSpan.style.whiteSpace = 'pre-wrap';
        streamSpan.style.color = '#e6edf7';
        outWrap.appendChild(streamSpan);
        sync();

        const res = await os.ai.chatStream({
          messages: [
            {
              role: 'system',
              content:
                'You are KaliAI running locally inside KaliWasm Linux OS. Be concise and technical.',
            },
            {
              role: 'user',
              content: promptText,
            },
          ],
          enableOsAgentTools: hasToolsFlag,
          signal: abortCtrl.signal,
          onToken: (delta) => {
            streamSpan.textContent = (streamSpan.textContent || '') + delta;
            sync();
          },
          onToolCallStart: (toolName, toolArgs) => {
            const row = document.createElement('div');
            row.style.color = '#18c4e6';
            row.style.fontSize = '11.5px';
            row.textContent = `[KaliAI Tool] ⚙ ${toolName}(${JSON.stringify(toolArgs)}) ...`;
            toolsBoxEl.appendChild(row);
            sync();
          },
          onToolCallDone: (trace) => {
            const row = document.createElement('div');
            row.style.color = trace.ok ? '#2ec27e' : '#ff7a88';
            row.style.fontSize = '11.5px';
            const snippet = (trace.output || '').replace(/\s+/g, ' ').trim().slice(0, 120);
            row.textContent = `[KaliAI Tool] ${trace.ok ? '✓' : '✗'} ${trace.tool} (${trace.durationMs}ms)${snippet ? `: ${snippet}` : ''}`;
            toolsBoxEl.appendChild(row);
            sync();
          },
        });

        if (!streamSpan.textContent && res.text) {
          streamSpan.textContent = res.text;
        }

        if (aborted) {
          const abortTag = document.createElement('span');
          abortTag.style.color = '#ff7a88';
          abortTag.textContent = ' ^C';
          outWrap.appendChild(abortTag);
        }

        const stFinal = os.ai.getStatus();
        const isGpu =
          stFinal.activeEngine === 'webllm-webgpu' ||
          (stFinal.computeBackendLabel || '').toLowerCase().includes('webgpu') ||
          stFinal.gpuLayersOffloaded > 0;
        const tps = res.decodeTokensPerSec || stFinal.decodeTokensPerSec || 0;
        const tokCount =
          res.completionTokens ||
          Math.max(1, Math.round((streamSpan.textContent || '').trim().split(/\s+/).filter(Boolean).length * 1.3));

        const telemetryEl = document.createElement('div');
        telemetryEl.style.marginTop = '4px';
        telemetryEl.innerHTML = renderAnsiToHtml(
          `\x1b[2m[Local ${isGpu ? 'GPU' : 'SIMD'} • ${tps.toFixed(1)} tok/s • ${tokCount} tokens]\x1b[0m`
        );
        outWrap.appendChild(telemetryEl);
        sync();
      } catch (err) {
        if (aborted) {
          const abortEl = document.createElement('div');
          abortEl.style.color = '#ff7a88';
          abortEl.textContent = '^C [Generation Aborted]';
          outWrap.appendChild(abortEl);
        } else {
          const errEl = document.createElement('div');
          errEl.style.color = '#ff7a88';
          errEl.textContent = `[KaliAI Error] ${err instanceof Error ? err.message : String(err)}`;
          outWrap.appendChild(errEl);
        }
        sync();
      } finally {
        tab.abortActiveTask = undefined;
      }
    };

    const drainTabQueue = async (tab: TerminalTabState) => {
      if (tab.busy) return;
      while (tab.queue.length > 0) {
        const cmdLine = tab.queue.shift()!;
        tab.busy = true;
        if (tab.id === activeTabId) {
          inputEl.disabled = true;
          completionsEl.hidden = true;
        }

        // Echo prompt + command into history
        const echoHtml =
          `<div>${buildKaliPromptTopHtml(tab.user, tab.uid, tab.hostname, tab.cwd)}</div>` +
          `<div>${buildKaliPromptBottomPrefixHtml(tab.uid)}<span class="qt-cmd-echo">${escapeHtml(cmdLine)}</span></div>`;
        appendEntryToTab(tab, echoHtml);

        const trimmed = cmdLine.trim();
        if (trimmed) {
          if (tab.cmdHistory[tab.cmdHistory.length - 1] !== cmdLine) {
            tab.cmdHistory.push(cmdLine);
          }
          tab.historyIndex = tab.cmdHistory.length;
        }

        if (trimmed === 'exit' || trimmed === 'logout') {
          // Let kernel handle su exit if root; if already non-root and command exits session, close tab
          const wasRoot = tab.uid === 0;
          try {
            const res = await os.kernel.exec(cmdLine, tab.sessionId);
            tab.user = res.user || tab.user;
            tab.uid = res.uid ?? tab.uid;
            tab.hostname = res.hostname || tab.hostname;
            tab.cwd = res.cwd || tab.cwd;
            if (res.stdout) {
              appendEntryToTab(tab, `<div class="qt-output">${renderAnsiToHtml(res.stdout)}</div>`);
            }
            if (!wasRoot && tab.uid !== 0) {
              tab.busy = false;
              closeTab(tab.id);
              return;
            }
          } catch {
            tab.busy = false;
            closeTab(tab.id);
            return;
          }
          tab.busy = false;
          if (tab.id === activeTabId) {
            inputEl.disabled = false;
            renderActiveTerminal();
            inputEl.focus();
          }
          continue;
        }

        if (!trimmed) {
          tab.busy = false;
          if (tab.id === activeTabId) {
            inputEl.disabled = false;
            scrollToBottom();
            inputEl.focus();
          }
          continue;
        }

        // Intercept built-in local GPU/SIMD `ai` command before kernel.exec
        if (trimmed === 'ai' || /^ai\s+/.test(trimmed)) {
          await runBuiltinAiCommand(tab, trimmed);
          tab.busy = false;
          if (tab.id === activeTabId) {
            inputEl.disabled = false;
            promptLine1El.innerHTML = buildKaliPromptTopHtml(tab.user, tab.uid, tab.hostname, tab.cwd);
            promptPrefixEl.innerHTML = buildKaliPromptBottomPrefixHtml(tab.uid);
            renderTabsBar();
            scrollToBottom();
            inputEl.focus();
          } else {
            renderTabsBar();
          }
          continue;
        }

        try {
          const res = await os.kernel.exec(cmdLine, tab.sessionId);
          tab.user = res.user || tab.user;
          tab.uid = res.uid ?? tab.uid;
          tab.hostname = res.hostname || tab.hostname;
          tab.cwd = res.cwd || tab.cwd;

          // Clear screen if stdout contains ANSI clear screen sequence \x1b[2J or action 'clear'
          if (res.stdout.includes('\x1b[2J')) {
            clearTab(tab);
          }
          handleExecActions(tab, res);

          const cleanStdout = res.stdout.replace(/\x1b\[2J|\x1b\[H/g, '').replace(/\n$/, '');
          const cleanStderr = res.stderr.replace(/\n$/, '');

          if (cleanStdout) {
            appendEntryToTab(tab, `<div class="qt-output">${renderAnsiToHtml(cleanStdout)}</div>`);
          }
          if (cleanStderr) {
            appendEntryToTab(
              tab,
              `<div class="qt-output-stderr">${renderAnsiToHtml(cleanStderr)}</div>`
            );
          }
        } catch (err) {
          appendEntryToTab(
            tab,
            `<div class="qt-output-stderr">kernel exec error: ${escapeHtml(String(err))}</div>`
          );
        }

        tab.busy = false;
        if (tab.id === activeTabId) {
          inputEl.disabled = false;
          promptLine1El.innerHTML = buildKaliPromptTopHtml(tab.user, tab.uid, tab.hostname, tab.cwd);
          promptPrefixEl.innerHTML = buildKaliPromptBottomPrefixHtml(tab.uid);
          renderTabsBar();
          scrollToBottom();
          inputEl.focus();
        } else {
          renderTabsBar();
        }
      }
    };

    const runCommandInActiveTab = (cmd: string) => {
      const tab = getActiveTab();
      if (!tab) return;
      if (tab.id === activeTabId) {
        inputEl.value = '';
        tab.draftInput = '';
      }
      tab.queue.push(cmd);
      void drainTabQueue(tab);
    };

    const applyTabCompletion = () => {
      const tab = getActiveTab();
      if (!tab || tab.busy) return;
      const line = inputEl.value;

      // Built-in completion for `ai` flags and model IDs
      if (/^ai\s+/.test(line)) {
        const afterAi = line.slice(3);
        if (afterAi.startsWith('--load ')) {
          const partialId = afterAi.slice('--load '.length).trim();
          const modelMatches = os.ai
            .getCatalog()
            .map((m) => m.id)
            .filter((id) => id.startsWith(partialId));
          if (modelMatches.length === 1) {
            inputEl.value = `ai --load ${modelMatches[0]} `;
            completionsEl.hidden = true;
            return;
          }
          if (modelMatches.length > 1) {
            const common = longestCommonPrefix(modelMatches);
            if (common.length > partialId.length) {
              inputEl.value = `ai --load ${common}`;
            }
            completionsEl.innerHTML = modelMatches.map((m) => `<span>${escapeHtml(m)}</span>`).join('');
            completionsEl.hidden = false;
            scrollToBottom();
            return;
          }
        } else if (!afterAi.includes(' ')) {
          const flagCandidates = ['--status', '--models', '--load', '--tools', '--help', '--gui'].filter(
            (f) => f.startsWith(afterAi)
          );
          if (flagCandidates.length === 1) {
            inputEl.value = `ai ${flagCandidates[0]} `;
            completionsEl.hidden = true;
            return;
          }
          if (flagCandidates.length > 1) {
            const common = longestCommonPrefix(flagCandidates);
            if (common.length > afterAi.length) {
              inputEl.value = `ai ${common}`;
            }
            completionsEl.innerHTML = flagCandidates.map((f) => `<span>${escapeHtml(f)}</span>`).join('');
            completionsEl.hidden = false;
            scrollToBottom();
            return;
          }
        }
      }

      const matches = os.kernel.complete(line, tab.sessionId);
      if (!matches || matches.length === 0) {
        completionsEl.hidden = true;
        return;
      }

      const lastSpaceIdx = line.lastIndexOf(' ');
      const prefix = lastSpaceIdx >= 0 ? line.slice(0, lastSpaceIdx + 1) : '';
      const lastToken = lastSpaceIdx >= 0 ? line.slice(lastSpaceIdx + 1) : line;

      const resolveCandidateToFullLine = (cand: string): string => {
        if (prefix.length > 0 && cand.startsWith(prefix)) {
          return cand;
        }
        if (lastToken.includes('/')) {
          const dirPart = lastToken.slice(0, lastToken.lastIndexOf('/') + 1);
          if (cand.startsWith(dirPart) || cand.startsWith('/') || cand.startsWith('~')) {
            return prefix + cand;
          }
          return prefix + dirPart + cand;
        }
        return prefix + cand;
      };

      const fullLines = matches.map(resolveCandidateToFullLine);

      if (fullLines.length === 1) {
        const completed = fullLines[0];
        inputEl.value = completed.endsWith('/') ? completed : `${completed} `;
        completionsEl.hidden = true;
      } else {
        const common = longestCommonPrefix(fullLines);
        if (common.length > line.length) {
          inputEl.value = common;
        }
        completionsEl.innerHTML = matches
          .map((m) => `<span>${escapeHtml(m)}</span>`)
          .join('');
        completionsEl.hidden = false;
        scrollToBottom();
      }
    };

    // Global Ctrl+C listener to abort active streaming AI generation even while inputEl is disabled
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (!(e.ctrlKey && (e.key === 'c' || e.key === 'C'))) return;
      const tab = getActiveTab();
      if (!tab || tab.kind !== 'wasm-shell' || !tab.abortActiveTask) return;
      if (!container.isConnected || container.offsetParent === null) return;
      const sel = window.getSelection()?.toString();
      if (sel && sel.length > 0) return;
      const winEl = container.closest('.kali-window');
      if (winEl && !winEl.classList.contains('is-focused') && !container.contains(document.activeElement)) {
        return;
      }
      e.preventDefault();
      tab.abortActiveTask();
    };
    window.addEventListener('keydown', onWindowKeyDown);

    // Wire Terminal Keyboard Input
    inputEl.addEventListener('keydown', (e) => {
      const tab = getActiveTab();
      if (!tab) return;

      if (e.key === 'Enter') {
        e.preventDefault();
        const cmd = inputEl.value;
        inputEl.value = '';
        tab.draftInput = '';
        runCommandInActiveTab(cmd);
      } else if (e.key === 'Tab') {
        e.preventDefault();
        applyTabCompletion();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (tab.cmdHistory.length === 0) return;
        if (tab.historyIndex >= tab.cmdHistory.length) {
          tab.draftInput = inputEl.value;
        }
        tab.historyIndex = Math.max(0, tab.historyIndex - 1);
        inputEl.value = tab.cmdHistory[tab.historyIndex] ?? '';
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (tab.cmdHistory.length === 0) return;
        tab.historyIndex = Math.min(tab.cmdHistory.length, tab.historyIndex + 1);
        if (tab.historyIndex === tab.cmdHistory.length) {
          inputEl.value = tab.draftInput;
        } else {
          inputEl.value = tab.cmdHistory[tab.historyIndex] ?? '';
        }
      } else if (e.ctrlKey && (e.key === 'l' || e.key === 'L')) {
        e.preventDefault();
        clearTab(tab);
      } else if (e.ctrlKey && (e.key === 'c' || e.key === 'C')) {
        const sel = window.getSelection()?.toString();
        if (sel && sel.length > 0) {
          // Allow standard Ctrl+C copy when text is selected
          return;
        }
        e.preventDefault();
        if (tab.abortActiveTask) {
          tab.abortActiveTask();
          return;
        }
        const aborted = inputEl.value;
        const echoHtml =
          `<div>${buildKaliPromptTopHtml(tab.user, tab.uid, tab.hostname, tab.cwd)}</div>` +
          `<div>${buildKaliPromptBottomPrefixHtml(tab.uid)}<span class="qt-cmd-echo">${escapeHtml(aborted)}</span><span style="color:var(--kali-red);">^C</span></div>`;
        appendEntryToTab(tab, echoHtml);
        inputEl.value = '';
        tab.draftInput = '';
        tab.historyIndex = tab.cmdHistory.length;
        completionsEl.hidden = true;
      }
    });

    // Click anywhere in terminal body to focus input (unless selecting text)
    viewportEl.addEventListener('click', () => {
      const sel = window.getSelection()?.toString();
      if (!sel) {
        inputEl.focus();
      }
    });

    // Tabbar & VM subbar buttons
    container.querySelector<HTMLButtonElement>('[data-action="new-tab"]')!.addEventListener('click', () => {
      createTab(true);
    });
    container.querySelector<HTMLButtonElement>('[data-action="new-vm-tab"]')!.addEventListener('click', () => {
      createOrFocusVmTab();
    });
    container
      .querySelector<HTMLButtonElement>('[data-action="toggle-quickbar"]')!
      .addEventListener('click', () => {
        quickBarVisible = !quickBarVisible;
        quickBarEl.hidden = !quickBarVisible;
      });
    container.querySelector<HTMLButtonElement>('[data-action="clear-term"]')!.addEventListener('click', () => {
      const tab = getActiveTab();
      if (!tab) return;
      if (tab.kind === 'hw-vm') {
        tab.pty?.clearLocal();
        tab.pty?.focus();
      } else {
        clearTab(tab);
        inputEl.focus();
      }
    });
    container.querySelector<HTMLButtonElement>('[data-action="qt-vm-sync"]')!.addEventListener('click', async () => {
      try {
        const count = await os.hwVm.syncDesktopToVm();
        os.notify('VirtIO 9P Synced', `Synced ${count} Desktop file(s) to /mnt/desktop in x86 Linux 6.8.`, 'success');
      } catch (err) {
        os.notify('9P Sync Failed', String(err), 'error');
      }
    });
    container.querySelector<HTMLButtonElement>('[data-action="qt-vm-open-full"]')!.addEventListener('click', () => {
      os.openApp('linux-vm');
    });

    const unsubVmState = os.hwVm.onStateChange((st) => {
      updateVmSubbarState(st);
      if (tabs.some((t) => t.kind === 'hw-vm')) {
        renderTabsBar();
      }
    });

    // Create initial Wasm Shell tab
    createTab(true);

    if (ctx.args?.openVmTab) {
      createOrFocusVmTab();
    }

    // Run initial command if passed via launch args
    const initCmd =
      typeof ctx.args?.initialCommand === 'string'
        ? ctx.args.initialCommand
        : typeof ctx.args?.command === 'string'
          ? ctx.args.command
          : '';
    if (initCmd) {
      if (ctx.args?.openVmTab) {
        void sendVmQuickCommand(initCmd);
      } else {
        runCommandInActiveTab(initCmd);
      }
    }

    return {
      onFocus() {
        window.setTimeout(() => focusActiveInput(), 10);
      },
      executeCommand(cmd: string) {
        const active = getActiveTab();
        if (active && active.kind === 'hw-vm') {
          const wasmTab = tabs.find((t) => t.kind === 'wasm-shell');
          if (wasmTab) {
            switchTab(wasmTab.id);
          } else {
            createTab(true);
          }
        }
        runCommandInActiveTab(cmd);
      },
      destroy() {
        window.removeEventListener('keydown', onWindowKeyDown);
        unsubVmState();
        for (const t of tabs) {
          t.abortActiveTask?.();
          t.pty?.destroy();
        }
      },
    };
  },
};
