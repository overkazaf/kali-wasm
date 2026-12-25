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
}

const QUICK_COMMANDS: Array<{ label: string; cmd: string }> = [
  { label: 'kalifetch', cmd: 'kalifetch' },
  { label: 'nmap 10.13.37.0/24', cmd: 'nmap -sV 10.13.37.0/24' },
  {
    label: 'sqlmap --dump',
    cmd: 'sqlmap -u "http://10.13.37.10/products?id=1" --dump',
  },
  { label: 'wasi-sysinfo', cmd: 'wasi-sysinfo' },
  { label: 'ls /opt/samples', cmd: 'ls -la /opt/samples' },
  { label: 'Cyber Range Guide', cmd: 'cat ~/Desktop/README-CYBER-RANGE.md' },
];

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
        unsubVmState();
        for (const t of tabs) {
          t.pty?.destroy();
        }
      },
    };
  },
};
