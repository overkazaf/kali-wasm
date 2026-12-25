import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  HardwareVmClientInterface,
  HardwareVmState,
  NetBackendMode,
  NetRouterStatus,
} from '../../types/os';

export const NATIVE_X86_QUICK_COMMANDS: Array<{ label: string; cmd: string }> = [
  {
    label: 'uname & /proc/cpuinfo',
    cmd: 'uname -a && cat /proc/cpuinfo | head -n 12',
  },
  {
    label: 'crackme_x86.elf (Ring-0 ELF)',
    cmd: "/mnt/samples/crackme_x86.elf 'FLAG{x86_n4t1v3_r1ng0_k3rn3l_2026}'",
  },
  {
    label: 'checksec vault_auth_x86.elf',
    cmd: 'checksec /mnt/samples/vault_auth_x86.elf',
  },
  {
    label: 'nmap -sV 10.13.37.10',
    cmd: 'nmap -sV 10.13.37.10',
  },
  {
    label: 'nc 10.13.37.99:31337 (Vault)',
    cmd: 'echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337',
  },
  {
    label: 'nslookup github.com',
    cmd: 'nslookup github.com',
  },
  {
    label: 'ls /mnt/desktop /mnt/samples',
    cmd: 'ls -la /mnt/desktop /mnt/samples',
  },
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
 * Strictly avoids purple/violet hues by mapping violet cube indices into Kali Blue/Cyan.
 */
function xterm256ToSafeCss(idx: number): string {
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

  if (rIdx >= 2 && bIdx >= 3 && gIdx <= 1) {
    gIdx = Math.min(5, Math.max(2, bIdx - 1));
  }

  const steps = [0, 95, 135, 175, 215, 255];
  const r = rIdx >= 2 && bIdx >= 3 ? Math.min(steps[rIdx], 75) : steps[rIdx];
  const g = steps[gIdx];
  const b = steps[bIdx];
  return `rgb(${r}, ${g}, ${b})`;
}

function clampSafeTrueColor(r: number, g: number, b: number): string {
  let cr = Math.max(0, Math.min(255, r | 0));
  let cg = Math.max(0, Math.min(255, g | 0));
  const cb = Math.max(0, Math.min(255, b | 0));
  if (cr > 110 && cb > 130 && cg < Math.min(cr, cb) * 0.55) {
    cg = Math.round(cb * 0.68);
    cr = Math.round(cr * 0.35);
  }
  return `rgb(${cr}, ${cg}, ${cb})`;
}

interface PtyCell {
  ch: string;
  cls: string;
  css: string;
}

interface SgrStyleState {
  bold: boolean;
  dim: boolean;
  italic: boolean;
  underline: boolean;
  inverse: boolean;
  fgClass: string;
  bgClass: string;
  fgColor: string;
  bgColor: string;
}

type ParserMode = 'normal' | 'esc' | 'csi' | 'osc' | 'osc_esc' | 'charset';

const MAX_SCROLLBACK_LINES = 1400;
const DEFAULT_VIEWPORT_ROWS = 26;

/**
 * Stateful VT100 / ANSI Serial PTY Terminal Emulator connected directly to `HardwareVmClientInterface` (`ttyS0`).
 * Supports chunk-safe CSI/OSC/SGR escape parsing, cursor positioning, `\r`, `\n`, `\x08`, `\x1b[K`, `\x1b[2J`,
 * interactive `ash` Tab completion & ArrowUp history, text selection copy, and clipboard paste.
 */
export class SerialPtyTerminal {
  private rootEl: HTMLElement;
  private scrollEl: HTMLElement;
  private linesEl: HTMLElement;
  private inputEl: HTMLTextAreaElement;

  private lines: PtyCell[][] = [[]];
  private cursorRow = 0;
  private cursorCol = 0;
  private viewportBaseRow = 0;
  private savedRow = 0;
  private savedCol = 0;
  private cursorVisible = true;

  private parserMode: ParserMode = 'normal';
  private csiBuf = '';
  private sgr: SgrStyleState = {
    bold: false,
    dim: false,
    italic: false,
    underline: false,
    inverse: false,
    fgClass: '',
    bgClass: '',
    fgColor: '',
    bgColor: '',
  };
  private currentCls = '';
  private currentCss = '';

  private dirtyRows: Set<number> = new Set([0]);
  private prevRenderedCursorRow = 0;
  private needsFullRebuild = true;
  private rafId: number | null = null;
  private unsubSerial: (() => void) | null = null;
  private isComposing = false;

  constructor(
    hostEl: HTMLElement,
    private hwVm: HardwareVmClientInterface
  ) {
    this.rootEl = document.createElement('div');
    this.rootEl.className = 'vm-pty-root';
    this.rootEl.dataset.role = 'serial-pty-console';

    this.scrollEl = document.createElement('div');
    this.scrollEl.className = 'vm-pty-scroll';

    this.linesEl = document.createElement('div');
    this.linesEl.className = 'vm-pty-lines';
    this.scrollEl.appendChild(this.linesEl);

    this.inputEl = document.createElement('textarea');
    this.inputEl.className = 'vm-pty-hidden-input';
    this.inputEl.setAttribute('aria-label', 'x86 Linux ttyS0 Serial PTY Input');
    this.inputEl.setAttribute('autocomplete', 'off');
    this.inputEl.setAttribute('autocorrect', 'off');
    this.inputEl.setAttribute('autocapitalize', 'off');
    this.inputEl.spellcheck = false;
    this.inputEl.tabIndex = 0;

    this.rootEl.appendChild(this.scrollEl);
    this.rootEl.appendChild(this.inputEl);
    hostEl.appendChild(this.rootEl);

    this.wireInputEvents();

    // Replay existing bootLog if VM already produced output before this console mounted
    if (this.hwVm.bootLog) {
      this.write(this.hwVm.bootLog, false);
    }

    this.unsubSerial = this.hwVm.onSerialOutput((chunk) => {
      this.write(chunk, true);
    });

    this.scheduleRender();
  }

  public focus(): void {
    this.inputEl.focus({ preventScroll: true });
  }

  public clearLocal(): void {
    this.lines = [[]];
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.viewportBaseRow = 0;
    this.needsFullRebuild = true;
    this.dirtyRows.clear();
    this.scheduleRender();
  }

  public getPlainText(): string {
    return this.lines.map((row) => row.map((c) => c.ch).join('')).join('\n');
  }

  public writeLocalBanner(text: string): void {
    this.write(text, false);
  }

  public destroy(): void {
    if (this.rafId !== null) {
      window.cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    this.unsubSerial?.();
    this.unsubSerial = null;
  }

  private wireInputEvents(): void {
    this.inputEl.addEventListener('focus', () => {
      this.rootEl.classList.add('is-focused');
      this.markRowDirty(this.cursorRow);
      this.scheduleRender();
    });

    this.inputEl.addEventListener('blur', () => {
      this.rootEl.classList.remove('is-focused');
      this.markRowDirty(this.cursorRow);
      this.scheduleRender();
    });

    this.rootEl.addEventListener('click', () => {
      const sel = window.getSelection()?.toString();
      if (!sel) {
        this.focus();
      }
    });

    this.inputEl.addEventListener('compositionstart', () => {
      this.isComposing = true;
    });

    this.inputEl.addEventListener('compositionend', () => {
      this.isComposing = false;
      if (this.inputEl.value) {
        const val = this.inputEl.value;
        this.inputEl.value = '';
        this.hwVm.sendSerial(val);
      }
    });

    this.inputEl.addEventListener('input', () => {
      if (this.isComposing) return;
      if (this.inputEl.value) {
        const val = this.inputEl.value.replace(/\r?\n/g, '\r');
        this.inputEl.value = '';
        this.hwVm.sendSerial(val);
      }
    });

    this.inputEl.addEventListener('paste', (e) => {
      e.preventDefault();
      const pasted = e.clipboardData?.getData('text/plain') ?? '';
      if (pasted) {
        this.hwVm.sendSerial(pasted.replace(/\r?\n/g, '\r'));
      }
      this.inputEl.value = '';
    });

    this.inputEl.addEventListener('keydown', (e) => {
      if (this.isComposing) return;

      // Allow browser native copy when text is selected on Ctrl+C / Cmd+C
      if ((e.ctrlKey || e.metaKey) && (e.key === 'c' || e.key === 'C') && !e.altKey) {
        const sel = window.getSelection()?.toString();
        if (sel && sel.length > 0) {
          return;
        }
        if (e.ctrlKey) {
          e.preventDefault();
          this.hwVm.sendSerial('\x03');
          return;
        }
      }

      // Allow browser native paste event on Ctrl+V / Cmd+V
      if ((e.ctrlKey || e.metaKey) && (e.key === 'v' || e.key === 'V') && !e.altKey) {
        return;
      }

      if (e.ctrlKey && !e.metaKey && !e.altKey) {
        const k = e.key.toLowerCase();
        const ctrlMap: Record<string, string> = {
          a: '\x01',
          b: '\x02',
          c: '\x03',
          d: '\x04',
          e: '\x05',
          f: '\x06',
          k: '\x0b',
          l: '\x0c',
          n: '\x0e',
          p: '\x10',
          r: '\x12',
          u: '\x15',
          w: '\x17',
          z: '\x1a',
        };
        if (ctrlMap[k]) {
          e.preventDefault();
          this.hwVm.sendSerial(ctrlMap[k]);
          return;
        }
      }

      switch (e.key) {
        case 'Enter':
          e.preventDefault();
          this.hwVm.sendSerial('\r');
          return;
        case 'Backspace':
          e.preventDefault();
          this.hwVm.sendSerial('\x7f');
          return;
        case 'Tab':
          e.preventDefault();
          this.hwVm.sendSerial('\t');
          return;
        case 'ArrowUp':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[A');
          return;
        case 'ArrowDown':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[B');
          return;
        case 'ArrowRight':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[C');
          return;
        case 'ArrowLeft':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[D');
          return;
        case 'Home':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[H');
          return;
        case 'End':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[F');
          return;
        case 'Delete':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[3~');
          return;
        case 'PageUp':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[5~');
          return;
        case 'PageDown':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b[6~');
          return;
        case 'Escape':
          e.preventDefault();
          this.hwVm.sendSerial('\x1b');
          return;
      }

      if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        this.hwVm.sendSerial(e.key);
      }
    });
  }

  private recomputeCachedStyle(): void {
    const classes: string[] = [];
    if (this.sgr.bold) classes.push('ansi-bold');
    if (this.sgr.dim) classes.push('ansi-dim');
    if (this.sgr.italic) classes.push('ansi-italic');
    if (this.sgr.underline) classes.push('ansi-underline');
    if (this.sgr.inverse) classes.push('ansi-inverse');
    if (this.sgr.fgClass) classes.push(this.sgr.fgClass);
    if (this.sgr.bgClass) classes.push(this.sgr.bgClass);

    const styles: string[] = [];
    if (this.sgr.fgColor) styles.push(`color:${this.sgr.fgColor}`);
    if (this.sgr.bgColor) styles.push(`background-color:${this.sgr.bgColor}`);

    this.currentCls = classes.join(' ');
    this.currentCss = styles.join(';');
  }

  private resetSgr(): void {
    this.sgr.bold = false;
    this.sgr.dim = false;
    this.sgr.italic = false;
    this.sgr.underline = false;
    this.sgr.inverse = false;
    this.sgr.fgClass = '';
    this.sgr.bgClass = '';
    this.sgr.fgColor = '';
    this.sgr.bgColor = '';
    this.currentCls = '';
    this.currentCss = '';
  }

  private ensureRow(row: number): PtyCell[] {
    while (this.lines.length <= row) {
      this.lines.push([]);
    }
    return this.lines[row];
  }

  private markRowDirty(row: number): void {
    if (row >= 0 && row < this.lines.length) {
      this.dirtyRows.add(row);
    }
  }

  private advanceNewline(): void {
    this.markRowDirty(this.cursorRow);
    this.cursorCol = 0;
    this.cursorRow++;
    this.ensureRow(this.cursorRow);
    if (this.cursorRow - this.viewportBaseRow >= DEFAULT_VIEWPORT_ROWS) {
      this.viewportBaseRow = this.cursorRow - DEFAULT_VIEWPORT_ROWS + 1;
    }
    if (this.lines.length > MAX_SCROLLBACK_LINES) {
      const overflow = this.lines.length - MAX_SCROLLBACK_LINES;
      this.lines.splice(0, overflow);
      this.cursorRow = Math.max(0, this.cursorRow - overflow);
      this.viewportBaseRow = Math.max(0, this.viewportBaseRow - overflow);
      this.needsFullRebuild = true;
    }
    this.markRowDirty(this.cursorRow);
  }

  private putChar(ch: string): void {
    const line = this.ensureRow(this.cursorRow);
    while (line.length < this.cursorCol) {
      line.push({ ch: ' ', cls: '', css: '' });
    }
    const cell: PtyCell = {
      ch,
      cls: this.currentCls,
      css: this.currentCss,
    };
    if (this.cursorCol < line.length) {
      line[this.cursorCol] = cell;
    } else {
      line.push(cell);
    }
    this.cursorCol++;
    this.markRowDirty(this.cursorRow);
  }

  public write(chunk: string, isLive = true): void {
    if (!chunk) return;

    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];
      const code = ch.charCodeAt(0);

      if (this.parserMode === 'normal') {
        if (ch === '\x1b') {
          this.parserMode = 'esc';
        } else if (ch === '\r') {
          this.markRowDirty(this.cursorRow);
          this.cursorCol = 0;
        } else if (ch === '\n') {
          this.advanceNewline();
        } else if (ch === '\x08') {
          if (this.cursorCol > 0) {
            this.cursorCol--;
            this.markRowDirty(this.cursorRow);
          }
        } else if (ch === '\t') {
          const nextStop = (Math.floor(this.cursorCol / 8) + 1) * 8;
          while (this.cursorCol < nextStop) {
            this.putChar(' ');
          }
        } else if (ch === '\x0c') {
          this.clearLocal();
        } else if (code >= 0x20 && code !== 0x7f) {
          this.putChar(ch);
        }
        continue;
      }

      if (this.parserMode === 'esc') {
        if (ch === '[') {
          this.parserMode = 'csi';
          this.csiBuf = '';
        } else if (ch === ']') {
          this.parserMode = 'osc';
        } else if (ch === '(' || ch === ')' || ch === '*' || ch === '+') {
          this.parserMode = 'charset';
        } else if (ch === 'c') {
          this.resetSgr();
          this.clearLocal();
          this.parserMode = 'normal';
        } else if (ch === 'M') {
          this.markRowDirty(this.cursorRow);
          this.cursorRow = Math.max(this.viewportBaseRow, this.cursorRow - 1);
          this.markRowDirty(this.cursorRow);
          this.parserMode = 'normal';
        } else if (ch === 'D') {
          this.markRowDirty(this.cursorRow);
          this.cursorRow++;
          this.ensureRow(this.cursorRow);
          this.markRowDirty(this.cursorRow);
          this.parserMode = 'normal';
        } else if (ch === 'E') {
          this.advanceNewline();
          this.parserMode = 'normal';
        } else if (ch === '7') {
          this.savedRow = this.cursorRow;
          this.savedCol = this.cursorCol;
          this.parserMode = 'normal';
        } else if (ch === '8') {
          this.markRowDirty(this.cursorRow);
          this.cursorRow = Math.min(this.lines.length - 1, Math.max(0, this.savedRow));
          this.cursorCol = Math.max(0, this.savedCol);
          this.markRowDirty(this.cursorRow);
          this.parserMode = 'normal';
        } else {
          this.parserMode = 'normal';
        }
        continue;
      }

      if (this.parserMode === 'charset') {
        this.parserMode = 'normal';
        continue;
      }

      if (this.parserMode === 'osc') {
        if (ch === '\x07') {
          this.parserMode = 'normal';
        } else if (ch === '\x1b') {
          this.parserMode = 'osc_esc';
        }
        continue;
      }

      if (this.parserMode === 'osc_esc') {
        this.parserMode = 'normal';
        continue;
      }

      if (this.parserMode === 'csi') {
        if (code >= 0x40 && code <= 0x7e) {
          const paramsRaw = this.csiBuf;
          this.csiBuf = '';
          this.parserMode = 'normal';
          this.executeCsi(paramsRaw, ch, isLive);
        } else if (this.csiBuf.length < 64) {
          this.csiBuf += ch;
        } else {
          this.csiBuf = '';
          this.parserMode = 'normal';
        }
      }
    }

    this.scheduleRender();
  }

  private executeCsi(paramsRaw: string, finalByte: string, isLive: boolean): void {
    // DEC Private Mode sequences: \x1b[?...h / \x1b[?...l
    if (paramsRaw.startsWith('?')) {
      const priv = paramsRaw.slice(1);
      if (priv === '25' && finalByte === 'l') {
        this.cursorVisible = false;
        this.markRowDirty(this.cursorRow);
      } else if (priv === '25' && finalByte === 'h') {
        this.cursorVisible = true;
        this.markRowDirty(this.cursorRow);
      }
      return;
    }

    const cleanParams = paramsRaw.replace(/[^0-9;]/g, '');
    const nums = cleanParams === '' ? [] : cleanParams.split(';').map((s) => Number(s || '0'));
    const p0 = nums[0] ?? 0;
    const n1 = Math.max(1, p0 || 1);

    switch (finalByte) {
      case 'm':
        this.applySgr(nums.length === 0 ? [0] : nums);
        return;

      case 'A': // Cursor Up
        this.markRowDirty(this.cursorRow);
        this.cursorRow = Math.max(this.viewportBaseRow, this.cursorRow - n1);
        this.markRowDirty(this.cursorRow);
        return;

      case 'B': // Cursor Down
        this.markRowDirty(this.cursorRow);
        this.cursorRow += n1;
        this.ensureRow(this.cursorRow);
        this.markRowDirty(this.cursorRow);
        return;

      case 'C': // Cursor Forward
        this.markRowDirty(this.cursorRow);
        this.cursorCol += n1;
        return;

      case 'D': // Cursor Back
        this.markRowDirty(this.cursorRow);
        this.cursorCol = Math.max(0, this.cursorCol - n1);
        return;

      case 'E': // Cursor Next Line
        this.markRowDirty(this.cursorRow);
        this.cursorRow += n1;
        this.cursorCol = 0;
        this.ensureRow(this.cursorRow);
        this.markRowDirty(this.cursorRow);
        return;

      case 'F': // Cursor Preceding Line
        this.markRowDirty(this.cursorRow);
        this.cursorRow = Math.max(this.viewportBaseRow, this.cursorRow - n1);
        this.cursorCol = 0;
        this.markRowDirty(this.cursorRow);
        return;

      case 'G':
      case '`': // Cursor Horizontal Absolute (1-based)
        this.markRowDirty(this.cursorRow);
        this.cursorCol = Math.max(0, n1 - 1);
        return;

      case 'd': // Vertical Line Position Absolute (1-based)
        this.markRowDirty(this.cursorRow);
        this.cursorRow = this.viewportBaseRow + Math.max(0, n1 - 1);
        this.ensureRow(this.cursorRow);
        this.markRowDirty(this.cursorRow);
        return;

      case 'H':
      case 'f': { // Cursor Position (row;col 1-based)
        this.markRowDirty(this.cursorRow);
        const targetRow = Math.max(1, nums[0] || 1) - 1;
        const targetCol = Math.max(1, nums[1] || 1) - 1;
        this.cursorRow = this.viewportBaseRow + targetRow;
        this.cursorCol = targetCol;
        this.ensureRow(this.cursorRow);
        this.markRowDirty(this.cursorRow);
        return;
      }

      case 'K': { // Erase in Line
        const line = this.ensureRow(this.cursorRow);
        if (p0 === 0) {
          if (line.length > this.cursorCol) {
            line.length = this.cursorCol;
          }
        } else if (p0 === 1) {
          const end = Math.min(line.length - 1, this.cursorCol);
          for (let c = 0; c <= end; c++) {
            line[c] = { ch: ' ', cls: '', css: '' };
          }
        } else if (p0 === 2) {
          this.lines[this.cursorRow] = [];
        }
        this.markRowDirty(this.cursorRow);
        return;
      }

      case 'J': { // Erase in Display
        if (p0 === 2 || p0 === 3) {
          this.clearLocal();
        } else if (p0 === 0) {
          const curLine = this.ensureRow(this.cursorRow);
          if (curLine.length > this.cursorCol) {
            curLine.length = this.cursorCol;
          }
          this.markRowDirty(this.cursorRow);
          for (let r = this.cursorRow + 1; r < this.lines.length; r++) {
            this.lines[r] = [];
            this.markRowDirty(r);
          }
        } else if (p0 === 1) {
          for (let r = this.viewportBaseRow; r < this.cursorRow; r++) {
            this.lines[r] = [];
            this.markRowDirty(r);
          }
          const curLine = this.ensureRow(this.cursorRow);
          const end = Math.min(curLine.length - 1, this.cursorCol);
          for (let c = 0; c <= end; c++) {
            curLine[c] = { ch: ' ', cls: '', css: '' };
          }
          this.markRowDirty(this.cursorRow);
        }
        return;
      }

      case 'P': { // Delete Characters (DCH)
        const line = this.ensureRow(this.cursorRow);
        if (this.cursorCol < line.length) {
          line.splice(this.cursorCol, n1);
          this.markRowDirty(this.cursorRow);
        }
        return;
      }

      case '@': { // Insert Blank Characters (ICH)
        const line = this.ensureRow(this.cursorRow);
        while (line.length < this.cursorCol) {
          line.push({ ch: ' ', cls: '', css: '' });
        }
        const blanks: PtyCell[] = Array.from({ length: n1 }, () => ({ ch: ' ', cls: '', css: '' }));
        line.splice(this.cursorCol, 0, ...blanks);
        this.markRowDirty(this.cursorRow);
        return;
      }

      case 'X': { // Erase Characters (ECH)
        const line = this.ensureRow(this.cursorRow);
        for (let c = this.cursorCol; c < Math.min(line.length, this.cursorCol + n1); c++) {
          line[c] = { ch: ' ', cls: '', css: '' };
        }
        this.markRowDirty(this.cursorRow);
        return;
      }

      case 'L': { // Insert Lines
        this.ensureRow(this.cursorRow);
        const inserted: PtyCell[][] = Array.from({ length: n1 }, () => []);
        this.lines.splice(this.cursorRow, 0, ...inserted);
        this.needsFullRebuild = true;
        return;
      }

      case 'M': { // Delete Lines
        if (this.cursorRow < this.lines.length) {
          this.lines.splice(this.cursorRow, n1);
          if (this.lines.length === 0) this.lines.push([]);
          this.ensureRow(this.cursorRow);
          this.needsFullRebuild = true;
        }
        return;
      }

      case 's':
        this.savedRow = this.cursorRow;
        this.savedCol = this.cursorCol;
        return;

      case 'u':
        this.markRowDirty(this.cursorRow);
        this.cursorRow = Math.min(this.lines.length - 1, Math.max(0, this.savedRow));
        this.cursorCol = Math.max(0, this.savedCol);
        this.markRowDirty(this.cursorRow);
        return;

      case 'n': // Device Status Report (BusyBox ash cursor column probe)
        if (p0 === 6 && isLive) {
          const relRow = Math.max(1, this.cursorRow - this.viewportBaseRow + 1);
          const relCol = Math.max(1, this.cursorCol + 1);
          this.hwVm.sendSerial(`\x1b[${relRow};${relCol}R`);
        }
        return;
    }
  }

  private applySgr(codes: number[]): void {
    for (let i = 0; i < codes.length; i++) {
      const code = codes[i];
      if (code === 0) {
        this.resetSgr();
      } else if (code === 1) {
        this.sgr.bold = true;
      } else if (code === 2) {
        this.sgr.dim = true;
      } else if (code === 3) {
        this.sgr.italic = true;
      } else if (code === 4) {
        this.sgr.underline = true;
      } else if (code === 7) {
        this.sgr.inverse = true;
      } else if (code === 22) {
        this.sgr.bold = false;
        this.sgr.dim = false;
      } else if (code === 23) {
        this.sgr.italic = false;
      } else if (code === 24) {
        this.sgr.underline = false;
      } else if (code === 27) {
        this.sgr.inverse = false;
      } else if ((code >= 30 && code <= 37) || (code >= 90 && code <= 97)) {
        this.sgr.fgClass = `ansi-fg-${code}`;
        this.sgr.fgColor = '';
      } else if (code === 39) {
        this.sgr.fgClass = '';
        this.sgr.fgColor = '';
      } else if (code >= 40 && code <= 47) {
        this.sgr.bgClass = `ansi-bg-${code}`;
        this.sgr.bgColor = '';
      } else if (code >= 100 && code <= 107) {
        this.sgr.bgClass = `ansi-bg-${code - 60}`;
        this.sgr.bgColor = '';
      } else if (code === 49) {
        this.sgr.bgClass = '';
        this.sgr.bgColor = '';
      } else if (code === 38 || code === 48) {
        const isFg = code === 38;
        const mode = codes[i + 1];
        if (mode === 5 && i + 2 < codes.length) {
          const cssColor = xterm256ToSafeCss(codes[i + 2]);
          if (isFg) {
            this.sgr.fgClass = '';
            this.sgr.fgColor = cssColor;
          } else {
            this.sgr.bgClass = '';
            this.sgr.bgColor = cssColor;
          }
          i += 2;
        } else if (mode === 2 && i + 4 < codes.length) {
          const cssColor = clampSafeTrueColor(codes[i + 2], codes[i + 3], codes[i + 4]);
          if (isFg) {
            this.sgr.fgClass = '';
            this.sgr.fgColor = cssColor;
          } else {
            this.sgr.bgClass = '';
            this.sgr.bgColor = cssColor;
          }
          i += 4;
        }
      }
    }
    this.recomputeCachedStyle();
  }

  private renderRowHtml(rowIdx: number): string {
    const row = this.lines[rowIdx] ?? [];
    const showCursor = this.cursorVisible && rowIdx === this.cursorRow;
    const maxLen = showCursor ? Math.max(row.length, this.cursorCol + 1) : row.length;

    if (maxLen === 0) return '';

    let html = '';
    let runText = '';
    let runCls = '';
    let runCss = '';
    let hasRun = false;

    const flushRun = () => {
      if (!hasRun || !runText) return;
      const escaped = escapeHtml(runText);
      if (runCls || runCss) {
        const clsAttr = runCls ? ` class="${runCls}"` : '';
        const cssAttr = runCss ? ` style="${runCss}"` : '';
        html += `<span${clsAttr}${cssAttr}>${escaped}</span>`;
      } else {
        html += escaped;
      }
      runText = '';
      hasRun = false;
    };

    for (let c = 0; c < maxLen; c++) {
      const cell = row[c];
      const ch = cell ? cell.ch : ' ';
      const cls = cell ? cell.cls : '';
      const css = cell ? cell.css : '';

      if (showCursor && c === this.cursorCol) {
        flushRun();
        const cursorChar = ch === ' ' ? '&nbsp;' : escapeHtml(ch);
        html += `<span class="vm-pty-cursor">${cursorChar}</span>`;
        continue;
      }

      if (hasRun && cls === runCls && css === runCss) {
        runText += ch;
      } else {
        flushRun();
        runCls = cls;
        runCss = css;
        runText = ch;
        hasRun = true;
      }
    }

    flushRun();
    return html;
  }

  private scheduleRender(): void {
    if (this.rafId !== null) return;
    this.rafId = window.requestAnimationFrame(() => {
      this.rafId = null;
      this.flushRender();
    });
  }

  private flushRender(): void {
    const nearBottom =
      this.scrollEl.scrollHeight - this.scrollEl.scrollTop - this.scrollEl.clientHeight < 56;

    this.markRowDirty(this.prevRenderedCursorRow);
    this.markRowDirty(this.cursorRow);
    this.prevRenderedCursorRow = this.cursorRow;

    if (this.needsFullRebuild) {
      const frag = document.createDocumentFragment();
      for (let r = 0; r < this.lines.length; r++) {
        const div = document.createElement('div');
        div.className = 'vm-pty-line';
        div.innerHTML = this.renderRowHtml(r);
        frag.appendChild(div);
      }
      this.linesEl.innerHTML = '';
      this.linesEl.appendChild(frag);
      this.needsFullRebuild = false;
      this.dirtyRows.clear();
    } else {
      while (this.linesEl.children.length < this.lines.length) {
        const div = document.createElement('div');
        div.className = 'vm-pty-line';
        this.linesEl.appendChild(div);
        this.dirtyRows.add(this.linesEl.children.length - 1);
      }
      while (this.linesEl.children.length > this.lines.length) {
        this.linesEl.lastElementChild?.remove();
      }
      for (const r of this.dirtyRows) {
        if (r >= 0 && r < this.lines.length) {
          const lineDiv = this.linesEl.children[r] as HTMLElement | undefined;
          if (lineDiv) {
            lineDiv.innerHTML = this.renderRowHtml(r);
          }
        }
      }
      this.dirtyRows.clear();
    }

    if (nearBottom) {
      this.scrollEl.scrollTop = this.scrollEl.scrollHeight;
    }
  }
}

function formatNetModeShort(mode: NetBackendMode): string {
  switch (mode) {
    case 'wasm-nat':
      return 'Wasm NAT';
    case 'public-wss':
      return 'Public WSS';
    case 'local-relay':
      return 'Relay Tunnel';
  }
}

function formatKernelStatusText(state: HardwareVmState): string {
  switch (state) {
    case 'stopped':
      return 'STOPPED';
    case 'booting':
      return 'BOOTING Linux 6.8.12 i686...';
    case 'running':
      return 'RUNNING • Linux 6.8.12 (v86 Wasm JIT)';
    case 'error':
      return 'ERROR • Kernel Fault';
  }
}

export const linuxVmApp: AppDefinition = {
  id: 'linux-vm',
  name: 'x86 Linux 6.8 VM',
  genericName: 'Hardware x86 Linux Virtual Machine',
  description:
    'Hardware x86 Linux 6.8 Virtual Machine Workbench (v86 Wasm JIT) with Serial PTY Console (ttyS0), VGA Framebuffer & 9P /mnt',
  categories: ['favorites', '10-system-utilities', '07-reverse-engineering'],
  iconSvg: KALI_ICONS.linuxVm,
  defaultWidth: 940,
  defaultHeight: 600,
  minWidth: 660,
  minHeight: 430,
  singleton: true,

  mount(ctx: AppLaunchContext): AppInstanceHandle {
    const { os, container, setTitle } = ctx;

    type ActiveView = 'serial' | 'vga';
    let activeView: ActiveView = 'serial';
    let pendingSerialCommands: string[] = [];

    container.innerHTML = `
      <div class="lvm-root">
        <div class="lvm-topbar">
          <div class="lvm-status-cluster">
            <div class="lvm-status-pill is-stopped" data-role="status-pill">
              <span class="lvm-status-dot"></span>
              <span data-role="status-text">STOPPED</span>
            </div>
            <button type="button" class="lvm-net-badge-btn" data-action="open-net-hub" title="Open Network & Tunnel Hub">
              <span class="lvm-net-badge-dot" data-role="net-dot"></span>
              <span data-role="net-label">Network Mode: Wasm NAT</span>
            </button>
          </div>

          <div class="lvm-controls-cluster">
            <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="boot">
              <span class="lvm-btn-icon">${KALI_ICONS.power}</span>
              <span>Boot x86 Kernel</span>
            </button>
            <button type="button" class="kali-btn kali-btn-sm" data-action="reboot">
              <span class="lvm-btn-icon">${KALI_ICONS.reset}</span>
              <span>Reboot</span>
            </button>
            <button type="button" class="kali-btn kali-btn-sm kali-btn-danger" data-action="poweroff">
              <span>Power Off</span>
            </button>
            <button type="button" class="kali-btn kali-btn-sm" data-action="sync-9p" title="Sync /home/kali/Desktop into /mnt/desktop via VirtIO 9P">
              <span class="lvm-btn-icon">${KALI_ICONS.sync}</span>
              <span>Sync Desktop -&gt; /mnt (9P)</span>
            </button>
          </div>
        </div>

        <div class="lvm-viewbar">
          <div class="lvm-view-tabs" role="tablist" aria-label="VM Console Views">
            <button type="button" class="lvm-view-tab is-active" data-view="serial" role="tab" aria-selected="true">
              Serial PTY Console (ttyS0)
            </button>
            <button type="button" class="lvm-view-tab" data-view="vga" role="tab" aria-selected="false">
              VGA Framebuffer Screen
            </button>
          </div>
          <div class="lvm-view-meta">
            <span>ttyS0 115200 8N1 • VirtIO 9P /mnt</span>
            <button type="button" class="kali-btn kali-btn-sm" data-action="copy-serial" title="Copy Serial Console Log">
              Copy Log
            </button>
            <button type="button" class="kali-btn kali-btn-sm" data-action="clear-serial" title="Clear Console Display">
              Clear
            </button>
          </div>
        </div>

        <div class="lvm-quickstrip" data-role="quickstrip" aria-label="Quick Native x86 Execution Strip">
          <span class="lvm-quick-label">x86 Exec:</span>
        </div>

        <div class="lvm-workspace">
          <div class="lvm-pane" data-pane="serial"></div>
          <div class="lvm-pane" data-pane="vga" hidden>
            <div class="lvm-vga-pane">
              <div class="lvm-vga-bezel">
                <div class="lvm-vga-screen" data-role="vga-screen">
                  <div style="white-space: pre; font: 14px 'JetBrains Mono', monospace; line-height: 15px;"></div>
                  <canvas style="display: none;"></canvas>
                </div>
              </div>
              <div class="lvm-vga-caption">
                SeaBIOS + Linux 6.8 i686 VGA Text / VESA Framebuffer • Use Serial PTY Console (ttyS0) for fastest copy/paste &amp; ANSI shell
              </div>
            </div>
          </div>
        </div>
      </div>
    `;

    const statusPillEl = container.querySelector<HTMLElement>('[data-role="status-pill"]')!;
    const statusTextEl = container.querySelector<HTMLElement>('[data-role="status-text"]')!;
    const netDotEl = container.querySelector<HTMLElement>('[data-role="net-dot"]')!;
    const netLabelEl = container.querySelector<HTMLElement>('[data-role="net-label"]')!;
    const bootBtnEl = container.querySelector<HTMLButtonElement>('[data-action="boot"]')!;
    const rebootBtnEl = container.querySelector<HTMLButtonElement>('[data-action="reboot"]')!;
    const powerOffBtnEl = container.querySelector<HTMLButtonElement>('[data-action="poweroff"]')!;
    const sync9pBtnEl = container.querySelector<HTMLButtonElement>('[data-action="sync-9p"]')!;
    const quickStripEl = container.querySelector<HTMLElement>('[data-role="quickstrip"]')!;
    const serialPaneEl = container.querySelector<HTMLElement>('[data-pane="serial"]')!;
    const vgaPaneEl = container.querySelector<HTMLElement>('[data-pane="vga"]')!;
    const vgaScreenEl = container.querySelector<HTMLElement>('[data-role="vga-screen"]')!;

    // Mount interactive Serial PTY terminal on ttyS0
    const pty = new SerialPtyTerminal(serialPaneEl, os.hwVm);

    // Attach VGA screen container for real SeaBIOS + Linux VGA framebuffer output
    os.hwVm.attachScreenContainer(vgaScreenEl);

    const setView = (view: ActiveView) => {
      activeView = view;
      serialPaneEl.hidden = view !== 'serial';
      vgaPaneEl.hidden = view !== 'vga';
      container.querySelectorAll<HTMLButtonElement>('[data-view]').forEach((tab) => {
        const isCurrent = tab.dataset.view === view;
        tab.classList.toggle('is-active', isCurrent);
        tab.setAttribute('aria-selected', String(isCurrent));
      });
      if (view === 'serial') {
        pty.focus();
      }
    };

    const renderVmState = (state: HardwareVmState) => {
      statusPillEl.classList.remove('is-stopped', 'is-booting', 'is-running', 'is-error');
      statusPillEl.classList.add(`is-${state}`);
      const statusText = formatKernelStatusText(state);
      statusTextEl.textContent = statusText;

      const isStoppedOrErr = state === 'stopped' || state === 'error';
      bootBtnEl.hidden = !isStoppedOrErr;
      bootBtnEl.disabled = state === 'booting';
      rebootBtnEl.disabled = state === 'stopped' || state === 'booting';
      powerOffBtnEl.disabled = state === 'stopped';

      setTitle(`x86 Linux 6.8 VM — ${statusText}`);

      if (state === 'running' && pendingSerialCommands.length > 0) {
        const queued = pendingSerialCommands.splice(0);
        for (const cmd of queued) {
          os.hwVm.sendSerial(`${cmd}\r`);
        }
      }
    };

    const renderNetBadge = (netStatus: NetRouterStatus) => {
      netLabelEl.textContent = `Network Mode: ${formatNetModeShort(netStatus.mode)}`;
      netDotEl.classList.toggle('is-offline', !netStatus.connected);
    };

    const triggerBoot = async () => {
      if (os.hwVm.state === 'running' || os.hwVm.state === 'booting') return;
      try {
        await os.hwVm.boot();
        if (activeView === 'serial') {
          pty.focus();
        }
      } catch (err) {
        os.notify('x86 Kernel Boot Error', String(err), 'error');
      }
    };

    const sendNativeCommand = async (cmd: string) => {
      if (activeView !== 'serial') {
        setView('serial');
      }
      pty.focus();

      if (os.hwVm.state === 'running') {
        os.hwVm.sendSerial(`${cmd}\r`);
      } else if (os.hwVm.state === 'booting') {
        pendingSerialCommands.push(cmd);
        os.notify('Command Queued for ttyS0', `Will execute "${cmd}" once Linux 6.8 finishes booting.`, 'info');
      } else {
        pendingSerialCommands.push(cmd);
        await triggerBoot();
      }
    };

    // Populate Quick Native Execution Strip
    for (const item of NATIVE_X86_QUICK_COMMANDS) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'lvm-quick-pill';
      btn.title = item.cmd;
      btn.dataset.nativeCmd = item.cmd;
      btn.textContent = item.cmd;
      btn.addEventListener('click', () => {
        void sendNativeCommand(item.cmd);
      });
      quickStripEl.appendChild(btn);
    }

    // Wire Topbar & View Switcher Events
    bootBtnEl.addEventListener('click', () => {
      void triggerBoot();
    });

    rebootBtnEl.addEventListener('click', async () => {
      try {
        pty.writeLocalBanner('\r\n\x1b[1;33m[hw-vm] Rebooting x86 Linux 6.8 kernel...\x1b[0m\r\n');
        await os.hwVm.reboot();
        if (activeView === 'serial') pty.focus();
      } catch (err) {
        os.notify('VM Reboot Failed', String(err), 'error');
      }
    });

    powerOffBtnEl.addEventListener('click', async () => {
      try {
        pendingSerialCommands = [];
        await os.hwVm.stop();
        pty.writeLocalBanner('\r\n\x1b[1;31m[hw-vm] System halted (ACPI Power Off).\x1b[0m\r\n');
      } catch (err) {
        os.notify('VM Stop Failed', String(err), 'error');
      }
    });

    sync9pBtnEl.addEventListener('click', async () => {
      try {
        const count = await os.hwVm.syncDesktopToVm();
        os.notify(
          'VirtIO 9P Desktop Synced',
          `Synced ${count} file(s) from /home/kali/Desktop to /mnt/desktop inside x86 Linux 6.8.`,
          'success'
        );
      } catch (err) {
        os.notify('9P Sync Failed', String(err), 'error');
      }
    });

    container.querySelector<HTMLButtonElement>('[data-action="open-net-hub"]')!.addEventListener('click', () => {
      os.openApp('net-hub');
    });

    container.querySelector<HTMLButtonElement>('[data-action="copy-serial"]')!.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(pty.getPlainText());
        os.notify('Serial Log Copied', 'Copied ttyS0 console buffer to clipboard.', 'success');
      } catch {
        os.notify('Copy Unavailable', 'Select text directly in the console to copy.', 'warn');
      }
    });

    container.querySelector<HTMLButtonElement>('[data-action="clear-serial"]')!.addEventListener('click', () => {
      pty.clearLocal();
      if (os.hwVm.state === 'running') {
        os.hwVm.sendSerial('\r');
      }
      pty.focus();
    });

    container.querySelectorAll<HTMLButtonElement>('[data-view]').forEach((tab) => {
      tab.addEventListener('click', () => {
        const view = tab.dataset.view === 'vga' ? 'vga' : 'serial';
        setView(view);
      });
    });

    // Subscribe to VM state & network status updates
    const unsubState = os.hwVm.onStateChange((st) => {
      renderVmState(st);
    });
    const unsubNet = os.hwVm.onNetStatusChange((ns) => {
      renderNetBadge(ns);
    });

    renderVmState(os.hwVm.state);
    renderNetBadge(os.hwVm.getNetStatus());

    const initCmd =
      typeof ctx.args?.initialCommand === 'string'
        ? ctx.args.initialCommand
        : typeof ctx.args?.command === 'string'
          ? ctx.args.command
          : '';
    if (initCmd) {
      pendingSerialCommands.push(initCmd);
    }

    // Auto-boot when linux-vm opens if currently stopped, unless ctx.args?.noAutoBoot is set
    if (os.hwVm.state === 'stopped' && !ctx.args?.noAutoBoot) {
      void triggerBoot();
    } else if (os.hwVm.state === 'running' && pendingSerialCommands.length > 0) {
      const queued = pendingSerialCommands.splice(0);
      for (const cmd of queued) {
        os.hwVm.sendSerial(`${cmd}\r`);
      }
    }

    window.setTimeout(() => {
      if (activeView === 'serial') pty.focus();
    }, 20);

    return {
      onFocus() {
        if (activeView === 'serial') {
          window.setTimeout(() => pty.focus(), 10);
        }
      },
      destroy() {
        unsubState();
        unsubNet();
        pty.destroy();
        os.hwVm.attachScreenContainer(null);
      },
    };
  },
};
