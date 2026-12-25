import type { KernelClientInterface, SecWasmClientInterface } from '../types/os';
import { KALI_ICONS } from './icons';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export async function runKaliBootSequence(
  hostEl: HTMLElement,
  kernel: KernelClientInterface,
  sec: SecWasmClientInterface,
  skipImmediate = false
): Promise<void> {
  if (skipImmediate) {
    return;
  }

  const stats = kernel.getStats();
  const secKb = Math.max(64, Math.round((sec.wasmMemoryBytes || 131072) / 1024));
  const kernKb = Math.max(128, Math.round((stats.wasmMemoryBytes || 262144) / 1024));

  const bootSteps: Array<{ tag: 'OK' | 'WASM'; ts: string; msg: string; em?: string }> = [
    {
      tag: 'WASM',
      ts: '0.000000',
      msg: `Booting Linux version ${stats.kernelVersion || '6.12.8-kali-wasm'} (${stats.arch || 'wasm32-unknown-unknown'}) #1 SMP PREEMPT_DYNAMIC`,
    },
    {
      tag: 'WASM',
      ts: '0.048210',
      msg: `Instantiated kali_kernel.wasm linear memory (${stats.wasmPages || 16} pages / ${kernKb} KB)`,
      em: '[kali_kernel.wasm]',
    },
    {
      tag: 'WASM',
      ts: '0.112490',
      msg: `Instantiated kali_sec_wasm.wasm ELF/x64 disassembler & crypto engine (${secKb} KB)`,
      em: '[kali_sec_wasm.wasm]',
    },
    {
      tag: 'OK',
      ts: '0.219044',
      msg: `Mounted in-memory POSIX VFS rootfs (${stats.vfsTotalNodes} inodes, /proc, /dev, /opt/samples, /usr/local/bin)`,
    },
    {
      tag: 'OK',
      ts: '0.354118',
      msg: 'Initialized WASI preview1 userland syscall bridge (fd_write, args_get, environ_get, proc_exit)',
    },
    {
      tag: 'OK',
      ts: '0.518902',
      msg: 'Configured virtual interface eth0: 10.13.37.2/24 -> Cyber Range VLAN (10.13.37.0/24)',
    },
    {
      tag: 'OK',
      ts: '0.734615',
      msg: 'Started virtual target daemons: gateway (.1), vuln-shop (.10), vault-db (.20), corp-dc (.30), ctf-box (.99)',
    },
    {
      tag: 'OK',
      ts: '0.941008',
      msg: 'Reached target Graphical Interface — Starting Kali Linux Xfce 4.18 Dark GTK Desktop...',
    },
  ];

  const bootEl = document.createElement('div');
  bootEl.id = 'kali-boot-screen';
  bootEl.setAttribute('role', 'status');
  bootEl.setAttribute('aria-label', 'KaliWasm OS Boot Sequence');

  bootEl.innerHTML = `
    <div class="kali-grub-header">
      <div class="kali-grub-brand">
        ${KALI_ICONS.kaliDragon}
        <div>
          <div class="kali-grub-title">GNU GRUB version 2.12-kali1 — KaliWasm GNU/Linux Rolling</div>
          <div class="kali-grub-subtitle">Kernel ${escapeHtml(stats.kernelVersion || '6.12.8-kali-wasm')} • Rust Microkernel + WASI Userland</div>
        </div>
      </div>
      <button type="button" id="kali-boot-skip" data-action="skip-boot" title="Dismiss boot animation immediately">
        Skip [Enter]
      </button>
    </div>
    <div class="kali-boot-log" id="kali-boot-log"></div>
    <div class="kali-boot-footer">
      <div class="kali-boot-status-row">
        <span id="kali-boot-stage-label">Initializing WebAssembly microkernel...</span>
        <span id="kali-boot-pct">0%</span>
      </div>
      <div class="kali-boot-progress-track">
        <div class="kali-boot-progress-fill" id="kali-boot-progress"></div>
      </div>
    </div>
  `;

  hostEl.appendChild(bootEl);

  const logEl = bootEl.querySelector<HTMLElement>('#kali-boot-log')!;
  const skipBtn = bootEl.querySelector<HTMLButtonElement>('#kali-boot-skip')!;
  const progressEl = bootEl.querySelector<HTMLElement>('#kali-boot-progress')!;
  const stageEl = bootEl.querySelector<HTMLElement>('#kali-boot-stage-label')!;
  const pctEl = bootEl.querySelector<HTMLElement>('#kali-boot-pct')!;

  await new Promise<void>((resolve) => {
    let finished = false;
    const timers: number[] = [];

    const finish = (instant: boolean) => {
      if (finished) return;
      finished = true;
      for (const t of timers) {
        window.clearTimeout(t);
      }
      window.removeEventListener('keydown', onKeyDown);
      if (instant) {
        bootEl.remove();
        resolve();
      } else {
        bootEl.classList.add('is-fading');
        window.setTimeout(() => {
          bootEl.remove();
          resolve();
        }, 160);
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Enter' || e.key === 'Escape' || e.key === ' ') {
        e.preventDefault();
        finish(true);
      }
    };

    skipBtn.addEventListener('click', () => finish(true));
    window.addEventListener('keydown', onKeyDown);

    const stepIntervalMs = 115; // 8 steps * ~115ms ≈ 0.92s + 160ms fade ≈ 1.1s total
    bootSteps.forEach((step, idx) => {
      const tid = window.setTimeout(() => {
        if (finished) return;
        const line = document.createElement('div');
        line.className = 'kali-boot-line';
        const badgeClass = step.tag === 'WASM' ? 'kali-boot-wasm' : 'kali-boot-ok';
        const badgeText = step.tag === 'WASM' ? '[ WASM ]' : '[  OK  ]';
        const extra = step.em ? ` <span class="kali-boot-em">${escapeHtml(step.em)}</span>` : '';
        line.innerHTML = `<span class="${badgeClass}">${badgeText}</span> <span class="kali-boot-ts">[    ${step.ts}]</span> ${escapeHtml(step.msg)}${extra}`;
        logEl.appendChild(line);
        logEl.scrollTop = logEl.scrollHeight;

        const pct = Math.round(((idx + 1) / bootSteps.length) * 100);
        progressEl.style.width = `${pct}%`;
        pctEl.textContent = `${pct}%`;
        stageEl.textContent = step.msg;

        if (idx === bootSteps.length - 1) {
          const doneTimer = window.setTimeout(() => finish(false), 140);
          timers.push(doneTimer);
        }
      }, idx * stepIntervalMs);
      timers.push(tid);
    });
  });
}
