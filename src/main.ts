import './styles/index.css';
import './styles/desktop.css';
import './styles/system-apps.css';
import './styles/security-apps.css';
import './styles/vm-apps.css';
import './styles/ai-app.css';

import { createKernelClient } from './wasm/kernel-client';
import { createSecWasmClient } from './wasm/sec-client';
import { createWasiRunner } from './wasm/wasi-runtime';
import { createHardwareVmClient } from './vm';
import { createLocalAiClient } from './ai';
import { KaliDesktopShell } from './desktop/desktop-shell';
import { getSystemApps } from './apps/system';
import { getSecurityApps } from './apps/security';
import { getVmApps } from './apps/vm';
import { getAiApps } from './apps/ai';

async function bootstrapKaliWasmOS(): Promise<void> {
  const rootEl = document.getElementById('kali-os-root');
  if (!rootEl) {
    throw new Error('Missing #kali-os-root mount container');
  }

  try {
    const [kernel, sec] = await Promise.all([
      createKernelClient(),
      createSecWasmClient(),
    ]);

    // Attach the WASI Preview 1 userland runtime to the Wasm Linux VFS & shell
    const wasiRunner = createWasiRunner(kernel);
    kernel.setWasiRunner(wasiRunner);

    // Ensure WASI binaries in /usr/local/bin are mounted if available
    const wasiBinaries = [
      'wasi-sysinfo.wasm',
      'wasi-hash.wasm',
      'wasi-xor.wasm',
      'wasi-ctf.wasm',
    ];
    await Promise.all(
      wasiBinaries.map(async (binName) => {
        const vfsPath = `/usr/local/bin/${binName}`;
        if (!kernel.stat(vfsPath)) {
          try {
            const resp = await fetch(`./wasm/bin/${binName}`);
            if (resp.ok) {
              const buf = new Uint8Array(await resp.arrayBuffer());
              if (
                buf.length >= 4 &&
                buf[0] === 0x00 &&
                buf[1] === 0x61 &&
                buf[2] === 0x73 &&
                buf[3] === 0x6d
              ) {
                kernel.writeFileBytes(vfsPath, buf, 0o755);
              }
            }
          } catch {
            // Optional WASI binary not present
          }
        }
      })
    );

    // Create the real x86 Hardware Linux 6.8 VM + 3-mode L2/L3 network router controller
    const hwVm = createHardwareVmClient(kernel);

    // Create the dual-engine In-Browser WebGPU + llama.cpp Wasm SIMD Local LLM & OS Agent client
    const ai = createLocalAiClient({ kernel, sec, hwVm });

    const apps = [...getSystemApps(), ...getVmApps(), ...getAiApps(), ...getSecurityApps()];
    const shell = new KaliDesktopShell(rootEl, kernel, sec, hwVm, ai, apps);
    const skipBoot = new URLSearchParams(window.location.search).get('fastboot') === '1';
    const os = await shell.boot({ skipBootAnimation: skipBoot });

    // Expose debug handle on window for developer console inspection
    (window as unknown as Record<string, unknown>).__KALI_WASM_OS__ = {
      kernel,
      sec,
      hwVm,
      ai,
      os,
    };
  } catch (err) {
    const msg = err instanceof Error ? `${err.message}\n${err.stack ?? ''}` : String(err);
    rootEl.innerHTML = `
      <div style="padding:32px;font-family:'JetBrains Mono',monospace;color:#ff7a88;background:#080b11;height:100vh;">
        <h2 style="color:#e6edf7;margin-top:0;">[KERNEL PANIC] Failed to initialize KaliWasm OS</h2>
        <pre style="white-space:pre-wrap;background:#121824;padding:16px;border-radius:6px;border:1px solid rgba(224,79,95,0.35);">${msg}</pre>
      </div>
    `;
    console.error('[KaliWasm Kernel Panic]', err);
  }
}

void bootstrapKaliWasmOS();
