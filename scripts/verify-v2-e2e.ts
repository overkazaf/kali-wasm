import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { KernelClient } from '../src/wasm/kernel-client.ts';
import { createHardwareVmClient } from '../src/vm/index.ts';

const ROOT = process.cwd();

async function bootTestKernel(): Promise<KernelClient> {
  const wasmBytes = fs.readFileSync(path.join(ROOT, 'public/wasm/kali_kernel.wasm'));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const client = new KernelClient(instance.exports as never);
  (instance.exports as { kernel_init: (t: bigint) => void }).kernel_init(
    BigInt(Math.floor(Date.now() / 1000))
  );
  return client;
}

async function main() {
  console.log('[1/4] Initializing Rust Wasm Kernel & HardwareVmClient...');
  const kernel = await bootTestKernel();
  kernel.clearPackets();
  const hwVm = createHardwareVmClient(kernel);

  console.log('[2/4] Booting real Linux 6.8.12 (i686) inside v86.wasm...');
  const t0 = Date.now();
  await hwVm.boot();
  console.log(`      ✓ Linux 6.8.12 booted to RUNNING state in ${Date.now() - t0} ms`);

  console.log('[3/4] Testing Native i686 ELF Execution + Mode 1 (Wasm NAT) Kernel Sockets...');
  const out1 = await hwVm.execCommand(
    '/mnt/samples/crackme_x86.elf "FLAG{x86_n4t1v3_r1ng0_k3rn3l_2026}" && nmap -sV -p 22,80,81 10.13.37.10 && echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337',
    25000
  );
  console.log(out1.trim());
  if (!out1.includes('VALID NATIVE x86 SERIAL')) {
    throw new Error('Native i686 crackme_x86.elf execution failed');
  }
  if (!out1.includes('80/tcp') || !out1.includes('open')) {
    throw new Error('Native i686 nmap TCP scan over Mode 1 Wasm NAT failed');
  }
  if (!out1.includes('FLAG{k4l1_w4sm_r00t_v4ult_pwn3d_2026}')) {
    throw new Error('Native i686 nc vault flag capture over Mode 1 Wasm NAT failed');
  }

  const capturedL2 = kernel.getPackets();
  console.log(`      ✓ KaliShark captured ${capturedL2.length} real eth0 Layer-2 Ethernet frames`);
  if (capturedL2.length < 5) {
    throw new Error('Expected live eth0 Ethernet frames in KaliShark packet buffer');
  }

  console.log('[4/4] Starting kali-net-relay & testing Mode 3 Unrestricted Real Host TCP/ICMP...');
  const relayPort = 18787;
  const relayProc = spawn(
    process.execPath,
    [path.join(ROOT, 'tools/kali-net-relay/kali-net-relay.mjs'), '--host', '127.0.0.1', '--port', String(relayPort)],
    { stdio: ['ignore', 'pipe', 'pipe'] }
  );

  try {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Relay startup timeout')), 5000);
      relayProc.stdout.on('data', (chunk: Buffer) => {
        if (chunk.toString().includes('listening on')) {
          clearTimeout(timer);
          resolve();
        }
      });
    });

    const st = await hwVm.setNetMode('local-relay', `ws://127.0.0.1:${relayPort}/tunnel`);
    if (!st.connected) {
      throw new Error(`Failed to connect Mode 3 tunnel: ${st.lastError}`);
    }
    console.log(`      ✓ Connected Mode 3 Tunnel (engine=${st.relayEngine})`);

    const out2 = await hwVm.execCommand(
      `curl -i http://host.kali.internal:${relayPort}/health && nmap -p ${relayPort},18789 10.0.2.2`,
      20000
    );
    console.log(out2.trim());
    if (!out2.includes('"service":"kali-net-relay"') || !out2.includes('200 OK')) {
      throw new Error('Real host TCP curl via kali-net-relay failed');
    }
    if (!out2.includes(`${relayPort}/tcp`) || out2.includes('18789/tcp open')) {
      throw new Error('Real host port state detection (open vs closed RST) failed');
    }
    console.log('\nALL v2.0 HARDWARE LINUX 6.8 + REAL NETWORK RELAY E2E TESTS PASSED!');
  } finally {
    relayProc.kill('SIGTERM');
    await hwVm.stop();
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});
