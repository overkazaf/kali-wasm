import type {
  AppDefinition,
  AppLaunchContext,
  HashCrackResult,
  XorBruteCandidate,
} from '../../types/os';
import {
  CYBER_CRYPT_ICON,
  UI_ICONS,
  bytesToHexString,
  copyTextToClipboard,
  escapeHtml,
  hexStringToBytes,
} from './icons';

type CryptTabId = 'codec' | 'cracker' | 'xor-jwt';

const CRACKME_XOR_FLAG_HEX =
  '1c 16 1b 1d 21 22 6a 28 05 28 69 2c 69 28 29 69 05 2d 6e 29 37 05 68 6a 68 6c 27';

// Authentic Corporate HS256 JWT signed with weak secret "kali2026"
const PRESET_CORP_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbkBjb3JwLmxvY2FsIiwicm9sZSI6InZhdWx0X29wZXJhdG9yIiwic2NvcGUiOiJjb3JwOmFkbWluIHZhdWx0OnVubG9jayIsImlzcyI6InNzby5jb3JwLmxvY2FsIiwidmF1bHQiOiIxMC4xMy4zNy45OTozMTMzNyIsImV4cCI6MTg5MzQ1NjAwMH0.hfjErCUAtnjuTBdeLvKEhUxnZ0oRLxQiN850nFTexKc';

interface LootHashEntry {
  user: string;
  hash: string;
}

function parseKeyBytes(rawKey: string): Uint8Array {
  const trimmed = rawKey.trim();
  if (!trimmed) return new TextEncoder().encode('kali');
  if (/^0x[0-9a-fA-F]+$/.test(trimmed)) {
    return hexStringToBytes(trimmed.slice(2));
  }
  return new TextEncoder().encode(trimmed);
}

function decodePrintablePreview(bytes: Uint8Array): string {
  try {
    const dec = new TextDecoder('utf-8', { fatal: true });
    const txt = dec.decode(bytes);
    const printableRatio =
      Array.from(txt).filter((c) => {
        const code = c.charCodeAt(0);
        return (code >= 32 && code <= 126) || code === 10 || code === 9;
      }).length / Math.max(1, txt.length);
    if (printableRatio >= 0.85) return txt;
  } catch {
    // Non-UTF8 binary ciphertext
  }
  return '';
}

export function createCyberCryptApp(): AppDefinition {
  return {
    id: 'cyber-crypt',
    name: 'KaliCrypt & Hashcat',
    genericName: 'Rust Wasm Crypto & Password Cracker',
    description:
      'CyberChef & Hashcat GUI powered by Rust WebAssembly: live digests, codecs, rockyou wordlist hash cracker, XOR brute-forcer & JWT HMAC cracker.',
    categories: ['favorites', '05-password-attacks', '09-crypto-encoding'],
    iconSvg: CYBER_CRYPT_ICON,
    defaultWidth: 900,
    defaultHeight: 580,
    minWidth: 680,
    minHeight: 450,

    mount(ctx: AppLaunchContext) {
      const { os, container } = ctx;
      let destroyed = false;

      const argInput = typeof ctx.args?.input === 'string' ? ctx.args.input.trim() : '';
      const argTab = ctx.args?.tab as CryptTabId | undefined;

      // Smart initial tab & input routing when launched from KaliRE or KaliProxy
      let activeTab: CryptTabId = 'codec';
      let codecInput = 'KALI-VAULT-7F9A-2026';
      let codecHexMode = false;
      let codecKey = '0x5a';
      let codecOutput = '';
      let codecLastOp = 'Ready';

      let targetHash = '';
      let selectedAlgoOverride = 'auto';
      let customWordsText = '';
      let loadedLootEntries: LootHashEntry[] = [];
      let crackResult: HashCrackResult | null = null;
      let batchCrackResults: Array<{ user: string; res: HashCrackResult }> = [];

      let xorHexInput = CRACKME_XOR_FLAG_HEX;
      let xorResults: XorBruteCandidate[] = [];

      let jwtInput = PRESET_CORP_JWT;
      let jwtCustomSecret = '';
      let jwtResult: {
        validFormat: boolean;
        header: string;
        payload: string;
        signatureValid?: boolean;
        crackedSecret?: string;
      } | null = null;

      // Load seeded hashes from VFS for presets
      function parseLootHashesFile(): LootHashEntry[] {
        const raw = os.kernel.readFileText('/home/kali/loot/hashes.txt') || '';
        const out: LootHashEntry[] = [];
        for (const line of raw.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('#')) continue;
          const colonIdx = trimmed.indexOf(':');
          if (colonIdx > 0) {
            const user = trimmed.slice(0, colonIdx).trim();
            const hash = trimmed.slice(colonIdx + 1).trim();
            if (/^[0-9a-fA-F]{32,128}$/.test(hash)) {
              out.push({ user, hash });
            }
          } else if (/^[0-9a-fA-F]{32,128}$/.test(trimmed)) {
            out.push({ user: `hash_${out.length + 1}`, hash: trimmed });
          }
        }
        return out;
      }

      function getRockyouWordlist(): string[] {
        const vfsWords = os.kernel.readFileText('/usr/share/wordlists/rockyou.txt') || '';
        const custom = customWordsText
          .split(/\r?\n/)
          .map((w) => w.trim())
          .filter(Boolean);
        const rock = vfsWords
          .split(/\r?\n/)
          .map((w) => w.trim())
          .filter((w) => w.length > 0 && !w.startsWith('#'));
        return custom.length > 0 ? [...custom, ...rock] : rock;
      }

      function getPresetHash(userKey: 'admin' | 'svc_db' | 'operator'): string {
        const entries = parseLootHashesFile();
        const match = entries.find((e) => e.user.toLowerCase() === userKey);
        if (match) return match.hash;
        if (userKey === 'admin') return os.sec.hashText('dragon2026').md5;
        if (userKey === 'svc_db') return os.sec.hashText('letmein1337').md5;
        return os.sec.hashText('kalilinux').sha256;
      }

      targetHash = getPresetHash('admin');

      if (argTab && ['codec', 'cracker', 'xor-jwt'].includes(argTab)) {
        activeTab = argTab;
      } else if (argInput) {
        if (argInput.startsWith('eyJ') && argInput.split('.').length === 3) {
          activeTab = 'xor-jwt';
        } else if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(argInput)) {
          activeTab = 'cracker';
        } else {
          activeTab = 'codec';
        }
      }

      if (argInput) {
        if (activeTab === 'cracker') {
          targetHash = argInput;
        } else if (activeTab === 'xor-jwt') {
          if (argInput.startsWith('eyJ') && argInput.split('.').length === 3) {
            jwtInput = argInput;
          } else {
            xorHexInput = argInput;
          }
        } else {
          codecInput = argInput;
        }
      }

      function runJwtDecodeAndCrack(): void {
        const cleanToken = jwtInput.trim();
        if (!cleanToken) {
          jwtResult = null;
          return;
        }
        const secretOpt = jwtCustomSecret.trim() || undefined;
        let decoded = os.sec.decodeJwt(cleanToken, secretOpt);

        // If valid HS256 JWT and builtin fast list didn't crack it, sweep VFS rockyou.txt (~165 words, <3ms in Wasm!)
        if (decoded.validFormat && !decoded.crackedSecret && !secretOpt) {
          const words = getRockyouWordlist();
          for (const candidate of words) {
            const attempt = os.sec.decodeJwt(cleanToken, candidate);
            if (attempt.signatureValid) {
              decoded = {
                ...attempt,
                crackedSecret: candidate,
              };
              break;
            }
          }
        }
        jwtResult = decoded;
      }

      function runXorBrute(): void {
        const bytes = hexStringToBytes(xorHexInput);
        if (bytes.length === 0) {
          xorResults = [];
          return;
        }
        xorResults = os.sec.xorBruteSingleByte(bytes, 12);
      }

      // Pre-compute initial XOR & JWT panels so tab 3 is live on first view
      runXorBrute();
      runJwtDecodeAndCrack();

      container.innerHTML = `
        <div class="sec-workbench kalicrypt-root">
          <div class="kali-tabs" data-role="tabs-bar">
            <button class="kali-tab ${activeTab === 'codec' ? 'is-active' : ''}" data-tab="codec">1. Codec &amp; Digest Studio</button>
            <button class="kali-tab ${activeTab === 'cracker' ? 'is-active' : ''}" data-tab="cracker">2. Wasm Hash Cracker (Hashcat)</button>
            <button class="kali-tab ${activeTab === 'xor-jwt' ? 'is-active' : ''}" data-tab="xor-jwt">3. XOR Brute-Forcer &amp; JWT Inspector</button>
          </div>

          <div class="sec-body-col" data-role="tab-body"></div>

          <div class="sec-statusbar">
            <div class="sec-statusbar-items" data-role="status-left">KaliCrypt Wasm Engine Ready</div>
            <div class="sec-statusbar-items" data-role="status-right">Pure-Rust MD5 • SHA-1/256/512 • NTLM • RC4 • HMAC</div>
          </div>
        </div>
      `;

      const tabsBar = container.querySelector('[data-role="tabs-bar"]') as HTMLElement;
      const tabBody = container.querySelector('[data-role="tab-body"]') as HTMLElement;
      const statusLeft = container.querySelector('[data-role="status-left"]') as HTMLElement;

      function computeLiveDigests(): {
        md5: string;
        sha1: string;
        sha256: string;
        sha512: string;
        ntlm: string;
      } {
        if (codecHexMode) {
          return os.sec.hashBytes(hexStringToBytes(codecInput));
        }
        return os.sec.hashText(codecInput);
      }

      function renderCodecDigestRows(): string {
        const d = computeLiveDigests();
        const items: Array<{ label: string; val: string; crackable: boolean }> = [
          { label: 'MD5', val: d.md5, crackable: true },
          { label: 'NTLM', val: d.ntlm, crackable: true },
          { label: 'SHA-1', val: d.sha1, crackable: true },
          { label: 'SHA-256', val: d.sha256, crackable: true },
          { label: 'SHA-512', val: d.sha512, crackable: false },
        ];
        return items
          .map(
            (it) => `
            <div class="crypt-digest-item">
              <span class="crypt-digest-algo">${it.label}</span>
              <span class="crypt-digest-hex" title="${escapeHtml(it.val)}">${escapeHtml(it.val)}</span>
              <span style="display:inline-flex;gap:4px;">
                <button class="kali-btn kali-btn-sm" data-copy-val="${escapeHtml(it.val)}" style="height:20px;padding:0 6px;font-size:10px;">Copy</button>
                ${
                  it.crackable
                    ? `<button class="kali-btn kali-btn-sm sec-btn-cyan" data-send-cracker="${escapeHtml(it.val)}" style="height:20px;padding:0 6px;font-size:10px;">To Cracker</button>`
                    : ''
                }
              </span>
            </div>
          `
          )
          .join('');
      }

      function renderCodecTab(): void {
        tabBody.innerHTML = `
          <div class="crypt-pane">
            <div class="crypt-split-2">
              <!-- Input & Transform Recipe Controls -->
              <div class="sec-card" style="display:flex;flex-direction:column;gap:8px;">
                <div class="sec-section-title" style="margin-bottom:0;">
                  <span>Input Buffer</span>
                  <label style="display:inline-flex;align-items:center;gap:5px;text-transform:none;font-weight:500;cursor:pointer;">
                    <input type="checkbox" data-role="codec-hex-toggle" ${codecHexMode ? 'checked' : ''} />
                    <span>Interpret Input as Hex Bytes</span>
                  </label>
                </div>
                <textarea
                  class="kali-textarea mono"
                  data-role="codec-input"
                  rows="4"
                  placeholder="Enter UTF-8 string or hex bytes..."
                  spellcheck="false"
                  style="width:100%;resize:vertical;"
                >${escapeHtml(codecInput)}</textarea>

                <div class="sec-section-title" style="margin-bottom:0;">1-Click Wasm Transforms</div>
                <div class="crypt-ops-grid">
                  <button class="kali-btn kali-btn-sm" data-tx-op="base64-encode">Base64 Encode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="base64-decode">Base64 Decode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="hex-encode">Hex Encode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="hex-decode">Hex Decode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="url-encode">URL Encode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="url-decode">URL Decode</button>
                  <button class="kali-btn kali-btn-sm" data-tx-op="rot13">ROT13</button>
                </div>

                <div style="display:flex;align-items:center;gap:6px;margin-top:2px;">
                  <span class="sec-label" style="font-size:10px;">Key</span>
                  <input
                    type="text"
                    class="kali-input mono"
                    data-role="codec-key"
                    value="${escapeHtml(codecKey)}"
                    placeholder="Key (text or 0x5a)"
                    style="width:130px;padding:3px 7px;"
                  />
                  <button class="kali-btn kali-btn-sm sec-btn-cyan" data-cipher-op="xor">Multi-Byte XOR</button>
                  <button class="kali-btn kali-btn-sm sec-btn-amber" data-cipher-op="rc4">RC4 Stream</button>
                </div>

                <div class="sec-section-title" style="margin-bottom:0;margin-top:4px;">
                  <span>Transform Output (${escapeHtml(codecLastOp)})</span>
                  <div style="display:inline-flex;gap:5px;">
                    <button class="kali-btn kali-btn-sm" data-action="promote-output" style="height:20px;font-size:10px;padding:0 7px;">Use as Input ↑</button>
                    <button class="kali-btn kali-btn-sm" data-action="copy-codec-out" style="height:20px;font-size:10px;padding:0 7px;">Copy</button>
                  </div>
                </div>
                <textarea
                  class="kali-textarea mono selectable"
                  data-role="codec-output"
                  rows="4"
                  readonly
                  placeholder="Click any transform button above..."
                  style="width:100%;background:var(--kali-bg-abyss);color:#4ce09b;"
                >${escapeHtml(codecOutput)}</textarea>
              </div>

              <!-- Instant Live Wasm Digests -->
              <div class="sec-card" style="display:flex;flex-direction:column;gap:8px;">
                <div class="sec-section-title" style="margin-bottom:0;">
                  <span>Live Rust Wasm Cryptographic Digests</span>
                  <span class="kali-badge kali-badge-cyan" data-role="codec-len-badge">${
                    codecHexMode ? `${hexStringToBytes(codecInput).length} bytes` : `${codecInput.length} chars`
                  }</span>
                </div>
                <div class="crypt-digest-list" data-role="digest-rows">
                  ${renderCodecDigestRows()}
                </div>
              </div>
            </div>
          </div>
        `;

        const inpEl = tabBody.querySelector('[data-role="codec-input"]') as HTMLTextAreaElement;
        const hexToggle = tabBody.querySelector('[data-role="codec-hex-toggle"]') as HTMLInputElement;
        const keyEl = tabBody.querySelector('[data-role="codec-key"]') as HTMLInputElement;
        const digestRowsEl = tabBody.querySelector('[data-role="digest-rows"]') as HTMLElement;
        const lenBadgeEl = tabBody.querySelector('[data-role="codec-len-badge"]') as HTMLElement;

        inpEl.addEventListener('input', () => {
          codecInput = inpEl.value;
          digestRowsEl.innerHTML = renderCodecDigestRows();
          lenBadgeEl.textContent = codecHexMode
            ? `${hexStringToBytes(codecInput).length} bytes`
            : `${codecInput.length} chars`;
        });

        hexToggle.addEventListener('change', () => {
          codecHexMode = hexToggle.checked;
          digestRowsEl.innerHTML = renderCodecDigestRows();
          lenBadgeEl.textContent = codecHexMode
            ? `${hexStringToBytes(codecInput).length} bytes`
            : `${codecInput.length} chars`;
        });

        keyEl.addEventListener('input', () => {
          codecKey = keyEl.value;
        });
      }

      function renderCrackerTab(): void {
        const cleanHash = targetHash.trim();
        const identified = cleanHash ? os.sec.identifyHash(cleanHash) : [];
        const rockWords = getRockyouWordlist();

        tabBody.innerHTML = `
          <div class="crypt-pane">
            <!-- Target Hash & Presets Card -->
            <div class="sec-card" style="display:flex;flex-direction:column;gap:8px;">
              <div class="sec-section-title" style="margin-bottom:0;">
                <span>Target Password Hash &amp; Cyber Range Loot Presets</span>
                <span class="kali-badge kali-badge-cyan">Wordlist: rockyou.txt (${rockWords.length} candidates)</span>
              </div>

              <div class="crypt-ops-grid">
                <button class="sec-chip sec-chip-cyan" data-hash-preset="admin">Load web01 Admin MD5 Hash</button>
                <button class="sec-chip sec-chip-cyan" data-hash-preset="svc_db">Load svc_db Hash</button>
                <button class="sec-chip sec-chip-cyan" data-hash-preset="operator">Load operator SHA-256 Hash</button>
                <button class="sec-chip sec-chip-amber" data-hash-preset="loot-file">Load /home/kali/loot/hashes.txt</button>
              </div>

              ${
                loadedLootEntries.length > 0
                  ? `
                  <div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px;padding:6px 8px;background:var(--kali-bg-abyss);border:1px solid var(--kali-border-subtle);border-radius:4px;">
                    <span class="sec-label" style="font-size:10px;color:var(--kali-amber);">hashes.txt:</span>
                    ${loadedLootEntries
                      .map(
                        (e) =>
                          `<button class="sec-chip ${e.hash === cleanHash ? 'is-active' : ''}" data-pick-loot-hash="${escapeHtml(e.hash)}">${escapeHtml(e.user)} (${e.hash.slice(0, 10)}…)</button>`
                      )
                      .join('')}
                    <button class="kali-btn kali-btn-sm sec-btn-emerald" data-action="crack-all-loot" style="margin-left:auto;height:22px;">Crack All (${loadedLootEntries.length})</button>
                  </div>
                `
                  : ''
              }

              <div style="display:flex;align-items:center;gap:7px;">
                <input
                  type="text"
                  class="kali-input mono"
                  data-role="cracker-hash-input"
                  value="${escapeHtml(targetHash)}"
                  placeholder="Paste MD5, NTLM, SHA-1, or SHA-256 hex digest..."
                  style="flex:1 1 auto;"
                />
                <select class="kali-select mono" data-role="cracker-algo-select" style="width:130px;">
                  <option value="auto" ${selectedAlgoOverride === 'auto' ? 'selected' : ''}>Auto-Detect</option>
                  <option value="md5" ${selectedAlgoOverride === 'md5' ? 'selected' : ''}>MD5 (-m 0)</option>
                  <option value="ntlm" ${selectedAlgoOverride === 'ntlm' ? 'selected' : ''}>NTLM (-m 1000)</option>
                  <option value="sha1" ${selectedAlgoOverride === 'sha1' ? 'selected' : ''}>SHA-1 (-m 100)</option>
                  <option value="sha256" ${selectedAlgoOverride === 'sha256' ? 'selected' : ''}>SHA-256 (-m 1400)</option>
                </select>
                <button class="kali-btn kali-btn-primary" data-action="run-wasm-crack">
                  ${UI_ICONS.bolt}
                  <span>Crack with Rust Wasm</span>
                </button>
              </div>

              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                <div style="display:flex;align-items:center;gap:5px;" data-role="hash-id-badges">
                  <span class="sec-label" style="font-size:10px;">Identified Mode:</span>
                  ${
                    identified.length > 0
                      ? identified
                          .map((m) => `<span class="kali-badge kali-badge-blue">${escapeHtml(m)}</span>`)
                          .join('')
                      : `<span class="kali-badge">Unknown / Enter valid hex hash</span>`
                  }
                </div>
                <span class="mono" style="font-size:11px;color:var(--kali-text-muted);">Source: /usr/share/wordlists/rockyou.txt (VFS)</span>
              </div>

              <details ${customWordsText ? 'open' : ''}>
                <summary style="cursor:pointer;color:var(--kali-text-secondary);font-size:11px;">
                  Optional Custom Wordlist Additions (${
                    customWordsText.split(/\r?\n/).filter((x) => x.trim()).length
                  } custom words)
                </summary>
                <textarea
                  class="kali-textarea mono"
                  data-role="custom-words-input"
                  rows="2"
                  placeholder="Add custom candidate passwords (one per line) to prepend ahead of rockyou.txt..."
                  style="width:100%;margin-top:5px;"
                >${escapeHtml(customWordsText)}</textarea>
              </details>
            </div>

            <!-- Single Hash Crack Result Panel -->
            ${
              crackResult
                ? `
                <div class="crypt-result-banner ${crackResult.found ? 'is-cracked' : 'is-failed'}">
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                    <div style="display:flex;align-items:center;gap:10px;">
                      <span class="kali-badge ${crackResult.found ? 'kali-badge-green' : 'kali-badge-red'}" style="font-size:12px;padding:3px 9px;">
                        ${crackResult.found ? 'STATUS: CRACKED' : 'STATUS: EXHAUSTED'}
                      </span>
                      ${
                        crackResult.found && crackResult.plaintext !== undefined
                          ? `
                          <span class="crypt-plaintext-pill">
                            <span>${escapeHtml(crackResult.plaintext)}</span>
                          </span>
                          <button class="kali-btn kali-btn-sm" data-copy-val="${escapeHtml(crackResult.plaintext)}">Copy Plaintext</button>
                        `
                          : `<span style="color:#ff7a88;">Candidate not found in active wordlist (${crackResult.attempts.toLocaleString()} words tested).</span>`
                      }
                    </div>
                    <span class="mono" style="font-size:11px;color:var(--kali-text-secondary);">${escapeHtml(crackResult.hash.slice(0, 24))}${crackResult.hash.length > 24 ? '…' : ''}</span>
                  </div>

                  <div class="crypt-metrics-row">
                    <div class="kalire-metric-box">
                      <div class="kalire-metric-label">Algorithm</div>
                      <div class="kalire-metric-val" style="font-size:13px;">${escapeHtml(crackResult.algorithm.toUpperCase())}</div>
                    </div>
                    <div class="kalire-metric-box">
                      <div class="kalire-metric-label">Candidates Tested</div>
                      <div class="kalire-metric-val" style="font-size:13px;">${crackResult.attempts.toLocaleString()}</div>
                    </div>
                    <div class="kalire-metric-box">
                      <div class="kalire-metric-label">Elapsed Time</div>
                      <div class="kalire-metric-val" style="font-size:13px;">${crackResult.elapsedMs.toFixed(2)} ms</div>
                    </div>
                    <div class="kalire-metric-box">
                      <div class="kalire-metric-label">Wasm Throughput</div>
                      <div class="kalire-metric-val" style="font-size:13px;color:#4ce09b;">${Math.round(crackResult.hashesPerSec).toLocaleString()} H/s</div>
                    </div>
                  </div>
                </div>
              `
                : ''
            }

            <!-- Batch Loot Crack Results Table -->
            ${
              batchCrackResults.length > 0
                ? `
                <div class="sec-card">
                  <div class="sec-section-title">Batch Cracked /home/kali/loot/hashes.txt</div>
                  <table class="kali-table">
                    <thead>
                      <tr>
                        <th>Account</th>
                        <th>Algorithm</th>
                        <th>Hash</th>
                        <th>Cracked Plaintext</th>
                        <th>Speed</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${batchCrackResults
                        .map(
                          ({ user, res }) => `
                          <tr>
                            <td class="mono" style="font-weight:700;color:var(--kali-cyan);">${escapeHtml(user)}</td>
                            <td><span class="kali-badge kali-badge-blue">${escapeHtml(res.algorithm.toUpperCase())}</span></td>
                            <td class="mono" style="color:var(--kali-text-muted);">${escapeHtml(res.hash.slice(0, 20))}…</td>
                            <td class="mono selectable" style="font-weight:700;color:${res.found ? '#4ce09b' : '#ff7a88'};">
                              ${res.found ? escapeHtml(res.plaintext || '') : 'EXHAUSTED'}
                            </td>
                            <td class="mono">${Math.round(res.hashesPerSec).toLocaleString()} H/s</td>
                          </tr>
                        `
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>
              `
                : ''
            }
          </div>
        `;

        const hashInp = tabBody.querySelector('[data-role="cracker-hash-input"]') as HTMLInputElement;
        const algoSel = tabBody.querySelector('[data-role="cracker-algo-select"]') as HTMLSelectElement;
        const badgesWrap = tabBody.querySelector('[data-role="hash-id-badges"]') as HTMLElement;
        const customWordsEl = tabBody.querySelector(
          '[data-role="custom-words-input"]'
        ) as HTMLTextAreaElement | null;

        hashInp.addEventListener('input', () => {
          targetHash = hashInp.value;
          const modes = targetHash.trim() ? os.sec.identifyHash(targetHash.trim()) : [];
          badgesWrap.innerHTML = `
            <span class="sec-label" style="font-size:10px;">Identified Mode:</span>
            ${
              modes.length > 0
                ? modes.map((m) => `<span class="kali-badge kali-badge-blue">${escapeHtml(m)}</span>`).join('')
                : `<span class="kali-badge">Unknown</span>`
            }
          `;
        });

        hashInp.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter') {
            executeSingleCrack();
          }
        });

        algoSel.addEventListener('change', () => {
          selectedAlgoOverride = algoSel.value;
        });

        customWordsEl?.addEventListener('input', () => {
          customWordsText = customWordsEl.value;
        });
      }

      function executeSingleCrack(): void {
        const clean = targetHash.trim();
        if (!clean) return;
        const wordlist = getRockyouWordlist();
        const algo = selectedAlgoOverride === 'auto' ? undefined : selectedAlgoOverride;
        crackResult = os.sec.crackHash(clean, wordlist, algo);
        statusLeft.textContent = crackResult.found
          ? `Cracked ${crackResult.algorithm.toUpperCase()} -> "${crackResult.plaintext}" in ${crackResult.elapsedMs.toFixed(2)} ms`
          : `Wordlist exhausted (${crackResult.attempts} words tested)`;
        renderCrackerTab();
      }

      function renderXorJwtTab(): void {
        const maxScore = Math.max(1, ...xorResults.map((c) => Math.max(0, c.score)));

        tabBody.innerHTML = `
          <div class="crypt-pane">
            <div class="crypt-split-2">
              <!-- Left: Single-Byte XOR Brute-Forcer -->
              <div class="sec-card" style="display:flex;flex-direction:column;gap:8px;">
                <div class="sec-section-title" style="margin-bottom:0;">
                  <span>Single-Byte XOR Brute-Forcer (0x00–0xFF)</span>
                  <span class="kali-badge kali-badge-cyan">256 Keys Scored</span>
                </div>

                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <button class="sec-chip sec-chip-green" data-action="load-crackme-xor">
                    Load crackme_xor.elf CipherBytes (ENC_FLAG)
                  </button>
                  <button class="kali-btn kali-btn-primary kali-btn-sm" data-action="run-xor-brute" style="margin-left:auto;">
                    Brute-Force XOR
                  </button>
                </div>

                <textarea
                  class="kali-textarea mono"
                  data-role="xor-hex-input"
                  rows="3"
                  placeholder="Paste hex ciphertext bytes (e.g. 1c 16 1b 1d ...)"
                  spellcheck="false"
                  style="width:100%;"
                >${escapeHtml(xorHexInput)}</textarea>

                <div style="max-height:285px;overflow:auto;border:1px solid var(--kali-border-subtle);border-radius:4px;">
                  <table class="kali-table shark-table">
                    <thead>
                      <tr>
                        <th style="width:62px;">Key</th>
                        <th style="width:74px;">Score</th>
                        <th>Decoded Plaintext Candidate</th>
                        <th style="width:52px;"></th>
                      </tr>
                    </thead>
                    <tbody>
                      ${
                        xorResults.length > 0
                          ? xorResults
                              .map((cand, idx) => {
                                const isFlag =
                                  cand.preview.includes('FLAG{') || cand.preview.includes('KALI');
                                const pct = Math.max(
                                  4,
                                  Math.min(100, (Math.max(0, cand.score) / maxScore) * 100)
                                );
                                return `
                                  <tr class="${idx === 0 ? 'is-selected' : ''}">
                                    <td class="mono" style="font-weight:700;color:var(--kali-cyan);">${escapeHtml(cand.keyHex)}</td>
                                    <td>
                                      <div style="display:flex;align-items:center;gap:5px;">
                                        <div class="crypt-score-bar"><div class="crypt-score-fill" style="width:${pct.toFixed(0)}%;"></div></div>
                                      </div>
                                    </td>
                                    <td class="mono selectable" style="color:${isFlag ? '#4ce09b' : 'var(--kali-text-primary)'};font-weight:${isFlag ? '700' : '400'};white-space:normal;word-break:break-all;">
                                      ${escapeHtml(cand.preview)}
                                    </td>
                                    <td>
                                      <button class="kali-btn kali-btn-sm" data-copy-val="${escapeHtml(cand.preview)}" style="height:19px;padding:0 5px;font-size:10px;">Copy</button>
                                    </td>
                                  </tr>
                                `;
                              })
                              .join('')
                          : `<tr><td colspan="4" style="text-align:center;color:var(--kali-text-muted);padding:12px;">Enter hex bytes and click Brute-Force XOR.</td></tr>`
                      }
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- Right: JWT Decoder & HMAC-SHA256 Cracker -->
              <div class="sec-card" style="display:flex;flex-direction:column;gap:8px;">
                <div class="sec-section-title" style="margin-bottom:0;">
                  <span>JWT Inspector &amp; Weak HMAC Cracker</span>
                  <button class="sec-chip sec-chip-amber" data-action="load-corp-jwt">Load Corporate JWT</button>
                </div>

                <textarea
                  class="kali-textarea mono"
                  data-role="jwt-input"
                  rows="3"
                  placeholder="Paste eyJ... JWT token..."
                  spellcheck="false"
                  style="width:100%;"
                >${escapeHtml(jwtInput)}</textarea>

                <div style="display:flex;align-items:center;gap:6px;">
                  <input
                    type="text"
                    class="kali-input mono"
                    data-role="jwt-secret-input"
                    value="${escapeHtml(jwtCustomSecret)}"
                    placeholder="Optional secret to verify (blank = auto-crack weak HMAC)"
                    style="flex:1 1 auto;padding:4px 8px;"
                  />
                  <button class="kali-btn kali-btn-primary kali-btn-sm" data-action="run-jwt-decode">
                    Decode &amp; Crack
                  </button>
                </div>

                ${
                  jwtResult
                    ? jwtResult.validFormat
                      ? `
                        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px;">
                          <span class="kali-badge kali-badge-blue">Valid JWT Structure</span>
                          ${
                            jwtResult.crackedSecret
                              ? `<span class="kali-badge kali-badge-green">Weak HMAC Secret Cracked: "${escapeHtml(jwtResult.crackedSecret)}"</span>
                                 <button class="kali-btn kali-btn-sm" data-copy-val="${escapeHtml(jwtResult.crackedSecret)}" style="height:20px;padding:0 6px;font-size:10px;">Copy Secret</button>`
                              : jwtResult.signatureValid === true
                                ? `<span class="kali-badge kali-badge-green">HMAC Signature Verified</span>`
                                : jwtResult.signatureValid === false
                                  ? `<span class="kali-badge kali-badge-red">HMAC Signature Invalid</span>`
                                  : `<span class="kali-badge kali-badge-amber">Signature Unverified (Not in weak dictionary)</span>`
                          }
                        </div>

                        <div>
                          <div class="sec-label" style="font-size:10px;margin-bottom:3px;">Header JSON</div>
                          <pre class="crypt-jwt-json">${escapeHtml(jwtResult.header)}</pre>
                        </div>

                        <div>
                          <div class="sec-label" style="font-size:10px;margin-bottom:3px;">Payload Claims JSON</div>
                          <pre class="crypt-jwt-json" style="color:#4ce09b;">${escapeHtml(jwtResult.payload)}</pre>
                        </div>
                      `
                      : `<div class="kali-badge kali-badge-red">Malformed JWT Token (Expected header.payload.signature)</div>`
                    : ''
                }
              </div>
            </div>
          </div>
        `;

        const xorInp = tabBody.querySelector('[data-role="xor-hex-input"]') as HTMLTextAreaElement;
        const jwtInp = tabBody.querySelector('[data-role="jwt-input"]') as HTMLTextAreaElement;
        const jwtSecInp = tabBody.querySelector('[data-role="jwt-secret-input"]') as HTMLInputElement;

        xorInp.addEventListener('input', () => {
          xorHexInput = xorInp.value;
        });
        jwtInp.addEventListener('input', () => {
          jwtInput = jwtInp.value;
        });
        jwtSecInp.addEventListener('input', () => {
          jwtCustomSecret = jwtSecInp.value;
        });
      }

      function renderActiveTab(): void {
        tabsBar.querySelectorAll('.kali-tab').forEach((btn) => {
          btn.classList.toggle('is-active', (btn as HTMLElement).dataset.tab === activeTab);
        });
        if (activeTab === 'codec') {
          renderCodecTab();
        } else if (activeTab === 'cracker') {
          renderCrackerTab();
        } else {
          renderXorJwtTab();
        }
      }

      tabsBar.addEventListener('click', (ev) => {
        const btn = (ev.target as HTMLElement).closest('.kali-tab') as HTMLElement | null;
        if (!btn) return;
        const tab = btn.dataset.tab as CryptTabId | undefined;
        if (tab) {
          activeTab = tab;
          renderActiveTab();
        }
      });

      tabBody.addEventListener('click', (ev) => {
        const el = ev.target as HTMLElement;

        const copyBtn = el.closest('[data-copy-val]') as HTMLElement | null;
        if (copyBtn) {
          const val = copyBtn.dataset.copyVal || '';
          void copyTextToClipboard(val);
          os.notify('KaliCrypt', 'Copied value to clipboard', 'info');
          return;
        }

        const toCrackerBtn = el.closest('[data-send-cracker]') as HTMLElement | null;
        if (toCrackerBtn) {
          targetHash = toCrackerBtn.dataset.sendCracker || '';
          crackResult = null;
          activeTab = 'cracker';
          renderActiveTab();
          return;
        }

        const txBtn = el.closest('[data-tx-op]') as HTMLElement | null;
        if (txBtn) {
          const op = txBtn.dataset.txOp as
            | 'base64-encode'
            | 'base64-decode'
            | 'hex-encode'
            | 'hex-decode'
            | 'url-encode'
            | 'url-decode'
            | 'rot13';
          codecOutput = os.sec.transformText(op, codecInput);
          codecLastOp = op;
          renderCodecTab();
          return;
        }

        const cipherBtn = el.closest('[data-cipher-op]') as HTMLElement | null;
        if (cipherBtn) {
          const mode = cipherBtn.dataset.cipherOp;
          const inputBytes = codecHexMode
            ? hexStringToBytes(codecInput)
            : new TextEncoder().encode(codecInput);
          const keyBytes = parseKeyBytes(codecKey);
          const outBytes =
            mode === 'rc4'
              ? os.sec.rc4Transform(inputBytes, keyBytes)
              : os.sec.xorBytes(inputBytes, keyBytes);
          const ascii = decodePrintablePreview(outBytes);
          const hex = bytesToHexString(outBytes, ' ');
          codecOutput = ascii ? `${ascii}\n[hex: ${hex}]` : hex;
          codecLastOp = mode === 'rc4' ? `RC4 (key=${codecKey || 'kali'})` : `XOR (key=${codecKey || 'kali'})`;
          renderCodecTab();
          return;
        }

        if (el.closest('[data-action="promote-output"]')) {
          if (codecOutput) {
            const firstLine = codecOutput.split('\n[hex: ')[0];
            codecInput = firstLine;
            codecHexMode = false;
            renderCodecTab();
          }
          return;
        }

        if (el.closest('[data-action="copy-codec-out"]')) {
          void copyTextToClipboard(codecOutput);
          os.notify('KaliCrypt', 'Copied transform output', 'info');
          return;
        }

        // Hash Cracker Presets
        const presetBtn = el.closest('[data-hash-preset]') as HTMLElement | null;
        if (presetBtn) {
          const p = presetBtn.dataset.hashPreset;
          batchCrackResults = [];
          if (p === 'admin' || p === 'svc_db' || p === 'operator') {
            targetHash = getPresetHash(p);
            selectedAlgoOverride = 'auto';
            executeSingleCrack();
          } else if (p === 'loot-file') {
            loadedLootEntries = parseLootHashesFile();
            if (loadedLootEntries.length > 0) {
              targetHash = loadedLootEntries[0].hash;
              crackResult = null;
            }
            renderCrackerTab();
          }
          return;
        }

        const pickLootBtn = el.closest('[data-pick-loot-hash]') as HTMLElement | null;
        if (pickLootBtn) {
          targetHash = pickLootBtn.dataset.pickLootHash || '';
          executeSingleCrack();
          return;
        }

        if (el.closest('[data-action="crack-all-loot"]')) {
          const words = getRockyouWordlist();
          batchCrackResults = loadedLootEntries.map((entry) => ({
            user: entry.user,
            res: os.sec.crackHash(entry.hash, words),
          }));
          renderCrackerTab();
          return;
        }

        if (el.closest('[data-action="run-wasm-crack"]')) {
          executeSingleCrack();
          return;
        }

        // XOR & JWT actions
        if (el.closest('[data-action="load-crackme-xor"]')) {
          xorHexInput = CRACKME_XOR_FLAG_HEX;
          runXorBrute();
          renderXorJwtTab();
          return;
        }

        if (el.closest('[data-action="run-xor-brute"]')) {
          runXorBrute();
          renderXorJwtTab();
          return;
        }

        if (el.closest('[data-action="load-corp-jwt"]')) {
          jwtInput = PRESET_CORP_JWT;
          jwtCustomSecret = '';
          runJwtDecodeAndCrack();
          renderXorJwtTab();
          return;
        }

        if (el.closest('[data-action="run-jwt-decode"]')) {
          runJwtDecodeAndCrack();
          renderXorJwtTab();
        }
      });

      const unsubVfs = os.kernel.onVfsChanged((changedPath) => {
        if (destroyed) return;
        if (
          activeTab === 'cracker' &&
          (changedPath.startsWith('/home/kali/loot') || changedPath.includes('rockyou'))
        ) {
          if (loadedLootEntries.length > 0) {
            loadedLootEntries = parseLootHashesFile();
          }
          renderCrackerTab();
        }
      });

      renderActiveTab();

      // If launched directly into cracker tab with a target hash argument, auto-crack immediately!
      if (argInput && activeTab === 'cracker') {
        executeSingleCrack();
      }

      return {
        destroy() {
          destroyed = true;
          unsubVfs();
        },
      };
    },
  };
}
