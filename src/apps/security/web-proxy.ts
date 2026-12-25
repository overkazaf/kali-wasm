import type {
  AppDefinition,
  AppLaunchContext,
  VirtualHttpRequest,
  VirtualHttpResponse,
} from '../../types/os';
import { WEB_PROXY_ICON, UI_ICONS, copyTextToClipboard, escapeHtml } from './icons';

type ResponseTabId = 'raw' | 'pretty';

interface AttackPreset {
  id: string;
  label: string;
  chipTone?: string;
  method: string;
  url: string;
  headers: string;
  body: string;
}

interface ExtractedLootItem {
  kind: 'md5' | 'sha1' | 'sha256' | 'jwt';
  label: string;
  value: string;
  contextUser?: string;
}

interface ProxyHistoryEntry {
  id: number;
  req: VirtualHttpRequest;
  rawHeadersText: string;
  res: VirtualHttpResponse;
  loot: ExtractedLootItem[];
}

const DEFAULT_HEADERS = `Host: 10.13.37.10\nUser-Agent: KaliProxy/2026.4 (KaliWasm Repeater)\nAccept: */*\nConnection: close`;

const ATTACK_PRESETS: AttackPreset[] = [
  {
    id: 'normal',
    label: 'Normal: GET /products?id=1',
    method: 'GET',
    url: 'http://10.13.37.10/products?id=1',
    headers: DEFAULT_HEADERS,
    body: '',
  },
  {
    id: 'sqli',
    label: "SQLi UNION Dump: /products?id=1' UNION SELECT...",
    chipTone: 'sec-chip-red',
    method: 'GET',
    url: "http://10.13.37.10/products?id=1' UNION SELECT username,password,role FROM users--",
    headers: DEFAULT_HEADERS,
    body: '',
  },
  {
    id: 'lfi',
    label: 'LFI Traversal: /download?file=../../../../etc/passwd',
    chipTone: 'sec-chip-amber',
    method: 'GET',
    url: 'http://10.13.37.10/download?file=../../../../etc/passwd',
    headers: DEFAULT_HEADERS,
    body: '',
  },
  {
    id: 'robots',
    label: 'Recon: GET /robots.txt',
    chipTone: 'sec-chip-cyan',
    method: 'GET',
    url: 'http://10.13.37.10/robots.txt',
    headers: DEFAULT_HEADERS,
    body: '',
  },
  {
    id: 'auth-bypass',
    label: 'Auth Bypass / Login: POST /admin',
    chipTone: 'sec-chip-red',
    method: 'POST',
    url: 'http://10.13.37.10/admin',
    headers: `${DEFAULT_HEADERS}\nContent-Type: application/x-www-form-urlencoded`,
    body: "user=admin' OR 1=1--&pass=password",
  },
];

function parseHeadersBlock(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key) out[key] = val;
    }
  }
  return out;
}

function extractLootFromResponse(text: string): ExtractedLootItem[] {
  const seen = new Set<string>();
  const loot: ExtractedLootItem[] = [];

  // 1. Detect JWTs
  const jwtRegex = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
  for (const m of text.matchAll(jwtRegex)) {
    const token = m[0];
    if (!seen.has(token)) {
      seen.add(token);
      loot.push({
        kind: 'jwt',
        label: 'JWT Bearer Token',
        value: token,
      });
    }
  }

  // Scan line-by-line to associate nearby usernames with 64-char SHA-256, 40-char SHA-1, or 32-char MD5 hashes
  for (const line of text.split(/\r?\n/)) {
    const userHintMatch = line.match(/(?:^\s*\d+\s*\|\s*|^\s*)([a-zA-Z0-9_.-]{2,24})\s*(?:\||:)/);
    const userHint = userHintMatch ? userHintMatch[1] : undefined;

    for (const m64 of line.matchAll(/\b[a-fA-F0-9]{64}\b/g)) {
      const h = m64[0].toLowerCase();
      if (!seen.has(h)) {
        seen.add(h);
        loot.push({
          kind: 'sha256',
          label: userHint ? `SHA-256 (${userHint})` : 'SHA-256 Hash',
          value: h,
          contextUser: userHint,
        });
      }
    }

    for (const m40 of line.matchAll(/\b[a-fA-F0-9]{40}\b/g)) {
      const h = m40[0].toLowerCase();
      if (!seen.has(h)) {
        seen.add(h);
        loot.push({
          kind: 'sha1',
          label: userHint ? `SHA-1 (${userHint})` : 'SHA-1 Hash',
          value: h,
          contextUser: userHint,
        });
      }
    }

    for (const m32 of line.matchAll(/\b[a-fA-F0-9]{32}\b/g)) {
      const h = m32[0].toLowerCase();
      if (!seen.has(h)) {
        seen.add(h);
        loot.push({
          kind: 'md5',
          label: userHint ? `MD5 (${userHint})` : 'MD5 / NTLM Hash',
          value: h,
          contextUser: userHint,
        });
      }
    }
  }

  return loot;
}

function formatPrettyBody(body: string): string {
  const trimmed = body.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch {
      return body;
    }
  }
  return body;
}

function statusBadgeClass(status: number): string {
  if (status >= 200 && status < 300) return 'kali-badge-green';
  if (status >= 300 && status < 400) return 'kali-badge-cyan';
  if (status >= 400 && status < 500) return 'kali-badge-amber';
  return 'kali-badge-red';
}

export function createWebProxyApp(): AppDefinition {
  return {
    id: 'web-proxy',
    name: 'KaliProxy Repeater',
    genericName: 'HTTP Repeater & Payload Injector',
    description:
      'Burp Suite Repeater-style HTTP request editor, SQLi/LFI payload injector, and automatic hash/JWT loot extractor.',
    categories: ['favorites', '03-web-analysis', '08-exploitation'],
    iconSvg: WEB_PROXY_ICON,
    defaultWidth: 920,
    defaultHeight: 560,
    minWidth: 700,
    minHeight: 440,

    mount(ctx: AppLaunchContext) {
      const { os, container } = ctx;
      let destroyed = false;

      const initialUrl =
        typeof ctx.args?.url === 'string' && ctx.args.url.trim()
          ? ctx.args.url.trim()
          : ATTACK_PRESETS[0].url;

      let activeResTab: ResponseTabId = 'pretty';
      let sending = false;
      let historySeq = 1;
      const history: ProxyHistoryEntry[] = [];
      let selectedHistoryId: number | null = null;
      let currentRes: VirtualHttpResponse | null = null;
      let currentLoot: ExtractedLootItem[] = [];

      container.innerHTML = `
        <div class="sec-workbench kaliproxy-root">
          <!-- Attack Preset Bar -->
          <div class="proxy-presets-bar">
            <span class="sec-label" style="color:var(--kali-amber);">Payloads</span>
            ${ATTACK_PRESETS.map(
              (p) =>
                `<button class="sec-chip ${p.chipTone || ''}" data-preset-id="${escapeHtml(p.id)}" title="${escapeHtml(p.method)} ${escapeHtml(p.url)}">${escapeHtml(p.label)}</button>`
            ).join('')}
          </div>

          <!-- Top URL & Send Bar -->
          <div class="sec-toolbar">
            <select class="kali-select mono" data-role="method-select" style="width:86px;font-weight:700;">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="HEAD">HEAD</option>
            </select>
            <input
              type="text"
              class="kali-input mono"
              data-role="url-input"
              value="${escapeHtml(initialUrl)}"
              placeholder="http://10.13.37.10/products?id=1"
              style="flex:1 1 280px;"
            />
            <button class="kali-btn kali-btn-primary" data-role="send-btn" title="Send Request (Ctrl+Enter)">
              ${UI_ICONS.send}
              <span data-role="send-label">Send</span>
            </button>
          </div>

          <!-- Split Request / Response Panes -->
          <div class="proxy-split">
            <!-- Left: HTTP Request Editor -->
            <div class="proxy-req-pane">
              <div class="proxy-pane-hdr">
                <span class="sec-label">HTTP Request</span>
                <span style="color:var(--kali-text-muted);font-size:10.5px;font-family:var(--font-mono);">Ctrl+Enter to Send</span>
              </div>
              <div class="proxy-editor-group">
                <label class="sec-label" style="font-size:10px;">Headers</label>
                <textarea
                  class="kali-textarea proxy-textarea"
                  data-role="headers-input"
                  rows="5"
                  spellcheck="false"
                >${escapeHtml(DEFAULT_HEADERS)}</textarea>
                <label class="sec-label" style="font-size:10px;margin-top:4px;">Request Body</label>
                <textarea
                  class="kali-textarea proxy-textarea"
                  data-role="body-input"
                  rows="5"
                  style="flex:1 1 auto;min-height:76px;"
                  placeholder="Optional POST/PUT payload (e.g. user=admin' OR 1=1--&pass=test)"
                  spellcheck="false"
                ></textarea>
              </div>
            </div>

            <!-- Right: HTTP Response & Extracted Loot -->
            <div class="proxy-res-pane">
              <div class="proxy-pane-hdr">
                <div style="display:flex;align-items:center;gap:6px;">
                  <span class="sec-label">HTTP Response</span>
                  <span data-role="res-badges" style="display:inline-flex;align-items:center;gap:5px;"></span>
                </div>
                <div class="kali-tabs" data-role="res-tabs" style="background:transparent;border:none;padding:0;">
                  <button class="kali-tab is-active" data-rtab="pretty" style="padding:4px 9px;font-size:11px;">Pretty Body / Extracted Loot</button>
                  <button class="kali-tab" data-rtab="raw" style="padding:4px 9px;font-size:11px;">Raw HTTP</button>
                </div>
              </div>
              <div class="sec-body-col" data-role="res-content"></div>
            </div>
          </div>

          <!-- Bottom: Request History Table -->
          <div class="proxy-history-pane">
            <div class="shark-pane-header">
              <span>Repeater History (${history.length})</span>
              <button class="kali-btn kali-btn-sm" data-role="clear-history" style="height:19px;padding:0 7px;font-size:10px;">Clear History</button>
            </div>
            <div class="sec-scroll">
              <table class="kali-table shark-table">
                <thead>
                  <tr>
                    <th style="width:44px;">#</th>
                    <th style="width:68px;">Method</th>
                    <th>URL</th>
                    <th style="width:110px;">Status</th>
                    <th style="width:78px;">Latency</th>
                    <th style="width:74px;">Size</th>
                    <th style="width:90px;">Loot</th>
                  </tr>
                </thead>
                <tbody data-role="history-tbody"></tbody>
              </table>
            </div>
          </div>
        </div>
      `;

      const methodSelect = container.querySelector('[data-role="method-select"]') as HTMLSelectElement;
      const urlInput = container.querySelector('[data-role="url-input"]') as HTMLInputElement;
      const sendBtn = container.querySelector('[data-role="send-btn"]') as HTMLButtonElement;
      const sendLabel = container.querySelector('[data-role="send-label"]') as HTMLElement;
      const headersInput = container.querySelector('[data-role="headers-input"]') as HTMLTextAreaElement;
      const bodyInput = container.querySelector('[data-role="body-input"]') as HTMLTextAreaElement;
      const resBadges = container.querySelector('[data-role="res-badges"]') as HTMLElement;
      const resTabs = container.querySelector('[data-role="res-tabs"]') as HTMLElement;
      const resContent = container.querySelector('[data-role="res-content"]') as HTMLElement;
      const historyTbody = container.querySelector('[data-role="history-tbody"]') as HTMLElement;
      const clearHistoryBtn = container.querySelector('[data-role="clear-history"]') as HTMLButtonElement;
      const historyHdrSpan = container.querySelector('.proxy-history-pane .shark-pane-header span') as HTMLElement;

      function applyPreset(preset: AttackPreset): void {
        methodSelect.value = preset.method;
        urlInput.value = preset.url;
        headersInput.value = preset.headers;
        bodyInput.value = preset.body;
      }

      async function sendCurrentRequest(): Promise<void> {
        if (sending) return;
        const url = urlInput.value.trim();
        if (!url) return;

        const method = methodSelect.value || 'GET';
        const rawHeadersText = headersInput.value;
        const headers = parseHeadersBlock(rawHeadersText);
        const body = method === 'GET' || method === 'HEAD' ? undefined : bodyInput.value;

        const req: VirtualHttpRequest = { method, url, headers, body };
        sending = true;
        sendBtn.disabled = true;
        sendLabel.textContent = 'Sending...';

        try {
          const res = await os.kernel.sendHttpRequest(req);
          if (destroyed) return;

          const loot = extractLootFromResponse(`${res.rawHttp}\n${res.body}`);
          const entry: ProxyHistoryEntry = {
            id: historySeq++,
            req,
            rawHeadersText,
            res,
            loot,
          };
          history.unshift(entry);
          selectedHistoryId = entry.id;
          currentRes = res;
          currentLoot = loot;

          renderResponse();
          renderHistory();
        } catch (err) {
          if (!destroyed) {
            const msg = err instanceof Error ? err.message : String(err);
            currentRes = {
              status: 502,
              statusText: 'Proxy Error',
              headers: {},
              body: msg,
              rawHttp: `HTTP/1.1 502 Proxy Error\r\n\r\n${msg}`,
              elapsedMs: 0,
            };
            currentLoot = [];
            renderResponse();
          }
        } finally {
          sending = false;
          if (!destroyed) {
            sendBtn.disabled = false;
            sendLabel.textContent = 'Send';
          }
        }
      }

      function renderResponse(): void {
        resTabs.querySelectorAll('.kali-tab').forEach((btn) => {
          btn.classList.toggle('is-active', (btn as HTMLElement).dataset.rtab === activeResTab);
        });

        if (!currentRes) {
          resBadges.innerHTML = '';
          resContent.innerHTML = `<div class="sec-empty-state">Select a payload preset or press <strong>Send (Ctrl+Enter)</strong> to inspect the HTTP response.</div>`;
          return;
        }

        const badgeCls = statusBadgeClass(currentRes.status);
        resBadges.innerHTML = `
          <span class="kali-badge ${badgeCls}">${currentRes.status} ${escapeHtml(currentRes.statusText)}</span>
          <span class="kali-badge kali-badge-cyan">${currentRes.elapsedMs.toFixed(1)} ms</span>
          <span class="kali-badge">${currentRes.body.length} B</span>
        `;

        if (activeResTab === 'raw') {
          const rawText =
            currentRes.rawHttp ||
            `HTTP/1.1 ${currentRes.status} ${currentRes.statusText}\n${Object.entries(
              currentRes.headers
            )
              .map(([k, v]) => `${k}: ${v}`)
              .join('\n')}\n\n${currentRes.body}`;
          resContent.innerHTML = `<pre class="proxy-raw-view">${escapeHtml(rawText)}</pre>`;
          return;
        }

        // Pretty Body + Extracted Loot Cards
        const hasElfHint = currentRes.body.includes('/opt/samples/vault_auth.elf');
        const lootHtml =
          currentLoot.length > 0 || hasElfHint
            ? `
              <div class="proxy-loot-box">
                <div class="sec-section-title" style="margin-bottom:2px;color:#4ce09b;">
                  <span>Extracted Credentials, Hashes &amp; Tokens (${currentLoot.length})</span>
                  ${
                    currentLoot.length > 0
                      ? `<button class="kali-btn kali-btn-sm" data-action="save-proxy-loot" style="height:20px;font-size:10px;padding:0 7px;">Save to /home/kali/loot/</button>`
                      : ''
                  }
                </div>
                ${currentLoot
                  .map(
                    (item, idx) => `
                    <div class="proxy-loot-item">
                      <span class="kali-badge ${item.kind === 'jwt' ? 'kali-badge-amber' : 'kali-badge-cyan'}">${escapeHtml(item.label)}</span>
                      <span class="proxy-loot-val" title="${escapeHtml(item.value)}">${escapeHtml(item.value)}</span>
                      <button class="kali-btn kali-btn-sm" data-loot-copy="${idx}" style="height:20px;padding:0 6px;font-size:10px;">Copy</button>
                      <button class="kali-btn kali-btn-sm sec-btn-emerald" data-loot-crypt="${idx}" style="height:20px;padding:0 7px;font-size:10px;">
                        ${item.kind === 'jwt' ? 'Send JWT to KaliCrypt' : 'Send Hash to KaliCrypt'}
                      </button>
                    </div>
                  `
                  )
                  .join('')}
                ${
                  hasElfHint
                    ? `
                    <div class="proxy-loot-item">
                      <span class="kali-badge kali-badge-blue">ELF64 Artifact</span>
                      <span class="proxy-loot-val" style="color:var(--kali-cyan);">/opt/samples/vault_auth.elf</span>
                      <button class="kali-btn kali-btn-sm sec-btn-cyan" data-action="open-vault-elf" style="height:20px;padding:0 8px;font-size:10px;">Open in KaliRE</button>
                    </div>
                  `
                    : ''
                }
              </div>
            `
            : '';

        resContent.innerHTML = `
          ${lootHtml}
          <pre class="proxy-raw-view">${escapeHtml(formatPrettyBody(currentRes.body))}</pre>
        `;
      }

      function renderHistory(): void {
        historyHdrSpan.textContent = `Repeater History (${history.length})`;
        if (history.length === 0) {
          historyTbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--kali-text-muted);padding:10px;">No requests recorded yet.</td></tr>`;
          return;
        }

        historyTbody.innerHTML = history
          .map((item) => {
            const isSel = item.id === selectedHistoryId;
            const sCls = statusBadgeClass(item.res.status);
            return `
              <tr class="shark-row${isSel ? ' is-selected' : ''}" data-hist-id="${item.id}">
                <td style="color:var(--kali-text-muted);">${item.id}</td>
                <td style="font-weight:700;color:var(--kali-cyan);">${escapeHtml(item.req.method)}</td>
                <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(item.req.url)}</td>
                <td><span class="kali-badge ${sCls}" style="padding:1px 6px;font-size:10px;">${item.res.status} ${escapeHtml(item.res.statusText)}</span></td>
                <td>${item.res.elapsedMs.toFixed(1)} ms</td>
                <td>${item.res.body.length} B</td>
                <td>
                  ${
                    item.loot.length > 0
                      ? `<span class="kali-badge kali-badge-green" style="padding:1px 6px;font-size:10px;">${item.loot.length} loot</span>`
                      : `<span style="color:var(--kali-text-muted);">—</span>`
                  }
                </td>
              </tr>
            `;
          })
          .join('');
      }

      // Event Listeners
      container.querySelector('.proxy-presets-bar')?.addEventListener('click', (ev) => {
        const btn = (ev.target as HTMLElement).closest('[data-preset-id]') as HTMLElement | null;
        if (!btn) return;
        const preset = ATTACK_PRESETS.find((p) => p.id === btn.dataset.presetId);
        if (preset) {
          applyPreset(preset);
          void sendCurrentRequest();
        }
      });

      sendBtn.addEventListener('click', () => {
        void sendCurrentRequest();
      });

      container.addEventListener('keydown', (ev) => {
        if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
          ev.preventDefault();
          void sendCurrentRequest();
        }
      });

      urlInput.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' && !ev.ctrlKey && !ev.metaKey) {
          ev.preventDefault();
          void sendCurrentRequest();
        }
      });

      resTabs.addEventListener('click', (ev) => {
        const tabBtn = (ev.target as HTMLElement).closest('.kali-tab') as HTMLElement | null;
        if (!tabBtn) return;
        const rtab = tabBtn.dataset.rtab as ResponseTabId | undefined;
        if (rtab) {
          activeResTab = rtab;
          renderResponse();
        }
      });

      resContent.addEventListener('click', (ev) => {
        const el = ev.target as HTMLElement;

        const copyBtn = el.closest('[data-loot-copy]') as HTMLElement | null;
        if (copyBtn) {
          const item = currentLoot[Number(copyBtn.dataset.lootCopy)];
          if (item) {
            void copyTextToClipboard(item.value);
            os.notify('KaliProxy', `Copied ${item.label} to clipboard`, 'info');
          }
          return;
        }

        const cryptBtn = el.closest('[data-loot-crypt]') as HTMLElement | null;
        if (cryptBtn) {
          const item = currentLoot[Number(cryptBtn.dataset.lootCrypt)];
          if (item) {
            os.openApp('cyber-crypt', {
              input: item.value,
              tab: item.kind === 'jwt' ? 'xor-jwt' : 'cracker',
            });
          }
          return;
        }

        if (el.closest('[data-action="open-vault-elf"]')) {
          os.openApp('kali-re', { filePath: '/opt/samples/vault_auth.elf' });
          return;
        }

        if (el.closest('[data-action="save-proxy-loot"]')) {
          const lines = currentLoot.map((l) =>
            l.contextUser ? `${l.contextUser}:${l.value}` : `${l.kind}:${l.value}`
          );
          os.kernel.mkdir('/home/kali/loot');
          os.kernel.writeFileText(
            '/home/kali/loot/proxy_extracted.txt',
            `${lines.join('\n')}\n`,
            0o644
          );
          os.notify(
            'KaliProxy',
            `Saved ${lines.length} extracted item(s) to /home/kali/loot/proxy_extracted.txt`,
            'success'
          );
        }
      });

      historyTbody.addEventListener('click', (ev) => {
        const row = (ev.target as HTMLElement).closest('[data-hist-id]') as HTMLElement | null;
        if (!row) return;
        const id = Number(row.dataset.histId);
        const found = history.find((h) => h.id === id);
        if (!found) return;
        selectedHistoryId = found.id;
        methodSelect.value = found.req.method;
        urlInput.value = found.req.url;
        headersInput.value = found.rawHeadersText;
        bodyInput.value = found.req.body || '';
        currentRes = found.res;
        currentLoot = found.loot;
        renderResponse();
        renderHistory();
      });

      clearHistoryBtn.addEventListener('click', () => {
        history.length = 0;
        selectedHistoryId = null;
        renderHistory();
      });

      renderResponse();
      renderHistory();

      // Send initial baseline request on mount so Repeater opens with live response
      void sendCurrentRequest();

      return {
        destroy() {
          destroyed = true;
        },
      };
    },
  };
}
