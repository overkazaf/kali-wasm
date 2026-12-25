import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  NetBackendMode,
  NetRouterStatus,
} from '../../types/os';

const DEFAULT_PUBLIC_WSS_URL = 'wss://relay.widgetry.org/';
const DEFAULT_LOCAL_RELAY_URL =
  typeof window !== 'undefined' &&
  (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') &&
  window.location.port === '8787'
    ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/tunnel`
    : 'ws://localhost:8787/tunnel';

const CMD_NODE_RELAY = 'node tools/kali-net-relay/kali-net-relay.mjs --port 8787';
const CMD_RUST_RELAY =
  'cargo run --release --manifest-path tools/kali-net-relay/Cargo.toml -- --port 8787';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatModeBadgeLabel(mode: NetBackendMode): string {
  switch (mode) {
    case 'wasm-nat':
      return 'MODE 1 • WASM NAT + L2 MESH';
    case 'public-wss':
      return 'MODE 2 • PUBLIC WSS L2 SWITCH';
    case 'local-relay':
      return 'MODE 3 • KALI-NET-RELAY TUNNEL';
  }
}

function formatVmIpCidr(ip: string): string {
  if (!ip) return '10.0.2.15/24';
  return ip.includes('/') ? ip : `${ip}/24`;
}

export const netHubApp: AppDefinition = {
  id: 'net-hub',
  name: 'Network & Tunnel Hub',
  genericName: 'Virtual NIC & Network Tunnel Control Center',
  description:
    '3-Mode Virtual NIC & Real Network Tunnel Control Center: Wasm NAT + DoH, Public WSS L2 Switch & Kali-Net-Relay Sidecar',
  categories: ['favorites', '01-info-gathering', '06-sniffing-spoofing', '10-system-utilities'],
  iconSvg: KALI_ICONS.netHub,
  defaultWidth: 880,
  defaultHeight: 580,
  minWidth: 650,
  minHeight: 450,
  singleton: true,

  mount(ctx: AppLaunchContext): AppInstanceHandle {
    const { os, container, setTitle } = ctx;

    let switchingMode = false;

    container.innerHTML = `
      <div class="nh-root">
        <header class="nh-telemetry">
          <div class="nh-telemetry-top">
            <div class="nh-telemetry-badges">
              <span class="kali-badge kali-badge-cyan" data-role="active-mode-badge">MODE 1 • WASM NAT + L2 MESH</span>
              <span class="nh-conn-pill" data-role="conn-pill">
                <span class="nh-conn-dot"></span>
                <span data-role="conn-text">CONNECTED</span>
              </span>
              <span class="kali-badge kali-badge-blue" data-role="engine-badge" hidden>engine: --</span>
            </div>

            <div class="nh-telemetry-actions">
              <button type="button" class="kali-btn kali-btn-sm" data-action="open-kalishark">
                Open KaliShark Live Capture
              </button>
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="open-linux-vm">
                Open x86 Linux VM
              </button>
            </div>
          </div>

          <div class="nh-metrics-grid">
            <div class="nh-metric-box">
              <div class="nh-metric-label">VM IP (eth0)</div>
              <div class="nh-metric-value" data-metric="vm-ip">10.0.2.15/24</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">Gateway</div>
              <div class="nh-metric-value" data-metric="gateway-ip">10.0.2.2</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">DNS Resolver</div>
              <div class="nh-metric-value" data-metric="dns-ip">10.0.2.3</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">eth0 MAC</div>
              <div class="nh-metric-value" data-metric="mac-addr">02:54:00:12:34:56</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">TX / RX Frames &amp; Bytes</div>
              <div class="nh-metric-value" data-metric="tx-rx">0 / 0 (0 B / 0 B)</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">Active TCP Flows</div>
              <div class="nh-metric-value" data-metric="tcp-flows">0</div>
            </div>
            <div class="nh-metric-box">
              <div class="nh-metric-label">Multi-Tab L2 Mesh Peers</div>
              <div class="nh-metric-value" data-metric="mesh-peers">0</div>
            </div>
          </div>

          <div class="nh-error-banner" data-role="error-banner" hidden></div>
        </header>

        <div class="nh-body">
          <!-- Mode 1: In-Browser Wasm NAT + Multi-Tab L2 Switch -->
          <section class="nh-mode-card" data-mode-card="wasm-nat">
            <div class="nh-card-header">
              <div class="nh-card-title">
                <span>Mode 1: In-Browser Wasm NAT + Multi-Tab L2 Switch</span>
                <span class="kali-badge kali-badge-green" data-active-pill="wasm-nat" hidden>ACTIVE</span>
              </div>
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="activate-wasm-nat">
                Activate Wasm NAT
              </button>
            </div>
            <div class="nh-card-desc">
              Zero backend required (works directly on GitHub Pages); includes real user-space ARP/DHCP/TCP/IP stack,
              <strong>real public DNS via Cloudflare DNS-over-HTTPS</strong>, Cyber Range <code>10.13.37.0/24</code> L3 routing,
              CORS HTTP bridge, and <code>BroadcastChannel</code> L2 Ethernet mesh across browser tabs.
            </div>
          </section>

          <!-- Mode 2: Public WebSocket L2 Ethernet Switch -->
          <section class="nh-mode-card" data-mode-card="public-wss">
            <div class="nh-card-header">
              <div class="nh-card-title">
                <span>Mode 2: Public WebSocket L2 Ethernet Switch</span>
                <span class="kali-badge kali-badge-green" data-active-pill="public-wss" hidden>ACTIVE</span>
              </div>
            </div>
            <div class="nh-card-desc">
              Bridges Linux <code>eth0</code> raw Ethernet frames onto a public virtual L2 switch for zero-install Internet access
              (<code>wget</code>, <code>curl</code>, <code>ssh</code>) directly from GitHub Pages.
            </div>
            <div class="nh-controls-row">
              <input
                type="text"
                id="net-public-wss-input"
                class="kali-input mono nh-url-input"
                value="${DEFAULT_PUBLIC_WSS_URL}"
                placeholder="wss://relay.widgetry.org/"
                aria-label="Public WebSocket L2 Switch URL"
                spellcheck="false"
              />
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="connect-public-wss">
                Connect Public WSS Switch
              </button>
            </div>
          </section>

          <!-- Mode 3: Kali-Net-Relay Sidecar Tunnel -->
          <section class="nh-mode-card" data-mode-card="local-relay">
            <div class="nh-card-header">
              <div class="nh-card-title">
                <span>Mode 3: Kali-Net-Relay Sidecar Tunnel — Unrestricted Real TCP / UDP / ICMP</span>
                <span class="kali-badge kali-badge-green" data-active-pill="local-relay" hidden>ACTIVE</span>
              </div>
            </div>
            <div class="nh-card-desc">
              Multiplexes raw L4 TCP streams, UDP datagrams, and ICMP probes from the x86 Linux kernel to a local or cloud
              <code>kali-net-relay</code> sidecar over WebSocket (<code>ws://</code> or custom <code>wss://</code>).
            </div>
            <div class="nh-controls-row">
              <input
                type="text"
                id="net-relay-url-input"
                class="kali-input mono nh-url-input"
                value="${DEFAULT_LOCAL_RELAY_URL}"
                placeholder="ws://127.0.0.1:8787/tunnel"
                aria-label="Kali-Net-Relay Tunnel WebSocket URL"
                spellcheck="false"
              />
              <button type="button" class="kali-btn kali-btn-sm" id="net-relay-probe-btn" data-action="probe-relay">
                Probe Relay (/health)
              </button>
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" id="net-relay-connect-btn" data-action="connect-relay">
                Connect Full-Port Tunnel
              </button>
            </div>
            <div>
              <span class="nh-probe-result" data-role="probe-result" hidden></span>
            </div>

            <div class="nh-quickstart">
              <div class="nh-quickstart-title">Quick-Start Sidecar Commands (Zero-Install Node.js or Native Rust)</div>

              <div class="nh-cmd-row">
                <div class="nh-cmd-meta">
                  <span class="nh-cmd-tag">Zero-dep Node.js Sidecar</span>
                  <code class="nh-cmd-text">${CMD_NODE_RELAY}</code>
                </div>
                <button type="button" class="kali-btn kali-btn-sm" data-copy-cmd="${CMD_NODE_RELAY}">
                  Copy
                </button>
              </div>

              <div class="nh-cmd-row">
                <div class="nh-cmd-meta">
                  <span class="nh-cmd-tag">Native Rust Binary Sidecar</span>
                  <code class="nh-cmd-text">${CMD_RUST_RELAY}</code>
                </div>
                <button type="button" class="kali-btn kali-btn-sm" data-copy-cmd="${CMD_RUST_RELAY}">
                  Copy
                </button>
              </div>

              <div class="nh-quickstart-note">
                Once connected, <code>nmap -sT -sV</code>, <code>nc</code>, <code>curl</code>, <code>redis-cli</code>,
                <code>gobuster</code>, and <code>ping</code> inside the <strong>x86 Linux 6.8 VM</strong> hit
                <strong>100% real Internet, LAN (<code>192.168.x.x</code>), and local Docker targets</strong>!
              </div>
            </div>
          </section>
        </div>
      </div>
    `;

    const activeModeBadgeEl = container.querySelector<HTMLElement>('[data-role="active-mode-badge"]')!;
    const connPillEl = container.querySelector<HTMLElement>('[data-role="conn-pill"]')!;
    const connTextEl = container.querySelector<HTMLElement>('[data-role="conn-text"]')!;
    const engineBadgeEl = container.querySelector<HTMLElement>('[data-role="engine-badge"]')!;
    const errorBannerEl = container.querySelector<HTMLElement>('[data-role="error-banner"]')!;

    const vmIpEl = container.querySelector<HTMLElement>('[data-metric="vm-ip"]')!;
    const gatewayIpEl = container.querySelector<HTMLElement>('[data-metric="gateway-ip"]')!;
    const dnsIpEl = container.querySelector<HTMLElement>('[data-metric="dns-ip"]')!;
    const macAddrEl = container.querySelector<HTMLElement>('[data-metric="mac-addr"]')!;
    const txRxEl = container.querySelector<HTMLElement>('[data-metric="tx-rx"]')!;
    const tcpFlowsEl = container.querySelector<HTMLElement>('[data-metric="tcp-flows"]')!;
    const meshPeersEl = container.querySelector<HTMLElement>('[data-metric="mesh-peers"]')!;

    const publicWssInputEl = container.querySelector<HTMLInputElement>('#net-public-wss-input')!;
    const relayUrlInputEl = container.querySelector<HTMLInputElement>('#net-relay-url-input')!;
    const probeBtnEl = container.querySelector<HTMLButtonElement>('#net-relay-probe-btn')!;
    const connectRelayBtnEl = container.querySelector<HTMLButtonElement>('#net-relay-connect-btn')!;
    const activateNatBtnEl = container.querySelector<HTMLButtonElement>('[data-action="activate-wasm-nat"]')!;
    const connectWssBtnEl = container.querySelector<HTMLButtonElement>('[data-action="connect-public-wss"]')!;
    const probeResultEl = container.querySelector<HTMLElement>('[data-role="probe-result"]')!;

    const renderStatus = (st: NetRouterStatus) => {
      activeModeBadgeEl.textContent = formatModeBadgeLabel(st.mode);

      connPillEl.classList.toggle('is-disconnected', !st.connected);
      connTextEl.textContent = st.connected ? 'CONNECTED' : 'DISCONNECTED';

      if (st.relayEngine) {
        engineBadgeEl.hidden = false;
        engineBadgeEl.textContent = `engine: ${st.relayEngine}`;
      } else {
        engineBadgeEl.hidden = true;
      }

      vmIpEl.textContent = formatVmIpCidr(st.vmIp);
      gatewayIpEl.textContent = st.gatewayIp || '10.0.2.2';
      dnsIpEl.textContent = st.dnsIp || '10.0.2.3';
      macAddrEl.textContent = st.macAddress || '02:54:00:12:34:56';
      txRxEl.textContent = `${st.txFrames} / ${st.rxFrames} (${formatBytes(st.txBytes)} / ${formatBytes(st.rxBytes)})`;
      txRxEl.title = `TX: ${st.txFrames} frames (${formatBytes(st.txBytes)}) | RX: ${st.rxFrames} frames (${formatBytes(st.rxBytes)})`;
      tcpFlowsEl.textContent = String(st.activeTcpFlows);
      meshPeersEl.textContent = String(st.broadcastPeers);

      if (st.lastError) {
        errorBannerEl.hidden = false;
        errorBannerEl.textContent = `Last Transport Notice: ${st.lastError}`;
      } else {
        errorBannerEl.hidden = true;
      }

      if (st.mode === 'public-wss' && st.relayUrl && document.activeElement !== publicWssInputEl) {
        publicWssInputEl.value = st.relayUrl;
      } else if (st.mode === 'local-relay' && st.relayUrl && document.activeElement !== relayUrlInputEl) {
        relayUrlInputEl.value = st.relayUrl;
      }

      (['wasm-nat', 'public-wss', 'local-relay'] as NetBackendMode[]).forEach((m) => {
        const card = container.querySelector<HTMLElement>(`[data-mode-card="${m}"]`);
        const pill = container.querySelector<HTMLElement>(`[data-active-pill="${m}"]`);
        const active = st.mode === m;
        card?.classList.toggle('is-active', active);
        if (pill) pill.hidden = !active;
      });

      const shortTitle =
        st.mode === 'wasm-nat' ? 'Wasm NAT' : st.mode === 'public-wss' ? 'Public WSS' : 'Kali-Net-Relay';
      setTitle(`Network & Tunnel Hub — ${shortTitle} (${st.connected ? 'Online' : 'Offline'})`);
    };

    const setButtonsDisabled = (disabled: boolean) => {
      switchingMode = disabled;
      activateNatBtnEl.disabled = disabled;
      connectWssBtnEl.disabled = disabled;
      connectRelayBtnEl.disabled = disabled;
    };

    // Quick header buttons
    container.querySelector<HTMLButtonElement>('[data-action="open-kalishark"]')!.addEventListener('click', () => {
      os.openApp('kali-shark');
    });

    container.querySelector<HTMLButtonElement>('[data-action="open-linux-vm"]')!.addEventListener('click', () => {
      os.openApp('linux-vm');
    });

    // Mode 1: Activate Wasm NAT
    activateNatBtnEl.addEventListener('click', async () => {
      if (switchingMode) return;
      setButtonsDisabled(true);
      try {
        const next = await os.hwVm.setNetMode('wasm-nat');
        renderStatus(next);
        os.notify(
          'Wasm NAT + L2 Mesh Activated',
          'eth0 routed via in-browser TCP/IP NAT, Cloudflare DoH DNS & Cyber Range 10.13.37.0/24.',
          'success'
        );
      } catch (err) {
        os.notify('Failed to Activate Wasm NAT', String(err), 'error');
      } finally {
        setButtonsDisabled(false);
      }
    });

    // Mode 2: Connect Public WSS Switch
    connectWssBtnEl.addEventListener('click', async () => {
      if (switchingMode) return;
      const wssUrl = publicWssInputEl.value.trim() || DEFAULT_PUBLIC_WSS_URL;
      publicWssInputEl.value = wssUrl;
      setButtonsDisabled(true);
      try {
        const next = await os.hwVm.setNetMode('public-wss', wssUrl);
        renderStatus(next);
        os.notify(
          next.connected ? 'Public WSS Switch Connected' : 'Public WSS Switch Selected',
          next.connected
            ? `Bridged eth0 raw L2 frames onto ${wssUrl}.`
            : next.lastError || `Connecting to ${wssUrl}...`,
          next.connected ? 'success' : 'warn'
        );
      } catch (err) {
        os.notify('Public WSS Switch Error', String(err), 'error');
      } finally {
        setButtonsDisabled(false);
      }
    });

    // Mode 3: Probe Relay (/health)
    probeBtnEl.addEventListener('click', async () => {
      const relayUrl = relayUrlInputEl.value.trim() || DEFAULT_LOCAL_RELAY_URL;
      relayUrlInputEl.value = relayUrl;
      probeBtnEl.disabled = true;
      probeResultEl.hidden = false;
      probeResultEl.className = 'nh-probe-result';
      probeResultEl.textContent = `Probing ${relayUrl} (/health)...`;

      try {
        const res = await os.hwVm.testRelayHealth(relayUrl);
        if (res.ok) {
          const eng = res.engine || 'relay';
          probeResultEl.className = 'nh-probe-result is-ok';
          probeResultEl.textContent = `HEALTHY • engine: ${eng} • latency: ${Math.round(res.latencyMs)} ms`;
        } else {
          probeResultEl.className = 'nh-probe-result is-fail';
          probeResultEl.textContent = `UNREACHABLE (${Math.round(res.latencyMs)} ms) — ${res.error || 'Start kali-net-relay locally first'}`;
        }
      } catch (err) {
        probeResultEl.className = 'nh-probe-result is-fail';
        probeResultEl.textContent = `Probe failed: ${String(err)}`;
      } finally {
        probeBtnEl.disabled = false;
      }
    });

    // Mode 3: Connect Full-Port Tunnel
    connectRelayBtnEl.addEventListener('click', async () => {
      if (switchingMode) return;
      const relayUrl = relayUrlInputEl.value.trim() || DEFAULT_LOCAL_RELAY_URL;
      relayUrlInputEl.value = relayUrl;
      setButtonsDisabled(true);
      try {
        const next = await os.hwVm.setNetMode('local-relay', relayUrl);
        renderStatus(next);
        if (next.connected) {
          const eng = next.relayEngine ? ` (${next.relayEngine} engine)` : '';
          os.notify(
            'Kali-Net-Relay Full-Port Tunnel Active',
            `Connected to ${relayUrl}${eng}. Unrestricted TCP/UDP/ICMP enabled!`,
            'success'
          );
        } else {
          os.notify(
            'Relay Tunnel Unreachable',
            next.lastError || `Could not reach ${relayUrl}. Run a quick-start sidecar command below.`,
            'warn'
          );
        }
      } catch (err) {
        os.notify('Relay Tunnel Error', String(err), 'error');
      } finally {
        setButtonsDisabled(false);
      }
    });

    // 1-Click Copy buttons for Sidecar Quick-Start commands
    container.querySelectorAll<HTMLButtonElement>('[data-copy-cmd]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const cmd = btn.dataset.copyCmd || '';
        if (!cmd) return;
        try {
          await navigator.clipboard.writeText(cmd);
          const orig = btn.textContent;
          btn.textContent = 'Copied!';
          window.setTimeout(() => {
            btn.textContent = orig || 'Copy';
          }, 1300);
          os.notify('Command Copied', 'Paste into your host terminal to launch kali-net-relay.', 'success');
        } catch {
          os.notify('Clipboard Copy', cmd, 'info');
        }
      });
    });

    const unsubNet = os.hwVm.onNetStatusChange((st) => {
      renderStatus(st);
    });

    renderStatus(os.hwVm.getNetStatus());

    return {
      destroy() {
        unsubNet();
      },
    };
  },
};
