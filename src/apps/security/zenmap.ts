import type {
  AppDefinition,
  AppLaunchContext,
  CyberHostInfo,
  CyberPortInfo,
} from '../../types/os';
import { ZENMAP_ICON, UI_ICONS, copyTextToClipboard, escapeHtml } from './icons';

type ZenmapTabId = 'topology' | 'ports' | 'output';

interface ScanProfileDef {
  id: string;
  label: string;
  buildCmd: (target: string) => string;
  presetTarget?: string;
}

const SCAN_PROFILES: ScanProfileDef[] = [
  {
    id: 'intense',
    label: 'Intense Scan (-A -sV)',
    buildCmd: (t) => `nmap -T4 -A -sV ${t}`,
  },
  {
    id: 'quick',
    label: 'Quick SYN (-sS)',
    buildCmd: (t) => `nmap -T4 -sS -F ${t}`,
  },
  {
    id: 'vuln',
    label: 'Vuln Audit (--script=vuln)',
    buildCmd: (t) => `nmap -sV --script=vuln ${t}`,
  },
  {
    id: 'deep',
    label: 'Single Host Deep (10.13.37.10)',
    buildCmd: (t) => `nmap -p- -T4 -A -sV --script=default,vuln ${t}`,
    presetTarget: '10.13.37.10',
  },
];

function roleColors(role: CyberHostInfo['role']): {
  stroke: string;
  fill: string;
  badgeClass: string;
  shortTag: string;
} {
  switch (role) {
    case 'local':
      return {
        stroke: '#2b7de9',
        fill: 'rgba(43, 125, 233, 0.2)',
        badgeClass: 'kali-badge-blue',
        shortTag: 'KALI',
      };
    case 'gateway':
      return {
        stroke: '#18c4e6',
        fill: 'rgba(24, 196, 230, 0.18)',
        badgeClass: 'kali-badge-cyan',
        shortTag: 'GATEWAY',
      };
    case 'web':
      return {
        stroke: '#2ec27e',
        fill: 'rgba(46, 194, 126, 0.18)',
        badgeClass: 'kali-badge-green',
        shortTag: 'WEB',
      };
    case 'database':
      return {
        stroke: '#f5a623',
        fill: 'rgba(245, 166, 35, 0.18)',
        badgeClass: 'kali-badge-amber',
        shortTag: 'DB',
      };
    case 'domain-controller':
      return {
        stroke: '#4794ff',
        fill: 'rgba(71, 148, 255, 0.18)',
        badgeClass: 'kali-badge-blue',
        shortTag: 'AD DC',
      };
    case 'ctf-vault':
      return {
        stroke: '#e04f5f',
        fill: 'rgba(224, 79, 95, 0.2)',
        badgeClass: 'kali-badge-red',
        shortTag: 'VAULT',
      };
  }
}

export function createZenmapApp(): AppDefinition {
  return {
    id: 'zenmap',
    name: 'Zenmap Topology',
    genericName: 'Network Scanner & Cyber Range Mapper',
    description:
      'Interactive Nmap GUI scanner with live Cyber Range SVG network topology map, service enumeration, and CVE vulnerability actions.',
    categories: ['favorites', '01-info-gathering', '02-vuln-analysis'],
    iconSvg: ZENMAP_ICON,
    defaultWidth: 920,
    defaultHeight: 580,
    minWidth: 700,
    minHeight: 450,

    mount(ctx: AppLaunchContext) {
      const { os, container } = ctx;
      let destroyed = false;

      let target = typeof ctx.args?.target === 'string' ? ctx.args.target : '10.13.37.0/24';
      let selectedProfileId = 'intense';
      let activeTab: ZenmapTabId = 'topology';
      let scanning = false;

      let discoveredHosts: CyberHostInfo[] = [];
      let selectedHostIp: string = 'ALL';
      let nmapTranscript = '';

      container.innerHTML = `
        <div class="sec-workbench zenmap-root">
          <!-- Top Target & Profile Bar -->
          <div class="sec-toolbar">
            <span class="sec-label">Target</span>
            <input
              type="text"
              class="kali-input mono"
              data-role="target-input"
              value="${escapeHtml(target)}"
              placeholder="10.13.37.0/24 or 10.13.37.10"
              style="width:165px;"
            />
            <span class="sec-label">Profile</span>
            <select class="kali-select" data-role="profile-select" style="min-width:215px;">
              ${SCAN_PROFILES.map(
                (p) =>
                  `<option value="${escapeHtml(p.id)}"${p.id === selectedProfileId ? ' selected' : ''}>${escapeHtml(p.label)}</option>`
              ).join('')}
            </select>
            <button class="kali-btn kali-btn-primary kali-btn-sm" data-role="scan-btn">
              ${UI_ICONS.play}
              <span data-role="scan-btn-label">Scan Network</span>
            </button>
            <div class="sec-spacer"></div>
            <button class="kali-btn kali-btn-sm" data-role="run-cli-btn" title="Execute Nmap command in QTerminal">
              ${UI_ICONS.terminal}
              <span>QTerminal</span>
            </button>
          </div>

          <!-- Live Nmap Command Bar -->
          <div class="zenmap-cmd-bar">
            <span class="sec-label" style="color:var(--kali-text-muted);">Command</span>
            <span class="zenmap-cmd-text" data-role="cmd-preview"></span>
            <span class="kali-badge kali-badge-cyan" data-role="scan-state-badge">Ready</span>
          </div>

          <!-- Body: Left Hosts Sidebar + Main Workspace -->
          <div class="sec-body-row">
            <aside class="zenmap-sidebar">
              <div class="shark-pane-header">
                <span>Discovered Hosts</span>
                <span class="kali-badge" data-role="hosts-count">0</span>
              </div>
              <div class="zenmap-host-list" data-role="hosts-list"></div>
            </aside>

            <section class="sec-body-col">
              <div class="kali-tabs" data-role="tabs-bar">
                <button class="kali-tab is-active" data-tab="topology">Cyber Range SVG Topology</button>
                <button class="kali-tab" data-tab="ports">Ports / Services / CVEs</button>
                <button class="kali-tab" data-tab="output">Nmap Output</button>
              </div>
              <div class="sec-body-col" data-role="main-pane"></div>
            </section>
          </div>

          <div class="sec-statusbar">
            <div class="sec-statusbar-items" data-role="status-left">Subnet 10.13.37.0/24</div>
            <div class="sec-statusbar-items" data-role="status-right">Nmap 7.95 (KaliWasm Engine)</div>
          </div>
        </div>
      `;

      const targetInput = container.querySelector('[data-role="target-input"]') as HTMLInputElement;
      const profileSelect = container.querySelector('[data-role="profile-select"]') as HTMLSelectElement;
      const scanBtn = container.querySelector('[data-role="scan-btn"]') as HTMLButtonElement;
      const scanBtnLabel = container.querySelector('[data-role="scan-btn-label"]') as HTMLElement;
      const runCliBtn = container.querySelector('[data-role="run-cli-btn"]') as HTMLButtonElement;
      const cmdPreview = container.querySelector('[data-role="cmd-preview"]') as HTMLElement;
      const scanStateBadge = container.querySelector('[data-role="scan-state-badge"]') as HTMLElement;
      const hostsCountEl = container.querySelector('[data-role="hosts-count"]') as HTMLElement;
      const hostsListEl = container.querySelector('[data-role="hosts-list"]') as HTMLElement;
      const tabsBar = container.querySelector('[data-role="tabs-bar"]') as HTMLElement;
      const mainPane = container.querySelector('[data-role="main-pane"]') as HTMLElement;
      const statusLeft = container.querySelector('[data-role="status-left"]') as HTMLElement;

      function currentProfile(): ScanProfileDef {
        return SCAN_PROFILES.find((p) => p.id === selectedProfileId) || SCAN_PROFILES[0];
      }

      function updateCommandPreview(): void {
        const cleanTarget = target.trim() || '10.13.37.0/24';
        cmdPreview.textContent = currentProfile().buildCmd(cleanTarget);
      }

      async function triggerScan(): Promise<void> {
        if (scanning) return;
        const cleanTarget = target.trim() || '10.13.37.0/24';
        target = cleanTarget;
        targetInput.value = cleanTarget;
        updateCommandPreview();

        scanning = true;
        scanBtn.disabled = true;
        scanBtnLabel.textContent = 'Scanning...';
        scanStateBadge.className = 'kali-badge kali-badge-amber';
        scanStateBadge.textContent = 'SYN/Service Probe Active...';

        try {
          const result = await os.kernel.scanNetwork(cleanTarget, selectedProfileId);
          if (destroyed) return;
          discoveredHosts = result.hosts || [];
          nmapTranscript = result.output || '';

          if (
            selectedHostIp !== 'ALL' &&
            !discoveredHosts.some((h) => h.ip === selectedHostIp)
          ) {
            selectedHostIp = 'ALL';
          }

          const totalPorts = discoveredHosts.reduce(
            (sum, h) => sum + h.ports.filter((p) => p.state === 'open').length,
            0
          );
          const totalCves = discoveredHosts.reduce(
            (sum, h) => sum + h.ports.filter((p) => Boolean(p.cve)).length,
            0
          );

          scanStateBadge.className = 'kali-badge kali-badge-green';
          scanStateBadge.textContent = `${discoveredHosts.length} hosts up`;
          statusLeft.textContent = `Scanned ${cleanTarget}  │  ${discoveredHosts.length} hosts online  │  ${totalPorts} open ports  │  ${totalCves} CVEs flagged`;
        } catch (err) {
          if (!destroyed) {
            scanStateBadge.className = 'kali-badge kali-badge-red';
            scanStateBadge.textContent = 'Scan Error';
            nmapTranscript = `[Zenmap Error] ${err instanceof Error ? err.message : String(err)}`;
          }
        } finally {
          scanning = false;
          if (!destroyed) {
            scanBtn.disabled = false;
            scanBtnLabel.textContent = 'Scan Network';
            renderSidebar();
            renderMainPane();
          }
        }
      }

      function renderSidebar(): void {
        hostsCountEl.textContent = String(discoveredHosts.length);
        if (discoveredHosts.length === 0) {
          hostsListEl.innerHTML = `<div class="sec-empty-state" style="padding:18px 10px;">${
            scanning ? 'Probing 10.13.37.0/24...' : 'Click "Scan Network" to discover hosts.'
          }</div>`;
          return;
        }

        const totalOpen = discoveredHosts.reduce(
          (acc, h) => acc + h.ports.filter((p) => p.state === 'open').length,
          0
        );

        let html = `
          <div class="zenmap-host-item${selectedHostIp === 'ALL' ? ' is-selected' : ''}" data-host-ip="ALL">
            <div class="zenmap-host-top">
              <span class="zenmap-host-ip">All Subnet Hosts</span>
              <span class="kali-badge kali-badge-cyan">${totalOpen} ports</span>
            </div>
            <div class="zenmap-host-sub">
              <span>${discoveredHosts.length} active nodes</span>
              <span>10.13.37.0/24</span>
            </div>
          </div>
        `;

        for (const host of discoveredHosts) {
          const meta = roleColors(host.role);
          const openCount = host.ports.filter((p) => p.state === 'open').length;
          const hasCve = host.ports.some((p) => Boolean(p.cve));
          const isSel = selectedHostIp === host.ip;
          html += `
            <div class="zenmap-host-item${isSel ? ' is-selected' : ''}" data-host-ip="${escapeHtml(host.ip)}">
              <div class="zenmap-host-top">
                <span style="display:inline-flex;align-items:center;gap:6px;">
                  <span class="sec-dot ${hasCve ? 'sec-dot-danger' : 'sec-dot-live'}" style="animation:none;"></span>
                  <span class="zenmap-host-ip">${escapeHtml(host.ip)}</span>
                </span>
                <span class="kali-badge ${meta.badgeClass}" style="font-size:9.5px;padding:1px 5px;">${meta.shortTag}</span>
              </div>
              <div class="zenmap-host-sub">
                <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(host.hostname)}</span>
                <span class="mono" style="color:var(--kali-text-muted);font-size:10.5px;">${openCount} open</span>
              </div>
            </div>
          `;
        }

        hostsListEl.innerHTML = html;
      }

      function renderTopologyTab(): void {
        if (discoveredHosts.length === 0) {
          mainPane.innerHTML = `<div class="sec-empty-state">${
            scanning
              ? 'Mapping Cyber Range 10.13.37.0/24 topology...'
              : 'Run a scan to render the live Cyber Range SVG topology map.'
          }</div>`;
          return;
        }

        const kaliHost: CyberHostInfo =
          discoveredHosts.find((h) => h.ip === '10.13.37.2' || h.role === 'local') || {
            ip: '10.13.37.2',
            hostname: 'kali.corp.local',
            mac: '00:1a:2b:13:37:02',
            vendor: 'KaliWasm Virtual NIC',
            os: 'Kali GNU/Linux 2026.4',
            role: 'local',
            latencyMs: 0.1,
            ports: [],
          };

        const gwHost: CyberHostInfo =
          discoveredHosts.find((h) => h.ip === '10.13.37.1' || h.role === 'gateway') || {
            ip: '10.13.37.1',
            hostname: 'gw.corp.local',
            mac: '00:1a:2b:13:37:01',
            vendor: 'OpenWRT Router',
            os: 'OpenWRT 23.05',
            role: 'gateway',
            latencyMs: 0.4,
            ports: [],
          };

        const leafHosts = discoveredHosts.filter(
          (h) => h.ip !== kaliHost.ip && h.ip !== gwHost.ip
        );

        const kaliPos = { x: 100, y: 185 };
        const gwPos = { x: 285, y: 185 };

        const leafPositions = leafHosts.map((host, idx) => {
          const count = leafHosts.length;
          const topPad = 52;
          const bottomPad = 318;
          const y =
            count <= 1
              ? 185
              : topPad + (idx * (bottomPad - topPad)) / Math.max(1, count - 1);
          // Gentle arc curve for visual clarity
          const normOffset = count <= 1 ? 0 : Math.abs(idx - (count - 1) / 2) / ((count - 1) / 2);
          const x = Math.round(548 - normOffset * 34);
          return { host, x, y: Math.round(y) };
        });

        const drawLink = (
          x1: number,
          y1: number,
          x2: number,
          y2: number,
          latencyMs: number,
          highlighted: boolean
        ): string => {
          const mx = Math.round((x1 + x2) / 2);
          const my = Math.round((y1 + y2) / 2);
          return `
            <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" class="zenmap-link-line" />
            <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" class="zenmap-link-flow${highlighted ? ' is-selected' : ''}" />
            <g transform="translate(${mx}, ${my})">
              <rect x="-22" y="-8" width="44" height="16" rx="4" fill="#0c111a" stroke="rgba(148,173,209,0.22)" />
              <text x="0" y="3" text-anchor="middle" fill="#9fb0c7" font-family="JetBrains Mono, monospace" font-size="9">${latencyMs.toFixed(1)}ms</text>
            </g>
          `;
        };

        const drawNode = (host: CyberHostInfo, x: number, y: number, selectable: boolean): string => {
          const meta = roleColors(host.role);
          const isSelected = selectedHostIp === host.ip;
          const openCount = host.ports.filter((p) => p.state === 'open').length;
          const cveCount = host.ports.filter((p) => Boolean(p.cve)).length;
          const shortName = host.hostname.split('.')[0] || host.ip;

          return `
            <g class="zenmap-node-group" ${selectable ? `data-svg-host="${escapeHtml(host.ip)}"` : ''} transform="translate(${x}, ${y})">
              ${
                isSelected
                  ? `<circle cx="0" cy="0" r="33" fill="none" stroke="${meta.stroke}" stroke-width="1.5" stroke-dasharray="4 3" />`
                  : ''
              }
              <circle class="zenmap-node-outer" cx="0" cy="0" r="25" fill="#0f1724" stroke="${meta.stroke}" stroke-width="${isSelected ? '2.8' : '1.9'}" />
              <circle cx="0" cy="0" r="18" fill="${meta.fill}" />
              <text x="0" y="-2" text-anchor="middle" fill="#e6edf7" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">${escapeHtml(meta.shortTag)}</text>
              <text x="0" y="9" text-anchor="middle" fill="#9fb0c7" font-family="JetBrains Mono, monospace" font-size="8.5">${openCount > 0 ? `${openCount}p` : 'eth0'}</text>
              ${
                cveCount > 0
                  ? `<g transform="translate(19, -19)">
                      <circle cx="0" cy="0" r="8" fill="#e04f5f" stroke="#080b11" stroke-width="1.5" />
                      <text x="0" y="3" text-anchor="middle" fill="#ffffff" font-family="JetBrains Mono, monospace" font-size="8.5" font-weight="700">!</text>
                    </g>`
                  : ''
              }
              <text x="0" y="39" text-anchor="middle" fill="#e6edf7" font-family="Inter, sans-serif" font-size="11" font-weight="600">${escapeHtml(shortName)}</text>
              <text x="0" y="51" text-anchor="middle" fill="#6babff" font-family="JetBrains Mono, monospace" font-size="9.5">${escapeHtml(host.ip)}</text>
            </g>
          `;
        };

        const gwInResults = discoveredHosts.some((h) => h.ip === gwHost.ip);
        const focusedHost =
          discoveredHosts.find((h) => h.ip === selectedHostIp) ||
          leafHosts[0] ||
          discoveredHosts[0];

        const hasHttp = focusedHost?.ports.some(
          (p) => p.state === 'open' && (p.port === 80 || p.port === 8080 || p.service.includes('http'))
        );
        const hasVault = focusedHost?.ports.some((p) => p.state === 'open' && p.port === 31337);

        mainPane.innerHTML = `
          <div class="zenmap-topo-wrap">
            <svg class="zenmap-svg" viewBox="0 0 680 370" preserveAspectRatio="xMidYMid meet">
              <defs>
                <pattern id="zenmapGrid" width="28" height="28" patternUnits="userSpaceOnUse">
                  <path d="M 28 0 L 0 0 0 28" fill="none" stroke="rgba(148, 173, 209, 0.05)" stroke-width="1"/>
                </pattern>
              </defs>
              <rect width="680" height="370" fill="url(#zenmapGrid)" />
              <text x="16" y="22" fill="#697a92" font-family="JetBrains Mono, monospace" font-size="10">SUBNET TOPOLOGY • 10.13.37.0/24 (eth0)</text>

              <!-- Trunk Link: Kali -> Gateway -->
              ${drawLink(kaliPos.x, kaliPos.y, gwPos.x, gwPos.y, gwHost.latencyMs || 0.4, selectedHostIp === gwHost.ip)}

              <!-- Radial Links: Gateway -> Discovered Hosts -->
              ${leafPositions
                .map(({ host, x, y }) =>
                  drawLink(gwPos.x, gwPos.y, x, y, host.latencyMs, selectedHostIp === host.ip)
                )
                .join('')}

              <!-- Nodes -->
              ${drawNode(kaliHost, kaliPos.x, kaliPos.y, discoveredHosts.some((h) => h.ip === kaliHost.ip))}
              ${drawNode(gwHost, gwPos.x, gwPos.y, gwInResults)}
              ${leafPositions.map(({ host, x, y }) => drawNode(host, x, y, true)).join('')}
            </svg>

            ${
              focusedHost
                ? `
                <div class="zenmap-hud-bar">
                  <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                    <span class="kali-badge ${roleColors(focusedHost.role).badgeClass}">${escapeHtml(focusedHost.ip)}</span>
                    <strong style="color:var(--kali-text-primary);">${escapeHtml(focusedHost.hostname)}</strong>
                    <span style="color:var(--kali-text-secondary);font-size:11px;">${escapeHtml(focusedHost.os)}</span>
                    <span class="mono" style="color:var(--kali-text-muted);font-size:10.5px;">MAC ${escapeHtml(focusedHost.mac)}</span>
                  </div>
                  <div style="display:flex;align-items:center;gap:6px;">
                    ${
                      hasHttp
                        ? `<button class="kali-btn kali-btn-sm sec-btn-amber" data-proxy-ip="${escapeHtml(focusedHost.ip)}" data-proxy-port="80">Audit in KaliProxy</button>`
                        : ''
                    }
                    ${
                      hasVault
                        ? `<button class="kali-btn kali-btn-sm sec-btn-emerald" data-nc-vault="${escapeHtml(focusedHost.ip)}">Connect Vault :31337</button>`
                        : ''
                    }
                    <button class="kali-btn kali-btn-sm sec-btn-cyan" data-inspect-ports="${escapeHtml(focusedHost.ip)}">
                      View Ports (${focusedHost.ports.length})
                    </button>
                  </div>
                </div>
              `
                : ''
            }
          </div>
        `;
      }

      function renderPortActionButtons(host: CyberHostInfo, port: CyberPortInfo): string {
        if (port.state !== 'open') return '';
        const btns: string[] = [];
        const svc = port.service.toLowerCase();

        if (
          port.port === 80 ||
          port.port === 8080 ||
          port.port === 443 ||
          svc.includes('http') ||
          svc.includes('nginx') ||
          svc.includes('luci') ||
          svc.includes('api')
        ) {
          btns.push(
            `<button class="kali-btn kali-btn-sm sec-btn-amber" data-proxy-ip="${escapeHtml(host.ip)}" data-proxy-port="${port.port}">Audit in KaliProxy</button>`
          );
        }

        if (port.port === 31337 || svc.includes('vault')) {
          btns.push(
            `<button class="kali-btn kali-btn-sm sec-btn-emerald" data-nc-vault="${escapeHtml(host.ip)}">Connect in QTerminal</button>`
          );
        }

        if (port.port === 22 || port.port === 6379) {
          const cmd =
            port.port === 6379
              ? `nc ${host.ip} 6379`
              : `hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://${host.ip}`;
          btns.push(
            `<button class="kali-btn kali-btn-sm sec-btn-cyan" data-term-cmd="${escapeHtml(cmd)}">Brute / Probe in Terminal</button>`
          );
        } else if (port.port === 445) {
          const cmd = `nmap -p 445 --script=vuln ${host.ip}`;
          btns.push(
            `<button class="kali-btn kali-btn-sm" data-term-cmd="${escapeHtml(cmd)}">Probe SMB</button>`
          );
        }

        return btns.join(' ');
      }

      function renderPortsTab(): void {
        const targetHosts =
          selectedHostIp === 'ALL'
            ? discoveredHosts
            : discoveredHosts.filter((h) => h.ip === selectedHostIp);

        const entries: Array<{ host: CyberHostInfo; port: CyberPortInfo }> = [];
        for (const h of targetHosts) {
          for (const p of h.ports) {
            entries.push({ host: h, port: p });
          }
        }

        if (entries.length === 0) {
          mainPane.innerHTML = `<div class="sec-empty-state">No open ports discovered for the selected host scope.</div>`;
          return;
        }

        const singleHost = targetHosts.length === 1 ? targetHosts[0] : null;

        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            ${
              singleHost
                ? `
                <span class="kali-badge ${roleColors(singleHost.role).badgeClass}">${escapeHtml(singleHost.ip)}</span>
                <strong>${escapeHtml(singleHost.hostname)}</strong>
                <span style="color:var(--kali-text-secondary);">OS: ${escapeHtml(singleHost.os)}</span>
                <div class="sec-spacer"></div>
                <button class="kali-btn kali-btn-sm" data-select-all-hosts="1">Show All Hosts</button>
              `
                : `
                <span>Showing all <strong>${entries.length}</strong> services across <strong>${targetHosts.length}</strong> discovered hosts</span>
              `
            }
          </div>
          <div class="sec-scroll selectable">
            <table class="kali-table">
              <thead>
                <tr>
                  ${!singleHost ? '<th>Host</th>' : ''}
                  <th>Port</th>
                  <th>Proto</th>
                  <th>State</th>
                  <th>Service</th>
                  <th>Version / Banner</th>
                  <th>CVE / Advisory</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                ${entries
                  .map(({ host, port }) => {
                    const stateCls =
                      port.state === 'open'
                        ? 'kali-badge-green'
                        : port.state === 'filtered'
                          ? 'kali-badge-amber'
                          : 'kali-badge-red';
                    return `
                      <tr>
                        ${
                          !singleHost
                            ? `<td class="mono" style="color:#6babff;">${escapeHtml(host.ip)}<div style="font-size:10px;color:var(--kali-text-muted);">${escapeHtml(host.hostname)}</div></td>`
                            : ''
                        }
                        <td class="mono" style="font-weight:700;color:var(--kali-cyan);">${port.port}</td>
                        <td class="mono">${escapeHtml(port.proto)}</td>
                        <td><span class="kali-badge ${stateCls}">${escapeHtml(port.state)}</span></td>
                        <td class="mono">${escapeHtml(port.service)}</td>
                        <td style="color:var(--kali-text-secondary);max-width:210px;">
                          ${escapeHtml(port.version)}
                          ${port.banner ? `<div class="mono" style="font-size:10px;color:var(--kali-text-muted);">${escapeHtml(port.banner)}</div>` : ''}
                        </td>
                        <td>
                          ${
                            port.cve
                              ? `<span class="kali-badge kali-badge-red">${escapeHtml(port.cve)}</span>`
                              : `<span style="color:var(--kali-text-muted);">—</span>`
                          }
                        </td>
                        <td style="white-space:nowrap;">${renderPortActionButtons(host, port)}</td>
                      </tr>
                    `;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        `;
      }

      function renderOutputTab(): void {
        mainPane.innerHTML = `
          <div class="sec-subtoolbar">
            <span style="color:var(--kali-text-secondary);font-size:11px;">Raw Nmap Execution Transcript</span>
            <div class="sec-spacer"></div>
            <button class="kali-btn kali-btn-sm" data-action="copy-nmap">
              ${UI_ICONS.copy}
              <span>Copy Output</span>
            </button>
            <button class="kali-btn kali-btn-sm sec-btn-cyan" data-action="save-nmap">
              Save to /home/kali/loot/nmap_scan.txt
            </button>
          </div>
          <pre class="zenmap-output-pre">${escapeHtml(
            nmapTranscript || (scanning ? 'Running Nmap scan...' : 'No scan transcript yet.')
          )}</pre>
        `;
      }

      function setActiveTab(tab: ZenmapTabId): void {
        activeTab = tab;
        tabsBar.querySelectorAll('.kali-tab').forEach((btn) => {
          btn.classList.toggle('is-active', (btn as HTMLElement).dataset.tab === tab);
        });
        renderMainPane();
      }

      function renderMainPane(): void {
        if (activeTab === 'topology') {
          renderTopologyTab();
        } else if (activeTab === 'ports') {
          renderPortsTab();
        } else {
          renderOutputTab();
        }
      }

      // Event handlers
      targetInput.addEventListener('input', () => {
        target = targetInput.value;
        updateCommandPreview();
      });

      targetInput.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          void triggerScan();
        }
      });

      profileSelect.addEventListener('change', () => {
        selectedProfileId = profileSelect.value;
        const prof = currentProfile();
        if (prof.presetTarget) {
          target = prof.presetTarget;
          targetInput.value = target;
        } else if (target === '10.13.37.10' && selectedProfileId !== 'deep') {
          // Keep user target unless switching back from Single Host Deep
        }
        updateCommandPreview();
      });

      scanBtn.addEventListener('click', () => {
        void triggerScan();
      });

      runCliBtn.addEventListener('click', () => {
        const cleanTarget = target.trim() || '10.13.37.0/24';
        os.runInTerminal(currentProfile().buildCmd(cleanTarget));
      });

      hostsListEl.addEventListener('click', (ev) => {
        const item = (ev.target as HTMLElement).closest('[data-host-ip]') as HTMLElement | null;
        if (!item) return;
        selectedHostIp = item.dataset.hostIp || 'ALL';
        renderSidebar();
        renderMainPane();
      });

      tabsBar.addEventListener('click', (ev) => {
        const btn = (ev.target as HTMLElement).closest('.kali-tab') as HTMLElement | null;
        if (!btn) return;
        const tab = btn.dataset.tab as ZenmapTabId | undefined;
        if (tab) setActiveTab(tab);
      });

      mainPane.addEventListener('click', (ev) => {
        const el = ev.target as HTMLElement;

        const svgHost = el.closest('[data-svg-host]') as HTMLElement | null;
        if (svgHost) {
          const ip = svgHost.dataset.svgHost || 'ALL';
          selectedHostIp = ip;
          renderSidebar();
          renderMainPane();
          return;
        }

        const inspectBtn = el.closest('[data-inspect-ports]') as HTMLElement | null;
        if (inspectBtn) {
          selectedHostIp = inspectBtn.dataset.inspectPorts || 'ALL';
          renderSidebar();
          setActiveTab('ports');
          return;
        }

        if (el.closest('[data-select-all-hosts]')) {
          selectedHostIp = 'ALL';
          renderSidebar();
          renderMainPane();
          return;
        }

        const proxyBtn = el.closest('[data-proxy-ip]') as HTMLElement | null;
        if (proxyBtn) {
          const ip = proxyBtn.dataset.proxyIp || '10.13.37.10';
          const port = Number(proxyBtn.dataset.proxyPort || 80);
          const scheme = port === 443 ? 'https' : 'http';
          const portSuffix = port === 80 || port === 443 ? '' : `:${port}`;
          os.openApp('web-proxy', { url: `${scheme}://${ip}${portSuffix}/` });
          return;
        }

        const vaultBtn = el.closest('[data-nc-vault]') as HTMLElement | null;
        if (vaultBtn) {
          const ip = vaultBtn.dataset.ncVault || '10.13.37.99';
          os.runInTerminal(`nc ${ip} 31337`);
          return;
        }

        const termBtn = el.closest('[data-term-cmd]') as HTMLElement | null;
        if (termBtn) {
          const cmd = termBtn.dataset.termCmd;
          if (cmd) os.runInTerminal(cmd);
          return;
        }

        if (el.closest('[data-action="copy-nmap"]')) {
          void copyTextToClipboard(nmapTranscript);
          os.notify('Zenmap', 'Copied Nmap output to clipboard', 'info');
          return;
        }

        if (el.closest('[data-action="save-nmap"]')) {
          os.kernel.mkdir('/home/kali/loot');
          os.kernel.writeFileText('/home/kali/loot/nmap_scan.txt', nmapTranscript, 0o644);
          os.notify('Zenmap', 'Saved scan transcript to /home/kali/loot/nmap_scan.txt', 'success');
        }
      });

      updateCommandPreview();
      renderSidebar();
      renderMainPane();

      // Auto-run initial discovery scan on mount so the topology map is immediately alive!
      void triggerScan();

      return {
        destroy() {
          destroyed = true;
        },
      };
    },
  };
}
