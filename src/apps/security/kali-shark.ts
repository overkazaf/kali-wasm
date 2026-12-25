import type { AppDefinition, AppLaunchContext, NetPacket, PacketProtocol } from '../../types/os';
import {
  KALI_SHARK_ICON,
  UI_ICONS,
  copyTextToClipboard,
  escapeHtml,
  hexStringToBytes,
  renderHexRowsHtml,
} from './icons';

const QUICK_FILTER_CHIPS: Array<{ label: string; expr: string }> = [
  { label: 'All', expr: '' },
  { label: 'HTTP', expr: 'http' },
  { label: 'SQLI', expr: 'sqli' },
  { label: 'TCP', expr: 'tcp' },
  { label: 'ARP', expr: 'arp' },
  { label: 'SSH', expr: 'ssh' },
  { label: 'VAULT', expr: 'vault' },
];

function protocolBadgeClass(proto: PacketProtocol): string {
  switch (proto) {
    case 'HTTP':
      return 'kali-badge-green';
    case 'SQLI':
      return 'kali-badge-red';
    case 'VAULT':
      return 'kali-badge-amber';
    case 'ARP':
    case 'DNS':
    case 'ICMP':
    case 'UDP':
      return 'kali-badge-cyan';
    default:
      return 'kali-badge-blue';
  }
}

function formatEndpoint(ip: string, port: number, proto: PacketProtocol): string {
  if (!port || proto === 'ARP' || proto === 'ICMP') {
    return ip;
  }
  return `${ip}:${port}`;
}

function formatRelativeTime(ts: number, baseTs: number): string {
  const diff = Math.max(0, ts - baseTs);
  // Handle both epoch/uptime milliseconds and fractional seconds cleanly
  if (baseTs > 1_000_000 || Number.isInteger(ts)) {
    return (diff / 1000).toFixed(6);
  }
  return diff.toFixed(6);
}

function matchesSingleClause(pkt: NetPacket, rawClause: string): boolean {
  let clause = rawClause.trim().toLowerCase();
  if (!clause) return true;

  let negate = false;
  if (clause.startsWith('!')) {
    negate = true;
    clause = clause.slice(1).trim();
  }

  const evalCore = (): boolean => {
    // port N or tcp.port == N or udp.port == N
    const portMatch = clause.match(/^(?:tcp\.|udp\.)?port\s*(?:==|=)?\s*(\d+)$/);
    if (portMatch) {
      const p = Number(portMatch[1]);
      return pkt.srcPort === p || pkt.dstPort === p;
    }

    const srcPortMatch = clause.match(/^(?:tcp\.|udp\.)?srcport\s*(?:==|=)\s*(\d+)$/);
    if (srcPortMatch) return pkt.srcPort === Number(srcPortMatch[1]);

    const dstPortMatch = clause.match(/^(?:tcp\.|udp\.)?dstport\s*(?:==|=)\s*(\d+)$/);
    if (dstPortMatch) return pkt.dstPort === Number(dstPortMatch[1]);

    // ip.addr == X, ip.src == X, ip.dst == X
    const ipSrcMatch = clause.match(/^ip\.src\s*(?:==|=)\s*([^\s]+)$/);
    if (ipSrcMatch) return pkt.srcIp.toLowerCase() === ipSrcMatch[1];

    const ipDstMatch = clause.match(/^ip\.dst\s*(?:==|=)\s*([^\s]+)$/);
    if (ipDstMatch) return pkt.dstIp.toLowerCase() === ipDstMatch[1];

    const ipAddrMatch = clause.match(/^ip(?:\.addr)?\s*(?:==|=)\s*([^\s]+)$/);
    if (ipAddrMatch) {
      const target = ipAddrMatch[1];
      return pkt.srcIp.toLowerCase() === target || pkt.dstIp.toLowerCase() === target;
    }

    // Exact protocol token or layer match (e.g. "tcp" matches TCP & TCP-carried L7 frames)
    const protoLower = pkt.protocol.toLowerCase();
    if (protoLower === clause) return true;
    if (
      ['tcp', 'udp', 'arp', 'icmp', 'dns', 'http', 'ssh', 'smb', 'redis', 'sqli', 'vault'].includes(
        clause
      )
    ) {
      return pkt.layers.some(
        (l) =>
          l.name.toLowerCase().includes(clause) || l.summary.toLowerCase().includes(` ${clause}`)
      );
    }

    // Substring match across IPs, ports, info, and protocol dissection fields
    if (
      pkt.srcIp.toLowerCase().includes(clause) ||
      pkt.dstIp.toLowerCase().includes(clause) ||
      String(pkt.srcPort) === clause ||
      String(pkt.dstPort) === clause ||
      pkt.info.toLowerCase().includes(clause)
    ) {
      return true;
    }

    return pkt.layers.some(
      (layer) =>
        layer.name.toLowerCase().includes(clause) ||
        layer.summary.toLowerCase().includes(clause) ||
        layer.fields.some(
          (f) => f.label.toLowerCase().includes(clause) || f.value.toLowerCase().includes(clause)
        )
    );
  };

  const result = evalCore();
  return negate ? !result : result;
}

function matchesDisplayFilter(pkt: NetPacket, filterExpr: string): boolean {
  const expr = filterExpr.trim();
  if (!expr) return true;

  // Support OR ("||" or " or ") and AND ("&&" or " and ")
  const orGroups = expr.split(/\s*\|\|\s*|\s+or\s+/i);
  return orGroups.some((group) => {
    const andClauses = group.split(/\s*&&\s*|\s+and\s+/i);
    return andClauses.every((clause) => matchesSingleClause(pkt, clause));
  });
}

export function createKaliSharkApp(): AppDefinition {
  return {
    id: 'kali-shark',
    name: 'KaliShark Sniffer',
    genericName: 'Live eth0 Packet Analyzer',
    description:
      'Wireshark-modeled live network packet sniffer on virtual interface eth0 with protocol dissector tree and frame hex dump.',
    categories: ['favorites', '06-sniffing-spoofing'],
    iconSvg: KALI_SHARK_ICON,
    defaultWidth: 940,
    defaultHeight: 580,
    minWidth: 700,
    minHeight: 440,

    mount(ctx: AppLaunchContext) {
      const { os, container } = ctx;
      let destroyed = false;

      let isCapturing = true;
      let packets: NetPacket[] = os.kernel.getPackets();
      let pausedBacklogCount = 0;
      let filterExpr = typeof ctx.args?.filter === 'string' ? ctx.args.filter : '';
      let selectedPacketId: number | null = packets.length > 0 ? packets[packets.length - 1].id : null;
      let reconBusy = false;
      const collapsedLayerNames = new Set<string>();

      container.innerHTML = `
        <div class="sec-workbench kalishark-root">
          <!-- Top Capture Toolbar -->
          <div class="sec-toolbar">
            <button class="kali-btn kali-btn-sm sec-btn-emerald" data-role="capture-toggle">
              <span class="sec-dot sec-dot-live" data-role="capture-dot"></span>
              <span data-role="capture-label">Capturing on eth0</span>
            </button>
            <button class="kali-btn kali-btn-sm" data-role="clear-btn" title="Clear packet ring buffer">
              ${UI_ICONS.trash}
              <span>Clear</span>
            </button>
            <div class="sec-toolbar-divider"></div>
            <button class="kali-btn kali-btn-primary kali-btn-sm" data-role="recon-btn">
              ${UI_ICONS.bolt}
              <span data-role="recon-label">Run Quick Recon Traffic</span>
            </button>
            <div class="sec-spacer"></div>
            <span class="kali-badge kali-badge-cyan mono" data-role="iface-badge">eth0 • 10.13.37.2/24</span>
          </div>

          <!-- Wireshark Display Filter Bar -->
          <div class="shark-filter-bar">
            <span class="sec-label" style="color:var(--kali-cyan);">Filter</span>
            <div class="shark-filter-input-wrap">
              <input
                id="kalishark-filter-input"
                type="text"
                class="kali-input mono shark-filter-input"
                value="${escapeHtml(filterExpr)}"
                placeholder="Apply display filter... e.g. http, tcp, arp, sqli, vault, 10.13.37.10, port 31337"
              />
              <button class="shark-filter-clear" data-role="filter-clear" title="Clear display filter">&times;</button>
            </div>
            <div class="sec-toolbar-group" data-role="filter-chips"></div>
          </div>

          <!-- Classic 3-Pane Wireshark Body -->
          <div class="sec-body-col">
            <!-- Pane 1: Top Packet List Table -->
            <div class="shark-top-pane" tabindex="0" data-role="packet-table-pane">
              <table class="kali-table shark-table">
                <thead>
                  <tr>
                    <th style="width:52px;">No.</th>
                    <th style="width:88px;">Time</th>
                    <th style="width:142px;">Source</th>
                    <th style="width:142px;">Destination</th>
                    <th style="width:78px;">Protocol</th>
                    <th style="width:64px;">Length</th>
                    <th>Info</th>
                  </tr>
                </thead>
                <tbody data-role="packet-tbody"></tbody>
              </table>
              <div data-role="packet-empty"></div>
            </div>

            <!-- Bottom Split: Protocol Dissection Tree + Raw Frame Hex/ASCII -->
            <div class="shark-bottom-split">
              <div class="shark-tree-pane">
                <div class="shark-pane-header">
                  <span>Protocol Dissection Tree</span>
                  <span class="mono" data-role="dissect-summary" style="color:var(--kali-cyan);text-transform:none;font-weight:500;">No frame selected</span>
                </div>
                <div class="shark-tree-scroll" data-role="dissect-tree"></div>
              </div>

              <div class="shark-hex-pane">
                <div class="shark-pane-header">
                  <span>Frame Bytes (Hex + ASCII)</span>
                  <button class="kali-btn kali-btn-sm" data-role="copy-hex-btn" style="height:19px;padding:0 6px;font-size:10px;">Copy Hex</button>
                </div>
                <div class="sec-hex-dump" data-role="frame-hex"></div>
              </div>
            </div>
          </div>

          <div class="sec-statusbar">
            <div class="sec-statusbar-items" data-role="status-left">Interface eth0 ready</div>
            <div class="sec-statusbar-items" data-role="status-right">Promiscuous Mode: ON</div>
          </div>
        </div>
      `;

      const captureToggleBtn = container.querySelector('[data-role="capture-toggle"]') as HTMLButtonElement;
      const captureDot = container.querySelector('[data-role="capture-dot"]') as HTMLElement;
      const captureLabel = container.querySelector('[data-role="capture-label"]') as HTMLElement;
      const clearBtn = container.querySelector('[data-role="clear-btn"]') as HTMLButtonElement;
      const reconBtn = container.querySelector('[data-role="recon-btn"]') as HTMLButtonElement;
      const reconLabel = container.querySelector('[data-role="recon-label"]') as HTMLElement;
      const filterInput = container.querySelector('#kalishark-filter-input') as HTMLInputElement;
      const filterClearBtn = container.querySelector('[data-role="filter-clear"]') as HTMLButtonElement;
      const filterChipsWrap = container.querySelector('[data-role="filter-chips"]') as HTMLElement;
      const packetTablePane = container.querySelector('[data-role="packet-table-pane"]') as HTMLElement;
      const packetTbody = container.querySelector('[data-role="packet-tbody"]') as HTMLElement;
      const packetEmpty = container.querySelector('[data-role="packet-empty"]') as HTMLElement;
      const dissectSummary = container.querySelector('[data-role="dissect-summary"]') as HTMLElement;
      const dissectTree = container.querySelector('[data-role="dissect-tree"]') as HTMLElement;
      const frameHexEl = container.querySelector('[data-role="frame-hex"]') as HTMLElement;
      const copyHexBtn = container.querySelector('[data-role="copy-hex-btn"]') as HTMLButtonElement;
      const statusLeft = container.querySelector('[data-role="status-left"]') as HTMLElement;
      const statusRight = container.querySelector('[data-role="status-right"]') as HTMLElement;

      function getFilteredPackets(): NetPacket[] {
        return packets.filter((pkt) => matchesDisplayFilter(pkt, filterExpr));
      }

      function renderCaptureButton(): void {
        if (isCapturing) {
          captureToggleBtn.className = 'kali-btn kali-btn-sm sec-btn-emerald';
          captureDot.className = 'sec-dot sec-dot-live';
          captureLabel.textContent = 'Capturing on eth0';
        } else {
          captureToggleBtn.className = 'kali-btn kali-btn-sm sec-btn-amber';
          captureDot.className = 'sec-dot sec-dot-paused';
          captureLabel.textContent =
            pausedBacklogCount > 0 ? `Paused (+${pausedBacklogCount} new)` : 'Paused';
        }
      }

      function renderFilterChips(): void {
        const norm = filterExpr.trim().toLowerCase();
        filterInput.classList.toggle('has-filter', norm.length > 0);
        filterClearBtn.style.display = norm.length > 0 ? 'block' : 'none';

        filterChipsWrap.innerHTML = QUICK_FILTER_CHIPS.map((chip) => {
          const active = norm === chip.expr;
          return `<button class="sec-chip${active ? ' is-active' : ''}" data-chip-expr="${escapeHtml(chip.expr)}">${escapeHtml(chip.label)}</button>`;
        }).join('');
      }

      function renderPacketTable(autoScrollBottom = false): void {
        const visible = getFilteredPackets();
        const baseTs = packets.length > 0 ? packets[0].timestamp : 0;

        if (visible.length > 0 && (selectedPacketId === null || !visible.some((p) => p.id === selectedPacketId))) {
          selectedPacketId = visible[0].id;
        } else if (visible.length === 0) {
          selectedPacketId = null;
        }

        if (visible.length === 0) {
          packetTbody.innerHTML = '';
          packetEmpty.innerHTML =
            packets.length === 0
              ? `<div class="sec-empty-state">
                  <div>No frames captured on <span class="mono" style="color:var(--kali-cyan);">eth0</span> yet.</div>
                  <div style="font-size:11px;">Click <strong>"Run Quick Recon Traffic"</strong> above or run <span class="mono">nmap</span> / <span class="mono">KaliProxy</span> to watch live packets stream in.</div>
                </div>`
              : `<div class="sec-empty-state">No captured packets match display filter <span class="mono" style="color:var(--kali-amber);">"${escapeHtml(filterExpr)}"</span>.</div>`;
        } else {
          packetEmpty.innerHTML = '';
          packetTbody.innerHTML = visible
            .map((pkt) => {
              const isSel = pkt.id === selectedPacketId;
              const protoCls = `proto-${pkt.protocol.toLowerCase()}`;
              const badgeCls = protocolBadgeClass(pkt.protocol);
              return `
                <tr class="shark-row ${protoCls}${isSel ? ' is-selected' : ''}" data-pkt-id="${pkt.id}">
                  <td style="color:var(--kali-text-muted);">${pkt.id}</td>
                  <td style="color:var(--kali-text-secondary);">${formatRelativeTime(pkt.timestamp, baseTs)}</td>
                  <td>${escapeHtml(formatEndpoint(pkt.srcIp, pkt.srcPort, pkt.protocol))}</td>
                  <td>${escapeHtml(formatEndpoint(pkt.dstIp, pkt.dstPort, pkt.protocol))}</td>
                  <td><span class="kali-badge ${badgeCls}" style="padding:1px 6px;font-size:10px;">${escapeHtml(pkt.protocol)}</span></td>
                  <td style="text-align:right;color:var(--kali-text-secondary);">${pkt.length}</td>
                  <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(pkt.info)}</td>
                </tr>
              `;
            })
            .join('');
        }

        if (autoScrollBottom && visible.length > 0) {
          packetTablePane.scrollTop = packetTablePane.scrollHeight;
        }

        statusLeft.textContent = `Packets: ${packets.length}  │  Displayed: ${visible.length} (${
          packets.length > 0 ? Math.round((visible.length / packets.length) * 100) : 100
        }%)`;
        const totalBytes = packets.reduce((acc, p) => acc + p.length, 0);
        statusRight.textContent = `Traffic Volume: ${totalBytes.toLocaleString()} B  │  eth0 (10.13.37.2)`;

        renderSelectedPacketDetails(visible.find((p) => p.id === selectedPacketId) || null);
      }

      function renderSelectedPacketDetails(pkt: NetPacket | null): void {
        if (!pkt) {
          dissectSummary.textContent = 'No frame selected';
          dissectTree.innerHTML = `<div class="sec-empty-state">Select a frame above to inspect protocol headers.</div>`;
          frameHexEl.innerHTML = `<div class="sec-empty-state">No frame payload selected.</div>`;
          return;
        }

        dissectSummary.textContent = `Frame #${pkt.id} • ${pkt.protocol} • ${pkt.length} bytes`;

        dissectTree.innerHTML = pkt.layers
          .map((layer) => {
            const isCollapsed = collapsedLayerNames.has(layer.name);
            return `
              <div class="shark-layer" data-layer-name="${escapeHtml(layer.name)}">
                <div class="shark-layer-hdr">
                  <span class="shark-layer-caret">${isCollapsed ? '▸' : '▾'}</span>
                  <span class="shark-layer-name">${escapeHtml(layer.name)}:</span>
                  <span class="shark-layer-sum">${escapeHtml(layer.summary)}</span>
                </div>
                ${
                  !isCollapsed
                    ? `<div class="shark-layer-fields">
                        ${layer.fields
                          .map(
                            (f) => `
                              <div class="shark-field-row">
                                <span class="shark-field-lbl">${escapeHtml(f.label)}:</span>
                                <span class="shark-field-val">${escapeHtml(f.value)}</span>
                              </div>
                            `
                          )
                          .join('')}
                      </div>`
                    : ''
                }
              </div>
            `;
          })
          .join('');

        const rawBytes = hexStringToBytes(pkt.hexBytes);
        frameHexEl.innerHTML = renderHexRowsHtml(rawBytes, 0, 256);
      }

      // Events
      captureToggleBtn.addEventListener('click', () => {
        isCapturing = !isCapturing;
        if (isCapturing) {
          packets = os.kernel.getPackets();
          pausedBacklogCount = 0;
          renderPacketTable(true);
        }
        renderCaptureButton();
      });

      clearBtn.addEventListener('click', () => {
        os.kernel.clearPackets();
        packets = [];
        pausedBacklogCount = 0;
        selectedPacketId = null;
        renderCaptureButton();
        renderPacketTable();
      });

      reconBtn.addEventListener('click', async () => {
        if (reconBusy) return;
        reconBusy = true;
        reconBtn.disabled = true;
        reconLabel.textContent = 'Scanning 10.13.37.10...';
        if (!isCapturing) {
          isCapturing = true;
          pausedBacklogCount = 0;
          renderCaptureButton();
        }
        try {
          await os.kernel.scanNetwork('10.13.37.10', 'quick');
          if (!destroyed) {
            packets = os.kernel.getPackets();
            if (packets.length > 0 && selectedPacketId === null) {
              selectedPacketId = packets[0].id;
            }
            renderPacketTable(true);
          }
        } finally {
          reconBusy = false;
          if (!destroyed) {
            reconBtn.disabled = false;
            reconLabel.textContent = 'Run Quick Recon Traffic';
          }
        }
      });

      filterInput.addEventListener('input', () => {
        filterExpr = filterInput.value;
        renderFilterChips();
        renderPacketTable();
      });

      filterClearBtn.addEventListener('click', () => {
        filterExpr = '';
        filterInput.value = '';
        renderFilterChips();
        renderPacketTable();
        filterInput.focus();
      });

      filterChipsWrap.addEventListener('click', (ev) => {
        const chip = (ev.target as HTMLElement).closest('[data-chip-expr]') as HTMLElement | null;
        if (!chip) return;
        filterExpr = chip.dataset.chipExpr ?? '';
        filterInput.value = filterExpr;
        renderFilterChips();
        renderPacketTable();
      });

      packetTbody.addEventListener('click', (ev) => {
        const row = (ev.target as HTMLElement).closest('.shark-row') as HTMLElement | null;
        if (!row) return;
        selectedPacketId = Number(row.dataset.pktId);
        packetTbody.querySelectorAll('.shark-row.is-selected').forEach((r) => {
          r.classList.remove('is-selected');
        });
        row.classList.add('is-selected');
        const pkt = packets.find((p) => p.id === selectedPacketId) || null;
        renderSelectedPacketDetails(pkt);
      });

      // Up/Down keyboard navigation in packet table
      packetTablePane.addEventListener('keydown', (ev) => {
        if (ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp') return;
        const visible = getFilteredPackets();
        if (visible.length === 0) return;
        ev.preventDefault();
        const curIdx = visible.findIndex((p) => p.id === selectedPacketId);
        const nextIdx =
          ev.key === 'ArrowDown'
            ? Math.min(visible.length - 1, curIdx + 1)
            : Math.max(0, curIdx - 1);
        selectedPacketId = visible[nextIdx].id;
        renderPacketTable();
        const activeRow = packetTbody.querySelector('.shark-row.is-selected') as HTMLElement | null;
        activeRow?.scrollIntoView({ block: 'nearest' });
      });

      dissectTree.addEventListener('click', (ev) => {
        const hdr = (ev.target as HTMLElement).closest('.shark-layer-hdr');
        if (!hdr) return;
        const layerEl = hdr.closest('.shark-layer') as HTMLElement | null;
        const name = layerEl?.dataset.layerName;
        if (!name) return;
        if (collapsedLayerNames.has(name)) {
          collapsedLayerNames.delete(name);
        } else {
          collapsedLayerNames.add(name);
        }
        const pkt = packets.find((p) => p.id === selectedPacketId) || null;
        renderSelectedPacketDetails(pkt);
      });

      copyHexBtn.addEventListener('click', () => {
        const pkt = packets.find((p) => p.id === selectedPacketId);
        if (pkt) {
          void copyTextToClipboard(pkt.hexBytes);
          os.notify('KaliShark', `Copied Frame #${pkt.id} hex dump`, 'info');
        }
      });

      // Subscribe to live kernel eth0 packet stream
      const unsubscribePackets = os.kernel.onPacketsChanged((updatedPackets) => {
        if (destroyed) return;
        if (!isCapturing) {
          pausedBacklogCount = Math.max(0, updatedPackets.length - packets.length);
          renderCaptureButton();
          return;
        }
        const wasAtLatest =
          packets.length === 0 || selectedPacketId === packets[packets.length - 1]?.id;
        packets = updatedPackets;
        if (packets.length === 0) {
          selectedPacketId = null;
        } else if (selectedPacketId === null) {
          selectedPacketId = packets[0].id;
        } else if (wasAtLatest) {
          selectedPacketId = packets[packets.length - 1].id;
        }
        renderPacketTable(wasAtLatest);
      });

      renderCaptureButton();
      renderFilterChips();
      renderPacketTable();

      return {
        destroy() {
          destroyed = true;
          unsubscribePackets();
        },
      };
    },
  };
}
