import type {
  AiAgentToolCallTrace,
  AiChatMessage,
  AiRuntimeStatus,
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  LocalAiEngineKind,
  LocalModelSpec,
  WebGpuProbeInfo,
} from '../../types/os';

// Crisp Zero-Purple Kali Blue / Cyan / Emerald WebGPU Tensor Core Emblem
export const KALI_AI_ICON_SVG = `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
  <rect x="4" y="4" width="24" height="24" rx="4.5" fill="#0b1524" stroke="#2b7de9" stroke-width="1.5"/>
  <rect x="8.5" y="8.5" width="15" height="15" rx="2.5" fill="#18c4e6" fill-opacity="0.14" stroke="#18c4e6" stroke-width="1.35"/>
  <path d="M10.5 4V1.8M16 4V1.8M21.5 4V1.8M10.5 30.2V28M16 30.2V28M21.5 30.2V28M4 10.5H1.8M4 16H1.8M4 21.5H1.8M30.2 10.5H28M30.2 16H28M30.2 21.5H28" stroke="#4794ff" stroke-width="1.5" stroke-linecap="round"/>
  <path d="M12 12L16 16L20 12M12 20L16 16L20 20M16 11.2V20.8M11.2 16H20.8" stroke="#2b7de9" stroke-width="1.15" stroke-linecap="round"/>
  <circle cx="12" cy="12" r="1.45" fill="#4794ff"/>
  <circle cx="20" cy="12" r="1.45" fill="#18c4e6"/>
  <circle cx="12" cy="20" r="1.45" fill="#18c4e6"/>
  <circle cx="20" cy="20" r="1.45" fill="#2ec27e"/>
  <circle cx="16" cy="16" r="2.3" fill="#0d1c30" stroke="#7be8ff" stroke-width="1.4"/>
  <circle cx="16" cy="16" r="0.95" fill="#2ec27e"/>
</svg>`;

interface StarterMission {
  id: string;
  tag: string;
  title: string;
  shortLabel: string;
  subtitle: string;
  prompt: string;
  forceToolsOn: boolean;
}

const STARTER_MISSIONS: StarterMission[] = [
  {
    id: 'audit-vault-auth',
    tag: 'ELF64 AUDIT • AGENT TOOLS',
    title: 'Audit & Explain /opt/samples/vault_auth.elf',
    shortLabel: 'Audit vault_auth.elf',
    subtitle: 'Disassemble ELF sections, symbols, strings & explain auth flow and weaknesses.',
    prompt:
      'Audit and explain /opt/samples/vault_auth.elf. Use disassemble_binary to inspect its ELF headers, checksec mitigations, symbols, strings, and assembly instructions, then summarize the authentication logic and any security flaws.',
    forceToolsOn: true,
  },
  {
    id: 'compare-checksec',
    tag: 'BINARY HARDENING • CHECKSEC',
    title: 'Compare checksec: vault_auth.elf vs vuln_stack.elf',
    shortLabel: 'Compare checksec',
    subtitle: 'Contrast NX, PIE, Stack Canary, RELRO & exploitability across both ELF samples.',
    prompt:
      'Compare checksec security mitigations (NX, PIE, Canary, RELRO, Stripped) and exploitability between /opt/samples/vault_auth.elf and /opt/samples/vuln_stack.elf using disassemble_binary.',
    forceToolsOn: true,
  },
  {
    id: 'solve-crackme-x86',
    tag: 'REVERSE ENGINEERING • CRACKME',
    title: 'Disassemble & Solve /opt/samples/crackme_x86.elf',
    shortLabel: 'Solve crackme_x86.elf',
    subtitle: 'Disassemble key check branches, reconstruct validation logic & recover the flag.',
    prompt:
      'Disassemble and solve /opt/samples/crackme_x86.elf using disassemble_binary (and exec_wasm_shell or read_vfs_file if helpful). Walk through the comparison routine and recover the valid password/flag.',
    forceToolsOn: true,
  },
  {
    id: 'inspect-eth0-packets',
    tag: 'NETWORK FORENSICS • ETH0',
    title: 'Inspect Live eth0 Network Packets',
    shortLabel: 'Inspect eth0 Packets',
    subtitle: 'Query live virtual NIC packet capture for cleartext protocols, hosts & anomalies.',
    prompt:
      'Inspect live eth0 network packets using inspect_packets. Summarize active endpoints, protocols, and any suspicious payloads, banners, or credentials visible on the wire.',
    forceToolsOn: true,
  },
];

interface StoredToolTrace {
  uid: string;
  id: string;
  tool: string;
  args: Record<string, unknown>;
  output: string;
  durationMs: number;
  ok: boolean;
  pending: boolean;
}

interface TurnTelemetry {
  decodeTokensPerSec: number;
  prefillTokensPerSec: number;
  completionTokens: number;
  promptTokens: number;
  elapsedMs: number;
  toolCallCount: number;
}

interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: number;
  modelLabel?: string;
  toolTraces: StoredToolTrace[];
  codeBlocks: string[];
  telemetry?: TurnTelemetry;
  errorText?: string;
  isStreaming?: boolean;
  autoLoadLabel?: string;
}

interface PersistedAiWorkbenchSession {
  turns: ChatTurn[];
  toolsEnabled: boolean;
  selectedEngine: LocalAiEngineKind;
  userPickedEngineTab: boolean;
  selectedGpuLayers: number;
  attachedSystemContext: string;
  sidebarCollapsedManual: boolean | null;
  lastExternalSig: string;
  lastExternalAt: number;
}

const sessionState: PersistedAiWorkbenchSession = {
  turns: [],
  toolsEnabled: true,
  selectedEngine: 'webllm-webgpu',
  userPickedEngineTab: false,
  selectedGpuLayers: 99,
  attachedSystemContext: '',
  sidebarCollapsedManual: null,
  lastExternalSig: '',
  lastExternalAt: 0,
};

let nextTurnSeq = 1;
let nextTraceSeq = 1;

// ---------------------------------------------------------------------------
// Safe HTML-Escaped Markdown, <think> Reasoning & Fenced Code Block Renderer
// ---------------------------------------------------------------------------

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatInlineMarkdown(raw: string): string {
  // Split out inline code spans (`...`) first so code contents are never altered by bold/italic rules
  const parts = raw.split(/(`[^`\n]+`)/g);
  return parts
    .map((part) => {
      if (part.length >= 2 && part.startsWith('`') && part.endsWith('`')) {
        return `<code class="kai-inline-code">${escapeHtml(part.slice(1, -1))}</code>`;
      }
      let safe = escapeHtml(part);
      safe = safe.replace(/\*\*\*([^*]+)\*\*\*/g, '<strong><em>$1</em></strong>');
      safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
      safe = safe.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');
      return safe;
    })
    .join('');
}

function isTableSeparatorLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('|') || !trimmed.includes('-')) return false;
  return /^\|?[\s:-]+(?:\|[\s:-]+)+\|?$/.test(trimmed);
}

function splitTableCells(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map((c) => c.trim());
}

function renderMarkdownBlocks(rawText: string): string {
  const lines = rawText.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Horizontal rule
    if (/^(?:---+|\*\*\*+|___+)$/.test(trimmed)) {
      out.push('<hr class="kai-md-hr" />');
      i++;
      continue;
    }

    // Heading (# .. ####)
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1]!.length;
      const text = headingMatch[2]!;
      out.push(`<h${level} class="kai-md-h${level}">${formatInlineMarkdown(text)}</h${level}>`);
      i++;
      continue;
    }

    // Markdown Pipe Table
    if (
      trimmed.includes('|') &&
      i + 1 < lines.length &&
      isTableSeparatorLine(lines[i + 1] ?? '')
    ) {
      const headers = splitTableCells(line);
      i += 2; // Skip header & separator
      const rows: string[][] = [];
      while (i < lines.length) {
        const rowLine = (lines[i] ?? '').trim();
        if (!rowLine || !rowLine.includes('|')) break;
        rows.push(splitTableCells(rowLine));
        i++;
      }
      const thead = `<thead><tr>${headers
        .map((h) => `<th>${formatInlineMarkdown(h)}</th>`)
        .join('')}</tr></thead>`;
      const tbody = `<tbody>${rows
        .map(
          (r) =>
            `<tr>${headers
              .map((_, colIdx) => `<td>${formatInlineMarkdown(r[colIdx] ?? '')}</td>`)
              .join('')}</tr>`
        )
        .join('')}</tbody>`;
      out.push(`<div class="kai-md-table-wrap"><table class="kali-table">${thead}${tbody}</table></div>`);
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && (lines[i] ?? '').trim().startsWith('>')) {
        quoteLines.push((lines[i] ?? '').trim().replace(/^>\s?/, ''));
        i++;
      }
      out.push(
        `<blockquote class="kai-md-quote">${quoteLines
          .map((ql) => formatInlineMarkdown(ql))
          .join('<br />')}</blockquote>`
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i] ?? '')) {
        const itemText = (lines[i] ?? '').replace(/^\s*[-*+]\s+/, '');
        items.push(`<li>${formatInlineMarkdown(itemText)}</li>`);
        i++;
      }
      out.push(`<ul class="kai-md-ul">${items.join('')}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i] ?? '')) {
        const itemText = (lines[i] ?? '').replace(/^\s*\d+\.\s+/, '');
        items.push(`<li>${formatInlineMarkdown(itemText)}</li>`);
        i++;
      }
      out.push(`<ol class="kai-md-ol">${items.join('')}</ol>`);
      continue;
    }

    // Regular paragraph (collect consecutive plain lines)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i] ?? '';
      const curTrim = cur.trim();
      if (
        !curTrim ||
        /^(?:---+|\*\*\*+|___+)$/.test(curTrim) ||
        /^(#{1,4})\s+/.test(curTrim) ||
        curTrim.startsWith('>') ||
        /^\s*[-*+]\s+/.test(cur) ||
        /^\s*\d+\.\s+/.test(cur) ||
        (curTrim.includes('|') &&
          i + 1 < lines.length &&
          isTableSeparatorLine(lines[i + 1] ?? ''))
      ) {
        break;
      }
      paraLines.push(formatInlineMarkdown(cur));
      i++;
    }
    if (paraLines.length > 0) {
      out.push(`<p class="kai-md-p">${paraLines.join('<br />')}</p>`);
    } else {
      i++;
    }
  }

  return out.join('');
}

function renderMarkdownWithCodeFences(rawSegment: string, codeBlocks: string[]): string {
  const normalized = rawSegment.replace(/\r\n/g, '\n');
  const fenceRegex = /```([a-zA-Z0-9_+.-]*)[ \t]*\n([\s\S]*?)(?:```|$)/g;
  const htmlParts: string[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = fenceRegex.exec(normalized)) !== null) {
    if (match.index > lastIndex) {
      htmlParts.push(renderMarkdownBlocks(normalized.slice(lastIndex, match.index)));
    }

    const rawLang = (match[1] ?? '').trim();
    const displayLang = rawLang || 'shell';
    const rawCode = (match[2] ?? '').replace(/\n$/, '');
    const codeIdx = codeBlocks.length;
    codeBlocks.push(rawCode);

    htmlParts.push(`
      <div class="kai-code-block" data-code-idx="${codeIdx}">
        <div class="kai-code-header">
          <span class="kai-code-lang">${escapeHtml(displayLang)}</span>
          <div class="kai-code-actions">
            <button type="button" class="kai-code-btn" data-code-action="copy" data-code-idx="${codeIdx}" title="Copy code to clipboard">
              Copy
            </button>
            <button type="button" class="kai-code-btn kai-code-btn-run" data-code-action="run-terminal" data-code-idx="${codeIdx}" title="Execute snippet in QTerminal">
              &#9654; Run in QTerminal
            </button>
          </div>
        </div>
        <pre class="kai-code-pre selectable"><code>${escapeHtml(rawCode)}</code></pre>
      </div>
    `);

    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < normalized.length) {
    htmlParts.push(renderMarkdownBlocks(normalized.slice(lastIndex)));
  }

  return htmlParts.join('');
}

interface ThinkOrMarkdownSegment {
  kind: 'think' | 'markdown';
  content: string;
  closed: boolean;
}

function splitThinkSegments(fullText: string): ThinkOrMarkdownSegment[] {
  const segments: ThinkOrMarkdownSegment[] = [];
  const openTag = '<think>';
  const closeTag = '</think>';
  let cursor = 0;

  while (cursor < fullText.length) {
    const startIdx = fullText.indexOf(openTag, cursor);
    if (startIdx === -1) {
      segments.push({ kind: 'markdown', content: fullText.slice(cursor), closed: true });
      break;
    }

    if (startIdx > cursor) {
      segments.push({
        kind: 'markdown',
        content: fullText.slice(cursor, startIdx),
        closed: true,
      });
    }

    const bodyStart = startIdx + openTag.length;
    const endIdx = fullText.indexOf(closeTag, bodyStart);
    if (endIdx === -1) {
      segments.push({
        kind: 'think',
        content: fullText.slice(bodyStart),
        closed: false,
      });
      break;
    }

    segments.push({
      kind: 'think',
      content: fullText.slice(bodyStart, endIdx),
      closed: true,
    });
    cursor = endIdx + closeTag.length;
  }

  return segments;
}

function stripStreamingToolCallXml(raw: string, isStreaming: boolean): string {
  let cleaned = raw.replace(/<tool_call>[\s\S]*?<\/tool_call>/gi, '');
  if (isStreaming) {
    cleaned = cleaned.replace(/<tool_call>[\s\S]*$/i, '');
  }
  return cleaned;
}

function renderAssistantRichHtml(
  fullText: string,
  codeBlocksOut: string[],
  isStreaming: boolean
): string {
  codeBlocksOut.length = 0;
  const displaySource = stripStreamingToolCallXml(fullText, isStreaming);
  if (!displaySource.trim() && isStreaming) {
    return `<span class="kai-stream-cursor" aria-hidden="true"></span>`;
  }

  const segments = splitThinkSegments(displaySource);
  const parts: string[] = [];

  for (const seg of segments) {
    if (seg.kind === 'think') {
      const trimmedThink = seg.content.trim();
      if (!trimmedThink && seg.closed) continue;
      const openAttr = !seg.closed ? 'open' : '';
      const label = !seg.closed ? 'Reasoning in progress…' : 'Chain-of-Thought Reasoning';
      parts.push(`
        <details class="kai-think-block" ${openAttr}>
          <summary class="kai-think-summary">
            <span class="kai-think-dot ${!seg.closed ? 'is-streaming' : ''}"></span>
            <span>${label}</span>
            <span class="kai-think-tag">&lt;think&gt;</span>
          </summary>
          <div class="kai-think-body">${renderMarkdownBlocks(trimmedThink || '…')}</div>
        </details>
      `);
    } else if (seg.content.trim().length > 0) {
      parts.push(renderMarkdownWithCodeFences(seg.content, codeBlocksOut));
    }
  }

  if (isStreaming) {
    parts.push(`<span class="kai-stream-cursor" aria-hidden="true"></span>`);
  }

  return parts.join('');
}

// ---------------------------------------------------------------------------
// Formatting & Auto-Load Helpers
// ---------------------------------------------------------------------------

function formatMemoryMB(mb: number): string {
  if (!mb || mb <= 0) return '0 MB';
  if (mb >= 1024) {
    const gb = mb / 1024;
    return `${gb >= 10 ? gb.toFixed(0) : gb.toFixed(1)} GB`;
  }
  return `${Math.round(mb)} MB`;
}

function formatTimeHHMM(ts: number): string {
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return '';
  }
}

function compactJsonArgs(args: Record<string, unknown>, maxLen = 74): string {
  try {
    const raw = JSON.stringify(args ?? {});
    if (raw.length <= maxLen) return raw;
    return `${raw.slice(0, maxLen - 1)}…`;
  } catch {
    return '{}';
  }
}

function normalizeTerminalSnippet(rawCode: string): string {
  const lines = rawCode
    .split('\n')
    .map((l) => l.trimEnd())
    .filter((l) => l.trim().length > 0);
  if (lines.length === 0) return '';

  // Strip leading "$ " shell prompt markers if present on command lines
  const cleaned = lines.map((line) => {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('$ ')) {
      return trimmed.slice(2);
    }
    return line;
  });
  return cleaned.join('\n').trim();
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to hidden textarea copy
  }

  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    return true;
  } catch {
    return false;
  }
}

function pickBestAutoLoadModel(
  catalog: LocalModelSpec[],
  hw: WebGpuProbeInfo | null
): LocalModelSpec | null {
  if (catalog.length === 0) return null;

  const findId = (id: string): LocalModelSpec | undefined => catalog.find((m) => m.id === id);

  const hasHardwareWebGpu = Boolean(
    hw && hw.supported && hw.adapterFound && !hw.isFallbackAdapter
  );

  if (hasHardwareWebGpu) {
    if ((hw?.estimatedVramMB ?? 0) >= 1100) {
      const qwen05 = findId('webllm-qwen25-coder-0.5b');
      if (qwen05) return qwen05;
    }
    const smol360 = findId('webllm-smollm2-360m');
    if (smol360) return smol360;

    const anyWebGpu = catalog
      .filter((m) => m.engine === 'webllm-webgpu')
      .sort((a, b) => a.downloadSizeMB - b.downloadSizeMB)[0];
    if (anyWebGpu) return anyWebGpu;
  }

  // CPU-only or software WebGPU fallback -> ultra-light Wasm SIMD GGUF
  const smol135 = findId('gguf-smollm2-135m');
  if (smol135) return smol135;

  const anyGguf = catalog
    .filter((m) => m.engine === 'wllama-gguf')
    .sort((a, b) => a.downloadSizeMB - b.downloadSizeMB)[0];
  return anyGguf ?? catalog[0] ?? null;
}

function formatBackendShort(status: AiRuntimeStatus): string {
  if (status.computeBackendLabel && status.computeBackendLabel.trim()) {
    const lbl = status.computeBackendLabel.trim();
    if (lbl.length <= 24) return lbl;
  }
  if (status.activeEngine === 'webllm-webgpu') return 'WebGPU';
  if (status.activeEngine === 'wllama-gguf') {
    return status.gpuLayersOffloaded > 0 ? `GGUF • ${status.gpuLayersOffloaded}L GPU` : 'Wasm SIMD';
  }
  return 'Local';
}

// ---------------------------------------------------------------------------
// KaliAI WebGPU Application Definition
// ---------------------------------------------------------------------------

interface ExtendedAiAppHandle extends AppInstanceHandle {
  openFile?: (filePath: string) => void;
}

export const kaliAiApp: AppDefinition = {
  id: 'kali-ai',
  name: 'KaliAI WebGPU',
  genericName: 'Local WebGPU LLM Copilot & Autonomous RE Agent',
  description:
    '100% In-Browser WebGPU (MLC TVM) & llama.cpp v4 GGUF Local LLM Copilot with Autonomous OS, VFS, x86 VM & ELF Disassembly Agent Tools',
  categories: ['favorites', '07-reverse-engineering', '10-system-utilities'],
  iconSvg: KALI_AI_ICON_SVG,
  defaultWidth: 980,
  defaultHeight: 630,
  minWidth: 680,
  minHeight: 460,
  singleton: true,

  mount(ctx: AppLaunchContext): ExtendedAiAppHandle {
    const { os, container, setTitle } = ctx;

    let destroyed = false;
    let isGenerating = false;
    let pendingLoadModelId: string | null = null;
    let activeLoadPromise: Promise<void> | null = null;
    let activeAbortController: AbortController | null = null;
    let liveStreamingDecodeTokPerSec = 0;

    const cachedStatusMap = new Map<string, boolean>();
    const turnDomMap = new Map<string, HTMLElement>();

    // Sync selected engine tab with active loaded engine if one is already loaded
    const initialStatus = os.ai.getStatus();
    if (initialStatus.activeEngine) {
      sessionState.selectedEngine = initialStatus.activeEngine;
    }

    container.innerHTML = `
      <div class="kai-root" data-role="kai-root">
        <div class="kai-sidebar-backdrop" data-role="sidebar-backdrop"></div>

        <!-- Drag & Drop .gguf Overlay -->
        <div class="kai-drop-overlay" data-role="drop-overlay" hidden>
          <div class="kai-drop-overlay-title">Drop Local .GGUF Model File</div>
          <div class="kai-drop-overlay-sub">
            Streams weights directly into llama.cpp v4 (WebGPU Hybrid / Wasm 128-bit SIMD) — 100% offline in browser
          </div>
        </div>

        <!-- LEFT SIDEBAR (290px): Hardware WebGPU HUD & Local Model Manager -->
        <aside class="kai-sidebar" data-role="sidebar" aria-label="Hardware WebGPU HUD & Model Manager">
          <section class="kai-hw-card">
            <div class="kai-hw-header">
              <span class="kai-hw-heading">WebGPU &amp; Compute HUD</span>
              <button
                type="button"
                class="kai-hw-refresh-btn"
                data-action="refresh-probe"
                title="Re-probe WebGPU Adapter &amp; Wasm SIMD Capabilities"
                aria-label="Refresh Hardware Probe"
              >
                &#8635;
              </button>
            </div>

            <div class="kai-tier-row">
              <div class="kai-tier-pill" data-role="compute-tier-pill">
                <span class="kai-tier-dot"></span>
                <span data-role="compute-tier-text">PROBING WEBGPU…</span>
              </div>
            </div>

            <div class="kai-adapter-box" data-role="adapter-box">
              <div class="kai-adapter-vendor" data-role="adapter-vendor">Detecting GPU Adapter…</div>
              <div class="kai-adapter-desc" data-role="adapter-desc">Inspecting navigator.gpu &amp; WebAssembly SIMD</div>
              <div class="kai-cap-badges" data-role="cap-badges">
                <span class="kai-cap-badge" data-role="badge-f16">shader-f16</span>
                <span class="kai-cap-badge" data-role="badge-simd">Wasm SIMD</span>
                <span class="kai-cap-badge" data-role="badge-vram">VRAM --</span>
              </div>
            </div>

            <div class="kai-speedometer">
              <div class="kai-speed-cell" data-role="speed-decode-cell">
                <span class="kai-speed-label">Decode</span>
                <span class="kai-speed-val val-decode" data-role="speed-decode">-- tok/s</span>
              </div>
              <div class="kai-speed-cell">
                <span class="kai-speed-label">Prefill</span>
                <span class="kai-speed-val val-prefill" data-role="speed-prefill">-- tok/s</span>
              </div>
              <div class="kai-speed-cell">
                <span class="kai-speed-label">GPU Layers</span>
                <span class="kai-speed-val val-layers" data-role="speed-layers">--</span>
              </div>
            </div>
          </section>

          <!-- Engine Selector Tabs -->
          <div class="kai-engine-tabs" role="tablist" aria-label="Local Inference Engine">
            <button
              type="button"
              role="tab"
              class="kai-engine-tab"
              data-engine-tab="webllm-webgpu"
            >
              WebGPU (MLC TVM)
            </button>
            <button
              type="button"
              role="tab"
              class="kai-engine-tab"
              data-engine-tab="wllama-gguf"
            >
              GGUF (llama.cpp v4)
            </button>
          </div>

          <!-- Local .gguf File Loader & GPU Offload Controls (GGUF tab) -->
          <div class="kai-gguf-panel" data-role="gguf-panel" hidden>
            <button
              type="button"
              id="kali-ai-gguf-file-btn"
              class="kai-gguf-upload-btn"
              title="Pick a local .gguf quantized model file from your computer or drag &amp; drop anywhere"
            >
              &#128193; Load Local .gguf File
            </button>
            <input
              type="file"
              id="kali-ai-gguf-file-input"
              accept=".gguf,application/octet-stream"
              hidden
            />
            <div class="kai-gguf-layers-row">
              <label class="kai-gguf-layers-label" for="kali-ai-gpu-layers-select">Offload:</label>
              <select id="kali-ai-gpu-layers-select" class="kali-select kai-gguf-layers-select">
                <option value="99">Auto WebGPU (99 layers)</option>
                <option value="16">Hybrid (16 layers)</option>
                <option value="0">Pure Wasm SIMD CPU (0 layers)</option>
              </select>
            </div>
          </div>

          <!-- Filtered Model Catalog -->
          <div class="kai-catalog-list" data-role="catalog-list"></div>

          <!-- Live Download / Shader Compile Progress Drawer -->
          <div class="kai-progress-drawer" data-role="progress-drawer" hidden>
            <div class="kai-progress-head">
              <span class="kai-progress-stage" data-role="progress-stage">DOWNLOADING</span>
              <span class="kai-progress-pct" data-role="progress-pct">0%</span>
            </div>
            <div class="kai-progress-track" data-role="progress-track">
              <div class="kai-progress-fill" data-role="progress-fill" style="width: 0%;"></div>
            </div>
            <div class="kai-progress-text" data-role="progress-text">Initializing WebGPU shaders…</div>
          </div>

          <!-- VRAM & Cache Footer -->
          <div class="kai-sidebar-footer">
            <button
              type="button"
              id="kali-ai-unload-btn"
              class="kali-btn kali-btn-sm"
              title="Release loaded LLM weights &amp; WebGPU buffers from VRAM"
            >
              Unload VRAM
            </button>
            <button
              type="button"
              id="kali-ai-purge-cache-btn"
              class="kali-btn kali-btn-sm kali-btn-danger"
              title="Clear cached LLM shards from browser IndexedDB / Cache API"
            >
              Purge Cache
            </button>
          </div>
        </aside>

        <!-- RIGHT MAIN PANE: Streaming Chat & Autonomous OS / RE Agent Console -->
        <main class="kai-main">
          <!-- Top Action Toolbar -->
          <header class="kai-toolbar">
            <div class="kai-toolbar-left">
              <button
                type="button"
                id="kali-ai-sidebar-toggle"
                class="kai-icon-btn"
                title="Toggle Hardware WebGPU HUD &amp; Model Manager"
                aria-label="Toggle Sidebar"
              >
                &#9776;
              </button>

              <div class="kai-status-pill" id="kali-ai-model-status-pill" data-role="model-status-pill">
                <span class="kai-status-dot"></span>
                <span class="kai-status-label" data-role="model-status-text">
                  No model loaded — click Load or send a prompt to auto-load
                </span>
              </div>
            </div>

            <div class="kai-toolbar-right">
              <label
                class="kai-tools-switch ${sessionState.toolsEnabled ? 'is-enabled' : ''}"
                data-role="tools-switch-label"
                for="kali-ai-tools-toggle"
                title="Allow local LLM to invoke disassemble_binary, exec_wasm_shell, exec_x86_vm, inspect_packets, read_vfs_file &amp; write_vfs_file"
              >
                <input
                  type="checkbox"
                  id="kali-ai-tools-toggle"
                  class="kai-tools-checkbox"
                  ${sessionState.toolsEnabled ? 'checked' : ''}
                />
                <span class="kai-tools-track"><span class="kai-tools-thumb"></span></span>
                <span>OS Agent Tools</span>
              </label>

              <button
                type="button"
                id="kali-ai-stop-btn"
                class="kali-btn kali-btn-sm kali-btn-danger"
                hidden
              >
                &#9632; Stop
              </button>

              <button
                type="button"
                id="kali-ai-clear-btn"
                class="kali-btn kali-btn-sm"
                title="Clear conversation session"
              >
                Clear Session
              </button>
            </div>
          </header>

          <!-- Scrollable Messages & Welcome Mission Cards -->
          <div class="kai-messages" id="kali-ai-messages" data-role="messages"></div>

          <!-- Compact 1-Click Starter Strip when chat has messages -->
          <div class="kai-quick-strip" data-role="quick-strip" hidden>
            <span class="kai-quick-label">RE Missions:</span>
            ${STARTER_MISSIONS.map(
              (m) => `
                <button
                  type="button"
                  class="kai-quick-chip"
                  data-mission-id="${m.id}"
                  title="${escapeHtml(m.title)}"
                >
                  ${escapeHtml(m.shortLabel)}
                </button>
              `
            ).join('')}
          </div>

          <!-- Composer -->
          <footer class="kai-composer-wrap">
            <div class="kai-context-banner" data-role="context-banner" hidden>
              <span class="kai-context-text" data-role="context-text"></span>
              <button
                type="button"
                class="kai-context-clear"
                data-action="clear-context"
                title="Detach binary/system context"
              >
                &#10005; Detach
              </button>
            </div>

            <div class="kai-composer-row">
              <textarea
                id="kali-ai-input"
                class="kali-textarea kai-composer-input"
                rows="2"
                placeholder="Ask KaliAI to disassemble ELF binaries, audit mitigations, run shell commands, or analyze packets…"
              ></textarea>
              <button
                type="button"
                id="kali-ai-send-btn"
                class="kali-btn kali-btn-primary kai-send-btn"
              >
                Send &#9166;
              </button>
            </div>

            <div class="kai-composer-hints">
              <span>Enter to send &bull; Shift+Enter newline &bull; Drop .gguf anywhere</span>
              <span data-role="privacy-telemetry">100% Local In-Browser &bull; Zero External API Calls</span>
            </div>
          </footer>
        </main>
      </div>
    `;

    // Query key DOM references
    const rootEl = container.querySelector<HTMLElement>('[data-role="kai-root"]')!;
    const sidebarBackdropEl = container.querySelector<HTMLElement>('[data-role="sidebar-backdrop"]')!;
    const dropOverlayEl = container.querySelector<HTMLElement>('[data-role="drop-overlay"]')!;

    const tierPillEl = container.querySelector<HTMLElement>('[data-role="compute-tier-pill"]')!;
    const tierTextEl = container.querySelector<HTMLElement>('[data-role="compute-tier-text"]')!;
    const adapterBoxEl = container.querySelector<HTMLElement>('[data-role="adapter-box"]')!;
    const adapterVendorEl = container.querySelector<HTMLElement>('[data-role="adapter-vendor"]')!;
    const adapterDescEl = container.querySelector<HTMLElement>('[data-role="adapter-desc"]')!;
    const badgeF16El = container.querySelector<HTMLElement>('[data-role="badge-f16"]')!;
    const badgeSimdEl = container.querySelector<HTMLElement>('[data-role="badge-simd"]')!;
    const badgeVramEl = container.querySelector<HTMLElement>('[data-role="badge-vram"]')!;

    const speedDecodeCellEl = container.querySelector<HTMLElement>('[data-role="speed-decode-cell"]')!;
    const speedDecodeEl = container.querySelector<HTMLElement>('[data-role="speed-decode"]')!;
    const speedPrefillEl = container.querySelector<HTMLElement>('[data-role="speed-prefill"]')!;
    const speedLayersEl = container.querySelector<HTMLElement>('[data-role="speed-layers"]')!;

    const ggufPanelEl = container.querySelector<HTMLElement>('[data-role="gguf-panel"]')!;
    const ggufFileBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-gguf-file-btn')!;
    const ggufFileInputEl = container.querySelector<HTMLInputElement>('#kali-ai-gguf-file-input')!;
    const gpuLayersSelectEl = container.querySelector<HTMLSelectElement>('#kali-ai-gpu-layers-select')!;
    gpuLayersSelectEl.value = String(sessionState.selectedGpuLayers);

    const catalogListEl = container.querySelector<HTMLElement>('[data-role="catalog-list"]')!;
    const progressDrawerEl = container.querySelector<HTMLElement>('[data-role="progress-drawer"]')!;
    const progressStageEl = container.querySelector<HTMLElement>('[data-role="progress-stage"]')!;
    const progressPctEl = container.querySelector<HTMLElement>('[data-role="progress-pct"]')!;
    const progressTrackEl = container.querySelector<HTMLElement>('[data-role="progress-track"]')!;
    const progressFillEl = container.querySelector<HTMLElement>('[data-role="progress-fill"]')!;
    const progressTextEl = container.querySelector<HTMLElement>('[data-role="progress-text"]')!;

    const unloadBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-unload-btn')!;
    const purgeCacheBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-purge-cache-btn')!;

    const sidebarToggleBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-sidebar-toggle')!;
    const modelStatusPillEl = container.querySelector<HTMLElement>('#kali-ai-model-status-pill')!;
    const modelStatusTextEl = container.querySelector<HTMLElement>('[data-role="model-status-text"]')!;
    const toolsSwitchLabelEl = container.querySelector<HTMLElement>('[data-role="tools-switch-label"]')!;
    const toolsToggleInputEl = container.querySelector<HTMLInputElement>('#kali-ai-tools-toggle')!;
    const stopBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-stop-btn')!;
    const clearBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-clear-btn')!;

    const messagesEl = container.querySelector<HTMLElement>('#kali-ai-messages')!;
    const quickStripEl = container.querySelector<HTMLElement>('[data-role="quick-strip"]')!;
    const contextBannerEl = container.querySelector<HTMLElement>('[data-role="context-banner"]')!;
    const contextTextEl = container.querySelector<HTMLElement>('[data-role="context-text"]')!;
    const inputEl = container.querySelector<HTMLTextAreaElement>('#kali-ai-input')!;
    const sendBtnEl = container.querySelector<HTMLButtonElement>('#kali-ai-send-btn')!;

    // -----------------------------------------------------------------------
    // Responsive Sidebar Collapse & Hardware HUD Rendering
    // -----------------------------------------------------------------------

    function applyResponsiveLayout(width: number): void {
      const isNarrow = width > 0 && width < 760;
      rootEl.classList.toggle('is-narrow', isNarrow);
      const shouldCollapse =
        sessionState.sidebarCollapsedManual !== null
          ? sessionState.sidebarCollapsedManual
          : isNarrow;
      rootEl.classList.toggle('is-sidebar-collapsed', shouldCollapse);
    }

    function renderHardwareCard(hw: WebGpuProbeInfo | null): void {
      tierPillEl.classList.remove('tier-fp16', 'tier-fp32', 'tier-simd', 'tier-cpu');

      if (!hw) {
        tierTextEl.textContent = 'PROBING WEBGPU…';
        adapterVendorEl.textContent = 'Inspecting navigator.gpu…';
        adapterDescEl.textContent = 'Checking shader-f16, buffer limits & Wasm 128-bit SIMD';
        return;
      }

      if (hw.supported && hw.adapterFound && !hw.isFallbackAdapter && hw.hasShaderF16) {
        tierPillEl.classList.add('tier-fp16');
        tierTextEl.textContent = 'WEBGPU • FP16 SHADERS';
      } else if (hw.supported && hw.adapterFound && !hw.isFallbackAdapter) {
        tierPillEl.classList.add('tier-fp32');
        tierTextEl.textContent = 'WEBGPU • FP32';
      } else if (hw.wasmSimdSupported) {
        tierPillEl.classList.add('tier-simd');
        tierTextEl.textContent = hw.isFallbackAdapter
          ? 'WASM 128-BIT SIMD (SW GPU)'
          : 'WASM 128-BIT SIMD';
      } else {
        tierPillEl.classList.add('tier-cpu');
        tierTextEl.textContent = 'WASM SCALAR CPU';
      }

      const vendorParts = [
        hw.vendor && hw.vendor !== 'unknown' ? hw.vendor.toUpperCase() : '',
        hw.architecture && hw.architecture !== 'unknown' ? hw.architecture.toUpperCase() : '',
        hw.device && hw.device !== 'unknown' ? hw.device : '',
      ].filter(Boolean);

      adapterVendorEl.textContent =
        vendorParts.length > 0
          ? vendorParts.join(' • ')
          : hw.adapterFound
            ? 'WEBGPU GRAPHICS ADAPTER'
            : 'WASM32 CPU ENGINE';

      adapterDescEl.textContent = hw.description || hw.reason;
      adapterBoxEl.title = hw.reason;

      badgeF16El.textContent = hw.hasShaderF16 ? 'shader-f16 ✓' : 'shader-f16 ✕';
      badgeF16El.className = `kai-cap-badge ${hw.hasShaderF16 ? 'is-on' : ''}`;

      badgeSimdEl.textContent = hw.wasmSimdSupported ? 'Wasm SIMD ✓' : 'Wasm SIMD ✕';
      badgeSimdEl.className = `kai-cap-badge ${hw.wasmSimdSupported ? 'is-cyan' : ''}`;

      if (hw.adapterFound && hw.estimatedVramMB > 0) {
        badgeVramEl.textContent = `Buf ${formatMemoryMB(hw.maxBufferSizeMB)} / ~${formatMemoryMB(
          hw.estimatedVramMB
        )} VRAM`;
        badgeVramEl.className = 'kai-cap-badge is-blue';
      } else {
        badgeVramEl.textContent = hw.wasmThreadsSupported ? 'Wasm Threads ✓' : 'Wasm Heap RAM';
        badgeVramEl.className = 'kai-cap-badge';
      }
    }

    function renderSpeedometer(status: AiRuntimeStatus): void {
      const decodeRate =
        isGenerating && liveStreamingDecodeTokPerSec > 0
          ? liveStreamingDecodeTokPerSec
          : status.decodeTokensPerSec;

      speedDecodeEl.textContent = decodeRate > 0 ? `${decodeRate.toFixed(1)} tok/s` : '-- tok/s';
      speedDecodeCellEl.classList.toggle('is-live', isGenerating || status.state === 'generating');

      speedPrefillEl.textContent =
        status.prefillTokensPerSec > 0 ? `${Math.round(status.prefillTokensPerSec)} tok/s` : '-- tok/s';

      if (status.loadedModelId) {
        if (status.activeEngine === 'webllm-webgpu') {
          speedLayersEl.textContent =
            status.gpuLayersOffloaded > 0 ? `${status.gpuLayersOffloaded}L GPU` : '100% GPU';
        } else {
          speedLayersEl.textContent =
            status.gpuLayersOffloaded > 0 ? `${status.gpuLayersOffloaded}L GPU` : '0L SIMD';
        }
      } else {
        speedLayersEl.textContent =
          sessionState.selectedEngine === 'webllm-webgpu'
            ? 'WebGPU'
            : `${sessionState.selectedGpuLayers}L`;
      }
    }

    // -----------------------------------------------------------------------
    // Engine Tabs, Model Catalog & Live Progress Drawer
    // -----------------------------------------------------------------------

    async function refreshCacheBadges(): Promise<void> {
      const catalog = os.ai.getCatalog();
      await Promise.all(
        catalog.map(async (m) => {
          try {
            const cached = await os.ai.isModelCached(m.id);
            cachedStatusMap.set(m.id, cached);
          } catch {
            cachedStatusMap.set(m.id, false);
          }
        })
      );
      if (!destroyed) {
        renderCatalog();
      }
    }

    function renderEngineTabs(): void {
      container.querySelectorAll<HTMLButtonElement>('[data-engine-tab]').forEach((tabBtn) => {
        const engine = tabBtn.dataset.engineTab as LocalAiEngineKind;
        const active = engine === sessionState.selectedEngine;
        tabBtn.classList.toggle('is-active', active);
        tabBtn.setAttribute('aria-selected', String(active));
      });
      ggufPanelEl.hidden = sessionState.selectedEngine !== 'wllama-gguf';
    }

    function renderCatalog(): void {
      const status = os.ai.getStatus();
      const busyLoading = status.state === 'downloading' || status.state === 'loading';
      const models = os.ai
        .getCatalog()
        .filter((m) => m.engine === sessionState.selectedEngine);

      if (models.length === 0) {
        catalogListEl.innerHTML = `<div class="kai-catalog-empty">No models registered for this engine.</div>`;
        return;
      }

      catalogListEl.innerHTML = models
        .map((m) => {
          const isLoaded =
            status.loadedModelId === m.id &&
            (status.state === 'ready' || status.state === 'generating');
          const isThisLoading =
            busyLoading && (pendingLoadModelId === m.id || status.loadedModelId === m.id);
          const isCached = Boolean(cachedStatusMap.get(m.id)) || (isLoaded && status.cachedInBrowser);

          let btnLabel = 'Load Model';
          let btnClasses = 'kali-btn kali-btn-sm kai-load-btn';
          if (isLoaded) {
            btnLabel = 'Active ✓';
            btnClasses += ' is-loaded';
          } else if (isThisLoading) {
            btnLabel = `Loading (${Math.round(status.progressPct)}%)…`;
          } else {
            btnClasses += ' kali-btn-primary';
          }

          return `
            <div class="kai-model-card ${isLoaded ? 'is-active' : ''} ${
              isThisLoading ? 'is-loading' : ''
            }" data-card-model-id="${escapeHtml(m.id)}">
              <div class="kai-model-top">
                <div class="kai-model-title">${escapeHtml(m.label)}</div>
                ${isCached ? `<span class="kai-cached-pill">Cached</span>` : ''}
              </div>
              <div class="kai-model-meta">
                <span class="kai-model-stat kai-model-stat-quant">${escapeHtml(
                  `${m.params} • ${m.quantization}`
                )}</span>
                <span class="kai-model-stat">${m.downloadSizeMB} MB</span>
                <span class="kai-model-stat">VRAM ${m.vramRequiredMB} MB</span>
                ${
                  m.supportsAgentTools
                    ? `<span class="kai-model-stat kai-model-stat-tools">Tools</span>`
                    : ''
                }
              </div>
              <div class="kai-model-rec">${escapeHtml(m.recommendedFor)}</div>
              <div class="kai-model-actions">
                <button
                  type="button"
                  class="${btnClasses}"
                  data-model-id="${escapeHtml(m.id)}"
                  ${busyLoading || isLoaded ? 'disabled' : ''}
                >
                  ${escapeHtml(btnLabel)}
                </button>
              </div>
            </div>
          `;
        })
        .join('');
    }

    function renderRuntimeStatus(status: AiRuntimeStatus): void {
      renderSpeedometer(status);

      // Progress Drawer (downloading / loading / error)
      const isLoadingOrDownloading =
        status.state === 'downloading' || status.state === 'loading';
      const hasError = status.state === 'error' && Boolean(status.lastError);

      if (isLoadingOrDownloading) {
        const pct = Math.max(0, Math.min(100, status.progressPct || 0));
        progressDrawerEl.hidden = false;
        progressDrawerEl.classList.remove('is-error');
        progressTrackEl.hidden = false;
        progressStageEl.textContent =
          status.state === 'downloading' ? 'Fetching Weights' : 'Compiling Shaders';
        progressPctEl.textContent = `${Math.round(pct)}%`;
        progressFillEl.style.width = `${pct}%`;
        progressTextEl.textContent = status.progressText || 'Preparing WebGPU runtime…';
      } else if (hasError) {
        progressDrawerEl.hidden = false;
        progressDrawerEl.classList.add('is-error');
        progressTrackEl.hidden = true;
        progressStageEl.textContent = 'Runtime Error';
        progressPctEl.textContent = '';
        progressTextEl.textContent = status.lastError ?? 'Failed to initialize model';
      } else {
        progressDrawerEl.hidden = true;
        progressDrawerEl.classList.remove('is-error');
      }

      // Top Toolbar Status Pill & Window Title
      modelStatusPillEl.classList.remove('state-ready', 'state-busy', 'state-error');
      if (isLoadingOrDownloading || status.state === 'probing') {
        modelStatusPillEl.classList.add('state-busy');
        const pct = Math.round(Math.max(0, Math.min(100, status.progressPct || 0)));
        modelStatusTextEl.textContent = `${status.progressText || 'Loading model…'} (${pct}%)`;
        setTitle(`KaliAI WebGPU — Loading (${pct}%)`);
      } else if (status.state === 'generating' || isGenerating) {
        modelStatusPillEl.classList.add('state-busy');
        const lbl = status.loadedModelLabel || status.loadedModelId || 'Local Model';
        modelStatusTextEl.textContent = `Generating: ${lbl} (${formatBackendShort(status)})`;
        setTitle(`KaliAI WebGPU — ${lbl}`);
      } else if (status.loadedModelId && status.state === 'ready') {
        modelStatusPillEl.classList.add('state-ready');
        const lbl = status.loadedModelLabel || status.loadedModelId;
        modelStatusTextEl.textContent = `Ready: ${lbl} (${formatBackendShort(status)})`;
        setTitle(`KaliAI WebGPU — ${lbl}`);
      } else if (status.state === 'error') {
        modelStatusPillEl.classList.add('state-error');
        modelStatusTextEl.textContent = `Error: ${status.lastError || 'Check model configuration'}`;
        setTitle('KaliAI WebGPU');
      } else {
        modelStatusTextEl.textContent =
          'No model loaded — click Load or send a prompt to auto-load';
        setTitle('KaliAI WebGPU');
      }

      // Sync live auto-load banner inside any active streaming assistant turn
      if (isLoadingOrDownloading) {
        const pct = Math.max(0, Math.min(100, status.progressPct || 0));
        messagesEl
          .querySelectorAll<HTMLElement>('[data-role="autoload-banner"]:not([hidden])')
          .forEach((banner) => {
            const textNode = banner.querySelector<HTMLElement>('[data-role="autoload-text"]');
            const fillNode = banner.querySelector<HTMLElement>('[data-role="autoload-fill"]');
            if (textNode) {
              textNode.textContent = `${status.progressText || 'Loading weights & compiling shaders…'} (${Math.round(pct)}%)`;
            }
            if (fillNode) {
              fillNode.style.width = `${pct}%`;
            }
          });
      }

      // Buttons state
      const generatingNow = isGenerating || status.state === 'generating';
      stopBtnEl.hidden = !generatingNow;
      unloadBtnEl.disabled =
        !status.loadedModelId || isLoadingOrDownloading || generatingNow;
      purgeCacheBtnEl.disabled = isLoadingOrDownloading || generatingNow;
      ggufFileBtnEl.disabled = isLoadingOrDownloading || generatingNow;
      sendBtnEl.disabled = generatingNow;

      renderCatalog();
    }

    function renderContextBanner(): void {
      const ctxStr = sessionState.attachedSystemContext.trim();
      if (!ctxStr) {
        contextBannerEl.hidden = true;
        contextTextEl.textContent = '';
      } else {
        contextBannerEl.hidden = false;
        const oneLine = ctxStr.replace(/\s+/g, ' ').slice(0, 120);
        contextTextEl.textContent = `Attached OS/RE Context: ${oneLine}${
          ctxStr.length > 120 ? '…' : ''
        }`;
      }
    }

    function setToolsEnabled(enabled: boolean): void {
      sessionState.toolsEnabled = enabled;
      toolsToggleInputEl.checked = enabled;
      toolsSwitchLabelEl.classList.toggle('is-enabled', enabled);
    }

    // -----------------------------------------------------------------------
    // Chat Turn & Welcome Mission DOM Rendering
    // -----------------------------------------------------------------------

    function isNearBottom(): boolean {
      const threshold = 85;
      return (
        messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight <= threshold
      );
    }

    function scrollToBottom(force = false): void {
      if (force || isNearBottom()) {
        messagesEl.scrollTop = messagesEl.scrollHeight;
      }
    }

    function buildWelcomeMarkup(): string {
      return `
        <div class="kai-welcome" data-role="welcome-view">
          <div class="kai-welcome-hero">
            <div class="kai-welcome-icon">${KALI_AI_ICON_SVG}</div>
            <div class="kai-welcome-copy">
              <div class="kai-welcome-title-row">
                <h2 class="kai-welcome-title">KaliAI WebGPU Copilot &amp; Autonomous RE Agent</h2>
                <span class="kali-badge kali-badge-cyan">100% In-Browser</span>
              </div>
              <p class="kai-welcome-desc">
                Run quantized coding &amp; reasoning LLMs directly on your GPU via <strong>MLC WebGPU TVM</strong> or
                <strong>llama.cpp v4 GGUF (WebGPU + Wasm 128-bit SIMD)</strong>. With <strong>OS Agent Tools</strong> enabled,
                KaliAI autonomously disassembles ELF binaries, executes Wasm &amp; x86 Linux VM commands, reads VFS files, and inspects live packets.
              </p>
              <div class="kai-tools-roster">
                <span class="kai-tool-chip">disassemble_binary</span>
                <span class="kai-tool-chip">exec_wasm_shell</span>
                <span class="kai-tool-chip">exec_x86_vm</span>
                <span class="kai-tool-chip">inspect_packets</span>
                <span class="kai-tool-chip">read_vfs_file</span>
                <span class="kai-tool-chip">write_vfs_file</span>
              </div>
            </div>
          </div>

          <div class="kai-mission-heading">1-Click Reverse-Engineering &amp; Cyber Range Missions</div>
          <div class="kai-mission-grid">
            ${STARTER_MISSIONS.map(
              (m) => `
                <button
                  type="button"
                  class="kai-mission-card"
                  data-mission-id="${m.id}"
                >
                  <span class="kai-mission-tag">${escapeHtml(m.tag)}</span>
                  <span class="kai-mission-title">${escapeHtml(m.title)}</span>
                  <span class="kai-mission-sub">${escapeHtml(m.subtitle)}</span>
                </button>
              `
            ).join('')}
          </div>
        </div>
      `;
    }

    function buildToolTraceHtml(trace: StoredToolTrace): string {
      const argsCompact = compactJsonArgs(trace.args);
      const argsPretty = (() => {
        try {
          return JSON.stringify(trace.args ?? {}, null, 2);
        } catch {
          return '{}';
        }
      })();

      const statusHtml = trace.pending
        ? `<span class="kai-tool-status-running">-&gt; running…</span>`
        : trace.ok
          ? `<span class="kai-tool-status-ok">-&gt; ${Math.round(trace.durationMs)}ms OK</span>`
          : `<span class="kai-tool-status-err">-&gt; ${Math.round(trace.durationMs)}ms ERR</span>`;

      const stateClasses = trace.pending
        ? 'is-pending'
        : `is-done ${trace.ok ? 'is-ok' : 'is-err'}`;

      return `
        <details class="kai-tool-trace ${stateClasses}" data-trace-uid="${escapeHtml(trace.uid)}">
          <summary class="kai-tool-summary">
            <div class="kai-tool-sig">
              <span class="kai-tool-badge">[TOOL]</span>
              <span class="kai-tool-call-text">${escapeHtml(
                `${trace.tool}(${argsCompact})`
              )}</span>
            </div>
            <div class="kai-tool-result-meta">
              ${statusHtml}
              <span class="kai-tool-chevron">&#9656;</span>
            </div>
          </summary>
          <div class="kai-tool-body">
            <div class="kai-tool-section-head">
              <span>Arguments</span>
            </div>
            <pre class="kai-tool-pre">${escapeHtml(argsPretty)}</pre>
            <div class="kai-tool-section-head">
              <span>Tool Output</span>
              ${
                !trace.pending && trace.output
                  ? `<button type="button" class="kai-code-btn" data-trace-copy="${escapeHtml(
                      trace.uid
                    )}">Copy Output</button>`
                  : ''
              }
            </div>
            <pre class="kai-tool-pre">${escapeHtml(
              trace.pending ? 'Executing inside KaliWasm OS…' : trace.output || '(empty output)'
            )}</pre>
          </div>
        </details>
      `;
    }

    function buildTurnFooterHtml(turn: ChatTurn, liveRate = 0): string {
      if (turn.errorText && !turn.telemetry) {
        return `<span>Local inference stopped</span><span>100% Local In-Browser</span>`;
      }
      if (turn.isStreaming) {
        const ratePart = liveRate > 0 ? `${liveRate.toFixed(1)} tok/s • ` : '';
        return `<span class="kai-msg-telemetry-speed">${escapeHtml(
          `${ratePart}Streaming locally…`
        )}</span><span>100% Local In-Browser</span>`;
      }
      if (turn.telemetry) {
        const t = turn.telemetry;
        const speedStr =
          t.decodeTokensPerSec > 0 ? `${t.decodeTokensPerSec.toFixed(1)} tok/s` : 'Local';
        const tokStr = `${t.completionTokens} tokens`;
        const toolsStr =
          t.toolCallCount > 0
            ? ` • ${t.toolCallCount} tool call${t.toolCallCount > 1 ? 's' : ''}`
            : '';
        return `<span class="kai-msg-telemetry-speed">${escapeHtml(
          `${speedStr} • ${tokStr}${toolsStr}`
        )}</span><span>100% Local In-Browser</span>`;
      }
      return `<span>100% Local In-Browser</span>`;
    }

    function createTurnElement(turn: ChatTurn): HTMLElement {
      const article = document.createElement('article');
      article.className = `kai-msg ${
        turn.role === 'user' ? 'kai-msg-user' : 'kai-msg-assistant'
      }`;
      article.dataset.turnId = turn.id;

      if (turn.role === 'user') {
        article.innerHTML = `
          <div class="kai-msg-head">
            <span class="kai-msg-author">kali@operator</span>
            <span class="kai-msg-time">${escapeHtml(formatTimeHHMM(turn.timestamp))}</span>
          </div>
          <div class="kai-msg-body selectable"></div>
        `;
        article.querySelector<HTMLElement>('.kai-msg-body')!.textContent = turn.content;
      } else {
        const bodyHtml = renderAssistantRichHtml(
          turn.content,
          turn.codeBlocks,
          Boolean(turn.isStreaming)
        );
        const tracesHtml = turn.toolTraces.map((tr) => buildToolTraceHtml(tr)).join('');
        const errorHtml = turn.errorText
          ? `<div class="kai-msg-error" data-role="turn-error">${escapeHtml(turn.errorText)}</div>`
          : `<div class="kai-msg-error" data-role="turn-error" hidden></div>`;

        article.innerHTML = `
          <div class="kai-msg-head">
            <span class="kai-msg-author">
              <span>KaliAI Copilot</span>
              <span class="kai-msg-model-tag" data-role="turn-model-tag">${escapeHtml(
                turn.modelLabel || 'Local WebGPU / Wasm'
              )}</span>
            </span>
            <span class="kai-msg-time">${escapeHtml(formatTimeHHMM(turn.timestamp))}</span>
          </div>
          <div class="kai-autoload-banner" data-role="autoload-banner" ${
            turn.autoLoadLabel ? '' : 'hidden'
          }>
            <div data-role="autoload-text">${escapeHtml(turn.autoLoadLabel || '')}</div>
            <div class="kai-autoload-bar">
              <div class="kai-autoload-fill" data-role="autoload-fill" style="width: 4%;"></div>
            </div>
          </div>
          <div class="kai-tool-traces" data-role="tool-traces">${tracesHtml}</div>
          <div class="kai-msg-body selectable" data-role="turn-body">${bodyHtml}</div>
          ${errorHtml}
          <div class="kai-msg-telemetry" data-role="turn-footer">${buildTurnFooterHtml(turn)}</div>
        `;
      }

      turnDomMap.set(turn.id, article);
      return article;
    }

    function renderAllMessages(): void {
      turnDomMap.clear();
      messagesEl.innerHTML = '';

      if (sessionState.turns.length === 0) {
        messagesEl.innerHTML = buildWelcomeMarkup();
        quickStripEl.hidden = true;
        return;
      }

      quickStripEl.hidden = false;
      const frag = document.createDocumentFragment();
      for (const turn of sessionState.turns) {
        frag.appendChild(createTurnElement(turn));
      }
      messagesEl.appendChild(frag);
      scrollToBottom(true);
    }

    function appendTurnToDom(turn: ChatTurn): HTMLElement {
      const welcomeView = messagesEl.querySelector('[data-role="welcome-view"]');
      if (welcomeView) {
        welcomeView.remove();
      }
      quickStripEl.hidden = false;
      const el = createTurnElement(turn);
      messagesEl.appendChild(el);
      scrollToBottom(true);
      return el;
    }

    function updateAssistantTurnBody(turn: ChatTurn, liveRate = 0): void {
      const el = turnDomMap.get(turn.id);
      if (!el) return;
      const stickBottom = isNearBottom();

      const modelTagEl = el.querySelector<HTMLElement>('[data-role="turn-model-tag"]');
      if (modelTagEl && turn.modelLabel) {
        modelTagEl.textContent = turn.modelLabel;
      }

      const autoloadEl = el.querySelector<HTMLElement>('[data-role="autoload-banner"]');
      if (autoloadEl) {
        autoloadEl.hidden = !turn.autoLoadLabel;
      }

      const bodyEl = el.querySelector<HTMLElement>('[data-role="turn-body"]');
      if (bodyEl) {
        bodyEl.innerHTML = renderAssistantRichHtml(
          turn.content,
          turn.codeBlocks,
          Boolean(turn.isStreaming)
        );
      }

      const errEl = el.querySelector<HTMLElement>('[data-role="turn-error"]');
      if (errEl) {
        if (turn.errorText) {
          errEl.hidden = false;
          errEl.textContent = turn.errorText;
        } else {
          errEl.hidden = true;
          errEl.textContent = '';
        }
      }

      const footerEl = el.querySelector<HTMLElement>('[data-role="turn-footer"]');
      if (footerEl) {
        footerEl.innerHTML = buildTurnFooterHtml(turn, liveRate);
      }

      if (stickBottom) {
        scrollToBottom(true);
      }
    }

    function upsertTurnToolTraceDom(turn: ChatTurn, trace: StoredToolTrace): void {
      const el = turnDomMap.get(turn.id);
      if (!el) return;
      const stickBottom = isNearBottom();
      const tracesWrap = el.querySelector<HTMLElement>('[data-role="tool-traces"]');
      if (!tracesWrap) return;

      const existingNode = tracesWrap.querySelector<HTMLDetailsElement>(
        `[data-trace-uid="${CSS.escape(trace.uid)}"]`
      );
      const wasOpen = existingNode ? existingNode.open : false;

      const wrapper = document.createElement('div');
      wrapper.innerHTML = buildToolTraceHtml(trace).trim();
      const freshDetails = wrapper.firstElementChild as HTMLDetailsElement;
      if (wasOpen) {
        freshDetails.open = true;
      }

      if (existingNode) {
        existingNode.replaceWith(freshDetails);
      } else {
        tracesWrap.appendChild(freshDetails);
      }

      if (stickBottom) {
        scrollToBottom(true);
      }
    }

    // -----------------------------------------------------------------------
    // Model Loading, Local GGUF Ingestion & Smart Auto-Load Streaming
    // -----------------------------------------------------------------------

    async function loadCatalogModel(modelId: string): Promise<void> {
      const spec = os.ai.getCatalog().find((m) => m.id === modelId);
      if (spec) {
        sessionState.selectedEngine = spec.engine;
        renderEngineTabs();
      }

      pendingLoadModelId = modelId;
      renderCatalog();

      const loadJob = (async () => {
        try {
          const opts =
            spec?.engine === 'wllama-gguf'
              ? { gpuLayers: sessionState.selectedGpuLayers }
              : undefined;
          await os.ai.loadModel(modelId, opts);
          cachedStatusMap.set(modelId, true);
        } finally {
          pendingLoadModelId = null;
          activeLoadPromise = null;
          if (!destroyed) {
            renderRuntimeStatus(os.ai.getStatus());
            void refreshCacheBadges();
          }
        }
      })();

      activeLoadPromise = loadJob;
      return loadJob;
    }

    async function handleLocalGgufFile(file: File): Promise<void> {
      sessionState.selectedEngine = 'wllama-gguf';
      sessionState.userPickedEngineTab = true;
      renderEngineTabs();
      renderCatalog();

      const loadJob = (async () => {
        try {
          await os.ai.loadLocalGgufFile(file, {
            gpuLayers: sessionState.selectedGpuLayers,
          });
          if (!destroyed) {
            os.notify(
              'KaliAI Local GGUF Ready',
              `Loaded ${file.name} (${formatMemoryMB(file.size / 1048576)}) with ${
                sessionState.selectedGpuLayers
              } GPU offload layers.`,
              'success'
            );
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!destroyed) {
            os.notify('GGUF Load Failed', msg, 'error');
          }
        } finally {
          activeLoadPromise = null;
          if (!destroyed) {
            renderRuntimeStatus(os.ai.getStatus());
          }
        }
      })();

      activeLoadPromise = loadJob;
      await loadJob;
    }

    async function ensureModelLoadedForPrompt(assistantTurn: ChatTurn): Promise<boolean> {
      const curStatus = os.ai.getStatus();
      if (curStatus.loadedModelId && curStatus.state === 'ready') {
        return true;
      }

      // If a model load is already in flight, await it with live inline progress
      if (activeLoadPromise) {
        assistantTurn.autoLoadLabel =
          curStatus.progressText || 'Waiting for active model load to finish…';
        updateAssistantTurnBody(assistantTurn);
        await activeLoadPromise;
        assistantTurn.autoLoadLabel = undefined;
        updateAssistantTurnBody(assistantTurn);
        return Boolean(os.ai.getStatus().loadedModelId);
      }

      // Smart Auto-Load based on real WebGPU / Wasm SIMD hardware probe
      const hw = os.ai.getHardwareInfo() ?? (await os.ai.probeHardware());
      if (!destroyed) {
        renderHardwareCard(hw);
      }

      const catalog = os.ai.getCatalog();
      const chosen = pickBestAutoLoadModel(catalog, hw);
      if (!chosen) {
        assistantTurn.errorText = 'No local models found in catalog.';
        assistantTurn.isStreaming = false;
        updateAssistantTurnBody(assistantTurn);
        return false;
      }

      assistantTurn.modelLabel = chosen.label;
      assistantTurn.autoLoadLabel = `Auto-loading ${chosen.label} (${
        chosen.engine === 'webllm-webgpu' ? 'WebGPU' : 'Wasm SIMD'
      })…`;
      updateAssistantTurnBody(assistantTurn);

      await loadCatalogModel(chosen.id);

      assistantTurn.autoLoadLabel = undefined;
      const postStatus = os.ai.getStatus();
      assistantTurn.modelLabel = postStatus.loadedModelLabel || chosen.label;
      updateAssistantTurnBody(assistantTurn);
      return Boolean(postStatus.loadedModelId);
    }

    async function sendPrompt(rawPrompt: string): Promise<void> {
      const prompt = rawPrompt.trim();
      if (!prompt || isGenerating) return;

      inputEl.value = '';
      autoResizeTextarea();

      const userTurn: ChatTurn = {
        id: `turn-${nextTurnSeq++}`,
        role: 'user',
        content: prompt,
        timestamp: Date.now(),
        toolTraces: [],
        codeBlocks: [],
      };
      sessionState.turns.push(userTurn);
      appendTurnToDom(userTurn);

      const curStatus = os.ai.getStatus();
      const assistantTurn: ChatTurn = {
        id: `turn-${nextTurnSeq++}`,
        role: 'assistant',
        content: '',
        timestamp: Date.now(),
        modelLabel: curStatus.loadedModelLabel || 'Auto-Selecting Model…',
        toolTraces: [],
        codeBlocks: [],
        isStreaming: true,
      };
      sessionState.turns.push(assistantTurn);
      appendTurnToDom(assistantTurn);

      isGenerating = true;
      liveStreamingDecodeTokPerSec = 0;
      const abortCtrl = new AbortController();
      activeAbortController = abortCtrl;
      renderRuntimeStatus(os.ai.getStatus());

      let rafId: number | null = null;
      const flushStreamFrame = () => {
        rafId = null;
        if (destroyed) return;
        updateAssistantTurnBody(assistantTurn, liveStreamingDecodeTokPerSec);
        renderSpeedometer(os.ai.getStatus());
      };

      try {
        const modelReady = await ensureModelLoadedForPrompt(assistantTurn);
        if (!modelReady || abortCtrl.signal.aborted) {
          if (abortCtrl.signal.aborted) {
            assistantTurn.errorText = 'Generation stopped by operator.';
          }
          return;
        }

        const activeStatus = os.ai.getStatus();
        assistantTurn.modelLabel =
          activeStatus.loadedModelLabel || activeStatus.loadedModelId || 'KaliAI Local';
        updateAssistantTurnBody(assistantTurn);

        // Build chat history messages payload
        const chatMessages: AiChatMessage[] = [];
        if (sessionState.attachedSystemContext.trim()) {
          chatMessages.push({
            role: 'system',
            content: sessionState.attachedSystemContext.trim(),
          });
        }
        for (const t of sessionState.turns) {
          if (t.id === assistantTurn.id) continue;
          if (t.role === 'user' || (t.role === 'assistant' && t.content.trim().length > 0)) {
            chatMessages.push({
              role: t.role,
              content: t.content,
              timestamp: t.timestamp,
            });
          }
        }

        const completion = await os.ai.chatStream({
          messages: chatMessages,
          enableOsAgentTools: sessionState.toolsEnabled,
          signal: abortCtrl.signal,
          onToken: (_delta, fullText, liveTokPerSec) => {
            assistantTurn.content = fullText;
            if (liveTokPerSec > 0) {
              liveStreamingDecodeTokPerSec = liveTokPerSec;
            }
            if (rafId === null && !destroyed) {
              rafId = window.requestAnimationFrame(flushStreamFrame);
            }
          },
          onToolCallStart: (toolName, args) => {
            const trace: StoredToolTrace = {
              uid: `trace-${nextTraceSeq++}`,
              id: '',
              tool: toolName,
              args: args ?? {},
              output: '',
              durationMs: 0,
              ok: true,
              pending: true,
            };
            assistantTurn.toolTraces.push(trace);
            if (!destroyed) {
              upsertTurnToolTraceDom(assistantTurn, trace);
            }
          },
          onToolCallDone: (doneTrace: AiAgentToolCallTrace) => {
            let target = assistantTurn.toolTraces.find(
              (tr) => tr.pending && tr.tool === doneTrace.tool
            );
            if (!target) {
              target = {
                uid: `trace-${nextTraceSeq++}`,
                id: doneTrace.id,
                tool: doneTrace.tool,
                args: doneTrace.args,
                output: doneTrace.output,
                durationMs: doneTrace.durationMs,
                ok: doneTrace.ok,
                pending: false,
              };
              assistantTurn.toolTraces.push(target);
            } else {
              target.id = doneTrace.id;
              target.args = doneTrace.args;
              target.output = doneTrace.output;
              target.durationMs = doneTrace.durationMs;
              target.ok = doneTrace.ok;
              target.pending = false;
            }
            if (!destroyed) {
              upsertTurnToolTraceDom(assistantTurn, target);
            }
          },
        });

        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }

        if (
          typeof completion.text === 'string' &&
          (completion.text.length > 0 || completion.toolTraces.length > 0)
        ) {
          assistantTurn.content = completion.text;
        } else {
          assistantTurn.content = stripStreamingToolCallXml(assistantTurn.content, false);
        }

        // Reconcile any final toolTraces returned in completion result
        if (assistantTurn.toolTraces.length === 0 && completion.toolTraces.length > 0) {
          for (const tr of completion.toolTraces) {
            const stored: StoredToolTrace = {
              uid: `trace-${nextTraceSeq++}`,
              id: tr.id,
              tool: tr.tool,
              args: tr.args,
              output: tr.output,
              durationMs: tr.durationMs,
              ok: tr.ok,
              pending: false,
            };
            assistantTurn.toolTraces.push(stored);
            if (!destroyed) {
              upsertTurnToolTraceDom(assistantTurn, stored);
            }
          }
        }

        assistantTurn.telemetry = {
          decodeTokensPerSec:
            completion.decodeTokensPerSec || liveStreamingDecodeTokPerSec || 0,
          prefillTokensPerSec: completion.prefillTokensPerSec || 0,
          completionTokens: completion.completionTokens || 0,
          promptTokens: completion.promptTokens || 0,
          elapsedMs: completion.elapsedMs || 0,
          toolCallCount: Math.max(
            assistantTurn.toolTraces.length,
            completion.toolTraces.length
          ),
        };
      } catch (err) {
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
        const rawMsg = err instanceof Error ? err.message : String(err);
        const aborted =
          abortCtrl.signal.aborted || /abort|cancel|stopped/i.test(rawMsg);
        if (aborted) {
          if (!assistantTurn.content.trim()) {
            assistantTurn.errorText = 'Generation aborted.';
          }
        } else {
          assistantTurn.errorText = rawMsg;
        }
      } finally {
        assistantTurn.autoLoadLabel = undefined;
        assistantTurn.isStreaming = false;
        isGenerating = false;
        liveStreamingDecodeTokPerSec = 0;
        if (activeAbortController === abortCtrl) {
          activeAbortController = null;
        }
        // Mark any leftover pending tool trace as interrupted
        for (const tr of assistantTurn.toolTraces) {
          if (tr.pending) {
            tr.pending = false;
            tr.ok = false;
            tr.output = tr.output || 'Interrupted';
            if (!destroyed) {
              upsertTurnToolTraceDom(assistantTurn, tr);
            }
          }
        }
        if (!destroyed) {
          updateAssistantTurnBody(assistantTurn);
          renderRuntimeStatus(os.ai.getStatus());
        }
      }
    }

    // -----------------------------------------------------------------------
    // Cross-App Deep-Link Handler (ctx.args, CustomEvent & openFile)
    // -----------------------------------------------------------------------

    function handleIncomingDeepLink(args?: Record<string, unknown>): void {
      if (!args || destroyed) return;

      const ggufArg = args.ggufFile;
      if (ggufArg instanceof File) {
        void handleLocalGgufFile(ggufArg);
      } else if (typeof ggufArg === 'string' && ggufArg.trim()) {
        handleOpenVfsFile(ggufArg.trim());
      }

      const fileArg =
        typeof args.filePath === 'string'
          ? args.filePath
          : typeof args.path === 'string'
            ? args.path
            : '';
      if (fileArg && !args.prompt) {
        handleOpenVfsFile(fileArg);
      }

      const sysCtx =
        typeof args.systemContext === 'string' ? args.systemContext.trim() : '';
      const prompt = typeof args.prompt === 'string' ? args.prompt.trim() : '';
      const autoSend = Boolean(args.autoSend);

      if (typeof args.enableOsAgentTools === 'boolean') {
        setToolsEnabled(args.enableOsAgentTools);
      } else if (typeof args.enableTools === 'boolean') {
        setToolsEnabled(args.enableTools);
      }

      if (!prompt && !sysCtx) return;

      // Deduplicate dual openApp(args) + window CustomEvent('kali-ai:prompt') dispatch
      const sig = `${prompt}::${sysCtx}::${autoSend}`;
      const now = Date.now();
      if (sig === sessionState.lastExternalSig && now - sessionState.lastExternalAt < 1200) {
        return;
      }
      sessionState.lastExternalSig = sig;
      sessionState.lastExternalAt = now;

      if (sysCtx) {
        sessionState.attachedSystemContext = sysCtx;
        renderContextBanner();
      }

      if (prompt) {
        if (autoSend) {
          if (isGenerating) {
            os.ai.abortGeneration();
            activeAbortController?.abort();
          }
          // Defer one microtask if aborting an active stream
          window.setTimeout(() => {
            if (!destroyed) {
              void sendPrompt(prompt);
            }
          }, isGenerating ? 40 : 0);
        } else {
          inputEl.value = prompt;
          autoResizeTextarea();
          inputEl.focus();
        }
      }
    }

    function handleOpenVfsFile(vfsPath: string): void {
      if (vfsPath.toLowerCase().endsWith('.gguf')) {
        const bytes = os.kernel.readFileBytes(vfsPath);
        if (bytes) {
          const copy = new Uint8Array(bytes.byteLength);
          copy.set(bytes);
          const baseName = vfsPath.split('/').pop() || 'model.gguf';
          const file = new File([copy], baseName, { type: 'application/octet-stream' });
          void handleLocalGgufFile(file);
        } else {
          os.notify('GGUF Not Found', `Could not read ${vfsPath} from VFS.`, 'error');
        }
        return;
      }

      setToolsEnabled(true);
      const autoPrompt = `Analyze ${vfsPath} using your OS Agent tools (disassemble_binary if ELF/Wasm, or read_vfs_file if source/text) and summarize its purpose and security posture.`;
      void sendPrompt(autoPrompt);
    }

    // -----------------------------------------------------------------------
    // UI Event Listeners
    // -----------------------------------------------------------------------

    function autoResizeTextarea(): void {
      inputEl.style.height = 'auto';
      const next = Math.max(40, Math.min(136, inputEl.scrollHeight));
      inputEl.style.height = `${next}px`;
    }

    inputEl.addEventListener('input', autoResizeTextarea);

    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        void sendPrompt(inputEl.value);
      }
    });

    sendBtnEl.addEventListener('click', () => {
      void sendPrompt(inputEl.value);
    });

    sidebarToggleBtnEl.addEventListener('click', () => {
      const currentlyCollapsed = rootEl.classList.contains('is-sidebar-collapsed');
      sessionState.sidebarCollapsedManual = !currentlyCollapsed;
      rootEl.classList.toggle('is-sidebar-collapsed', !currentlyCollapsed);
    });

    sidebarBackdropEl.addEventListener('click', () => {
      sessionState.sidebarCollapsedManual = true;
      rootEl.classList.add('is-sidebar-collapsed');
    });

    container
      .querySelector<HTMLButtonElement>('[data-action="refresh-probe"]')!
      .addEventListener('click', () => {
        tierTextEl.textContent = 'RE-PROBING…';
        void os.ai.probeHardware(true).then((hw) => {
          if (!destroyed) renderHardwareCard(hw);
        });
      });

    // Engine Tabs
    container.querySelectorAll<HTMLButtonElement>('[data-engine-tab]').forEach((tabBtn) => {
      tabBtn.addEventListener('click', () => {
        const engine = tabBtn.dataset.engineTab as LocalAiEngineKind;
        sessionState.selectedEngine = engine;
        sessionState.userPickedEngineTab = true;
        renderEngineTabs();
        renderCatalog();
        renderSpeedometer(os.ai.getStatus());
      });
    });

    // Local .gguf File Picker & GPU Offload Layers
    ggufFileBtnEl.addEventListener('click', () => {
      ggufFileInputEl.value = '';
      ggufFileInputEl.click();
    });

    ggufFileInputEl.addEventListener('change', () => {
      const file = ggufFileInputEl.files?.[0];
      if (file) {
        void handleLocalGgufFile(file);
      }
    });

    gpuLayersSelectEl.addEventListener('change', () => {
      const parsed = Number.parseInt(gpuLayersSelectEl.value, 10);
      sessionState.selectedGpuLayers = Number.isFinite(parsed) ? parsed : 99;
      renderSpeedometer(os.ai.getStatus());
    });

    // Drag & Drop .gguf support across the KaliAI window
    let localDragDepth = 0;
    rootEl.addEventListener('dragenter', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      localDragDepth++;
      dropOverlayEl.hidden = false;
    });

    rootEl.addEventListener('dragover', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
    });

    rootEl.addEventListener('dragleave', (e) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      localDragDepth = Math.max(0, localDragDepth - 1);
      if (localDragDepth === 0) {
        dropOverlayEl.hidden = true;
      }
    });

    rootEl.addEventListener('drop', (e) => {
      localDragDepth = 0;
      dropOverlayEl.hidden = true;
      const files = Array.from(e.dataTransfer?.files ?? []);
      const ggufFile = files.find((f) => f.name.toLowerCase().endsWith('.gguf'));
      if (!ggufFile) return;

      e.preventDefault();
      e.stopPropagation();
      // Ensure desktop-level drop overlay is also dismissed if drag crossed desktop boundary
      document
        .querySelectorAll<HTMLElement>('#kali-drop-overlay, .kali-drop-overlay')
        .forEach((el) => {
          el.hidden = true;
        });
      void handleLocalGgufFile(ggufFile);
    });

    // Catalog Load Model click delegation
    catalogListEl.addEventListener('click', (e) => {
      const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-model-id]');
      if (!btn || btn.disabled) return;
      const modelId = btn.dataset.modelId;
      if (!modelId) return;
      void loadCatalogModel(modelId).catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (!destroyed) {
          os.notify('Model Load Error', msg, 'error');
        }
      });
    });

    // Unload VRAM & Purge Cache
    unloadBtnEl.addEventListener('click', () => {
      void os.ai.unloadModel().then(() => {
        if (!destroyed) {
          renderRuntimeStatus(os.ai.getStatus());
          os.notify('VRAM Released', 'Unloaded active local LLM weights from memory.', 'info');
        }
      });
    });

    purgeCacheBtnEl.addEventListener('click', () => {
      void os.ai.clearModelCache().then(() => {
        cachedStatusMap.clear();
        if (!destroyed) {
          renderRuntimeStatus(os.ai.getStatus());
          void refreshCacheBadges();
          os.notify(
            'Model Cache Purged',
            'Cleared cached WebGPU & GGUF model shards from browser storage.',
            'info'
          );
        }
      });
    });

    // Toolbar controls
    toolsToggleInputEl.addEventListener('change', () => {
      setToolsEnabled(toolsToggleInputEl.checked);
    });

    stopBtnEl.addEventListener('click', () => {
      os.ai.abortGeneration();
      activeAbortController?.abort();
    });

    clearBtnEl.addEventListener('click', () => {
      if (isGenerating) {
        os.ai.abortGeneration();
        activeAbortController?.abort();
      }
      sessionState.turns = [];
      sessionState.attachedSystemContext = '';
      renderContextBanner();
      renderAllMessages();
    });

    container
      .querySelector<HTMLButtonElement>('[data-action="clear-context"]')!
      .addEventListener('click', () => {
        sessionState.attachedSystemContext = '';
        renderContextBanner();
      });

    // Starter Mission clicks (both Welcome Cards & Quick Strip Chips)
    const triggerStarterMission = (missionId: string) => {
      const mission = STARTER_MISSIONS.find((m) => m.id === missionId);
      if (!mission || isGenerating) return;
      if (mission.forceToolsOn) {
        setToolsEnabled(true);
      }
      void sendPrompt(mission.prompt);
    };

    quickStripEl.addEventListener('click', (e) => {
      const chip = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-mission-id]');
      if (chip?.dataset.missionId) {
        triggerStarterMission(chip.dataset.missionId);
      }
    });

    // Messages area click delegation: Starter cards, Code Copy, Run in QTerminal, Tool Trace Copy
    messagesEl.addEventListener('click', (e) => {
      const target = e.target as HTMLElement;

      const missionBtn = target.closest<HTMLButtonElement>('[data-mission-id]');
      if (missionBtn?.dataset.missionId) {
        triggerStarterMission(missionBtn.dataset.missionId);
        return;
      }

      const codeBtn = target.closest<HTMLButtonElement>('[data-code-action]');
      if (codeBtn) {
        const action = codeBtn.dataset.codeAction;
        const idx = Number.parseInt(codeBtn.dataset.codeIdx ?? '-1', 10);
        const turnEl = codeBtn.closest<HTMLElement>('[data-turn-id]');
        const turn = sessionState.turns.find((t) => t.id === turnEl?.dataset.turnId);
        const rawCode = turn?.codeBlocks[idx];
        if (typeof rawCode !== 'string') return;

        if (action === 'copy') {
          void copyTextToClipboard(rawCode).then((ok) => {
            const orig = codeBtn.textContent;
            codeBtn.textContent = ok ? 'Copied ✓' : 'Failed';
            window.setTimeout(() => {
              codeBtn.textContent = orig;
            }, 1300);
          });
        } else if (action === 'run-terminal') {
          const cleanCmd = normalizeTerminalSnippet(rawCode);
          if (cleanCmd) {
            os.runInTerminal(cleanCmd);
            const orig = codeBtn.innerHTML;
            codeBtn.textContent = 'Sent to QTerminal ✓';
            window.setTimeout(() => {
              codeBtn.innerHTML = orig;
            }, 1400);
          }
        }
        return;
      }

      const traceCopyBtn = target.closest<HTMLButtonElement>('[data-trace-copy]');
      if (traceCopyBtn) {
        e.preventDefault();
        e.stopPropagation();
        const traceUid = traceCopyBtn.dataset.traceCopy;
        const turnEl = traceCopyBtn.closest<HTMLElement>('[data-turn-id]');
        const turn = sessionState.turns.find((t) => t.id === turnEl?.dataset.turnId);
        const trace = turn?.toolTraces.find((tr) => tr.uid === traceUid);
        if (trace) {
          void copyTextToClipboard(trace.output).then((ok) => {
            const orig = traceCopyBtn.textContent;
            traceCopyBtn.textContent = ok ? 'Copied ✓' : 'Failed';
            window.setTimeout(() => {
              traceCopyBtn.textContent = orig;
            }, 1200);
          });
        }
      }
    });

    // Global cross-app window event listener ('kali-ai:prompt')
    const onExternalPromptEvent = (ev: Event) => {
      const customEv = ev as CustomEvent<Record<string, unknown> | undefined>;
      if (customEv.detail) {
        handleIncomingDeepLink(customEv.detail);
      }
    };
    window.addEventListener('kali-ai:prompt', onExternalPromptEvent);

    // Subscribe to AI Runtime Status Updates
    const unsubStatus = os.ai.onStatusChange((status) => {
      if (destroyed) return;
      if (status.activeEngine && !sessionState.userPickedEngineTab) {
        sessionState.selectedEngine = status.activeEngine;
        renderEngineTabs();
      }
      renderRuntimeStatus(status);
    });

    // Initial Render & Async WebGPU Hardware Probe
    renderHardwareCard(os.ai.getHardwareInfo());
    renderEngineTabs();
    renderRuntimeStatus(initialStatus);
    renderContextBanner();
    renderAllMessages();
    applyResponsiveLayout(container.clientWidth || 980);

    void os.ai.probeHardware().then((hw) => {
      if (destroyed) return;
      renderHardwareCard(hw);
      if (!os.ai.getStatus().activeEngine && !sessionState.userPickedEngineTab) {
        sessionState.selectedEngine = hw.recommendedEngine;
        renderEngineTabs();
        renderCatalog();
        renderSpeedometer(os.ai.getStatus());
      }
    });

    void refreshCacheBadges();

    // Process launch args if opened via deep-link (e.g. from KaliRE or Thunar)
    if (ctx.args && Object.keys(ctx.args).length > 0) {
      handleIncomingDeepLink(ctx.args);
    }

    return {
      onFocus() {
        inputEl.focus();
      },
      onResize(width: number) {
        applyResponsiveLayout(width);
      },
      openFile(filePath: string) {
        handleOpenVfsFile(filePath);
      },
      destroy() {
        destroyed = true;
        unsubStatus();
        window.removeEventListener('kali-ai:prompt', onExternalPromptEvent);
      },
    };
  },
};
