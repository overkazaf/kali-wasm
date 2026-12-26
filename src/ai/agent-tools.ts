import type {
  AiAgentToolCallTrace,
  DisasmInstruction,
  HardwareVmClientInterface,
  KernelClientInterface,
  SecWasmClientInterface,
} from '../types/os';

export type OsAgentToolName = AiAgentToolCallTrace['tool'];

export interface OsAgentDependencies {
  kernel: KernelClientInterface;
  sec: SecWasmClientInterface;
  hwVm: HardwareVmClientInterface;
}

export interface ParsedAgentToolCall {
  name: OsAgentToolName;
  args: Record<string, unknown>;
  rawBlock: string;
}

export interface OsAgentToolSpec {
  name: OsAgentToolName;
  description: string;
  argsExample: Record<string, unknown>;
}

const VALID_TOOL_NAMES = new Set<OsAgentToolName>([
  'exec_wasm_shell',
  'exec_x86_vm',
  'disassemble_binary',
  'inspect_packets',
  'read_vfs_file',
  'write_vfs_file',
]);

export const OS_AGENT_TOOL_SPECS: OsAgentToolSpec[] = [
  {
    name: 'exec_wasm_shell',
    description:
      'Execute a shell command in the fast KaliWasm Microkernel VFS & POSIX shell (ls, cat, find, strings, sha256sum, nmap, curl, wasi-* binaries).',
    argsExample: { command: 'ls -la /opt/samples' },
  },
  {
    name: 'exec_x86_vm',
    description:
      'Execute a real Linux 6.8 x86 shell command inside the hardware v86 virtual machine (auto-boots VM if stopped).',
    argsExample: { command: 'uname -a && ip addr' },
  },
  {
    name: 'disassemble_binary',
    description:
      'Inspect & disassemble an ELF64/ELF32/WASM/RAW binary in VFS via SecWasm (format, arch, entryPoint, checksec, top 20 symbols, top 20 strings, and 45 instructions at symbol/main/entry).',
    argsExample: { path: '/opt/samples/vault_auth.elf', symbol: 'main' },
  },
  {
    name: 'inspect_packets',
    description:
      'Read captured network frames from KaliShark virtual NIC/router, optionally filtered by protocol or IP/port substring.',
    argsExample: { protocol: 'TCP', limit: 15 },
  },
  {
    name: 'read_vfs_file',
    description: 'Read a UTF-8 text file or script from the KaliWasm VFS (capped at 4,000 chars).',
    argsExample: { path: '/etc/hosts' },
  },
  {
    name: 'write_vfs_file',
    description: 'Write or create a text/script file in the KaliWasm VFS with executable permissions (0755).',
    argsExample: { path: '/tmp/analyze.sh', content: '#!/bin/sh\nls -la /opt/samples\n' },
  },
];

const OS_AGENT_SYSTEM_INSTRUCTIONS = `You are KaliAI, an autonomous local security, Linux diagnostics, and reverse-engineering assistant running natively inside KaliWasm OS.
You have direct access to 6 live OS tools. Whenever inspecting files, disassembling binaries, running commands, or checking network packets is helpful, emit a tool call using this EXACT XML tag format:

<tool_call>{"name":"disassemble_binary","args":{"path":"/opt/samples/vault_auth.elf"}}</tool_call>

Available Tools:
1. exec_wasm_shell — args: {"command": "<shell command>"}
   Runs a command in the KaliWasm VFS shell (fast POSIX tools, VFS inspection, nmap, curl, WASI tools).
2. exec_x86_vm — args: {"command": "<linux command>"}
   Runs a command inside the real x86 Linux 6.8 hardware VM (boots VM automatically if stopped).
3. disassemble_binary — args: {"path": "<vfs binary path>", "symbol": "<optional symbol or hex addr>"}
   Analyzes & disassembles ELF/WASM binaries (checksec, symbols, strings, 45 instructions at symbol/main/entry).
4. inspect_packets — args: {"protocol": "<optional protocol or IP filter>", "limit": 15}
   Reads recent network packets from the OS packet capture buffer.
5. read_vfs_file — args: {"path": "<vfs file path>"}
   Reads a text file from the VFS (up to 4,000 chars).
6. write_vfs_file — args: {"path": "<vfs file path>", "content": "<file text>"}
   Writes a text/script file into the VFS (mode 0755).

Rules for Tool Calling:
- Output valid JSON inside <tool_call>...</tool_call> with keys "name" and "args".
- Wait for <tool_result>...</tool_result> after emitting a <tool_call>; never fabricate command or disassembly outputs.
- Once you have enough information from <tool_result>, write a clear, accurate technical response without emitting further <tool_call> tags.`;

export function buildOsAgentSystemPrompt(existingSystemPrompt?: string): string {
  const base = (existingSystemPrompt ?? '').trim();
  if (!base) {
    return OS_AGENT_SYSTEM_INSTRUCTIONS;
  }
  if (base.includes('<tool_call>') && base.includes('disassemble_binary')) {
    return base;
  }
  return `${base}\n\n${OS_AGENT_SYSTEM_INSTRUCTIONS}`;
}

export function truncateOutput(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  const kept = text.slice(0, maxChars);
  return `${kept}\n...[truncated: showing ${maxChars} of ${text.length} chars]`;
}

function parseHexAddr(addr: string | undefined): number | null {
  if (!addr) return null;
  const cleaned = addr.trim().toLowerCase().replace(/^0x/, '');
  if (!cleaned || !/^[0-9a-f]+$/.test(cleaned)) return null;
  const parsed = Number.parseInt(cleaned, 16);
  return Number.isFinite(parsed) ? parsed : null;
}

function selectDisassemblyWindow(
  instructions: DisasmInstruction[],
  symbols: Array<{ name: string; addr: string }>,
  entryPoint: string,
  requestedSymbol?: string
): { startIdx: number; matchedLabel: string } {
  if (instructions.length === 0) {
    return { startIdx: 0, matchedLabel: 'none' };
  }

  const target = (requestedSymbol ?? '').trim();
  if (target) {
    const targetLower = target.toLowerCase();
    const targetAddr = parseHexAddr(target);

    // 1. Exact symbolLabel match on instructions
    const exactLabelIdx = instructions.findIndex(
      (ins) => ins.symbolLabel && ins.symbolLabel.toLowerCase() === targetLower
    );
    if (exactLabelIdx >= 0) {
      return { startIdx: exactLabelIdx, matchedLabel: instructions[exactLabelIdx]!.symbolLabel ?? target };
    }

    // 2. Direct instruction address match
    if (targetAddr !== null) {
      const addrIdx = instructions.findIndex((ins) => parseHexAddr(ins.addr) === targetAddr);
      if (addrIdx >= 0) {
        return { startIdx: addrIdx, matchedLabel: instructions[addrIdx]!.addr };
      }
    }

    // 3. Symbol table lookup (exact, then substring) -> map symbol address to instruction index
    const symMatch =
      symbols.find((s) => s.name.toLowerCase() === targetLower) ??
      symbols.find((s) => s.name.toLowerCase().includes(targetLower));
    if (symMatch) {
      const symAddr = parseHexAddr(symMatch.addr);
      if (symAddr !== null) {
        const idx = instructions.findIndex((ins) => {
          const insAddr = parseHexAddr(ins.addr);
          return insAddr !== null && insAddr >= symAddr;
        });
        if (idx >= 0) {
          return { startIdx: idx, matchedLabel: `${symMatch.name} @ ${symMatch.addr}` };
        }
      }
    }

    // 4. Substring symbolLabel match on instructions
    const subLabelIdx = instructions.findIndex(
      (ins) => ins.symbolLabel && ins.symbolLabel.toLowerCase().includes(targetLower)
    );
    if (subLabelIdx >= 0) {
      return { startIdx: subLabelIdx, matchedLabel: instructions[subLabelIdx]!.symbolLabel ?? target };
    }
  }

  // Default when no symbol specified (or requested symbol not found): prefer 'main', then entryPoint, then 0
  const mainLabelIdx = instructions.findIndex(
    (ins) => ins.symbolLabel === 'main' || ins.symbolLabel === '_main'
  );
  if (mainLabelIdx >= 0) {
    return { startIdx: mainLabelIdx, matchedLabel: 'main' };
  }

  const mainSym = symbols.find((s) => s.name === 'main' || s.name === '_main');
  if (mainSym) {
    const mainAddr = parseHexAddr(mainSym.addr);
    if (mainAddr !== null) {
      const idx = instructions.findIndex((ins) => parseHexAddr(ins.addr) === mainAddr);
      if (idx >= 0) {
        return { startIdx: idx, matchedLabel: `main @ ${mainSym.addr}` };
      }
    }
  }

  const entryAddr = parseHexAddr(entryPoint);
  if (entryAddr !== null) {
    const entryIdx = instructions.findIndex((ins) => parseHexAddr(ins.addr) === entryAddr);
    if (entryIdx >= 0) {
      return { startIdx: entryIdx, matchedLabel: `entryPoint @ ${entryPoint}` };
    }
  }

  return {
    startIdx: 0,
    matchedLabel: instructions[0]?.symbolLabel ?? instructions[0]?.addr ?? 'start',
  };
}

let traceSeq = 0;

function nextTraceId(tool: OsAgentToolName): string {
  traceSeq += 1;
  return `tool-${tool}-${Date.now()}-${traceSeq}`;
}

function ensureParentDir(kernel: KernelClientInterface, filePath: string): void {
  const normalized = filePath.trim();
  const lastSlash = normalized.lastIndexOf('/');
  if (lastSlash <= 0) return;
  const parent = normalized.slice(0, lastSlash);
  if (!kernel.stat(parent)) {
    const segments = parent.split('/').filter(Boolean);
    let cur = '';
    for (const seg of segments) {
      cur += `/${seg}`;
      if (!kernel.stat(cur)) {
        kernel.mkdir(cur);
      }
    }
  }
}

export async function executeOsAgentTool(
  tool: OsAgentToolName,
  args: Record<string, unknown>,
  deps: OsAgentDependencies
): Promise<AiAgentToolCallTrace> {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const id = nextTraceId(tool);

  try {
    switch (tool) {
      case 'exec_wasm_shell': {
        const command = String(args.command ?? args.cmd ?? '').trim();
        if (!command) {
          return {
            id,
            tool,
            args,
            output: 'Error: Missing required string argument "command".',
            durationMs: 0,
            ok: false,
          };
        }
        const res = await deps.kernel.exec(command, 'ai-agent');
        const parts: string[] = [`$ ${command}`, `[exit=${res.exitCode} cwd=${res.cwd} user=${res.user}]`];
        if (res.stdout) {
          parts.push(`--- stdout ---\n${res.stdout.trimEnd()}`);
        }
        if (res.stderr) {
          parts.push(`--- stderr ---\n${res.stderr.trimEnd()}`);
        }
        if (!res.stdout && !res.stderr) {
          parts.push('(no output)');
        }
        const output = truncateOutput(parts.join('\n'), 3500);
        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        return {
          id,
          tool,
          args,
          output,
          durationMs: Math.max(1, elapsed),
          ok: res.exitCode === 0,
        };
      }

      case 'exec_x86_vm': {
        const command = String(args.command ?? args.cmd ?? '').trim();
        if (!command) {
          return {
            id,
            tool,
            args,
            output: 'Error: Missing required string argument "command".',
            durationMs: 0,
            ok: false,
          };
        }
        let bootNote = '';
        if (deps.hwVm.state !== 'running') {
          await deps.hwVm.boot();
          bootNote = '[x86 Hardware Linux 6.8 VM auto-booted]\n';
        }
        const vmOutput = await deps.hwVm.execCommand(command, 15000);
        const combined = `${bootNote}$ ${command}\n${vmOutput || '(no serial output)'}`;
        const output = truncateOutput(combined, 3500);
        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        return {
          id,
          tool,
          args,
          output,
          durationMs: Math.max(1, elapsed),
          ok: true,
        };
      }

      case 'disassemble_binary': {
        const path = String(args.path ?? args.file ?? '').trim();
        const symbol = args.symbol !== undefined && args.symbol !== null ? String(args.symbol).trim() : undefined;
        if (!path) {
          return {
            id,
            tool,
            args,
            output: 'Error: Missing required string argument "path".',
            durationMs: 0,
            ok: false,
          };
        }
        const bytes = deps.kernel.readFileBytes(path);
        if (!bytes || bytes.length === 0) {
          const elapsed = Math.round(
            (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
          );
          return {
            id,
            tool,
            args,
            output: `Error: Binary file not found or empty in VFS: ${path}`,
            durationMs: Math.max(1, elapsed),
            ok: false,
          };
        }

        const report = deps.sec.analyzeBinary(bytes, path);
        const lines: string[] = [];
        lines.push(
          `Binary: ${path} (${report.fileSize} bytes) | Format: ${report.format} | Arch: ${report.arch} (${report.endian}) | Entry: ${report.entryPoint} | Entropy: ${report.overallEntropy.toFixed(2)}`
        );
        lines.push(`SHA256: ${report.hashes.sha256} | MD5: ${report.hashes.md5}`);
        lines.push(
          `Checksec: NX=${report.checksec.nx} | PIE=${report.checksec.pie} | Canary=${report.checksec.canary} | RELRO=${report.checksec.relro} | Stripped=${report.checksec.stripped}`
        );

        if (report.wasmInfo) {
          lines.push(
            `Wasm: v${report.wasmInfo.version}, functions=${report.wasmInfo.functionCount}, exports=[${report.wasmInfo.exports.slice(0, 12).join(', ')}]`
          );
        }

        const topSymbols = report.symbols.slice(0, 20);
        if (topSymbols.length > 0) {
          lines.push(
            `Symbols (${topSymbols.length}/${report.symbols.length}): ` +
              topSymbols.map((s) => `${s.name}@${s.addr}(${s.kind})`).join(', ')
          );
        } else {
          lines.push('Symbols: (none / stripped)');
        }

        const topStrings = report.strings.slice(0, 20);
        if (topStrings.length > 0) {
          lines.push(`Strings (top ${topStrings.length}/${report.strings.length}):`);
          for (const st of topStrings) {
            const cleanVal = st.value.replace(/\s+/g, ' ').slice(0, 90);
            lines.push(`  ${st.addr} [${st.section}] "${cleanVal}"`);
          }
        }

        const { startIdx, matchedLabel } = selectDisassemblyWindow(
          report.instructions,
          report.symbols,
          report.entryPoint,
          symbol
        );
        const windowIns = report.instructions.slice(startIdx, startIdx + 45);
        lines.push(
          `Disassembly (${windowIns.length} instructions starting at ${matchedLabel}${
            symbol ? ` [query="${symbol}"]` : ''
          }):`
        );
        for (const ins of windowIns) {
          if (ins.symbolLabel) {
            lines.push(`<${ins.symbolLabel}>:`);
          }
          const hexCol = ins.bytesHex.padEnd(16, ' ');
          const mnemCol = ins.mnemonic.padEnd(7, ' ');
          const commentSuffix = ins.comment ? `  ; ${ins.comment}` : '';
          lines.push(`  ${ins.addr}: ${hexCol} ${mnemCol} ${ins.operands}${commentSuffix}`);
        }

        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        return {
          id,
          tool,
          args,
          output: lines.join('\n'),
          durationMs: Math.max(1, elapsed),
          ok: true,
        };
      }

      case 'inspect_packets': {
        const filterStr =
          args.protocol !== undefined && args.protocol !== null ? String(args.protocol).trim() : '';
        const rawLimit = Number(args.limit);
        const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(50, Math.floor(rawLimit)) : 15;

        const allPackets = deps.kernel.getPackets();
        const needle = filterStr.toLowerCase();
        const filtered =
          !needle || needle === 'all' || needle === '*'
            ? allPackets
            : allPackets.filter(
                (p) =>
                  p.protocol.toLowerCase().includes(needle) ||
                  p.srcIp.toLowerCase().includes(needle) ||
                  p.dstIp.toLowerCase().includes(needle) ||
                  `${p.srcIp}:${p.srcPort}`.toLowerCase().includes(needle) ||
                  `${p.dstIp}:${p.dstPort}`.toLowerCase().includes(needle) ||
                  p.info.toLowerCase().includes(needle)
              );

        const slice = filtered.slice(-limit);
        let output: string;
        if (slice.length === 0) {
          output = `Packets: 0 matching frames (total captured=${allPackets.length}${
            filterStr ? `, filter="${filterStr}"` : ''
          }).`;
        } else {
          const header = `Packets: showing latest ${slice.length} of ${filtered.length} matching frames (total captured=${allPackets.length}):`;
          const rows = slice.map((pkt) => {
            const src = pkt.srcPort ? `${pkt.srcIp}:${pkt.srcPort}` : pkt.srcIp;
            const dst = pkt.dstPort ? `${pkt.dstIp}:${pkt.dstPort}` : pkt.dstIp;
            const ts = Number.isFinite(pkt.timestamp) ? pkt.timestamp.toFixed(3) : String(pkt.timestamp);
            return `  #${pkt.id} [${ts}s] ${src} -> ${dst} [${pkt.protocol}] (${pkt.length}B) ${pkt.info}`;
          });
          output = truncateOutput([header, ...rows].join('\n'), 3500);
        }

        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        return {
          id,
          tool,
          args,
          output,
          durationMs: Math.max(1, elapsed),
          ok: true,
        };
      }

      case 'read_vfs_file': {
        const path = String(args.path ?? args.file ?? '').trim();
        if (!path) {
          return {
            id,
            tool,
            args,
            output: 'Error: Missing required string argument "path".',
            durationMs: 0,
            ok: false,
          };
        }
        const entry = deps.kernel.stat(path);
        if (!entry) {
          const elapsed = Math.round(
            (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
          );
          return {
            id,
            tool,
            args,
            output: `Error: File does not exist in VFS: ${path}`,
            durationMs: Math.max(1, elapsed),
            ok: false,
          };
        }
        if (entry.kind === 'dir') {
          const items = deps.kernel.listDir(path);
          const listing = items
            .map((it) => `${it.modeStr} ${it.size.toString().padStart(8)} ${it.name}${it.kind === 'dir' ? '/' : ''}`)
            .join('\n');
          const elapsed = Math.round(
            (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
          );
          return {
            id,
            tool,
            args,
            output: truncateOutput(`Directory ${path} (${items.length} entries):\n${listing}`, 4000),
            durationMs: Math.max(1, elapsed),
            ok: true,
          };
        }

        const content = deps.kernel.readFileText(path);
        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        if (content === null) {
          return {
            id,
            tool,
            args,
            output: entry.isBinary
              ? `File ${path} (${entry.size} bytes) is a binary file. Use disassemble_binary or exec_wasm_shell with strings/xxd.`
              : `Error: Unable to read text from ${path}.`,
            durationMs: Math.max(1, elapsed),
            ok: false,
          };
        }
        return {
          id,
          tool,
          args,
          output: truncateOutput(content, 4000),
          durationMs: Math.max(1, elapsed),
          ok: true,
        };
      }

      case 'write_vfs_file': {
        const path = String(args.path ?? args.file ?? '').trim();
        const content = typeof args.content === 'string' ? args.content : String(args.content ?? '');
        if (!path) {
          return {
            id,
            tool,
            args,
            output: 'Error: Missing required string argument "path".',
            durationMs: 0,
            ok: false,
          };
        }
        ensureParentDir(deps.kernel, path);
        const written = deps.kernel.writeFileText(path, content, 0o755);
        const elapsed = Math.round(
          (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
        );
        return {
          id,
          tool,
          args,
          output: written
            ? `Wrote ${content.length} chars to ${path} (mode 0755).`
            : `Error: Failed to write file ${path} in VFS.`,
          durationMs: Math.max(1, elapsed),
          ok: written,
        };
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const elapsed = Math.round(
      (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt
    );
    return {
      id,
      tool,
      args,
      output: `Tool execution error (${tool}): ${msg}`,
      durationMs: Math.max(1, elapsed),
      ok: false,
    };
  }
}

function tryParseToolJson(rawJson: string, rawBlock: string): ParsedAgentToolCall | null {
  const trimmed = rawJson.trim();
  if (!trimmed) return null;

  let candidate = trimmed;
  // Strip inner markdown code fences if a model wrapped JSON inside <tool_call>```json ... ```</tool_call>
  const innerFence = candidate.match(/^```(?:json|tool_call)?\s*([\s\S]*?)\s*```$/i);
  if (innerFence?.[1]) {
    candidate = innerFence[1].trim();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(candidate);
  } catch {
    // Attempt extracting first balanced {...} JSON object inside candidate
    const firstBrace = candidate.indexOf('{');
    const lastBrace = candidate.lastIndexOf('}');
    if (firstBrace >= 0 && lastBrace > firstBrace) {
      try {
        parsed = JSON.parse(candidate.slice(firstBrace, lastBrace + 1));
      } catch {
        return null;
      }
    } else {
      return null;
    }
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  const obj = parsed as Record<string, unknown>;
  const rawName =
    typeof obj.name === 'string'
      ? obj.name
      : typeof obj.tool === 'string'
        ? obj.tool
        : typeof (obj.function as { name?: unknown } | undefined)?.name === 'string'
          ? String((obj.function as { name: string }).name)
          : '';
  const cleanName = rawName.trim() as OsAgentToolName;
  if (!VALID_TOOL_NAMES.has(cleanName)) {
    return null;
  }

  let rawArgs: unknown =
    obj.args ??
    obj.arguments ??
    obj.parameters ??
    (obj.function as { arguments?: unknown } | undefined)?.arguments ??
    {};

  if (typeof rawArgs === 'string') {
    try {
      rawArgs = JSON.parse(rawArgs);
    } catch {
      rawArgs = {};
    }
  }

  const args =
    rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
      ? (rawArgs as Record<string, unknown>)
      : {};

  return {
    name: cleanName,
    args,
    rawBlock,
  };
}

export function parseAgentToolCalls(assistantText: string): ParsedAgentToolCall[] {
  if (!assistantText) return [];

  // Strip closed <think>...</think> blocks first so reasoning models mentioning example
  // <tool_call> tags inside chain-of-thought do not trigger unintended tool executions.
  const withoutClosedThink = assistantText.replace(/<think>[\s\S]*?<\/think>/gi, '');
  const scanTarget = withoutClosedThink.includes('<tool_call') || withoutClosedThink.includes('```')
    ? withoutClosedThink
    : assistantText;

  const calls: ParsedAgentToolCall[] = [];
  const seenBlocks = new Set<string>();

  // 1. Primary format: <tool_call>...</tool_call>
  const xmlRegex = /<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/gi;
  let match: RegExpExecArray | null;
  while ((match = xmlRegex.exec(scanTarget)) !== null) {
    const parsed = tryParseToolJson(match[1] ?? '', match[0]);
    if (parsed) {
      const sig = `${parsed.name}:${JSON.stringify(parsed.args)}`;
      if (!seenBlocks.has(sig)) {
        seenBlocks.add(sig);
        calls.push(parsed);
      }
    }
  }

  // 2. Unclosed <tool_call>{...} at end of response (e.g. model hit EOS right after JSON brace)
  if (calls.length === 0) {
    const unclosedMatch = scanTarget.match(/<tool_call>\s*(\{[\s\S]*\})\s*$/i);
    if (unclosedMatch?.[1]) {
      const parsed = tryParseToolJson(unclosedMatch[1], unclosedMatch[0]);
      if (parsed) {
        calls.push(parsed);
      }
    }
  }

  // 3. Fallback: fenced ```tool_call or ```json block containing a valid KaliAI tool object
  if (calls.length === 0) {
    const fenceRegex = /```(?:tool_call|json)\s*([\s\S]*?)\s*```/gi;
    while ((match = fenceRegex.exec(scanTarget)) !== null) {
      const parsed = tryParseToolJson(match[1] ?? '', match[0]);
      if (parsed) {
        const sig = `${parsed.name}:${JSON.stringify(parsed.args)}`;
        if (!seenBlocks.has(sig)) {
          seenBlocks.add(sig);
          calls.push(parsed);
        }
      }
    }
  }

  return calls;
}

export function stripToolCallsFromText(text: string): string {
  return text
    .replace(/<tool_call>[\s\S]*?<\/tool_call>/gi, '')
    .replace(/<tool_call>\s*\{[\s\S]*\}\s*$/gi, '')
    .trim();
}
