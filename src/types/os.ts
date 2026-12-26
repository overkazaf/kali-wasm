export type VfsNodeKind = 'file' | 'dir' | 'symlink' | 'device' | 'proc';

export interface VfsEntry {
  name: string;
  path: string;
  kind: VfsNodeKind;
  size: number;
  mode: number;
  modeStr: string;
  uid: number;
  gid: number;
  owner: string;
  group: string;
  inode: number;
  mtime: number;
  isBinary: boolean;
  symlinkTarget?: string;
}

export interface ProcessInfo {
  pid: number;
  ppid: number;
  user: string;
  uid: number;
  state: 'R' | 'S' | 'Z';
  cpuPct: number;
  memKb: number;
  tty: string;
  startTime: string;
  command: string;
}

export interface PacketLayerField {
  label: string;
  value: string;
}

export interface PacketLayer {
  name: string;
  summary: string;
  fields: PacketLayerField[];
}

export type PacketProtocol =
  | 'ARP'
  | 'ICMP'
  | 'TCP'
  | 'UDP'
  | 'DNS'
  | 'HTTP'
  | 'DHCP'
  | 'SSH'
  | 'SMB'
  | 'REDIS'
  | 'SQLI'
  | 'VAULT';

export interface NetPacket {
  id: number;
  timestamp: number;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: PacketProtocol;
  length: number;
  info: string;
  hexBytes: string;
  layers: PacketLayer[];
}

export type AppId =
  | 'qterminal'
  | 'thunar'
  | 'mousepad'
  | 'task-manager'
  | 'kali-re'
  | 'kali-shark'
  | 'zenmap'
  | 'web-proxy'
  | 'cyber-crypt'
  | 'linux-vm'
  | 'net-hub'
  | 'kali-ai';

export type DesktopActionEvent =
  | { type: 'clear' }
  | { type: 'toggle-undercover' }
  | { type: 'open-app'; appId: AppId; args?: Record<string, unknown> }
  | {
      type: 'run-wasi';
      wasmPath: string;
      args: string[];
      cwd: string;
      env: Record<string, string>;
      stdin: string;
    }
  | {
      type: 'fetch-external';
      url: string;
      method: string;
      headers: Record<string, string>;
      body?: string;
    };

export interface ShellExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  cwd: string;
  user: string;
  uid: number;
  hostname: string;
  packetsEmitted: number;
  actions?: DesktopActionEvent[];
}

export interface CyberPortInfo {
  port: number;
  proto: 'tcp' | 'udp';
  state: 'open' | 'filtered' | 'closed';
  service: string;
  version: string;
  banner?: string;
  cve?: string;
}

export interface CyberHostInfo {
  ip: string;
  hostname: string;
  mac: string;
  vendor: string;
  os: string;
  role: 'gateway' | 'web' | 'database' | 'domain-controller' | 'ctf-vault' | 'local';
  latencyMs: number;
  ports: CyberPortInfo[];
}

export interface VirtualHttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface VirtualHttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  rawHttp: string;
  elapsedMs: number;
}

export interface KernelStats {
  kernelVersion: string;
  arch: string;
  uptimeSec: number;
  wasmMemoryBytes: number;
  wasmPages: number;
  vfsTotalNodes: number;
  vfsUsedBytes: number;
  processCount: number;
  packetCount: number;
  currentUser: string;
  currentUid: number;
  cwd: string;
}

export type WasiRunnerFn = (
  wasmPath: string,
  args: string[],
  stdin: string,
  cwd: string,
  env: Record<string, string>
) => Promise<{ stdout: string; stderr: string; exitCode: number }>;

export interface KernelClientInterface {
  readonly ready: boolean;
  setWasiRunner(runner: WasiRunnerFn): void;
  exec(commandLine: string, sessionId?: string): Promise<ShellExecResult>;
  complete(partialLine: string, sessionId?: string): string[];
  getPromptInfo(sessionId?: string): { user: string; uid: number; hostname: string; cwd: string };
  listDir(path: string): VfsEntry[];
  stat(path: string): VfsEntry | null;
  readFileText(path: string): string | null;
  readFileBytes(path: string): Uint8Array | null;
  writeFileText(path: string, content: string, mode?: number): boolean;
  writeFileBytes(path: string, data: Uint8Array, mode?: number): boolean;
  mkdir(path: string): boolean;
  remove(path: string): boolean;
  rename(oldPath: string, newPath: string): boolean;
  chmod(path: string, mode: number): boolean;
  listProcesses(): ProcessInfo[];
  killProcess(pid: number, sig?: number): boolean;
  getDmesg(): string[];
  getStats(): KernelStats;
  getPackets(sinceId?: number): NetPacket[];
  injectPacket(pkt: Omit<NetPacket, 'id'>): NetPacket;
  clearPackets(): void;
  onPacketsChanged(listener: (packets: NetPacket[]) => void): () => void;
  onVfsChanged(listener: (path: string) => void): () => void;
  scanNetwork(target: string, profile: string): Promise<{ output: string; hosts: CyberHostInfo[] }>;
  sendHttpRequest(req: VirtualHttpRequest): Promise<VirtualHttpResponse>;
  runWasiBinary(
    wasmPath: string,
    args?: string[],
    stdin?: string,
    cwd?: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }>;
  exportSnapshot(): string;
  importSnapshot(json: string): boolean;
  resetVfs(): Promise<void>;
}

export interface BinarySectionInfo {
  name: string;
  addr: string;
  offset: number;
  size: number;
  entropy: number;
  flags: string;
}

export interface BinarySymbolInfo {
  name: string;
  addr: string;
  size: number;
  bind: string;
  kind: string;
}

export interface DisasmInstruction {
  addr: string;
  offset: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
  comment?: string;
  symbolLabel?: string;
}

export interface ExtractedString {
  offset: number;
  addr: string;
  value: string;
  section: string;
}

export interface ChecksecInfo {
  nx: boolean;
  pie: boolean;
  canary: boolean;
  relro: 'Full' | 'Partial' | 'None';
  stripped: boolean;
}

export interface BinaryAnalysisReport {
  format: 'ELF64' | 'ELF32' | 'WASM' | 'RAW';
  arch: string;
  endian: 'little' | 'big';
  entryPoint: string;
  fileSize: number;
  overallEntropy: number;
  hashes: { md5: string; sha1: string; sha256: string };
  checksec: ChecksecInfo;
  sections: BinarySectionInfo[];
  symbols: BinarySymbolInfo[];
  instructions: DisasmInstruction[];
  strings: ExtractedString[];
  wasmInfo?: {
    version: number;
    imports: string[];
    exports: string[];
    functionCount: number;
    memoryPages?: number;
  };
}

export interface HashCrackResult {
  found: boolean;
  algorithm: 'md5' | 'sha1' | 'sha256' | 'ntlm' | 'unknown';
  hash: string;
  plaintext?: string;
  attempts: number;
  elapsedMs: number;
  hashesPerSec: number;
}

export interface XorBruteCandidate {
  keyByte: number;
  keyHex: string;
  score: number;
  preview: string;
}

export interface SecWasmClientInterface {
  readonly ready: boolean;
  readonly wasmMemoryBytes: number;
  analyzeBinary(bytes: Uint8Array, filename?: string): BinaryAnalysisReport;
  disassembleRawX64(bytes: Uint8Array, baseAddr?: number): DisasmInstruction[];
  hashBytes(bytes: Uint8Array): {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
    ntlm: string;
  };
  hashText(text: string): {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
    ntlm: string;
  };
  identifyHash(hash: string): string[];
  crackHash(hash: string, wordlist: string[], algorithm?: string): HashCrackResult;
  transformText(
    op:
      | 'base64-encode'
      | 'base64-decode'
      | 'hex-encode'
      | 'hex-decode'
      | 'url-encode'
      | 'url-decode'
      | 'rot13',
    input: string
  ): string;
  xorBytes(data: Uint8Array, key: Uint8Array): Uint8Array;
  xorBruteSingleByte(data: Uint8Array, topN?: number): XorBruteCandidate[];
  rc4Transform(data: Uint8Array, key: Uint8Array): Uint8Array;
  decodeJwt(
    token: string,
    secretToVerify?: string
  ): {
    validFormat: boolean;
    header: string;
    payload: string;
    signatureValid?: boolean;
    crackedSecret?: string;
  };
}

export type KaliCategory =
  | 'favorites'
  | '01-info-gathering'
  | '02-vuln-analysis'
  | '03-web-analysis'
  | '04-database-assessment'
  | '05-password-attacks'
  | '06-sniffing-spoofing'
  | '07-reverse-engineering'
  | '08-exploitation'
  | '09-crypto-encoding'
  | '10-system-utilities';

export interface KaliCategoryMeta {
  id: KaliCategory;
  label: string;
  shortCode: string;
}

export interface AppLaunchContext {
  os: KaliOSContext;
  windowId: string;
  container: HTMLElement;
  args?: Record<string, unknown>;
  setTitle: (title: string) => void;
  close: () => void;
}

export interface AppInstanceHandle {
  destroy?: () => void;
  onFocus?: () => void;
  onResize?: (width: number, height: number) => void;
}

export interface AppDefinition {
  id: AppId;
  name: string;
  genericName: string;
  description: string;
  categories: KaliCategory[];
  iconSvg: string;
  defaultWidth: number;
  defaultHeight: number;
  minWidth?: number;
  minHeight?: number;
  singleton?: boolean;
  mount: (ctx: AppLaunchContext) => AppInstanceHandle | void | Promise<AppInstanceHandle | void>;
}

export type NetBackendMode = 'wasm-nat' | 'public-wss' | 'local-relay';

export interface NetRouterStatus {
  mode: NetBackendMode;
  connected: boolean;
  relayUrl: string;
  vmIp: string;
  gatewayIp: string;
  dnsIp: string;
  macAddress: string;
  txFrames: number;
  rxFrames: number;
  txBytes: number;
  rxBytes: number;
  activeTcpFlows: number;
  broadcastPeers: number;
  relayEngine?: string;
  lastError?: string;
}

export type HardwareVmState = 'stopped' | 'booting' | 'running' | 'error';

export interface HardwareVmClientInterface {
  readonly state: HardwareVmState;
  readonly bootLog: string;
  boot(): Promise<void>;
  stop(): Promise<void>;
  reboot(): Promise<void>;
  sendSerial(data: string): void;
  execCommand(cmd: string, timeoutMs?: number): Promise<string>;
  onSerialOutput(listener: (chunk: string) => void): () => void;
  onStateChange(listener: (state: HardwareVmState) => void): () => void;
  syncFileToVm(relPath: string, data: Uint8Array): Promise<void>;
  syncDesktopToVm(): Promise<number>;
  readFileFromVm(relPath: string): Promise<Uint8Array | null>;
  attachScreenContainer(el: HTMLElement | null): void;
  getNetStatus(): NetRouterStatus;
  setNetMode(mode: NetBackendMode, customRelayUrl?: string): Promise<NetRouterStatus>;
  testRelayHealth(relayWsUrl: string): Promise<{ ok: boolean; engine?: string; latencyMs: number; error?: string }>;
  onNetStatusChange(listener: (status: NetRouterStatus) => void): () => void;
}

export type LocalAiEngineKind = 'webllm-webgpu' | 'wllama-gguf';

export interface WebGpuProbeInfo {
  supported: boolean;
  adapterFound: boolean;
  isFallbackAdapter: boolean;
  vendor: string;
  architecture: string;
  device: string;
  description: string;
  hasShaderF16: boolean;
  hasSubgroups: boolean;
  maxBufferSizeMB: number;
  maxStorageBufferBindingSizeMB: number;
  estimatedVramMB: number;
  wasmSimdSupported: boolean;
  wasmThreadsSupported: boolean;
  recommendedEngine: LocalAiEngineKind;
  reason: string;
}

export interface LocalModelSpec {
  id: string;
  engine: LocalAiEngineKind;
  label: string;
  family: string;
  params: string;
  quantization: string;
  downloadSizeMB: number;
  vramRequiredMB: number;
  contextWindow: number;
  recommendedFor: string;
  /** WebLLM prebuilt model_id (for webllm-webgpu; automatically swaps q4f16_1 -> q4f32_1 if GPU lacks shader-f16) */
  webllmModelId?: string;
  webllmF32FallbackId?: string;
  /** Direct HuggingFace GGUF resolve URL (for wllama-gguf) */
  ggufUrl?: string;
  supportsAgentTools: boolean;
}

export type AiEngineLifecycleState = 'idle' | 'probing' | 'downloading' | 'loading' | 'ready' | 'generating' | 'error';

export interface AiRuntimeStatus {
  state: AiEngineLifecycleState;
  activeEngine: LocalAiEngineKind | null;
  loadedModelId: string | null;
  loadedModelLabel: string | null;
  computeBackendLabel: string;
  progressPct: number;
  progressText: string;
  prefillTokensPerSec: number;
  decodeTokensPerSec: number;
  totalTokensGenerated: number;
  gpuLayersOffloaded: number;
  cachedInBrowser: boolean;
  lastError?: string;
}

export interface AiChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  toolName?: string;
  timestamp?: number;
}

export interface AiAgentToolCallTrace {
  id: string;
  tool:
    | 'exec_wasm_shell'
    | 'exec_x86_vm'
    | 'disassemble_binary'
    | 'inspect_packets'
    | 'read_vfs_file'
    | 'write_vfs_file';
  args: Record<string, unknown>;
  output: string;
  durationMs: number;
  ok: boolean;
}

export interface AiStreamOptions {
  messages: AiChatMessage[];
  temperature?: number;
  maxTokens?: number;
  enableOsAgentTools?: boolean;
  maxAgentToolSteps?: number;
  onToken?: (delta: string, fullText: string, liveTokPerSec: number) => void;
  onToolCallStart?: (toolName: string, args: Record<string, unknown>) => void;
  onToolCallDone?: (trace: AiAgentToolCallTrace) => void;
  signal?: AbortSignal;
}

export interface AiCompletionResult {
  text: string;
  toolTraces: AiAgentToolCallTrace[];
  promptTokens: number;
  completionTokens: number;
  elapsedMs: number;
  decodeTokensPerSec: number;
  prefillTokensPerSec: number;
}

export interface LocalAiClientInterface {
  probeHardware(forceRefresh?: boolean): Promise<WebGpuProbeInfo>;
  getHardwareInfo(): WebGpuProbeInfo | null;
  getCatalog(): LocalModelSpec[];
  getStatus(): AiRuntimeStatus;
  onStatusChange(listener: (status: AiRuntimeStatus) => void): () => void;
  isModelCached(modelId: string): Promise<boolean>;
  loadModel(modelId: string, opts?: { gpuLayers?: number }): Promise<void>;
  loadLocalGgufFile(file: File, opts?: { gpuLayers?: number; contextWindow?: number }): Promise<void>;
  unloadModel(): Promise<void>;
  abortGeneration(): void;
  clearModelCache(): Promise<void>;
  chatStream(opts: AiStreamOptions): Promise<AiCompletionResult>;
}

export interface KaliOSContext {
  kernel: KernelClientInterface;
  sec: SecWasmClientInterface;
  hwVm: HardwareVmClientInterface;
  ai: LocalAiClientInterface;
  openApp: (appId: AppId, args?: Record<string, unknown>) => string;
  openFileInApp: (filePath: string) => void;
  runInTerminal: (command: string) => void;
  notify: (title: string, message: string, level?: 'info' | 'success' | 'warn' | 'error') => void;
  toggleUndercover: () => void;
  isUndercover: () => boolean;
}


