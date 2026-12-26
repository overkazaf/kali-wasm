import type { MLCEngineInterface } from '@mlc-ai/web-llm';
import type { ChatCompletionMessage as WllamaChatCompletionMessage, Wllama } from '@wllama/wllama';
import type {
  AiAgentToolCallTrace,
  AiChatMessage,
  AiCompletionResult,
  AiRuntimeStatus,
  AiStreamOptions,
  HardwareVmClientInterface,
  KernelClientInterface,
  LocalAiClientInterface,
  LocalModelSpec,
  SecWasmClientInterface,
  WebGpuProbeInfo,
} from '../types/os';
import {
  buildOsAgentSystemPrompt,
  executeOsAgentTool,
  parseAgentToolCalls,
  stripToolCallsFromText,
  type OsAgentDependencies,
} from './agent-tools';
import { probeWebGpuHardware } from './gpu-probe';
import { LOCAL_MODEL_CATALOG, getModelSpecById } from './model-catalog';

export interface LocalAiClientDependencies {
  kernel: KernelClientInterface;
  sec: SecWasmClientInterface;
  hwVm: HardwareVmClientInterface;
}

interface NormalizedChatTurnMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

interface SingleTurnStreamResult {
  text: string;
  promptTokens: number;
  completionTokens: number;
  prefillTokPerSec: number;
  decodeTokPerSec: number;
}

function nowMs(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function isAbortError(err: unknown): boolean {
  if (!err) return false;
  if (err instanceof Error) {
    if (err.name === 'AbortError') return true;
    if (/aborted|interrupt/i.test(err.message)) return true;
  }
  return false;
}

function resolveSelfHostedWllamaWasmUrl(): string {
  const baseHref =
    typeof window !== 'undefined' && window.location?.href
      ? window.location.href
      : typeof self !== 'undefined' && self.location?.href
        ? self.location.href
        : 'http://localhost/';
  return new URL('./ai/wllama.wasm', baseHref).href;
}

function normalizeMessagesForEngine(
  messages: AiChatMessage[],
  enableOsAgentTools: boolean
): NormalizedChatTurnMessage[] {
  const normalized: NormalizedChatTurnMessage[] = [];
  let hasSystem = false;

  for (const msg of messages) {
    if (msg.role === 'system') {
      hasSystem = true;
      normalized.push({
        role: 'system',
        content: enableOsAgentTools ? buildOsAgentSystemPrompt(msg.content) : msg.content,
      });
    } else if (msg.role === 'tool') {
      const label = msg.toolName ? ` name="${msg.toolName}"` : '';
      normalized.push({
        role: 'user',
        content: `<tool_result${label}>\n${msg.content}\n</tool_result>`,
      });
    } else if (msg.role === 'assistant') {
      normalized.push({
        role: 'assistant',
        content: msg.content,
      });
    } else {
      normalized.push({
        role: 'user',
        content: msg.content,
      });
    }
  }

  if (enableOsAgentTools && !hasSystem) {
    normalized.unshift({
      role: 'system',
      content: buildOsAgentSystemPrompt(),
    });
  }

  return normalized;
}

export class LocalAiClient implements LocalAiClientInterface {
  private readonly deps: OsAgentDependencies;
  private hwInfo: WebGpuProbeInfo | null = null;
  private probePromise: Promise<WebGpuProbeInfo> | null = null;

  private webllmEngine: MLCEngineInterface | null = null;
  private webllmWorker: Worker | null = null;
  private resolvedWebllmModelId: string | null = null;

  private wllamaEngine: Wllama | null = null;
  private activeSpec: LocalModelSpec | null = null;
  private activeAbortController: AbortController | null = null;

  private readonly statusListeners = new Set<(status: AiRuntimeStatus) => void>();

  private status: AiRuntimeStatus = {
    state: 'idle',
    activeEngine: null,
    loadedModelId: null,
    loadedModelLabel: null,
    computeBackendLabel: 'Idle (Hardware unprobed)',
    progressPct: 0,
    progressText: 'Ready to probe hardware or load a local model',
    prefillTokensPerSec: 0,
    decodeTokensPerSec: 0,
    totalTokensGenerated: 0,
    gpuLayersOffloaded: 0,
    cachedInBrowser: false,
  };

  constructor(deps: LocalAiClientDependencies) {
    this.deps = deps;
  }

  private updateStatus(patch: Partial<AiRuntimeStatus>): void {
    this.status = {
      ...this.status,
      ...patch,
    };
    const snapshot = this.getStatus();
    for (const listener of this.statusListeners) {
      try {
        listener(snapshot);
      } catch {
        // Ignore individual listener errors so runtime lifecycle stays healthy
      }
    }
  }

  getStatus(): AiRuntimeStatus {
    return { ...this.status };
  }

  onStatusChange(listener: (status: AiRuntimeStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  getHardwareInfo(): WebGpuProbeInfo | null {
    return this.hwInfo ? { ...this.hwInfo } : null;
  }

  getCatalog(): LocalModelSpec[] {
    return LOCAL_MODEL_CATALOG.map((spec) => ({ ...spec }));
  }

  async probeHardware(forceRefresh = false): Promise<WebGpuProbeInfo> {
    if (this.hwInfo && !forceRefresh) {
      return { ...this.hwInfo };
    }
    if (this.probePromise && !forceRefresh) {
      const res = await this.probePromise;
      return { ...res };
    }

    const shouldShowProbingState = this.status.state === 'idle' && !this.status.loadedModelId;
    if (shouldShowProbingState) {
      this.updateStatus({
        state: 'probing',
        progressPct: 15,
        progressText: 'Probing W3C WebGPU adapter, FP16 shaders & Wasm SIMD capabilities...',
      });
    }

    this.probePromise = probeWebGpuHardware();
    try {
      const info = await this.probePromise;
      this.hwInfo = info;

      if (!this.status.loadedModelId && (this.status.state === 'probing' || this.status.state === 'idle')) {
        const idleBackendLabel =
          info.recommendedEngine === 'webllm-webgpu'
            ? `WebGPU Ready (${info.hasShaderF16 ? 'FP16' : 'FP32'} · ${info.description})`
            : `llama.cpp Wasm ${info.wasmSimdSupported ? '128-bit SIMD' : 'CPU'} Ready`;
        this.updateStatus({
          state: 'idle',
          computeBackendLabel: idleBackendLabel,
          progressPct: 0,
          progressText: info.reason,
        });
      }

      return { ...info };
    } finally {
      this.probePromise = null;
    }
  }

  async isModelCached(modelId: string): Promise<boolean> {
    const spec = getModelSpecById(modelId);
    if (!spec) {
      return false;
    }

    try {
      if (spec.engine === 'webllm-webgpu') {
        const { hasModelInCache } = await import('@mlc-ai/web-llm');
        const candidates = [spec.webllmModelId, spec.webllmF32FallbackId].filter(
          (id): id is string => Boolean(id)
        );
        for (const candidateId of candidates) {
          if (await hasModelInCache(candidateId)) {
            return true;
          }
        }
        return false;
      }

      if (spec.engine === 'wllama-gguf' && spec.ggufUrl) {
        if (this.wllamaEngine) {
          const models = await this.wllamaEngine.modelManager.getModels();
          if (models.some((m) => m.url === spec.ggufUrl)) {
            return true;
          }
        } else {
          const { ModelManager } = await import('@wllama/wllama');
          const manager = new ModelManager();
          const models = await manager.getModels();
          if (models.some((m) => m.url === spec.ggufUrl)) {
            return true;
          }
        }

        if (typeof caches !== 'undefined') {
          const keys = await caches.keys();
          for (const key of keys) {
            const cache = await caches.open(key);
            const hit = await cache.match(spec.ggufUrl);
            if (hit) {
              return true;
            }
          }
        }
      }
    } catch {
      return false;
    }

    return false;
  }

  async loadModel(modelId: string, opts?: { gpuLayers?: number }): Promise<void> {
    const spec = getModelSpecById(modelId);
    if (!spec) {
      const msg = `Unknown model ID "${modelId}" in LOCAL_MODEL_CATALOG.`;
      this.updateStatus({
        state: 'error',
        lastError: msg,
        progressText: msg,
      });
      throw new Error(msg);
    }

    const hw = this.hwInfo ?? (await this.probeHardware());
    await this.unloadModel();

    const wasCached = await this.isModelCached(spec.id);

    if (spec.engine === 'webllm-webgpu') {
      await this.loadWebLlmModel(spec, hw, wasCached);
    } else {
      await this.loadWllamaUrlModel(spec, hw, wasCached, opts);
    }
  }

  private async loadWebLlmModel(
    spec: LocalModelSpec,
    hw: WebGpuProbeInfo,
    wasCached: boolean
  ): Promise<void> {
    if (!hw.supported || !hw.adapterFound) {
      const msg =
        'WebGPU adapter is unavailable in this browser. Select a GGUF (llama.cpp Wasm SIMD) model instead.';
      this.updateStatus({
        state: 'error',
        activeEngine: null,
        loadedModelId: null,
        loadedModelLabel: null,
        lastError: msg,
        progressText: msg,
      });
      throw new Error(msg);
    }

    const primaryId = hw.hasShaderF16
      ? (spec.webllmModelId ?? spec.webllmF32FallbackId!)
      : (spec.webllmF32FallbackId ?? spec.webllmModelId!);

    const buildBackendLabel = (modelBuildId: string): string => {
      const isF32 = modelBuildId.includes('f32');
      const precision = isF32 ? 'TVM WebGPU FP32' : 'TVM WebGPU FP16';
      return hw.description ? `${precision} (${hw.description})` : precision;
    };

    let resolvedModelId = primaryId;
    this.updateStatus({
      state: wasCached ? 'loading' : 'downloading',
      activeEngine: 'webllm-webgpu',
      loadedModelId: spec.id,
      loadedModelLabel: spec.label,
      computeBackendLabel: buildBackendLabel(resolvedModelId),
      progressPct: 0,
      progressText: wasCached
        ? `Loading cached WebGPU model ${resolvedModelId}...`
        : `Downloading WebGPU model ${resolvedModelId} (~${spec.downloadSizeMB} MB)...`,
      gpuLayersOffloaded: 99,
      cachedInBrowser: wasCached,
      lastError: undefined,
    });

    try {
      const webllm = await import('@mlc-ai/web-llm');

      const initProgressCallback = (report: { progress: number; text: string; timeElapsed: number }) => {
        const pct = Math.max(0, Math.min(100, Math.round((report.progress ?? 0) * 100)));
        const text = report.text || `Loading ${spec.label} (${pct}%)`;
        const isCompilingOrFromCache =
          wasCached ||
          /cache|compil|shader|gpu|finish|init/i.test(text) ||
          (pct >= 96 && !/fetch|download/i.test(text));

        this.updateStatus({
          state: isCompilingOrFromCache ? 'loading' : 'downloading',
          progressPct: pct,
          progressText: text,
        });
      };

      const instantiateWebLlm = async (targetModelId: string): Promise<MLCEngineInterface> => {
        try {
          const worker = new Worker(new URL('./webllm-worker.ts', import.meta.url), {
            type: 'module',
          });
          this.webllmWorker = worker;
          return await webllm.CreateWebWorkerMLCEngine(worker, targetModelId, {
            initProgressCallback,
          });
        } catch (workerErr) {
          if (this.webllmWorker) {
            this.webllmWorker.terminate();
            this.webllmWorker = null;
          }
          // If the error was specifically an f16 shader requirement mismatch rather than worker construction, rethrow so outer f32 fallback handles it
          if (
            workerErr instanceof Error &&
            /shader-f16|f16/i.test(workerErr.message) &&
            spec.webllmF32FallbackId &&
            targetModelId !== spec.webllmF32FallbackId
          ) {
            throw workerErr;
          }
          return await webllm.CreateMLCEngine(targetModelId, {
            initProgressCallback,
          });
        }
      };

      try {
        this.webllmEngine = await instantiateWebLlm(resolvedModelId);
      } catch (firstErr) {
        // Automatic q4f16_1 -> q4f32_1 fallback if GPU driver rejected shader-f16 during device creation
        if (spec.webllmF32FallbackId && resolvedModelId !== spec.webllmF32FallbackId) {
          resolvedModelId = spec.webllmF32FallbackId;
          this.updateStatus({
            state: 'loading',
            computeBackendLabel: buildBackendLabel(resolvedModelId),
            progressText: `GPU rejected FP16 shaders; switching automatically to ${resolvedModelId} (FP32)...`,
          });
          this.webllmEngine = await instantiateWebLlm(resolvedModelId);
        } else {
          throw firstErr;
        }
      }

      this.activeSpec = spec;
      this.resolvedWebllmModelId = resolvedModelId;
      this.updateStatus({
        state: 'ready',
        activeEngine: 'webllm-webgpu',
        loadedModelId: spec.id,
        loadedModelLabel: spec.label,
        computeBackendLabel: buildBackendLabel(resolvedModelId),
        progressPct: 100,
        progressText: `Ready — ${spec.label} [${resolvedModelId}]`,
        gpuLayersOffloaded: 99,
        cachedInBrowser: true,
        lastError: undefined,
      });
    } catch (err) {
      if (this.webllmWorker) {
        this.webllmWorker.terminate();
        this.webllmWorker = null;
      }
      this.webllmEngine = null;
      this.activeSpec = null;
      this.resolvedWebllmModelId = null;
      const msg = err instanceof Error ? err.message : String(err);
      this.updateStatus({
        state: 'error',
        activeEngine: null,
        loadedModelId: null,
        loadedModelLabel: null,
        progressPct: 0,
        progressText: `Failed to load WebLLM model: ${msg}`,
        lastError: msg,
      });
      throw err;
    }
  }

  private computeWllamaBackendLabel(nGpuLayers: number, hw: WebGpuProbeInfo): string {
    if (nGpuLayers > 0) {
      return `llama.cpp WebGPU Hybrid (${nGpuLayers} GPU layers${
        hw.wasmThreadsSupported ? ' + Wasm Threads' : ' + Wasm SIMD'
      })`;
    }
    return `llama.cpp Wasm ${hw.wasmSimdSupported ? '128-bit SIMD' : 'CPU'}${
      hw.wasmThreadsSupported ? ' (Multi-Thread)' : ''
    }`;
  }

  private async loadWllamaUrlModel(
    spec: LocalModelSpec,
    hw: WebGpuProbeInfo,
    wasCached: boolean,
    opts?: { gpuLayers?: number }
  ): Promise<void> {
    if (!spec.ggufUrl) {
      throw new Error(`Model "${spec.id}" is missing a ggufUrl.`);
    }

    let nGpuLayers =
      opts?.gpuLayers !== undefined
        ? Math.max(0, Math.floor(opts.gpuLayers))
        : hw.supported && hw.adapterFound && !hw.isFallbackAdapter
          ? 99
          : 0;

    let computeBackendLabel = this.computeWllamaBackendLabel(nGpuLayers, hw);
    const nCtx = spec.contextWindow || 4096;

    this.updateStatus({
      state: wasCached ? 'loading' : 'downloading',
      activeEngine: 'wllama-gguf',
      loadedModelId: spec.id,
      loadedModelLabel: spec.label,
      computeBackendLabel,
      progressPct: 0,
      progressText: wasCached
        ? `Loading cached GGUF ${spec.label}...`
        : `Downloading ${spec.label} (~${spec.downloadSizeMB} MB)...`,
      gpuLayersOffloaded: nGpuLayers,
      cachedInBrowser: wasCached,
      lastError: undefined,
    });

    const { Wllama } = await import('@wllama/wllama');
    const wasmUrl = resolveSelfHostedWllamaWasmUrl();

    const progressCallback = ({ loaded, total }: { loaded: number; total: number }) => {
      if (total > 0) {
        const pct = Math.max(0, Math.min(99, Math.round((loaded / total) * 100)));
        const loadedMB = (loaded / 1048576).toFixed(1);
        const totalMB = (total / 1048576).toFixed(1);
        const finishedDownload = loaded >= total;
        this.updateStatus({
          state: finishedDownload ? 'loading' : 'downloading',
          progressPct: finishedDownload ? 99 : pct,
          progressText: finishedDownload
            ? `Initializing llama.cpp context (n_ctx=${nCtx}, n_gpu_layers=${nGpuLayers})...`
            : `Downloading GGUF weights: ${loadedMB} / ${totalMB} MB (${pct}%)`,
        });
      }
    };

    let wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });

    try {
      try {
        await wllama.loadModelFromUrl(spec.ggufUrl, {
          n_ctx: nCtx,
          n_gpu_layers: nGpuLayers,
          progressCallback,
        });
      } catch (primaryErr) {
        if (nGpuLayers > 0) {
          try {
            await wllama.exit();
          } catch {
            // Ignore cleanup failure before CPU fallback retry
          }
          nGpuLayers = 0;
          computeBackendLabel = 'llama.cpp Wasm SIMD (CPU Fallback)';
          this.updateStatus({
            state: 'loading',
            computeBackendLabel,
            gpuLayersOffloaded: 0,
            progressText: `WebGPU offload failed; retrying ${spec.label} on llama.cpp Wasm SIMD (CPU Fallback)...`,
          });
          wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
          try {
            await wllama.loadModelFromUrl(spec.ggufUrl, {
              n_ctx: nCtx,
              n_gpu_layers: 0,
              progressCallback,
            });
          } catch (cpuCompatErr) {
            // Offline safety net: if CDN compat fetch failed on a non-JSPI browser, retry local wasm directly on CPU
            try {
              await wllama.exit();
            } catch {
              // Ignore
            }
            wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
            wllama.setCompat(null);
            await wllama.loadModelFromUrl(spec.ggufUrl, {
              n_ctx: nCtx,
              n_gpu_layers: 0,
              progressCallback,
            });
            void cpuCompatErr;
          }
        } else {
          // If already CPU-only (n_gpu_layers === 0) and CDN compat fetch failed, retry once with local wasm (setCompat(null))
          try {
            await wllama.exit();
          } catch {
            // Ignore
          }
          wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
          wllama.setCompat(null);
          try {
            await wllama.loadModelFromUrl(spec.ggufUrl, {
              n_ctx: nCtx,
              n_gpu_layers: 0,
              progressCallback,
            });
          } catch {
            throw primaryErr;
          }
        }
      }

      let actualOffloadedLayers = nGpuLayers;
      if (nGpuLayers > 0) {
        try {
          const meta = wllama.getModelMetadata();
          if (meta?.hparams?.nLayer > 0) {
            actualOffloadedLayers = Math.min(nGpuLayers, meta.hparams.nLayer);
          }
        } catch {
          // Keep requested nGpuLayers
        }
      }

      this.wllamaEngine = wllama;
      this.activeSpec = spec;
      this.updateStatus({
        state: 'ready',
        activeEngine: 'wllama-gguf',
        loadedModelId: spec.id,
        loadedModelLabel: spec.label,
        computeBackendLabel,
        progressPct: 100,
        progressText: `Ready — ${spec.label}`,
        gpuLayersOffloaded: actualOffloadedLayers,
        cachedInBrowser: true,
        lastError: undefined,
      });
    } catch (err) {
      try {
        await wllama.exit();
      } catch {
        // Ignore
      }
      this.wllamaEngine = null;
      this.activeSpec = null;
      const msg = err instanceof Error ? err.message : String(err);
      this.updateStatus({
        state: 'error',
        activeEngine: null,
        loadedModelId: null,
        loadedModelLabel: null,
        progressPct: 0,
        progressText: `Failed to load GGUF model: ${msg}`,
        lastError: msg,
      });
      throw err;
    }
  }

  async loadLocalGgufFile(
    file: File,
    opts?: { gpuLayers?: number; contextWindow?: number }
  ): Promise<void> {
    if (!file || file.size === 0) {
      const msg = 'Selected local GGUF file is empty or unreadable.';
      this.updateStatus({
        state: 'error',
        lastError: msg,
        progressText: msg,
      });
      throw new Error(msg);
    }

    const hw = this.hwInfo ?? (await this.probeHardware());
    await this.unloadModel();

    let nGpuLayers =
      opts?.gpuLayers !== undefined
        ? Math.max(0, Math.floor(opts.gpuLayers))
        : hw.supported && hw.adapterFound && !hw.isFallbackAdapter
          ? 99
          : 0;

    const nCtx = opts?.contextWindow || 4096;
    const sizeMB = Math.max(1, Math.round(file.size / 1048576));
    const localSpec: LocalModelSpec = {
      id: `local-gguf:${file.name}`,
      engine: 'wllama-gguf',
      label: `${file.name} (Local GGUF)`,
      family: 'Custom GGUF',
      params: `${sizeMB} MB`,
      quantization: 'GGUF',
      downloadSizeMB: sizeMB,
      vramRequiredMB: Math.round(sizeMB * 1.35),
      contextWindow: nCtx,
      recommendedFor: 'User-imported local GGUF model',
      supportsAgentTools: true,
    };

    let computeBackendLabel = this.computeWllamaBackendLabel(nGpuLayers, hw);
    this.updateStatus({
      state: 'loading',
      activeEngine: 'wllama-gguf',
      loadedModelId: localSpec.id,
      loadedModelLabel: localSpec.label,
      computeBackendLabel,
      progressPct: 20,
      progressText: `Loading local GGUF file ${file.name} (${sizeMB} MB)...`,
      gpuLayersOffloaded: nGpuLayers,
      cachedInBrowser: false,
      lastError: undefined,
    });

    const { Wllama } = await import('@wllama/wllama');
    const wasmUrl = resolveSelfHostedWllamaWasmUrl();
    let wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });

    try {
      try {
        await wllama.loadModel([file], {
          n_ctx: nCtx,
          n_gpu_layers: nGpuLayers,
        });
      } catch (primaryErr) {
        if (nGpuLayers > 0) {
          try {
            await wllama.exit();
          } catch {
            // Ignore cleanup error before CPU fallback retry
          }
          nGpuLayers = 0;
          computeBackendLabel = 'llama.cpp Wasm SIMD (CPU Fallback)';
          this.updateStatus({
            state: 'loading',
            computeBackendLabel,
            gpuLayersOffloaded: 0,
            progressPct: 50,
            progressText: `WebGPU offload failed; retrying ${file.name} on llama.cpp Wasm SIMD (CPU Fallback)...`,
          });
          wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
          try {
            await wllama.loadModel([file], {
              n_ctx: nCtx,
              n_gpu_layers: 0,
            });
          } catch {
            try {
              await wllama.exit();
            } catch {
              // Ignore
            }
            wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
            wllama.setCompat(null);
            await wllama.loadModel([file], {
              n_ctx: nCtx,
              n_gpu_layers: 0,
            });
          }
        } else {
          try {
            await wllama.exit();
          } catch {
            // Ignore
          }
          wllama = new Wllama({ default: wasmUrl }, { suppressNativeLog: true });
          wllama.setCompat(null);
          try {
            await wllama.loadModel([file], {
              n_ctx: nCtx,
              n_gpu_layers: 0,
            });
          } catch {
            throw primaryErr;
          }
        }
      }

      let actualOffloadedLayers = nGpuLayers;
      if (nGpuLayers > 0) {
        try {
          const meta = wllama.getModelMetadata();
          if (meta?.hparams?.nLayer > 0) {
            actualOffloadedLayers = Math.min(nGpuLayers, meta.hparams.nLayer);
          }
        } catch {
          // Keep requested nGpuLayers
        }
      }

      this.wllamaEngine = wllama;
      this.activeSpec = localSpec;
      this.updateStatus({
        state: 'ready',
        activeEngine: 'wllama-gguf',
        loadedModelId: localSpec.id,
        loadedModelLabel: localSpec.label,
        computeBackendLabel,
        progressPct: 100,
        progressText: `Ready — ${localSpec.label}`,
        gpuLayersOffloaded: actualOffloadedLayers,
        cachedInBrowser: false,
        lastError: undefined,
      });
    } catch (err) {
      try {
        await wllama.exit();
      } catch {
        // Ignore
      }
      this.wllamaEngine = null;
      this.activeSpec = null;
      const msg = err instanceof Error ? err.message : String(err);
      this.updateStatus({
        state: 'error',
        activeEngine: null,
        loadedModelId: null,
        loadedModelLabel: null,
        progressPct: 0,
        progressText: `Failed to load local GGUF file: ${msg}`,
        lastError: msg,
      });
      throw err;
    }
  }

  async unloadModel(): Promise<void> {
    this.abortGeneration();

    if (this.webllmEngine) {
      try {
        await this.webllmEngine.unload();
      } catch {
        // Ignore unload errors during teardown
      }
      this.webllmEngine = null;
    }

    if (this.webllmWorker) {
      try {
        this.webllmWorker.terminate();
      } catch {
        // Ignore worker termination errors
      }
      this.webllmWorker = null;
    }

    if (this.wllamaEngine) {
      try {
        await this.wllamaEngine.exit();
      } catch {
        // Ignore wllama exit errors
      }
      this.wllamaEngine = null;
    }

    this.activeSpec = null;
    this.resolvedWebllmModelId = null;

    const idleBackend = this.hwInfo
      ? this.hwInfo.recommendedEngine === 'webllm-webgpu'
        ? `WebGPU Ready (${this.hwInfo.hasShaderF16 ? 'FP16' : 'FP32'})`
        : `llama.cpp Wasm ${this.hwInfo.wasmSimdSupported ? '128-bit SIMD' : 'CPU'} Ready`
      : 'Idle (No model loaded)';

    this.updateStatus({
      state: 'idle',
      activeEngine: null,
      loadedModelId: null,
      loadedModelLabel: null,
      computeBackendLabel: idleBackend,
      progressPct: 0,
      progressText: 'Model unloaded',
      gpuLayersOffloaded: 0,
      cachedInBrowser: false,
      lastError: undefined,
    });
  }

  abortGeneration(): void {
    if (this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
    }
    if (this.webllmEngine) {
      try {
        this.webllmEngine.interruptGenerate();
      } catch {
        // Ignore interrupt errors
      }
    }
    if (this.status.state === 'generating' && (this.webllmEngine || this.wllamaEngine)) {
      this.updateStatus({
        state: 'ready',
        progressText: `Stopped — ${this.status.loadedModelLabel ?? 'Ready'}`,
      });
    }
  }

  async clearModelCache(): Promise<void> {
    await this.unloadModel();

    // 1. Clear WebLLM caches (Cache Storage / OPFS)
    try {
      const { deleteModelAllInfoInCache } = await import('@mlc-ai/web-llm');
      for (const spec of LOCAL_MODEL_CATALOG) {
        if (spec.engine === 'webllm-webgpu') {
          if (spec.webllmModelId) {
            try {
              await deleteModelAllInfoInCache(spec.webllmModelId);
            } catch {
              // Ignore uncached entry
            }
          }
          if (spec.webllmF32FallbackId) {
            try {
              await deleteModelAllInfoInCache(spec.webllmF32FallbackId);
            } catch {
              // Ignore uncached entry
            }
          }
        }
      }
    } catch {
      // Ignore if WebLLM cache util unavailable in non-browser environment
    }

    if (typeof caches !== 'undefined') {
      try {
        const keys = await caches.keys();
        await Promise.all(
          keys
            .filter((k) => k.startsWith('webllm/') || k.includes('wllama'))
            .map((k) => caches.delete(k))
        );
      } catch {
        // Ignore Cache API permission errors
      }
    }

    // 2. Clear Wllama OPFS / CacheManager models
    try {
      const { ModelManager } = await import('@wllama/wllama');
      const manager = new ModelManager();
      await manager.clear();
    } catch {
      // Ignore if OPFS is unavailable
    }

    this.updateStatus({
      cachedInBrowser: false,
      progressText: 'Cleared all cached WebLLM & GGUF models from browser storage',
    });
  }

  private async streamWebLlmSingleTurn(
    messages: NormalizedChatTurnMessage[],
    temperature: number,
    maxTokens: number,
    signal: AbortSignal,
    onDelta: (delta: string, stepFullText: string, liveTokPerSec: number) => void
  ): Promise<SingleTurnStreamResult> {
    const engine = this.webllmEngine;
    if (!engine) {
      throw new Error('WebLLM engine is not initialized.');
    }

    const turnStartedMs = nowMs();
    let firstTokenMs: number | null = null;
    let stepText = '';
    let generatedChunks = 0;
    let promptTokens = 0;
    let completionTokens = 0;
    let prefillTokPerSec = this.status.prefillTokensPerSec;
    let decodeTokPerSec = 0;

    const stream = await engine.chat.completions.create({
      messages,
      temperature,
      max_tokens: maxTokens,
      stream: true,
      stream_options: { include_usage: true },
    });

    for await (const chunk of stream) {
      if (signal.aborted) {
        engine.interruptGenerate();
        break;
      }

      const delta = chunk.choices?.[0]?.delta?.content ?? '';
      if (delta) {
        const currentMs = nowMs();
        if (firstTokenMs === null) {
          firstTokenMs = currentMs;
        }
        generatedChunks += 1;
        stepText += delta;

        const decodeElapsedSec = Math.max(0.005, (currentMs - firstTokenMs) / 1000);
        const totalElapsedSec = Math.max(0.01, (currentMs - turnStartedMs) / 1000);
        const liveTokPerSec =
          generatedChunks > 1
            ? Number(((generatedChunks - 1) / decodeElapsedSec).toFixed(1))
            : Number((1 / totalElapsedSec).toFixed(1));

        decodeTokPerSec = liveTokPerSec;
        this.updateStatus({
          decodeTokensPerSec: liveTokPerSec,
          totalTokensGenerated: this.status.totalTokensGenerated + 1,
        });

        onDelta(delta, stepText, liveTokPerSec);
      }

      if (chunk.usage) {
        promptTokens = chunk.usage.prompt_tokens ?? promptTokens;
        completionTokens = chunk.usage.completion_tokens ?? generatedChunks;
        const extra = chunk.usage.extra;
        if (extra) {
          if (Number.isFinite(extra.prefill_tokens_per_s) && extra.prefill_tokens_per_s > 0) {
            prefillTokPerSec = Number(extra.prefill_tokens_per_s.toFixed(1));
          }
          if (Number.isFinite(extra.decode_tokens_per_s) && extra.decode_tokens_per_s > 0) {
            decodeTokPerSec = Number(extra.decode_tokens_per_s.toFixed(1));
          }
          this.updateStatus({
            prefillTokensPerSec: prefillTokPerSec,
            decodeTokensPerSec: decodeTokPerSec,
          });
        }
      }
    }

    if (completionTokens === 0) {
      completionTokens = generatedChunks;
    }

    return {
      text: stepText,
      promptTokens,
      completionTokens,
      prefillTokPerSec,
      decodeTokPerSec,
    };
  }

  private async streamWllamaSingleTurn(
    messages: NormalizedChatTurnMessage[],
    temperature: number,
    maxTokens: number,
    signal: AbortSignal,
    onDelta: (delta: string, stepFullText: string, liveTokPerSec: number) => void
  ): Promise<SingleTurnStreamResult> {
    const wllama = this.wllamaEngine;
    if (!wllama) {
      throw new Error('Wllama GGUF engine is not initialized.');
    }

    const turnStartedMs = nowMs();
    let firstTokenMs: number | null = null;
    let stepText = '';
    let generatedChunks = 0;
    let promptTokens = 0;
    let completionTokens = 0;
    let prefillTokPerSec = this.status.prefillTokensPerSec;
    let decodeTokPerSec = 0;

    const wllamaMessages: WllamaChatCompletionMessage[] = messages.map((m) => ({
      role: m.role,
      content: m.content,
    }));

    try {
      const stream = await wllama.createChatCompletion({
        messages: wllamaMessages,
        stream: true,
        max_tokens: maxTokens,
        temperature,
        abortSignal: signal,
      });

      for await (const chunk of stream) {
        if (signal.aborted) {
          break;
        }

        if (chunk.timings) {
          if (chunk.timings.prompt_per_second > 0) {
            prefillTokPerSec = Number(chunk.timings.prompt_per_second.toFixed(1));
          }
          if (chunk.timings.predicted_per_second > 0) {
            decodeTokPerSec = Number(chunk.timings.predicted_per_second.toFixed(1));
          }
          if (chunk.timings.prompt_n > 0) {
            promptTokens = chunk.timings.prompt_n;
          }
          if (chunk.timings.predicted_n > 0) {
            completionTokens = chunk.timings.predicted_n;
          }
        }

        if (chunk.usage) {
          promptTokens = chunk.usage.prompt_tokens ?? promptTokens;
          completionTokens = chunk.usage.completion_tokens ?? completionTokens;
        }

        const delta = chunk.choices?.[0]?.delta?.content ?? '';
        if (delta) {
          const currentMs = nowMs();
          if (firstTokenMs === null) {
            firstTokenMs = currentMs;
            if (prefillTokPerSec === 0) {
              const approxPromptChars = messages.reduce((acc, m) => acc + m.content.length, 0);
              const approxPromptToks = Math.max(1, Math.round(approxPromptChars / 4));
              const prefillSec = Math.max(0.005, (firstTokenMs - turnStartedMs) / 1000);
              prefillTokPerSec = Number((approxPromptToks / prefillSec).toFixed(1));
            }
          }
          generatedChunks += 1;
          stepText += delta;

          const decodeElapsedSec = Math.max(0.005, (currentMs - firstTokenMs) / 1000);
          const totalElapsedSec = Math.max(0.01, (currentMs - turnStartedMs) / 1000);
          const wallTokPerSec =
            generatedChunks > 1
              ? Number(((generatedChunks - 1) / decodeElapsedSec).toFixed(1))
              : Number((1 / totalElapsedSec).toFixed(1));

          const liveTokPerSec =
            chunk.timings?.predicted_per_second && chunk.timings.predicted_per_second > 0
              ? Number(chunk.timings.predicted_per_second.toFixed(1))
              : wallTokPerSec;

          decodeTokPerSec = liveTokPerSec;
          this.updateStatus({
            prefillTokensPerSec: prefillTokPerSec,
            decodeTokensPerSec: liveTokPerSec,
            totalTokensGenerated: this.status.totalTokensGenerated + 1,
          });

          onDelta(delta, stepText, liveTokPerSec);
        }
      }
    } catch (err) {
      if (signal.aborted || isAbortError(err)) {
        // Clean cancellation requested via abortGeneration() or opts.signal
      } else {
        throw err;
      }
    }

    if (completionTokens === 0) {
      completionTokens = generatedChunks;
    }
    if (promptTokens === 0) {
      const approxChars = messages.reduce((acc, m) => acc + m.content.length, 0);
      promptTokens = Math.max(1, Math.round(approxChars / 4));
    }

    return {
      text: stepText,
      promptTokens,
      completionTokens,
      prefillTokPerSec,
      decodeTokPerSec,
    };
  }

  async chatStream(opts: AiStreamOptions): Promise<AiCompletionResult> {
    if (!this.webllmEngine && !this.wllamaEngine) {
      throw new Error('No local AI model is loaded. Load a WebGPU or GGUF model before chatting.');
    }

    // Cancel any previous in-flight stream before starting a new one
    if (this.activeAbortController) {
      this.abortGeneration();
    }

    const abortController = new AbortController();
    this.activeAbortController = abortController;

    const onExternalAbort = () => {
      this.abortGeneration();
    };
    if (opts.signal) {
      if (opts.signal.aborted) {
        abortController.abort();
      } else {
        opts.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    const temperature = opts.temperature ?? 0.3;
    const maxTokens = opts.maxTokens ?? 1024;
    const enableTools = Boolean(opts.enableOsAgentTools);
    const maxToolSteps = enableTools ? Math.max(1, opts.maxAgentToolSteps ?? 3) : 0;

    const workingMessages = normalizeMessagesForEngine(opts.messages, enableTools);
    const toolTraces: AiAgentToolCallTrace[] = [];

    const overallStartMs = nowMs();
    let totalPromptTokens = 0;
    let totalCompletionTokens = 0;
    let latestPrefillTokPerSec = this.status.prefillTokensPerSec;
    let latestDecodeTokPerSec = 0;
    let cleanPrefix = '';
    let finalDisplayText = '';

    this.updateStatus({
      state: 'generating',
      progressText: enableTools ? 'Generating response (OS Agent tools enabled)...' : 'Generating response...',
      lastError: undefined,
    });

    try {
      for (let step = 0; step <= maxToolSteps; step++) {
        if (abortController.signal.aborted) {
          break;
        }

        let emittedStepSeparator = false;
        const handleDelta = (delta: string, stepFullText: string, liveTokPerSec: number) => {
          let effectiveDelta = delta;
          if (cleanPrefix && !emittedStepSeparator) {
            effectiveDelta = `\n\n${delta}`;
            emittedStepSeparator = true;
          }
          const combinedText = cleanPrefix ? `${cleanPrefix}\n\n${stepFullText}` : stepFullText;
          finalDisplayText = combinedText;
          opts.onToken?.(effectiveDelta, combinedText, liveTokPerSec);
        };

        const turnResult = this.webllmEngine
          ? await this.streamWebLlmSingleTurn(
              workingMessages,
              temperature,
              maxTokens,
              abortController.signal,
              handleDelta
            )
          : await this.streamWllamaSingleTurn(
              workingMessages,
              temperature,
              maxTokens,
              abortController.signal,
              handleDelta
            );

        totalPromptTokens += turnResult.promptTokens;
        totalCompletionTokens += turnResult.completionTokens;
        if (turnResult.prefillTokPerSec > 0) {
          latestPrefillTokPerSec = turnResult.prefillTokPerSec;
        }
        if (turnResult.decodeTokPerSec > 0) {
          latestDecodeTokPerSec = turnResult.decodeTokPerSec;
        }

        if (!enableTools || abortController.signal.aborted || step >= maxToolSteps) {
          finalDisplayText = cleanPrefix
            ? turnResult.text
              ? `${cleanPrefix}\n\n${turnResult.text}`
              : cleanPrefix
            : turnResult.text;
          break;
        }

        const parsedCalls = parseAgentToolCalls(turnResult.text);
        if (parsedCalls.length === 0) {
          finalDisplayText = cleanPrefix
            ? turnResult.text
              ? `${cleanPrefix}\n\n${turnResult.text}`
              : cleanPrefix
            : turnResult.text;
          break;
        }

        // Preserve any human-readable preamble emitted prior to <tool_call>
        const strippedStepProse = stripToolCallsFromText(turnResult.text);
        if (strippedStepProse) {
          cleanPrefix = cleanPrefix ? `${cleanPrefix}\n\n${strippedStepProse}` : strippedStepProse;
        }
        finalDisplayText = cleanPrefix;

        workingMessages.push({
          role: 'assistant',
          content: turnResult.text,
        });

        // Execute up to 3 tool calls emitted in this turn
        const callsToRun = parsedCalls.slice(0, 3);
        const toolResultBlocks: string[] = [];

        for (const call of callsToRun) {
          if (abortController.signal.aborted) {
            break;
          }
          this.updateStatus({
            state: 'generating',
            progressText: `Running OS tool: ${call.name}...`,
          });
          opts.onToolCallStart?.(call.name, call.args);

          const trace = await executeOsAgentTool(call.name, call.args, this.deps);
          toolTraces.push(trace);
          opts.onToolCallDone?.(trace);

          toolResultBlocks.push(
            `<tool_result name="${trace.tool}" ok="${trace.ok}" duration_ms="${trace.durationMs}">\n${trace.output}\n</tool_result>`
          );
        }

        if (abortController.signal.aborted || toolResultBlocks.length === 0) {
          break;
        }

        const isLastAllowedToolStep = step + 1 >= maxToolSteps;
        const followUpGuidance = isLastAllowedToolStep
          ? 'Synthesize a complete, accurate final answer for the user based on the tool result(s) above. Do not emit any more <tool_call> tags.'
          : 'Analyze the tool result(s) above. Emit another <tool_call>...</tool_call> only if additional inspection is required; otherwise provide your complete final answer.';

        workingMessages.push({
          role: 'user',
          content: `${toolResultBlocks.join('\n\n')}\n\n${followUpGuidance}`,
        });

        this.updateStatus({
          state: 'generating',
          progressText: 'Synthesizing OS tool output...',
        });
      }

      const elapsedMs = Math.max(1, Math.round(nowMs() - overallStartMs));
      if (latestDecodeTokPerSec === 0 && totalCompletionTokens > 0) {
        latestDecodeTokPerSec = Number((totalCompletionTokens / (elapsedMs / 1000)).toFixed(1));
      }

      return {
        text: finalDisplayText,
        toolTraces,
        promptTokens: totalPromptTokens,
        completionTokens: totalCompletionTokens,
        elapsedMs,
        decodeTokensPerSec: latestDecodeTokPerSec,
        prefillTokensPerSec: latestPrefillTokPerSec,
      };
    } catch (err) {
      if (abortController.signal.aborted || isAbortError(err)) {
        const elapsedMs = Math.max(1, Math.round(nowMs() - overallStartMs));
        return {
          text: finalDisplayText,
          toolTraces,
          promptTokens: totalPromptTokens,
          completionTokens: totalCompletionTokens,
          elapsedMs,
          decodeTokensPerSec: latestDecodeTokPerSec,
          prefillTokensPerSec: latestPrefillTokPerSec,
        };
      }

      const msg = err instanceof Error ? err.message : String(err);
      this.updateStatus({
        state: 'error',
        lastError: msg,
        progressText: `Generation error: ${msg}`,
      });
      throw err;
    } finally {
      if (opts.signal) {
        opts.signal.removeEventListener('abort', onExternalAbort);
      }
      if (this.activeAbortController === abortController) {
        this.activeAbortController = null;
      }
      if ((this.webllmEngine || this.wllamaEngine) && this.status.state === 'generating') {
        this.updateStatus({
          state: 'ready',
          progressText: `Ready — ${this.status.loadedModelLabel ?? 'Model'}`,
        });
      }
    }
  }
}

export function createLocalAiClient(deps: LocalAiClientDependencies): LocalAiClient {
  return new LocalAiClient(deps);
}
