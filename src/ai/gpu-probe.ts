import type { LocalAiEngineKind, WebGpuProbeInfo } from '../types/os';

interface WebGpuAdapterInfoLike {
  vendor?: string;
  architecture?: string;
  device?: string;
  description?: string;
  isFallbackAdapter?: boolean;
}

interface WebGpuAdapterLike {
  readonly features?: {
    has(name: string): boolean;
  };
  readonly limits?: {
    readonly maxBufferSize?: number;
    readonly maxStorageBufferBindingSize?: number;
  };
  readonly info?: WebGpuAdapterInfoLike;
  readonly isFallbackAdapter?: boolean;
  requestAdapterInfo?: () => Promise<WebGpuAdapterInfoLike>;
}

interface WebGpuNavigatorLike {
  gpu?: {
    requestAdapter(options?: { powerPreference?: 'high-performance' | 'low-power' }): Promise<WebGpuAdapterLike | null>;
  };
}

const WASM_SIMD_PROBE_BYTES = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
]);

const SOFTWARE_ADAPTER_REGEX = /swiftshader|llvmpipe|lavapipe|software|microsoft basic render|warp|mesa software/i;

const ADAPTER_REQUEST_TIMEOUT_MS = 3000;

export function detectWasmSimd(): boolean {
  try {
    if (typeof WebAssembly === 'undefined' || typeof WebAssembly.validate !== 'function') {
      return false;
    }
    return WebAssembly.validate(WASM_SIMD_PROBE_BYTES);
  } catch {
    return false;
  }
}

export function detectWasmThreads(): boolean {
  try {
    return (
      typeof SharedArrayBuffer !== 'undefined' &&
      typeof crossOriginIsolated !== 'undefined' &&
      crossOriginIsolated === true
    );
  } catch {
    return false;
  }
}

async function requestAdapterWithTimeout(
  gpu: NonNullable<WebGpuNavigatorLike['gpu']>,
  timeoutMs: number
): Promise<{ adapter: WebGpuAdapterLike | null; timedOut: boolean }> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<{ adapter: null; timedOut: true }>((resolve) => {
    timer = setTimeout(() => resolve({ adapter: null, timedOut: true }), timeoutMs);
  });

  const adapterPromise = (async (): Promise<{ adapter: WebGpuAdapterLike | null; timedOut: false }> => {
    try {
      let adapter = await gpu.requestAdapter({ powerPreference: 'high-performance' });
      if (!adapter) {
        adapter = await gpu.requestAdapter();
      }
      return { adapter: adapter ?? null, timedOut: false };
    } catch {
      return { adapter: null, timedOut: false };
    }
  })();

  try {
    return await Promise.race([adapterPromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function extractAdapterInfo(adapter: WebGpuAdapterLike): Promise<WebGpuAdapterInfoLike> {
  const directInfo = adapter.info;
  if (
    directInfo &&
    (directInfo.vendor || directInfo.architecture || directInfo.device || directInfo.description)
  ) {
    return directInfo;
  }
  if (typeof adapter.requestAdapterInfo === 'function') {
    try {
      const legacyInfo = await Promise.race([
        adapter.requestAdapterInfo(),
        new Promise<WebGpuAdapterInfoLike>((resolve) => setTimeout(() => resolve(directInfo ?? {}), 750)),
      ]);
      return legacyInfo ?? directInfo ?? {};
    } catch {
      return directInfo ?? {};
    }
  }
  return directInfo ?? {};
}

function estimateUsableVramMB(
  maxBufferSizeMB: number,
  maxStorageBufferBindingSizeMB: number,
  isFallbackAdapter: boolean
): number {
  const limitDerivedMB = Math.max(maxBufferSizeMB, maxStorageBufferBindingSizeMB * 2);
  if (isFallbackAdapter) {
    return Math.min(1024, Math.max(512, maxBufferSizeMB || 512));
  }
  // Desktop WebGPU implementations commonly cap default adapter maxBufferSize at 2048 MB (2 GB)
  // even on 8 GB–24 GB GPUs; provide a sensible 4096 MB baseline when maxBufferSize >= 2048 MB.
  if (maxBufferSizeMB >= 2048) {
    return Math.min(24576, Math.max(4096, limitDerivedMB));
  }
  if (maxBufferSizeMB >= 1024) {
    return Math.min(12288, Math.max(2048, limitDerivedMB));
  }
  if (limitDerivedMB > 0) {
    return Math.min(8192, Math.max(512, limitDerivedMB));
  }
  return 2048;
}

export async function probeWebGpuHardware(): Promise<WebGpuProbeInfo> {
  const wasmSimdSupported = detectWasmSimd();
  const wasmThreadsSupported = detectWasmThreads();
  const wasmCapSummary = `llama.cpp Wasm ${wasmSimdSupported ? '128-bit SIMD' : 'scalar CPU'}${
    wasmThreadsSupported ? ' + multi-thread' : ''
  }`;

  const nav = typeof navigator !== 'undefined' ? (navigator as unknown as WebGpuNavigatorLike) : undefined;
  const supported = Boolean(nav && 'gpu' in nav && nav.gpu && typeof nav.gpu.requestAdapter === 'function');

  if (!supported || !nav?.gpu) {
    return {
      supported: false,
      adapterFound: false,
      isFallbackAdapter: false,
      vendor: '',
      architecture: '',
      device: '',
      description: 'WebGPU unavailable',
      hasShaderF16: false,
      hasSubgroups: false,
      maxBufferSizeMB: 0,
      maxStorageBufferBindingSizeMB: 0,
      estimatedVramMB: 0,
      wasmSimdSupported,
      wasmThreadsSupported,
      recommendedEngine: 'wllama-gguf',
      reason: `WebGPU API is not available in this browser/context; falling back to ${wasmCapSummary} (wllama-gguf).`,
    };
  }

  const { adapter, timedOut } = await requestAdapterWithTimeout(nav.gpu, ADAPTER_REQUEST_TIMEOUT_MS);

  if (!adapter) {
    return {
      supported: true,
      adapterFound: false,
      isFallbackAdapter: false,
      vendor: '',
      architecture: '',
      device: '',
      description: timedOut ? 'WebGPU adapter probe timed out (3s)' : 'No WebGPU GPU adapter found',
      hasShaderF16: false,
      hasSubgroups: false,
      maxBufferSizeMB: 0,
      maxStorageBufferBindingSizeMB: 0,
      estimatedVramMB: 0,
      wasmSimdSupported,
      wasmThreadsSupported,
      recommendedEngine: 'wllama-gguf',
      reason: timedOut
        ? `WebGPU requestAdapter() timed out after 3s (headless or blocked GPU); falling back to ${wasmCapSummary} (wllama-gguf).`
        : `WebGPU API present but no usable GPU adapter was returned; falling back to ${wasmCapSummary} (wllama-gguf).`,
    };
  }

  const info = await extractAdapterInfo(adapter);
  const vendor = (info.vendor ?? '').trim() || 'unknown';
  const architecture = (info.architecture ?? '').trim() || 'unknown';
  const device = (info.device ?? '').trim();
  const rawDescription = (info.description ?? '').trim();
  const combinedIdent = `${vendor} ${architecture} ${device} ${rawDescription}`.trim();

  const isFallbackAdapter =
    Boolean(adapter.isFallbackAdapter) ||
    Boolean(info.isFallbackAdapter) ||
    SOFTWARE_ADAPTER_REGEX.test(combinedIdent);

  const description =
    rawDescription ||
    [vendor !== 'unknown' ? vendor : '', architecture !== 'unknown' ? architecture : '', device]
      .filter(Boolean)
      .join(' ') ||
    (isFallbackAdapter ? 'WebGPU Software Fallback Adapter' : 'WebGPU Hardware GPU Adapter');

  const hasShaderF16 = Boolean(adapter.features?.has('shader-f16'));
  const hasSubgroups = Boolean(adapter.features?.has('subgroups'));

  const maxBufferSizeBytes = adapter.limits?.maxBufferSize ?? 268435456;
  const maxStorageBindingBytes = adapter.limits?.maxStorageBufferBindingSize ?? 134217728;
  const maxBufferSizeMB = Math.round(maxBufferSizeBytes / 1048576);
  const maxStorageBufferBindingSizeMB = Math.round(maxStorageBindingBytes / 1048576);
  const estimatedVramMB = estimateUsableVramMB(
    maxBufferSizeMB,
    maxStorageBufferBindingSizeMB,
    isFallbackAdapter
  );

  const recommendedEngine: LocalAiEngineKind =
    supported && !isFallbackAdapter ? 'webllm-webgpu' : 'wllama-gguf';

  let reason: string;
  if (recommendedEngine === 'webllm-webgpu') {
    const shaderPrecision = hasShaderF16
      ? `FP16 shaders (shader-f16${hasSubgroups ? ' + subgroups' : ''})`
      : 'FP32 shaders (q4f32_1 auto-fallback; shader-f16 absent)';
    reason = `WebGPU hardware acceleration active on ${description} with ${shaderPrecision} (~${estimatedVramMB} MB VRAM budget).`;
  } else {
    reason = `Software/fallback WebGPU adapter detected (${description}); falling back to ${wasmCapSummary} (wllama-gguf) for reliable local inference.`;
  }

  return {
    supported: true,
    adapterFound: true,
    isFallbackAdapter,
    vendor,
    architecture,
    device,
    description,
    hasShaderF16,
    hasSubgroups,
    maxBufferSizeMB,
    maxStorageBufferBindingSizeMB,
    estimatedVramMB,
    wasmSimdSupported,
    wasmThreadsSupported,
    recommendedEngine,
    reason,
  };
}
