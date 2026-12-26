import type { LocalModelSpec, WebGpuProbeInfo } from '../types/os';

export const LOCAL_MODEL_CATALOG: LocalModelSpec[] = [
  // =========================================================================
  // Engine 1: @mlc-ai/web-llm (TVM WebGPU Compute Shaders: q4f16_1 + q4f32_1)
  // =========================================================================
  {
    id: 'webllm-smollm2-360m',
    engine: 'webllm-webgpu',
    label: 'SmolLM2 360M Instruct (WebGPU Fast)',
    family: 'SmolLM2',
    params: '360M',
    quantization: 'q4f16_1 / q4f32_1',
    downloadSizeMB: 210,
    vramRequiredMB: 380,
    contextWindow: 4096,
    webllmModelId: 'SmolLM2-360M-Instruct-q4f16_1-MLC',
    webllmF32FallbackId: 'SmolLM2-360M-Instruct-q4f32_1-MLC',
    recommendedFor: 'Instant <5s WebGPU load on any GPU',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-qwen25-coder-0.5b',
    engine: 'webllm-webgpu',
    label: 'Qwen2.5-Coder 0.5B Instruct (WebGPU)',
    family: 'Qwen2.5-Coder',
    params: '0.5B',
    quantization: 'q4f16_1',
    downloadSizeMB: 360,
    vramRequiredMB: 950,
    contextWindow: 4096,
    webllmModelId: 'Qwen2.5-Coder-0.5B-Instruct-q4f16_1-MLC',
    webllmF32FallbackId: 'Qwen2.5-Coder-0.5B-Instruct-q4f32_1-MLC',
    recommendedFor: 'Fast code, shell & assembly explanation',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-qwen3-0.6b',
    engine: 'webllm-webgpu',
    label: 'Qwen3 0.6B (WebGPU Reasoning)',
    family: 'Qwen3',
    params: '0.6B',
    quantization: 'q4f16_1',
    downloadSizeMB: 430,
    vramRequiredMB: 1410,
    contextWindow: 4096,
    webllmModelId: 'Qwen3-0.6B-q4f16_1-MLC',
    webllmF32FallbackId: 'Qwen3-0.6B-q4f32_1-MLC',
    recommendedFor: 'Compact reasoning & OS tool calling',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-qwen25-coder-1.5b',
    engine: 'webllm-webgpu',
    label: 'Qwen2.5-Coder 1.5B Instruct (WebGPU ★)',
    family: 'Qwen2.5-Coder',
    params: '1.5B',
    quantization: 'q4f16_1',
    downloadSizeMB: 960,
    vramRequiredMB: 1630,
    contextWindow: 4096,
    webllmModelId: 'Qwen2.5-Coder-1.5B-Instruct-q4f16_1-MLC',
    webllmF32FallbackId: 'Qwen2.5-Coder-1.5B-Instruct-q4f32_1-MLC',
    recommendedFor: 'Recommended for ELF x86/x64 disassembly & scripting',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-qwen3-1.7b',
    engine: 'webllm-webgpu',
    label: 'Qwen3 1.7B (WebGPU Agent)',
    family: 'Qwen3',
    params: '1.7B',
    quantization: 'q4f16_1',
    downloadSizeMB: 1120,
    vramRequiredMB: 2040,
    contextWindow: 4096,
    webllmModelId: 'Qwen3-1.7B-q4f16_1-MLC',
    webllmF32FallbackId: 'Qwen3-1.7B-q4f32_1-MLC',
    recommendedFor: 'Balanced reasoning + multi-step OS Agent',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-qwen25-coder-3b',
    engine: 'webllm-webgpu',
    label: 'Qwen2.5-Coder 3B Instruct (WebGPU Pro)',
    family: 'Qwen2.5-Coder',
    params: '3B',
    quantization: 'q4f16_1',
    downloadSizeMB: 1820,
    vramRequiredMB: 2510,
    contextWindow: 4096,
    webllmModelId: 'Qwen2.5-Coder-3B-Instruct-q4f16_1-MLC',
    webllmF32FallbackId: 'Qwen2.5-Coder-3B-Instruct-q4f32_1-MLC',
    recommendedFor: 'Deep binary reverse engineering (≥4GB GPU)',
    supportsAgentTools: true,
  },
  {
    id: 'webllm-deepseek-r1-7b',
    engine: 'webllm-webgpu',
    label: 'DeepSeek-R1-Distill-Qwen 7B (WebGPU Max)',
    family: 'DeepSeek-R1',
    params: '7B',
    quantization: 'q4f16_1',
    downloadSizeMB: 4150,
    vramRequiredMB: 5110,
    contextWindow: 4096,
    webllmModelId: 'DeepSeek-R1-Distill-Qwen-7B-q4f16_1-MLC',
    webllmF32FallbackId: 'DeepSeek-R1-Distill-Qwen-7B-q4f32_1-MLC',
    recommendedFor: 'Heavy chain-of-thought reasoning (Apple M-Pro/Max or RTX)',
    supportsAgentTools: true,
  },

  // =========================================================================
  // Engine 2: @wllama/wllama v4 (llama.cpp WebGPU Hybrid + Wasm SIMD Fallback)
  // =========================================================================
  {
    id: 'gguf-smollm2-135m',
    engine: 'wllama-gguf',
    label: 'SmolLM2 135M GGUF (Universal WebGPU / Wasm SIMD)',
    family: 'SmolLM2',
    params: '135M',
    quantization: 'Q4_K_M',
    downloadSizeMB: 105,
    vramRequiredMB: 220,
    contextWindow: 2048,
    ggufUrl:
      'https://huggingface.co/Bartowski/SmolLM2-135M-Instruct-GGUF/resolve/main/SmolLM2-135M-Instruct-Q4_K_M.gguf',
    recommendedFor: 'Runs everywhere (even without GPU via Wasm SIMD)',
    supportsAgentTools: false,
  },
  {
    id: 'gguf-smollm2-360m',
    engine: 'wllama-gguf',
    label: 'SmolLM2 360M GGUF (llama.cpp Hybrid)',
    family: 'SmolLM2',
    params: '360M',
    quantization: 'Q4_K_M',
    downloadSizeMB: 258,
    vramRequiredMB: 420,
    contextWindow: 4096,
    ggufUrl:
      'https://huggingface.co/Bartowski/SmolLM2-360M-Instruct-GGUF/resolve/main/SmolLM2-360M-Instruct-Q4_K_M.gguf',
    recommendedFor: 'Fast GGUF chat on WebGPU or CPU SIMD',
    supportsAgentTools: true,
  },
  {
    id: 'gguf-qwen25-coder-0.5b',
    engine: 'wllama-gguf',
    label: 'Qwen2.5-Coder 0.5B GGUF (Official Qwen)',
    family: 'Qwen2.5-Coder',
    params: '0.5B',
    quantization: 'Q4_K_M',
    downloadSizeMB: 398,
    vramRequiredMB: 680,
    contextWindow: 4096,
    ggufUrl:
      'https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF/resolve/main/qwen2.5-coder-0.5b-instruct-q4_k_m.gguf',
    recommendedFor: 'Code & Linux CLI GGUF (WebGPU + CPU offload)',
    supportsAgentTools: true,
  },
  {
    id: 'gguf-qwen3-0.6b',
    engine: 'wllama-gguf',
    label: 'Qwen3 0.6B GGUF (Official Qwen3 Q8_0)',
    family: 'Qwen3',
    params: '0.6B',
    quantization: 'Q8_0',
    downloadSizeMB: 639,
    vramRequiredMB: 920,
    contextWindow: 4096,
    ggufUrl: 'https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q8_0.gguf',
    recommendedFor: 'High-precision Q8_0 Qwen3 GGUF',
    supportsAgentTools: true,
  },
  {
    id: 'gguf-qwen25-coder-1.5b',
    engine: 'wllama-gguf',
    label: 'Qwen2.5-Coder 1.5B GGUF (Official Qwen)',
    family: 'Qwen2.5-Coder',
    params: '1.5B',
    quantization: 'Q4_K_M',
    downloadSizeMB: 986,
    vramRequiredMB: 1450,
    contextWindow: 4096,
    ggufUrl:
      'https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF/resolve/main/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf',
    recommendedFor: 'Strong reverse-engineering GGUF with hybrid GPU+CPU',
    supportsAgentTools: true,
  },
];

export function getModelSpecById(modelId: string): LocalModelSpec | undefined {
  return LOCAL_MODEL_CATALOG.find(
    (m) =>
      m.id === modelId ||
      m.webllmModelId === modelId ||
      m.webllmF32FallbackId === modelId ||
      m.ggufUrl === modelId
  );
}

export function pickRecommendedStarterModel(hw: WebGpuProbeInfo): LocalModelSpec {
  const byId = (id: string): LocalModelSpec => {
    const found = LOCAL_MODEL_CATALOG.find((m) => m.id === id);
    return found ?? LOCAL_MODEL_CATALOG[0]!;
  };

  if (hw.recommendedEngine === 'webllm-webgpu' && hw.supported && hw.adapterFound && !hw.isFallbackAdapter) {
    if (hw.estimatedVramMB >= 2000) {
      return byId('webllm-qwen25-coder-1.5b');
    }
    if (hw.estimatedVramMB >= 1100) {
      return byId('webllm-qwen25-coder-0.5b');
    }
    return byId('webllm-smollm2-360m');
  }

  // Fallback engine: wllama-gguf (llama.cpp Wasm SIMD / CPU)
  if (!hw.wasmSimdSupported) {
    return byId('gguf-smollm2-135m');
  }
  if (hw.wasmThreadsSupported) {
    return byId('gguf-qwen25-coder-0.5b');
  }
  return byId('gguf-smollm2-360m');
}
