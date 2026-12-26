export { detectWasmSimd, detectWasmThreads, probeWebGpuHardware } from './gpu-probe';
export {
  LOCAL_MODEL_CATALOG,
  getModelSpecById,
  pickRecommendedStarterModel,
} from './model-catalog';
export {
  OS_AGENT_TOOL_SPECS,
  buildOsAgentSystemPrompt,
  executeOsAgentTool,
  parseAgentToolCalls,
  stripToolCallsFromText,
  truncateOutput,
  type OsAgentDependencies,
  type OsAgentToolName,
  type OsAgentToolSpec,
  type ParsedAgentToolCall,
} from './agent-tools';
export {
  LocalAiClient,
  createLocalAiClient,
  type LocalAiClientDependencies,
} from './ai-client';
