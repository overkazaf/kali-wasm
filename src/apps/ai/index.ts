import type { AppDefinition } from '../../types/os';
import { KALI_AI_ICON_SVG, kaliAiApp } from './kali-ai-app';

export { KALI_AI_ICON_SVG, kaliAiApp };

export function getAiApps(): AppDefinition[] {
  return [kaliAiApp];
}
