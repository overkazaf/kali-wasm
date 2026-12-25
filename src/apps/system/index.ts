import '../../styles/system-apps.css';
import type { AppDefinition } from '../../types/os';
import { mousepadApp } from './mousepad';
import { qterminalApp, renderAnsiToHtml } from './qterminal';
import { taskManagerApp } from './task-manager';
import { thunarApp } from './thunar';

export function getSystemApps(): AppDefinition[] {
  return [qterminalApp, thunarApp, mousepadApp, taskManagerApp];
}

export { qterminalApp, thunarApp, mousepadApp, taskManagerApp, renderAnsiToHtml };
