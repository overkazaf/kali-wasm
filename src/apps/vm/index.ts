import type { AppDefinition } from '../../types/os';
import { linuxVmApp } from './linux-vm-app';
import { netHubApp } from './net-hub-app';

export { linuxVmApp, SerialPtyTerminal, NATIVE_X86_QUICK_COMMANDS } from './linux-vm-app';
export { netHubApp } from './net-hub-app';

export function getVmApps(): AppDefinition[] {
  return [linuxVmApp, netHubApp];
}
