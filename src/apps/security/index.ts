import '../../styles/security-apps.css';
import type { AppDefinition } from '../../types/os';
import { createKaliReApp } from './kali-re';
import { createKaliSharkApp } from './kali-shark';
import { createZenmapApp } from './zenmap';
import { createWebProxyApp } from './web-proxy';
import { createCyberCryptApp } from './cyber-crypt';

export {
  createKaliReApp,
  createKaliSharkApp,
  createZenmapApp,
  createWebProxyApp,
  createCyberCryptApp,
};

export function getSecurityApps(): AppDefinition[] {
  return [
    createKaliReApp(),
    createKaliSharkApp(),
    createZenmapApp(),
    createWebProxyApp(),
    createCyberCryptApp(),
  ];
}
