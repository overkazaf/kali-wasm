// Crisp Kali Dark GTK / Xfce4 SVG Icon Library (Zero purple/violet accents)

export const KALI_ICONS = {
  // Signature Kali Dragon Emblem
  kaliDragon: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect width="32" height="32" rx="7" fill="#0d1524" stroke="#2b7de9" stroke-opacity="0.55"/>
    <path d="M7.5 12.2C12.2 8.8 18.4 8.7 23.2 12.6C19.8 11.4 15.8 12.3 13.4 15.2C17.6 15 22.1 17.2 25.2 22.4C21.1 19.2 16.9 18.1 12.7 19.2C13.8 22.2 16.1 24.4 19.2 26.2C13.7 24.3 10.2 20.3 10.1 15.8C10.1 14 10.9 12.9 12.1 11.9C10.2 12.2 8.7 12.4 7.5 12.2Z" fill="url(#kaliGrad)"/>
    <circle cx="20.4" cy="11.2" r="1.1" fill="#18c4e6"/>
    <defs>
      <linearGradient id="kaliGrad" x1="7" y1="9" x2="25" y2="26" gradientUnits="userSpaceOnUse">
        <stop stop-color="#4794ff"/>
        <stop offset="1" stop-color="#18c4e6"/>
      </linearGradient>
    </defs>
  </svg>`,

  // Innocuous Office Logo for Kali Undercover mode
  officeGrid: `<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="3" width="8" height="8" rx="1.5" fill="#0f6cbd"/>
    <rect x="13" y="3" width="8" height="8" rx="1.5" fill="#038387"/>
    <rect x="3" y="13" width="8" height="8" rx="1.5" fill="#2ec27e"/>
    <rect x="13" y="13" width="8" height="8" rx="1.5" fill="#f5a623"/>
  </svg>`,

  // QTerminal
  qterminal: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="2" y="4" width="28" height="24" rx="4" fill="#0c121d" stroke="#2b7de9" stroke-width="1.5"/>
    <path d="M2 8.5H30" stroke="#1e2d45" stroke-width="1.2"/>
    <circle cx="6" cy="6.3" r="1.1" fill="#e04f5f"/>
    <circle cx="9.5" cy="6.3" r="1.1" fill="#f5a623"/>
    <circle cx="13" cy="6.3" r="1.1" fill="#2ec27e"/>
    <path d="M7.5 14L12.5 18L7.5 22" stroke="#18c4e6" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M15 22H23" stroke="#4794ff" stroke-width="2.2" stroke-linecap="round"/>
  </svg>`,

  // Thunar File Manager
  thunar: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <path d="M3 8.5C3 7.12 4.12 6 5.5 6H12.2L14.8 9H26.5C27.88 9 29 10.12 29 11.5V24.5C29 25.88 27.88 27 26.5 27H5.5C4.12 27 3 25.88 3 24.5V8.5Z" fill="#183254" stroke="#4794ff" stroke-width="1.5"/>
    <path d="M3.5 13H28.5V24.5C28.5 25.6 27.6 26.5 26.5 26.5H5.5C4.4 26.5 3.5 25.6 3.5 24.5V13Z" fill="#2b7de9" fill-opacity="0.35"/>
    <path d="M11 19.5H21" stroke="#7ec0ff" stroke-width="1.8" stroke-linecap="round"/>
  </svg>`,

  // Mousepad Editor
  mousepad: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="5" y="3" width="22" height="26" rx="3" fill="#121b2b" stroke="#4794ff" stroke-width="1.5"/>
    <path d="M9.5 9.5H22.5M9.5 14H22.5M9.5 18.5H18.5" stroke="#9fb0c7" stroke-width="1.7" stroke-linecap="round"/>
    <path d="M19.5 23.5L25.5 17.5L27.8 19.8L21.8 25.8L18.8 26.5L19.5 23.5Z" fill="#18c4e6"/>
  </svg>`,

  // Xfce Task Manager & Wasm Monitor
  taskManager: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="4" width="26" height="24" rx="4" fill="#0d1522" stroke="#2ec27e" stroke-width="1.5"/>
    <path d="M6 18H10.5L13 11L16.5 22L19.5 14.5L21.5 18H26" stroke="#2ec27e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M6 24H26" stroke="#1e2d42" stroke-width="1.2"/>
  </svg>`,

  // KaliRE Binary Lab
  kaliRe: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="4" width="24" height="24" rx="4" fill="#131926" stroke="#f5a623" stroke-width="1.5"/>
    <rect x="9" y="9" width="14" height="14" rx="2" fill="#f5a623" fill-opacity="0.16" stroke="#f5a623" stroke-width="1.3"/>
    <path d="M12 4V2M16 4V2M20 4V2M12 30V28M16 30V28M20 30V28M4 12H2M4 16H2M4 20H2M30 12H28M30 16H28M30 20H28" stroke="#f5a623" stroke-width="1.5" stroke-linecap="round"/>
    <text x="16" y="18.5" text-anchor="middle" fill="#ffc466" font-family="monospace" font-size="7.5" font-weight="bold">ELF</text>
  </svg>`,

  // KaliShark Packet Sniffer
  kaliShark: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="4" width="26" height="24" rx="4" fill="#0b1624" stroke="#18c4e6" stroke-width="1.5"/>
    <path d="M6 21C9.5 21 12.2 18.2 14.8 10.5C15.5 14.8 17.4 18.8 21.5 20.5C23.2 21.1 24.8 21 26 21" stroke="#18c4e6" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M5 24H27" stroke="#2b7de9" stroke-width="1.5" stroke-linecap="round"/>
  </svg>`,

  // Zenmap Network Scanner
  zenmap: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <circle cx="16" cy="16" r="12" fill="#0d1726" stroke="#2b7de9" stroke-width="1.6"/>
    <circle cx="16" cy="16" r="7.5" stroke="#18c4e6" stroke-width="1.2" stroke-dasharray="3 2"/>
    <circle cx="16" cy="16" r="2.8" fill="#18c4e6"/>
    <path d="M16 16L24.5 9.5" stroke="#2ec27e" stroke-width="1.8" stroke-linecap="round"/>
  </svg>`,

  // KaliProxy Web Interceptor
  webProxy: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="5" width="26" height="22" rx="4" fill="#131a26" stroke="#e04f5f" stroke-width="1.5"/>
    <path d="M8 12H21M21 12L17.5 8.8M21 12L17.5 15.2" stroke="#f5a623" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M24 20H11M11 20L14.5 16.8M11 20L14.5 23.2" stroke="#18c4e6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`,

  // KaliCrypt CyberChef / Hash Cracker
  cyberCrypt: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="5" y="13" width="22" height="15" rx="3.5" fill="#101a28" stroke="#2ec27e" stroke-width="1.6"/>
    <path d="M10.5 13V9.5C10.5 6.46 12.96 4 16 4C19.04 4 21.5 6.46 21.5 9.5V13" stroke="#2ec27e" stroke-width="1.8" stroke-linecap="round"/>
    <circle cx="16" cy="19.5" r="2" fill="#18c4e6"/>
    <path d="M16 21.5V24.5" stroke="#18c4e6" stroke-width="1.8" stroke-linecap="round"/>
  </svg>`,

  // Cyber Range Guide Document
  guideDoc: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <path d="M6 5C6 3.9 6.9 3 8 3H19.5L26 9.5V27C26 28.1 25.1 29 24 29H8C6.9 29 6 28.1 6 27V5Z" fill="#121e31" stroke="#18c4e6" stroke-width="1.5"/>
    <path d="M19 3V10H26" stroke="#18c4e6" stroke-width="1.5" stroke-linejoin="round"/>
    <path d="M10 15H22M10 19.5H22M10 24H17" stroke="#6babff" stroke-width="1.7" stroke-linecap="round"/>
  </svg>`,

  // CLI Tool Terminal Badge
  cliTool: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="5" width="26" height="22" rx="4" fill="#0d1622" stroke="#2ec27e" stroke-opacity="0.7" stroke-width="1.4"/>
    <path d="M8 12.5L13 16.5L8 20.5" stroke="#2ec27e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M15.5 20.5H23" stroke="#18c4e6" stroke-width="2" stroke-linecap="round"/>
  </svg>`,

  // Wasm Binary Icon
  wasmFile: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="3" width="24" height="26" rx="3.5" fill="#0f1d30" stroke="#18c4e6" stroke-width="1.5"/>
    <text x="16" y="19" text-anchor="middle" fill="#18c4e6" font-family="monospace" font-size="7.5" font-weight="bold">WASM</text>
  </svg>`,

  // Shell Script File Icon
  scriptFile: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="5" y="3" width="22" height="26" rx="3" fill="#0f1c26" stroke="#2ec27e" stroke-width="1.5"/>
    <path d="M10 13L14 16.5L10 20" stroke="#2ec27e" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M16 20H21.5" stroke="#4ce09b" stroke-width="1.9" stroke-linecap="round"/>
  </svg>`,

  // Generic Text File Icon
  textFile: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="6" y="3" width="20" height="26" rx="3" fill="#141c2b" stroke="#697a92" stroke-width="1.4"/>
    <path d="M10 10H22M10 14.5H22M10 19H19M10 23.5H16" stroke="#9fb0c7" stroke-width="1.6" stroke-linecap="round"/>
  </svg>`,

  // Proc / Device Node Icon
  procNode: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="5" y="5" width="22" height="22" rx="4" fill="#111d29" stroke="#18c4e6" stroke-dasharray="3 2" stroke-width="1.4"/>
    <circle cx="16" cy="16" r="4.5" stroke="#2ec27e" stroke-width="1.7"/>
  </svg>`,

  // Small UI Control Icons
  showDesktop: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6">
    <rect x="2.5" y="3.5" width="15" height="13" rx="2"/>
    <path d="M2.5 13.5H17.5"/>
  </svg>`,

  undercover: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
    <path d="M2 9.5H18"/>
    <path d="M4.5 9.5L6.2 4.5H13.8L15.5 9.5"/>
    <circle cx="6.8" cy="13.5" r="2.3"/>
    <circle cx="13.2" cy="13.5" r="2.3"/>
    <path d="M9.1 13.5H10.9"/>
  </svg>`,

  search: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
    <circle cx="8.8" cy="8.8" r="5.5"/>
    <path d="M13 13L17 17"/>
  </svg>`,

  minimize: `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round">
    <path d="M2.5 8.5H9.5"/>
  </svg>`,

  maximize: `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5">
    <rect x="2.2" y="2.2" width="7.6" height="7.6" rx="1"/>
  </svg>`,

  restore: `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.4">
    <rect x="2" y="3.8" width="6.2" height="6.2" rx="0.8"/>
    <path d="M4 3.8V2.3C4 2.1 4.1 2 4.3 2H9.7C9.9 2 10 2.1 10 2.3V7.7C10 7.9 9.9 8 9.7 8H8.2"/>
  </svg>`,

  close: `<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round">
    <path d="M2.8 2.8L9.2 9.2M9.2 2.8L2.8 9.2"/>
  </svg>`,

  lock: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round">
    <rect x="4" y="9" width="12" height="8" rx="2"/>
    <path d="M6.8 9V6.5C6.8 4.7 8.2 3.3 10 3.3C11.8 3.3 13.2 4.7 13.2 6.5V9"/>
  </svg>`,

  download: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
    <path d="M10 3.5V13M10 13L6.5 9.5M10 13L13.5 9.5"/>
    <path d="M4 16.2H16"/>
  </svg>`,

  upload: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
    <path d="M10 13.5V4M10 4L6.5 7.5M10 4L13.5 7.5"/>
    <path d="M4 16.2H16"/>
  </svg>`,

  // x86 Linux 6.8 Hardware Virtual Machine
  linuxVm: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="4" width="24" height="24" rx="4" fill="#0b1422" stroke="#18c4e6" stroke-width="1.5"/>
    <rect x="8.5" y="8.5" width="15" height="15" rx="2.5" fill="#18c4e6" fill-opacity="0.13" stroke="#2b7de9" stroke-width="1.3"/>
    <path d="M11 4V1.8M16 4V1.8M21 4V1.8M11 30.2V28M16 30.2V28M21 30.2V28M4 11H1.8M4 16H1.8M4 21H1.8M30.2 11H28M30.2 16H28M30.2 21H28" stroke="#18c4e6" stroke-width="1.5" stroke-linecap="round"/>
    <circle cx="20.8" cy="11.2" r="1.3" fill="#2ec27e"/>
    <text x="16" y="19.2" text-anchor="middle" fill="#7be8ff" font-family="monospace" font-size="7.4" font-weight="bold">x86</text>
  </svg>`,

  // Network & Tunnel Hub (3-Mode Virtual NIC & Relay Switch)
  netHub: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="3" y="4" width="26" height="24" rx="4" fill="#0b1523" stroke="#2b7de9" stroke-width="1.5"/>
    <path d="M10 11.5H22M10 20.5L16 14.5L22 20.5" stroke="#18c4e6" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="9.5" cy="11.5" r="2.6" fill="#0d1b2e" stroke="#2ec27e" stroke-width="1.6"/>
    <circle cx="22.5" cy="11.5" r="2.6" fill="#0d1b2e" stroke="#4794ff" stroke-width="1.6"/>
    <circle cx="16" cy="14.5" r="2.4" fill="#18c4e6"/>
    <circle cx="9.5" cy="21" r="2.4" fill="#0d1b2e" stroke="#18c4e6" stroke-width="1.5"/>
    <circle cx="22.5" cy="21" r="2.4" fill="#0d1b2e" stroke="#f5a623" stroke-width="1.5"/>
  </svg>`,

  // KaliAI WebGPU & Wasm SIMD Neural Tensor Core
  kaliAi: `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="4" width="24" height="24" rx="4.5" fill="#0b1524" stroke="#2b7de9" stroke-width="1.5"/>
    <rect x="8.5" y="8.5" width="15" height="15" rx="2.5" fill="#18c4e6" fill-opacity="0.14" stroke="#18c4e6" stroke-width="1.35"/>
    <path d="M10.5 4V1.8M16 4V1.8M21.5 4V1.8M10.5 30.2V28M16 30.2V28M21.5 30.2V28M4 10.5H1.8M4 16H1.8M4 21.5H1.8M30.2 10.5H28M30.2 16H28M30.2 21.5H28" stroke="#4794ff" stroke-width="1.5" stroke-linecap="round"/>
    <path d="M12 12L16 16L20 12M12 20L16 16L20 20M16 11.2V20.8M11.2 16H20.8" stroke="#2b7de9" stroke-width="1.15" stroke-linecap="round"/>
    <circle cx="12" cy="12" r="1.45" fill="#4794ff"/>
    <circle cx="20" cy="12" r="1.45" fill="#18c4e6"/>
    <circle cx="12" cy="20" r="1.45" fill="#18c4e6"/>
    <circle cx="20" cy="20" r="1.45" fill="#2ec27e"/>
    <circle cx="16" cy="16" r="2.3" fill="#0d1c30" stroke="#7be8ff" stroke-width="1.4"/>
    <circle cx="16" cy="16" r="0.95" fill="#2ec27e"/>
  </svg>`,

  reset: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
    <path d="M4.5 9.5A5.8 5.8 0 1 1 6.2 14.2"/>
    <path d="M4.2 5.5V9.8H8.5"/>
  </svg>`,

  power: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
    <path d="M10 3.2V9.8"/>
    <path d="M6.2 5.4A6.2 6.2 0 1 0 13.8 5.4"/>
  </svg>`,

  copy: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
    <rect x="7" y="7" width="9.5" height="9.5" rx="1.8"/>
    <path d="M13 7V5.2C13 4.26 12.24 3.5 11.3 3.5H5.2C4.26 3.5 3.5 4.26 3.5 5.2V11.3C3.5 12.24 4.26 13 5.2 13H7"/>
  </svg>`,

  sync: `<svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
    <path d="M3.8 8.5A6.2 6.2 0 0 1 14.8 5.6L16.5 7.3"/>
    <path d="M16.5 3.8V7.4H12.9"/>
    <path d="M16.2 11.5A6.2 6.2 0 0 1 5.2 14.4L3.5 12.7"/>
    <path d="M3.5 16.2V12.6H7.1"/>
  </svg>`,
};
