import type {
  AppDefinition,
  KaliCategory,
  KaliCategoryMeta,
  KaliOSContext,
} from '../types/os';
import { KALI_ICONS } from './icons';

export const KALI_CATEGORIES: KaliCategoryMeta[] = [
  { id: 'favorites', label: 'Favorites', shortCode: '★' },
  { id: '01-info-gathering', label: '01 - Information Gathering', shortCode: '01' },
  { id: '02-vuln-analysis', label: '02 - Vulnerability Analysis', shortCode: '02' },
  { id: '03-web-analysis', label: '03 - Web Application Analysis', shortCode: '03' },
  { id: '04-database-assessment', label: '04 - Database Assessment', shortCode: '04' },
  { id: '05-password-attacks', label: '05 - Password Attacks', shortCode: '05' },
  { id: '06-sniffing-spoofing', label: '06 - Sniffing & Spoofing', shortCode: '06' },
  { id: '07-reverse-engineering', label: '07 - Reverse Engineering', shortCode: '07' },
  { id: '08-exploitation', label: '08 - Exploitation Tools', shortCode: '08' },
  { id: '09-crypto-encoding', label: '09 - Crypto & Encoding', shortCode: '09' },
  { id: '10-system-utilities', label: '10 - System & Utilities', shortCode: '10' },
];

interface LauncherItem {
  id: string;
  name: string;
  description: string;
  kind: 'GUI' | 'CLI';
  iconSvg: string;
  categories: KaliCategory[];
  keywords: string;
  launch: (os: KaliOSContext) => void;
}

const CURATED_CLI_SHORTCUTS: Array<{
  id: string;
  name: string;
  description: string;
  command?: string;
  kind?: 'GUI' | 'CLI';
  launch?: (os: KaliOSContext) => void;
  categories: KaliCategory[];
  iconSvg?: string;
}> = [
  {
    id: 'curated-kali-ai-webgpu',
    name: 'KaliAI WebGPU Local LLM',
    description: 'In-browser WebGPU & llama.cpp Wasm SIMD cybersecurity copilot, GGUF loader & OS tool agent',
    kind: 'GUI',
    iconSvg: KALI_ICONS.kaliAi,
    categories: ['favorites', '02-vuln-analysis', '07-reverse-engineering', '10-system-utilities'],
    launch: (os) => os.openApp('kali-ai'),
  },
  {
    id: 'cli-ai-status',
    name: 'ai --status (WebGPU & SIMD Probe)',
    description: 'Probe browser WebGPU adapter, shader-f16, Wasm SIMD & active local LLM telemetry',
    command: 'ai --status',
    iconSvg: KALI_ICONS.kaliAi,
    categories: ['favorites', '10-system-utilities'],
  },
  {
    id: 'cli-ai-explain-elf',
    name: 'ai "Explain /opt/samples/vault_auth.elf"',
    description: 'Stream local GPU/SIMD LLM binary analysis in QTerminal: ai "Explain /opt/samples/vault_auth.elf"',
    command: 'ai "Explain /opt/samples/vault_auth.elf"',
    iconSvg: KALI_ICONS.kaliAi,
    categories: ['favorites', '07-reverse-engineering', '02-vuln-analysis'],
  },
  {
    id: 'curated-x86-hw-vm',
    name: 'x86 Linux 6.8 Hardware VM',
    description: 'Boot Ring-0 Linux 6.8.12 i686 kernel (v86 Wasm JIT) with ttyS0 PTY & VirtIO 9P /mnt',
    kind: 'GUI',
    iconSvg: KALI_ICONS.linuxVm,
    categories: ['favorites', '07-reverse-engineering', '10-system-utilities'],
    launch: (os) => os.openApp('linux-vm'),
  },
  {
    id: 'curated-kali-net-relay',
    name: 'Kali-Net-Relay Tunnel Hub',
    description: 'Switch eth0 between Wasm NAT + DoH, Public WSS L2 Switch & Kali-Net-Relay full-port tunnel',
    kind: 'GUI',
    iconSvg: KALI_ICONS.netHub,
    categories: ['favorites', '01-info-gathering', '06-sniffing-spoofing', '10-system-utilities'],
    launch: (os) => os.openApp('net-hub'),
  },
  {
    id: 'cli-nmap',
    name: 'nmap (Network Mapper)',
    description: 'Scan Cyber Range subnet: nmap -sV --script=vuln 10.13.37.0/24',
    command: 'nmap -sV --script=vuln 10.13.37.0/24',
    categories: ['favorites', '01-info-gathering', '02-vuln-analysis'],
  },
  {
    id: 'cli-whois-dig',
    name: 'dig & arp-scan Recon',
    description: 'Query Cyber Range DNS & ARP hosts (web01.corp.local)',
    command: 'dig web01.corp.local',
    categories: ['01-info-gathering'],
  },
  {
    id: 'cli-nikto',
    name: 'nikto Web Vulnerability Scanner',
    description: 'Audit web01.corp.local HTTP server: nikto -h http://10.13.37.10',
    command: 'nikto -h http://10.13.37.10',
    categories: ['02-vuln-analysis', '03-web-analysis'],
  },
  {
    id: 'cli-searchsploit',
    name: 'searchsploit (Exploit-DB)',
    description: 'Search local Exploit-DB index for OpenSSH, Apache & Redis CVEs',
    command: 'searchsploit redis apache openssh',
    categories: ['02-vuln-analysis', '08-exploitation'],
  },
  {
    id: 'cli-sqlmap',
    name: 'sqlmap (SQL Injection Engine)',
    description: 'Dump web01 DB: sqlmap -u "http://10.13.37.10/products?id=1" --dump',
    command: 'sqlmap -u "http://10.13.37.10/products?id=1" --dump',
    categories: ['favorites', '03-web-analysis', '04-database-assessment', '08-exploitation'],
  },
  {
    id: 'cli-redis',
    name: 'redis-cli (Unauthenticated DB Probe)',
    description: 'Enumerate exposed Redis 7.2 node on db01 (10.13.37.20:6379)',
    command: 'redis-cli -h 10.13.37.20 INFO',
    categories: ['04-database-assessment', '08-exploitation'],
  },
  {
    id: 'cli-gobuster',
    name: 'gobuster Directory Brute-Forcer',
    description: 'Enumerate hidden endpoints: gobuster dir -u http://10.13.37.10',
    command: 'gobuster dir -u http://10.13.37.10',
    categories: ['03-web-analysis', '01-info-gathering'],
  },
  {
    id: 'cli-hydra',
    name: 'hydra Network Login Cracker',
    description: 'Brute-force credentials against 10.13.37.10 with rockyou.txt',
    command: 'hydra -l admin -P /usr/share/wordlists/rockyou.txt http-post-form://10.13.37.10/admin',
    categories: ['05-password-attacks'],
  },
  {
    id: 'cli-john',
    name: 'john (John the Ripper)',
    description: 'Crack captured MD5/SHA-256 hashes in /home/kali/loot/hashes.txt',
    command: 'john /home/kali/loot/hashes.txt',
    categories: ['05-password-attacks', '09-crypto-encoding'],
  },
  {
    id: 'cli-tcpdump',
    name: 'tcpdump Packet Capture',
    description: 'Dump live eth0 virtual network frames in QTerminal',
    command: 'tcpdump -i eth0 -n',
    categories: ['06-sniffing-spoofing'],
  },
  {
    id: 'cli-checksec',
    name: 'checksec ELF Hardening Audit',
    description: 'Check NX, PIE, Canary & RELRO on /opt/samples/vuln_stack.elf',
    command: 'checksec /opt/samples/vuln_stack.elf',
    categories: ['07-reverse-engineering', '02-vuln-analysis'],
  },
  {
    id: 'cli-readelf',
    name: 'readelf ELF64 Section Inspector',
    description: 'Inspect ELF64 headers & sections on /opt/samples/vault_auth.elf',
    command: 'readelf -h -S /opt/samples/vault_auth.elf',
    categories: ['07-reverse-engineering'],
  },
  {
    id: 'cli-msfconsole',
    name: 'msfconsole (Metasploit Framework)',
    description: 'Launch Metasploit console check against 10.13.37.0/24 targets',
    command: 'msfconsole',
    categories: ['favorites', '08-exploitation'],
  },
  {
    id: 'cli-wasi-ctf',
    name: 'wasi-ctf.wasm (WASI Challenge)',
    description: 'Execute compiled WebAssembly WASI CTF binary in userland',
    command: 'wasi-ctf',
    categories: ['07-reverse-engineering', '09-crypto-encoding', '10-system-utilities'],
    iconSvg: KALI_ICONS.wasmFile,
  },
  {
    id: 'cli-kalifetch',
    name: 'kalifetch System Banner',
    description: 'Display KaliWasm OS kernel, Wasm memory & network telemetry',
    command: 'kalifetch',
    categories: ['10-system-utilities'],
  },
];

export class WhiskerMenu {
  private el: HTMLElement;
  private searchInputEl: HTMLInputElement;
  private catContainerEl: HTMLElement;
  private itemsContainerEl: HTMLElement;
  private userLabelEl: HTMLElement;

  private activeCategory: KaliCategory = 'favorites';
  private searchQuery = '';
  private launcherItems: LauncherItem[] = [];
  private isOpenState = false;
  private onOpenChange?: (open: boolean) => void;

  constructor(
    hostEl: HTMLElement,
    apps: AppDefinition[],
    private osGetter: () => KaliOSContext,
    private onLockRequest: () => void,
    onOpenChange?: (open: boolean) => void
  ) {
    this.onOpenChange = onOpenChange;
    this.buildLauncherItems(apps);

    this.el = document.createElement('aside');
    this.el.id = 'kali-whisker-menu';
    this.el.className = 'kali-popover';
    this.el.hidden = true;
    this.el.setAttribute('role', 'menu');
    this.el.setAttribute('aria-label', 'Kali Linux Applications Menu');

    this.el.innerHTML = `
      <div class="kali-whisker-header">
        <div class="kali-whisker-search-wrap">
          ${KALI_ICONS.search}
          <input
            type="search"
            id="kali-whisker-search"
            class="kali-input"
            placeholder="Search Kali GUI tools & CLI utilities (ai, nmap, sqlmap, elf, shark...)"
            autocomplete="off"
            spellcheck="false"
          />
        </div>
      </div>
      <div class="kali-whisker-body">
        <nav class="kali-whisker-categories" id="kali-whisker-categories" aria-label="Tool Categories"></nav>
        <div class="kali-whisker-items" id="kali-whisker-items"></div>
      </div>
      <footer class="kali-whisker-footer">
        <div class="kali-whisker-user">
          <span class="kali-whisker-user-dot"></span>
          <span id="kali-whisker-user-label">kali@kali (10.13.37.2)</span>
        </div>
        <div class="kali-whisker-actions">
          <button type="button" class="kali-btn kali-btn-sm" data-whisker-action="undercover" title="Toggle Kali Undercover mode">
            Undercover
          </button>
          <button type="button" class="kali-btn kali-btn-sm" data-whisker-action="task-manager" title="Open Xfce Task Manager">
            Monitor
          </button>
          <button type="button" class="kali-btn kali-btn-sm kali-btn-danger" data-whisker-action="lock" title="Lock Session">
            Lock
          </button>
        </div>
      </footer>
    `;

    hostEl.appendChild(this.el);

    this.searchInputEl = this.el.querySelector<HTMLInputElement>('#kali-whisker-search')!;
    this.catContainerEl = this.el.querySelector<HTMLElement>('#kali-whisker-categories')!;
    this.itemsContainerEl = this.el.querySelector<HTMLElement>('#kali-whisker-items')!;
    this.userLabelEl = this.el.querySelector<HTMLElement>('#kali-whisker-user-label')!;

    this.wireEvents();
    this.renderCategories();
    this.renderItems();
  }

  public isOpen(): boolean {
    return this.isOpenState;
  }

  public toggle(): void {
    if (this.isOpenState) {
      this.close();
    } else {
      this.open();
    }
  }

  public open(): void {
    this.isOpenState = true;
    this.el.hidden = false;
    this.searchQuery = '';
    this.searchInputEl.value = '';

    try {
      const stats = this.osGetter().kernel.getStats();
      this.userLabelEl.textContent = `${stats.currentUser}@kali (10.13.37.2)`;
    } catch {
      // Keep default label
    }

    this.renderCategories();
    this.renderItems();
    this.onOpenChange?.(true);

    window.setTimeout(() => {
      this.searchInputEl.focus();
    }, 15);
  }

  public close(): void {
    if (!this.isOpenState) return;
    this.isOpenState = false;
    this.el.hidden = true;
    this.onOpenChange?.(false);
  }

  public containsTarget(target: Node | null): boolean {
    return Boolean(target && this.el.contains(target));
  }

  private buildLauncherItems(apps: AppDefinition[]): void {
    const guiItems: LauncherItem[] = apps.map((app) => ({
      id: `gui-${app.id}`,
      name: app.name,
      description: app.description || app.genericName,
      kind: 'GUI',
      iconSvg: app.iconSvg,
      categories: app.categories.length > 0 ? app.categories : ['10-system-utilities'],
      keywords: `${app.id} ${app.name} ${app.genericName} ${app.description}`.toLowerCase(),
      launch: (os) => {
        os.openApp(app.id);
      },
    }));

    const cliItems: LauncherItem[] = CURATED_CLI_SHORTCUTS.filter(
      (tool) => !(tool.kind === 'GUI' && apps.some((a) => a.name.toLowerCase() === tool.name.toLowerCase()))
    ).map((tool) => ({
      id: tool.id,
      name: tool.name,
      description: tool.description,
      kind: tool.kind ?? 'CLI',
      iconSvg: tool.iconSvg ?? KALI_ICONS.cliTool,
      categories: tool.categories,
      keywords: `${tool.name} ${tool.description} ${tool.command ?? ''}`.toLowerCase(),
      launch: (os) => {
        if (tool.launch) {
          tool.launch(os);
        } else if (tool.command) {
          os.runInTerminal(tool.command);
        }
      },
    }));

    this.launcherItems = [...guiItems, ...cliItems];
  }

  private wireEvents(): void {
    this.searchInputEl.addEventListener('input', () => {
      this.searchQuery = this.searchInputEl.value.trim().toLowerCase();
      this.renderCategories();
      this.renderItems();
    });

    this.searchInputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        this.close();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const filtered = this.getFilteredItems();
        if (filtered.length > 0) {
          this.close();
          filtered[0].launch(this.osGetter());
        }
      }
    });

    this.el.querySelectorAll<HTMLButtonElement>('[data-whisker-action]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const action = btn.dataset.whiskerAction;
        this.close();
        if (action === 'undercover') {
          this.osGetter().toggleUndercover();
        } else if (action === 'task-manager') {
          this.osGetter().openApp('task-manager');
        } else if (action === 'lock') {
          this.onLockRequest();
        }
      });
    });
  }

  private renderCategories(): void {
    this.catContainerEl.innerHTML = '';
    for (const cat of KALI_CATEGORIES) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'kali-whisker-cat-btn';
      if (!this.searchQuery && this.activeCategory === cat.id) {
        btn.classList.add('is-active');
      }
      btn.dataset.category = cat.id;
      if (cat.id === 'favorites') {
        btn.innerHTML = `<span class="kali-whisker-cat-code">${cat.shortCode}</span><span>${cat.label}</span>`;
      } else {
        btn.innerHTML = `<span>${cat.label}</span>`;
      }
      btn.addEventListener('click', () => {
        this.activeCategory = cat.id;
        this.searchQuery = '';
        this.searchInputEl.value = '';
        this.renderCategories();
        this.renderItems();
      });
      this.catContainerEl.appendChild(btn);
    }
  }

  private getFilteredItems(): LauncherItem[] {
    if (this.searchQuery) {
      return this.launcherItems.filter((item) => item.keywords.includes(this.searchQuery));
    }
    return this.launcherItems.filter((item) => item.categories.includes(this.activeCategory));
  }

  private renderItems(): void {
    this.itemsContainerEl.innerHTML = '';
    const filtered = this.getFilteredItems();

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'kali-whisker-empty';
      empty.textContent = `No Kali tools matched "${this.searchQuery}".`;
      this.itemsContainerEl.appendChild(empty);
      return;
    }

    for (const item of filtered) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'kali-whisker-item';
      row.dataset.launcherId = item.id;

      const kindClass = item.kind === 'GUI' ? 'is-gui' : 'is-cli';
      row.innerHTML = `
        <span class="kali-whisker-item-icon">${item.iconSvg}</span>
        <span class="kali-whisker-item-meta">
          <span class="kali-whisker-item-title-row">
            <span class="kali-whisker-item-name"></span>
            <span class="kali-whisker-item-kind ${kindClass}">${item.kind}</span>
          </span>
          <span class="kali-whisker-item-desc"></span>
        </span>
      `;
      row.querySelector<HTMLElement>('.kali-whisker-item-name')!.textContent = item.name;
      row.querySelector<HTMLElement>('.kali-whisker-item-desc')!.textContent = item.description;

      row.addEventListener('click', () => {
        this.close();
        item.launch(this.osGetter());
      });

      this.itemsContainerEl.appendChild(row);
    }
  }
}
