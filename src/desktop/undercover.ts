import { KALI_ICONS } from './icons';

export class UndercoverController {
  private active = false;
  private originalTitle: string;
  private exitBadgeEl: HTMLButtonElement;
  private listeners: Set<(active: boolean) => void> = new Set();

  constructor(private shellEl: HTMLElement, private onNotify?: (title: string, msg: string) => void) {
    this.originalTitle = document.title || 'KaliWasm GNU/Linux — WebAssembly Browser OS';

    this.exitBadgeEl = document.createElement('button');
    this.exitBadgeEl.type = 'button';
    this.exitBadgeEl.id = 'kali-exit-undercover-badge';
    this.exitBadgeEl.dataset.action = 'exit-undercover';
    this.exitBadgeEl.hidden = true;
    this.exitBadgeEl.title = 'Restore Kali Linux Dark GTK Desktop';
    this.exitBadgeEl.innerHTML = `${KALI_ICONS.undercover}<span>Exit Undercover</span>`;
    this.exitBadgeEl.addEventListener('click', () => {
      this.setUndercover(false);
    });
    this.shellEl.appendChild(this.exitBadgeEl);
  }

  public isUndercover(): boolean {
    return this.active;
  }

  public toggle(): boolean {
    return this.setUndercover(!this.active);
  }

  public setUndercover(next: boolean): boolean {
    if (this.active === next) return this.active;
    this.active = next;

    this.shellEl.classList.toggle('is-undercover', this.active);
    this.exitBadgeEl.hidden = !this.active;

    document.title = this.active
      ? 'Workspace Portal — Q4 Operations & Finance Sheet'
      : this.originalTitle;

    const wmTitle = this.shellEl.querySelector<HTMLElement>('[data-role="watermark-title"]');
    const wmSub = this.shellEl.querySelector<HTMLElement>('[data-role="watermark-sub"]');
    if (wmTitle && wmSub) {
      if (this.active) {
        wmTitle.textContent = 'ENTERPRISE WORKSPACE 2026';
        wmSub.textContent = 'Standard Office Productivity Environment';
      } else {
        wmTitle.textContent = 'KALI LINUX ROLLING • WASM32';
        wmSub.textContent = 'eth0: 10.13.37.2/24 • Kernel 6.12.8-kali-wasm';
      }
    }

    for (const fn of this.listeners) {
      fn(this.active);
    }

    if (this.onNotify) {
      if (this.active) {
        this.onNotify(
          'Kali Undercover Activated',
          'Desktop disguised as a corporate office workspace. Click "Exit Undercover" to restore Kali Dark.'
        );
      } else {
        this.onNotify('Kali Dark Restored', 'Exited Kali Undercover mode.');
      }
    }

    return this.active;
  }

  public onChange(listener: (active: boolean) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
}
