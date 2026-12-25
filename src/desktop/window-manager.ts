import type {
  AppDefinition,
  AppId,
  AppInstanceHandle,
  AppLaunchContext,
  KaliOSContext,
} from '../types/os';
import { KALI_ICONS } from './icons';

export type WorkspaceId = 1 | 2 | 3 | 4;

export interface ExtendedAppHandle extends AppInstanceHandle {
  executeCommand?: (command: string) => void;
  openFile?: (filePath: string) => void;
}

export interface ManagedWindowSnapshot {
  id: string;
  appId: AppId;
  title: string;
  iconSvg: string;
  workspace: WorkspaceId;
  minimized: boolean;
  maximized: boolean;
  focused: boolean;
  zIndex: number;
}

interface WindowRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface ManagedWindow {
  id: string;
  app: AppDefinition;
  title: string;
  workspace: WorkspaceId;
  minimized: boolean;
  maximized: boolean;
  snapped: 'none' | 'left' | 'right';
  zIndex: number;
  rect: WindowRect;
  restoreRect: WindowRect;
  el: HTMLElement;
  titleEl: HTMLElement;
  wsPillEl: HTMLButtonElement;
  maxBtnEl: HTMLButtonElement;
  bodyEl: HTMLElement;
  handle?: ExtendedAppHandle;
}

type SnapTarget = 'none' | 'left' | 'right' | 'maximize';
type ResizeDir = 'n' | 's' | 'e' | 'w' | 'nw' | 'ne' | 'sw' | 'se';

const PANEL_HEIGHT = 34;

export class WindowManager {
  private windows: Map<string, ManagedWindow> = new Map();
  private appsById: Map<AppId, AppDefinition> = new Map();
  private activeWorkspace: WorkspaceId = 1;
  private focusedWindowId: string | null = null;
  private nextZ = 100;
  private nextWinSeq = 1;
  private cascadeOffset = 0;
  private showDesktopSavedIds: string[] = [];

  private layerEl: HTMLElement;
  private snapPreviewEl: HTMLElement;
  private listeners: Set<() => void> = new Set();
  private osContextGetter: () => KaliOSContext;

  constructor(hostEl: HTMLElement, apps: AppDefinition[], osContextGetter: () => KaliOSContext) {
    this.osContextGetter = osContextGetter;
    for (const app of apps) {
      this.appsById.set(app.id, app);
    }

    this.layerEl = document.createElement('div');
    this.layerEl.id = 'kali-window-layer';

    this.snapPreviewEl = document.createElement('div');
    this.snapPreviewEl.id = 'kali-snap-preview';
    this.snapPreviewEl.hidden = true;
    this.layerEl.appendChild(this.snapPreviewEl);

    hostEl.appendChild(this.layerEl);

    window.addEventListener('resize', () => {
      this.constrainAllWindows();
    });
  }

  public getApps(): AppDefinition[] {
    return Array.from(this.appsById.values());
  }

  public getApp(appId: AppId): AppDefinition | undefined {
    return this.appsById.get(appId);
  }

  public getActiveWorkspace(): WorkspaceId {
    return this.activeWorkspace;
  }

  public setWorkspace(ws: WorkspaceId): void {
    if (this.activeWorkspace === ws) return;
    this.activeWorkspace = ws;
    this.showDesktopSavedIds = [];
    this.syncWorkspaceVisibility();

    // Focus topmost visible window on new workspace
    const topWin = this.getTopVisibleWindowOnWorkspace(ws);
    this.setFocusedWindow(topWin ? topWin.id : null);
    this.emitChange();
  }

  public getSnapshots(): ManagedWindowSnapshot[] {
    return Array.from(this.windows.values()).map((w) => ({
      id: w.id,
      appId: w.app.id,
      title: w.title,
      iconSvg: w.app.iconSvg,
      workspace: w.workspace,
      minimized: w.minimized,
      maximized: w.maximized,
      focused: w.id === this.focusedWindowId && !w.minimized && w.workspace === this.activeWorkspace,
      zIndex: w.zIndex,
    }));
  }

  public onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  public openApp(appId: AppId, args?: Record<string, unknown>): string {
    const app = this.appsById.get(appId);
    if (!app) {
      this.osContextGetter().notify(
        'Application Unavailable',
        `Module "${appId}" is not registered in this desktop session.`,
        'warn'
      );
      return '';
    }

    // Check singleton handling
    if (app.singleton) {
      const existing = this.findLatestWindowForApp(appId);
      if (existing) {
        if (existing.workspace !== this.activeWorkspace) {
          existing.workspace = this.activeWorkspace;
          existing.wsPillEl.textContent = `WS${existing.workspace}`;
          this.syncWorkspaceVisibility();
        }
        if (existing.minimized) {
          existing.minimized = false;
          existing.el.classList.remove('is-minimized');
        }
        this.focusWindow(existing.id);

        const fileArg =
          typeof args?.filePath === 'string'
            ? args.filePath
            : typeof args?.path === 'string'
              ? args.path
              : undefined;

        if (fileArg && existing.handle?.openFile) {
          existing.handle.openFile(fileArg);
        } else if (args && Object.keys(args).length > 0) {
          this.mountAppIntoWindow(existing, args);
        }
        return existing.id;
      }
    }

    const winId = `win-${app.id}-${this.nextWinSeq++}`;
    const bounds = this.getLayerSize();
    const minW = app.minWidth ?? 360;
    const minH = app.minHeight ?? 240;
    const width = Math.max(minW, Math.min(app.defaultWidth, bounds.width - 28));
    const height = Math.max(minH, Math.min(app.defaultHeight, bounds.height - 24));

    const offset = (this.cascadeOffset % 7) * 26;
    this.cascadeOffset++;

    const baseX = Math.max(116, Math.round((bounds.width - width) * 0.46) + offset - 60);
    const baseY = Math.max(14, Math.round((bounds.height - height) * 0.36) + offset - 40);
    const x = Math.max(12, Math.min(baseX, Math.max(12, bounds.width - width - 12)));
    const y = Math.max(8, Math.min(baseY, Math.max(8, bounds.height - height - 10)));

    const rect: WindowRect = { x, y, width, height };

    const winEl = document.createElement('section');
    winEl.className = 'kali-window';
    winEl.id = winId;
    winEl.dataset.windowId = winId;
    winEl.dataset.appId = app.id;
    winEl.setAttribute('role', 'dialog');
    winEl.setAttribute('aria-label', app.name);

    winEl.innerHTML = `
      <header class="kali-win-titlebar" data-role="titlebar">
        <div class="kali-win-title-group">
          <span class="kali-win-icon">${app.iconSvg}</span>
          <span class="kali-win-title" data-role="win-title"></span>
        </div>
        <div class="kali-win-controls">
          <button type="button" class="kali-win-ws-pill" data-win-action="cycle-workspace" title="Move window to next workspace">WS${this.activeWorkspace}</button>
          <button type="button" class="kali-win-btn" data-win-action="minimize" aria-label="Minimize window" title="Minimize">${KALI_ICONS.minimize}</button>
          <button type="button" class="kali-win-btn" data-win-action="maximize" aria-label="Maximize window" title="Maximize">${KALI_ICONS.maximize}</button>
          <button type="button" class="kali-win-btn is-close" data-win-action="close" aria-label="Close window" title="Close">${KALI_ICONS.close}</button>
        </div>
      </header>
      <div class="kali-win-body" data-role="win-body"></div>
      <div class="kali-resize-handle kali-resize-n" data-resize="n"></div>
      <div class="kali-resize-handle kali-resize-s" data-resize="s"></div>
      <div class="kali-resize-handle kali-resize-e" data-resize="e"></div>
      <div class="kali-resize-handle kali-resize-w" data-resize="w"></div>
      <div class="kali-resize-handle kali-resize-nw" data-resize="nw"></div>
      <div class="kali-resize-handle kali-resize-ne" data-resize="ne"></div>
      <div class="kali-resize-handle kali-resize-sw" data-resize="sw"></div>
      <div class="kali-resize-handle kali-resize-se" data-resize="se"></div>
    `;

    const titleEl = winEl.querySelector<HTMLElement>('[data-role="win-title"]')!;
    titleEl.textContent = app.name;
    const wsPillEl = winEl.querySelector<HTMLButtonElement>('[data-win-action="cycle-workspace"]')!;
    const maxBtnEl = winEl.querySelector<HTMLButtonElement>('[data-win-action="maximize"]')!;
    const bodyEl = winEl.querySelector<HTMLElement>('[data-role="win-body"]')!;

    const managed: ManagedWindow = {
      id: winId,
      app,
      title: app.name,
      workspace: this.activeWorkspace,
      minimized: false,
      maximized: false,
      snapped: 'none',
      zIndex: ++this.nextZ,
      rect,
      restoreRect: { ...rect },
      el: winEl,
      titleEl,
      wsPillEl,
      maxBtnEl,
      bodyEl,
    };

    this.applyWindowGeometry(managed);
    this.wireWindowEvents(managed);

    this.windows.set(winId, managed);
    this.layerEl.appendChild(winEl);
    this.showDesktopSavedIds = [];

    this.mountAppIntoWindow(managed, args);
    this.focusWindow(winId);
    return winId;
  }

  public findLatestWindowForApp(appId: AppId): ManagedWindow | undefined {
    let best: ManagedWindow | undefined;
    for (const w of this.windows.values()) {
      if (w.app.id === appId) {
        if (!best || w.zIndex > best.zIndex) {
          best = w;
        }
      }
    }
    return best;
  }

  public executeInExistingTerminal(command: string): boolean {
    // Prefer a terminal on the active workspace, else any open terminal
    let target: ManagedWindow | undefined;
    for (const w of this.windows.values()) {
      if (w.app.id === 'qterminal' && w.handle?.executeCommand) {
        if (w.workspace === this.activeWorkspace) {
          if (!target || target.workspace !== this.activeWorkspace || w.zIndex > target.zIndex) {
            target = w;
          }
        } else if (!target) {
          target = w;
        }
      }
    }

    if (!target || !target.handle?.executeCommand) {
      return false;
    }

    if (target.workspace !== this.activeWorkspace) {
      this.setWorkspace(target.workspace);
    }
    if (target.minimized) {
      target.minimized = false;
      target.el.classList.remove('is-minimized');
    }
    this.focusWindow(target.id);
    target.handle.executeCommand(command);
    return true;
  }

  public focusWindow(winId: string): void {
    const win = this.windows.get(winId);
    if (!win) return;

    if (win.workspace !== this.activeWorkspace) {
      this.activeWorkspace = win.workspace;
      this.syncWorkspaceVisibility();
    }

    if (win.minimized) {
      win.minimized = false;
      win.el.classList.remove('is-minimized');
    }

    win.zIndex = ++this.nextZ;
    win.el.style.zIndex = String(win.zIndex);
    this.setFocusedWindow(win.id);
    win.handle?.onFocus?.();
    this.emitChange();
  }

  public toggleTaskbarWindow(winId: string): void {
    const win = this.windows.get(winId);
    if (!win) return;
    if (win.minimized) {
      this.focusWindow(winId);
    } else if (this.focusedWindowId === winId && win.workspace === this.activeWorkspace) {
      this.minimizeWindow(winId);
    } else {
      this.focusWindow(winId);
    }
  }

  public minimizeWindow(winId: string): void {
    const win = this.windows.get(winId);
    if (!win || win.minimized) return;
    win.minimized = true;
    win.el.classList.add('is-minimized');
    if (this.focusedWindowId === winId) {
      const next = this.getTopVisibleWindowOnWorkspace(this.activeWorkspace);
      this.setFocusedWindow(next ? next.id : null);
    }
    this.emitChange();
  }

  public toggleMaximizeWindow(winId: string): void {
    const win = this.windows.get(winId);
    if (!win) return;

    if (win.maximized) {
      win.maximized = false;
      win.snapped = 'none';
      win.rect = { ...win.restoreRect };
      win.el.classList.remove('is-maximized');
      win.maxBtnEl.innerHTML = KALI_ICONS.maximize;
      win.maxBtnEl.title = 'Maximize';
    } else {
      if (win.snapped === 'none') {
        win.restoreRect = { ...win.rect };
      }
      win.maximized = true;
      win.snapped = 'none';
      win.el.classList.add('is-maximized');
      win.maxBtnEl.innerHTML = KALI_ICONS.restore;
      win.maxBtnEl.title = 'Restore';
    }

    this.applyWindowGeometry(win);
    const size = win.maximized ? this.getLayerSize() : win.rect;
    win.handle?.onResize?.(size.width, size.height - 33);
    this.focusWindow(winId);
  }

  public closeWindow(winId: string): void {
    const win = this.windows.get(winId);
    if (!win) return;

    try {
      win.handle?.destroy?.();
    } catch {
      // Ignore app teardown errors
    }

    win.el.remove();
    this.windows.delete(winId);

    if (this.focusedWindowId === winId) {
      const next = this.getTopVisibleWindowOnWorkspace(this.activeWorkspace);
      this.setFocusedWindow(next ? next.id : null);
    }
    this.emitChange();
  }

  public toggleShowDesktop(): void {
    const visibleOnWs = Array.from(this.windows.values()).filter(
      (w) => w.workspace === this.activeWorkspace && !w.minimized
    );

    if (visibleOnWs.length > 0) {
      this.showDesktopSavedIds = visibleOnWs.map((w) => w.id);
      for (const w of visibleOnWs) {
        w.minimized = true;
        w.el.classList.add('is-minimized');
      }
      this.setFocusedWindow(null);
      this.emitChange();
    } else if (this.showDesktopSavedIds.length > 0) {
      let lastId: string | null = null;
      for (const id of this.showDesktopSavedIds) {
        const w = this.windows.get(id);
        if (w && w.workspace === this.activeWorkspace) {
          w.minimized = false;
          w.el.classList.remove('is-minimized');
          lastId = w.id;
        }
      }
      this.showDesktopSavedIds = [];
      if (lastId) {
        this.focusWindow(lastId);
      } else {
        this.emitChange();
      }
    }
  }

  public moveWindowToWorkspace(winId: string, ws: WorkspaceId): void {
    const win = this.windows.get(winId);
    if (!win) return;
    win.workspace = ws;
    win.wsPillEl.textContent = `WS${ws}`;
    this.syncWorkspaceVisibility();
    if (ws !== this.activeWorkspace && this.focusedWindowId === winId) {
      const next = this.getTopVisibleWindowOnWorkspace(this.activeWorkspace);
      this.setFocusedWindow(next ? next.id : null);
    }
    this.emitChange();
  }

  private mountAppIntoWindow(win: ManagedWindow, args?: Record<string, unknown>): void {
    if (win.handle?.destroy) {
      try {
        win.handle.destroy();
      } catch {
        // Ignore previous cleanup error
      }
    }
    win.bodyEl.innerHTML = '';

    const ctx: AppLaunchContext = {
      os: this.osContextGetter(),
      windowId: win.id,
      container: win.bodyEl,
      args,
      setTitle: (newTitle: string) => {
        win.title = newTitle || win.app.name;
        win.titleEl.textContent = win.title;
        this.emitChange();
      },
      close: () => {
        this.closeWindow(win.id);
      },
    };

    try {
      const result = win.app.mount(ctx);
      if (result && typeof (result as Promise<unknown>).then === 'function') {
        (result as Promise<AppInstanceHandle | void>)
          .then((resolved) => {
            if (resolved && this.windows.has(win.id)) {
              win.handle = resolved as ExtendedAppHandle;
            }
          })
          .catch((err) => {
            console.error(`Failed mounting async app ${win.app.id}:`, err);
          });
      } else if (result) {
        win.handle = result as ExtendedAppHandle;
      }
    } catch (err) {
      console.error(`Failed mounting app ${win.app.id}:`, err);
      win.bodyEl.innerHTML = `<div style="padding:16px;color:var(--kali-red);">Failed to launch ${win.app.name}: ${String(err)}</div>`;
    }
  }

  private wireWindowEvents(win: ManagedWindow): void {
    // Focus on pointerdown anywhere inside window
    win.el.addEventListener('pointerdown', () => {
      if (this.focusedWindowId !== win.id) {
        this.focusWindow(win.id);
      }
    });

    const titlebar = win.el.querySelector<HTMLElement>('[data-role="titlebar"]')!;

    // Window action buttons
    win.el.querySelectorAll<HTMLButtonElement>('[data-win-action]').forEach((btn) => {
      btn.addEventListener('pointerdown', (e) => {
        e.stopPropagation();
      });
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const action = btn.dataset.winAction;
        if (action === 'minimize') {
          this.minimizeWindow(win.id);
        } else if (action === 'maximize') {
          this.toggleMaximizeWindow(win.id);
        } else if (action === 'close') {
          this.closeWindow(win.id);
        } else if (action === 'cycle-workspace') {
          const nextWs = ((win.workspace % 4) + 1) as WorkspaceId;
          this.moveWindowToWorkspace(win.id, nextWs);
        }
      });
    });

    // Double-click titlebar -> toggle maximize
    titlebar.addEventListener('dblclick', (e) => {
      if ((e.target as HTMLElement).closest('button')) return;
      this.toggleMaximizeWindow(win.id);
    });

    // Smooth pointer drag with edge-snap detection
    titlebar.addEventListener('pointerdown', (e) => {
      if (e.button !== 0 || (e.target as HTMLElement).closest('button')) return;
      e.preventDefault();
      this.focusWindow(win.id);

      const startClientX = e.clientX;
      const startClientY = e.clientY;
      let startRect = { ...win.rect };
      let hasMoved = false;
      let snapTarget: SnapTarget = 'none';

      const onMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startClientX;
        const dy = ev.clientY - startClientY;

        if (!hasMoved && Math.hypot(dx, dy) < 4) return;

        if (!hasMoved) {
          hasMoved = true;
          // Restore maximized or snapped window smoothly under cursor
          if (win.maximized || win.snapped !== 'none') {
            const restoredW = win.restoreRect.width;
            const restoredH = win.restoreRect.height;
            const layerBounds = this.getLayerSize();
            const ratioX = Math.min(0.85, Math.max(0.15, ev.clientX / Math.max(1, layerBounds.width)));
            win.maximized = false;
            win.snapped = 'none';
            win.el.classList.remove('is-maximized');
            win.maxBtnEl.innerHTML = KALI_ICONS.maximize;
            win.rect = {
              x: Math.round(ev.clientX - restoredW * ratioX),
              y: Math.max(0, ev.clientY - PANEL_HEIGHT - 16),
              width: restoredW,
              height: restoredH,
            };
            startRect = {
              x: win.rect.x - dx,
              y: win.rect.y - dy,
              width: restoredW,
              height: restoredH,
            };
          }
        }

        const bounds = this.getLayerSize();
        const nextX = Math.max(
          -startRect.width + 110,
          Math.min(startRect.x + dx, bounds.width - 110)
        );
        const nextY = Math.max(0, Math.min(startRect.y + dy, bounds.height - 34));

        win.rect.x = Math.round(nextX);
        win.rect.y = Math.round(nextY);
        this.applyWindowGeometry(win);

        // Edge-snap detection
        if (ev.clientY <= PANEL_HEIGHT + 8) {
          snapTarget = 'maximize';
        } else if (ev.clientX <= 16) {
          snapTarget = 'left';
        } else if (ev.clientX >= window.innerWidth - 16) {
          snapTarget = 'right';
        } else {
          snapTarget = 'none';
        }
        this.updateSnapPreview(snapTarget);
      };

      const onUp = () => {
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onUp);
        window.removeEventListener('pointercancel', onUp);
        this.updateSnapPreview('none');

        if (snapTarget === 'maximize') {
          win.restoreRect = { ...win.rect };
          win.maximized = true;
          win.snapped = 'none';
          win.el.classList.add('is-maximized');
          win.maxBtnEl.innerHTML = KALI_ICONS.restore;
          this.applyWindowGeometry(win);
          const bounds = this.getLayerSize();
          win.handle?.onResize?.(bounds.width, bounds.height - 33);
          this.emitChange();
        } else if (snapTarget === 'left' || snapTarget === 'right') {
          win.restoreRect = { ...win.rect };
          const bounds = this.getLayerSize();
          const halfW = Math.round(bounds.width / 2);
          win.snapped = snapTarget;
          win.rect = {
            x: snapTarget === 'left' ? 0 : halfW,
            y: 0,
            width: snapTarget === 'left' ? halfW : bounds.width - halfW,
            height: bounds.height,
          };
          this.applyWindowGeometry(win);
          win.handle?.onResize?.(win.rect.width, win.rect.height - 33);
          this.emitChange();
        } else if (hasMoved && win.snapped === 'none' && !win.maximized) {
          win.restoreRect = { ...win.rect };
        }
      };

      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onUp);
      window.addEventListener('pointercancel', onUp);
    });

    // 8-directional resize handles
    win.el.querySelectorAll<HTMLElement>('[data-resize]').forEach((handleEl) => {
      handleEl.addEventListener('pointerdown', (e) => {
        if (e.button !== 0 || win.maximized) return;
        e.preventDefault();
        e.stopPropagation();
        this.focusWindow(win.id);

        const dir = handleEl.dataset.resize as ResizeDir;
        const startX = e.clientX;
        const startY = e.clientY;
        const startRect = { ...win.rect };
        const minW = win.app.minWidth ?? 360;
        const minH = win.app.minHeight ?? 240;
        const bounds = this.getLayerSize();

        const onMove = (ev: PointerEvent) => {
          const dx = ev.clientX - startX;
          const dy = ev.clientY - startY;

          let { x, y, width, height } = startRect;

          if (dir.includes('e')) {
            width = Math.max(minW, Math.min(startRect.width + dx, bounds.width - x));
          }
          if (dir.includes('s')) {
            height = Math.max(minH, Math.min(startRect.height + dy, bounds.height - y));
          }
          if (dir.includes('w')) {
            const maxLeftShift = startRect.width - minW;
            const clampedDx = Math.max(-startRect.x, Math.min(dx, maxLeftShift));
            x = startRect.x + clampedDx;
            width = startRect.width - clampedDx;
          }
          if (dir.includes('n')) {
            const maxTopShift = startRect.height - minH;
            const clampedDy = Math.max(-startRect.y, Math.min(dy, maxTopShift));
            y = Math.max(0, startRect.y + clampedDy);
            height = startRect.height - (y - startRect.y);
          }

          win.snapped = 'none';
          win.rect = {
            x: Math.round(x),
            y: Math.round(y),
            width: Math.round(width),
            height: Math.round(height),
          };
          win.restoreRect = { ...win.rect };
          this.applyWindowGeometry(win);
          win.handle?.onResize?.(win.rect.width, win.rect.height - 33);
        };

        const onUp = () => {
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
          window.removeEventListener('pointercancel', onUp);
        };

        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onUp);
      });
    });
  }

  private updateSnapPreview(target: SnapTarget): void {
    if (target === 'none') {
      this.snapPreviewEl.hidden = true;
      return;
    }
    const bounds = this.getLayerSize();
    this.snapPreviewEl.hidden = false;
    if (target === 'maximize') {
      this.snapPreviewEl.style.left = '6px';
      this.snapPreviewEl.style.top = '6px';
      this.snapPreviewEl.style.width = `${bounds.width - 12}px`;
      this.snapPreviewEl.style.height = `${bounds.height - 12}px`;
    } else if (target === 'left') {
      this.snapPreviewEl.style.left = '6px';
      this.snapPreviewEl.style.top = '6px';
      this.snapPreviewEl.style.width = `${Math.round(bounds.width / 2) - 9}px`;
      this.snapPreviewEl.style.height = `${bounds.height - 12}px`;
    } else if (target === 'right') {
      const half = Math.round(bounds.width / 2);
      this.snapPreviewEl.style.left = `${half + 3}px`;
      this.snapPreviewEl.style.top = '6px';
      this.snapPreviewEl.style.width = `${bounds.width - half - 9}px`;
      this.snapPreviewEl.style.height = `${bounds.height - 12}px`;
    }
  }

  private applyWindowGeometry(win: ManagedWindow): void {
    win.el.style.zIndex = String(win.zIndex);
    if (!win.maximized) {
      win.el.style.left = `${win.rect.x}px`;
      win.el.style.top = `${win.rect.y}px`;
      win.el.style.width = `${win.rect.width}px`;
      win.el.style.height = `${win.rect.height}px`;
    }
  }

  private constrainAllWindows(): void {
    const bounds = this.getLayerSize();
    for (const win of this.windows.values()) {
      if (win.maximized) {
        win.handle?.onResize?.(bounds.width, bounds.height - 33);
        continue;
      }
      if (win.snapped === 'left') {
        win.rect = { x: 0, y: 0, width: Math.round(bounds.width / 2), height: bounds.height };
      } else if (win.snapped === 'right') {
        const half = Math.round(bounds.width / 2);
        win.rect = { x: half, y: 0, width: bounds.width - half, height: bounds.height };
      } else {
        win.rect.width = Math.min(win.rect.width, Math.max(360, bounds.width));
        win.rect.height = Math.min(win.rect.height, Math.max(240, bounds.height));
        win.rect.x = Math.max(-win.rect.width + 110, Math.min(win.rect.x, bounds.width - 110));
        win.rect.y = Math.max(0, Math.min(win.rect.y, Math.max(0, bounds.height - 36)));
      }
      this.applyWindowGeometry(win);
    }
  }

  private syncWorkspaceVisibility(): void {
    for (const win of this.windows.values()) {
      win.el.classList.toggle('is-hidden-workspace', win.workspace !== this.activeWorkspace);
    }
  }

  private getTopVisibleWindowOnWorkspace(ws: WorkspaceId): ManagedWindow | undefined {
    let best: ManagedWindow | undefined;
    for (const win of this.windows.values()) {
      if (win.workspace === ws && !win.minimized) {
        if (!best || win.zIndex > best.zIndex) {
          best = win;
        }
      }
    }
    return best;
  }

  private setFocusedWindow(winId: string | null): void {
    this.focusedWindowId = winId;
    for (const win of this.windows.values()) {
      win.el.classList.toggle('is-focused', win.id === winId && !win.minimized);
    }
  }

  private getLayerSize(): { width: number; height: number } {
    return {
      width: this.layerEl.clientWidth || window.innerWidth,
      height: this.layerEl.clientHeight || Math.max(300, window.innerHeight - PANEL_HEIGHT),
    };
  }

  private emitChange(): void {
    for (const fn of this.listeners) {
      fn();
    }
  }
}
