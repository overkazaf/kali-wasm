import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
} from '../../types/os';

interface EditorTab {
  id: string;
  title: string;
  filePath: string | null;
  content: string;
  dirty: boolean;
  scrollTop: number;
}

function basename(path: string): string {
  const parts = path.split('/').filter(Boolean);
  return parts[parts.length - 1] || path;
}

function parentPath(path: string): string {
  const parts = path.split('/').filter(Boolean);
  if (parts.length <= 1) return '/';
  return '/' + parts.slice(0, -1).join('/');
}

export const mousepadApp: AppDefinition = {
  id: 'mousepad',
  name: 'Mousepad',
  genericName: 'Text & Script Editor',
  description: 'Multi-tab Kali GTK code & shell script editor with VFS file browser and 1-click terminal runner',
  categories: ['10-system-utilities'],
  iconSvg: KALI_ICONS.mousepad,
  defaultWidth: 820,
  defaultHeight: 530,
  minWidth: 480,
  minHeight: 320,
  singleton: true,

  mount(ctx: AppLaunchContext): AppInstanceHandle & { openFile: (filePath: string) => void } {
    const { os, container, setTitle, close } = ctx;

    let tabSeq = 1;
    const tabs: EditorTab[] = [];
    let activeTabId = '';
    let modalMode: 'open' | 'save-as' = 'open';
    let browseDir = '/home/kali/Desktop';

    container.innerHTML = `
      <div class="mp-root">
        <div class="mp-tabbar" data-role="tabbar"></div>

        <div class="kali-toolbar">
          <button type="button" class="kali-btn kali-btn-sm" data-action="new-tab" title="New Untitled Buffer">+ New</button>
          <button type="button" class="kali-btn kali-btn-sm" data-action="open-vfs" title="Open File from VFS">Open from VFS</button>
          <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="save" title="Save to VFS (Ctrl+S)">Save (Ctrl+S)</button>
          <button type="button" class="kali-btn kali-btn-sm" data-action="save-as" title="Save As New VFS Path">Save As</button>
          <input
            type="text"
            class="kali-input mono"
            data-role="path-bar"
            style="flex:1;min-width:140px;height:24px;font-size:11.5px;"
            placeholder="/home/kali/Desktop/untitled.txt"
            aria-label="Current File VFS Path"
            spellcheck="false"
          />
          <button
            type="button"
            class="kali-btn kali-btn-sm"
            data-action="chmod-run"
            style="border-color:rgba(46,194,126,0.45);color:#4ce09b;"
            title="Save, chmod +x, and execute script in QTerminal"
          >
            Chmod +x &amp; Run in Terminal
          </button>
        </div>

        <div class="mp-editor-wrap">
          <div class="mp-gutter" data-role="gutter">1</div>
          <textarea
            class="mp-textarea"
            data-role="textarea"
            aria-label="Editor Text Content"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
            autocorrect="off"
          ></textarea>
        </div>

        <footer class="mp-statusbar">
          <span data-role="status-pos">Ln 1, Col 1</span>
          <span data-role="status-meta">UTF-8 • LF • Shell/Text</span>
        </footer>

        <div class="app-inline-modal" data-role="vfs-modal" hidden>
          <div class="app-inline-card">
            <div class="app-inline-title" data-role="vfs-modal-title">Open File from VFS</div>
            <input
              type="text"
              class="kali-input mono"
              data-role="vfs-modal-input"
              placeholder="/home/kali/Desktop/README-CYBER-RANGE.md"
              spellcheck="false"
            />
            <div class="app-inline-list" data-role="vfs-modal-list"></div>
            <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px;">
              <button type="button" class="kali-btn kali-btn-sm" data-modal-btn="cancel">Cancel</button>
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-modal-btn="confirm">Confirm</button>
            </div>
          </div>
        </div>
      </div>
    `;

    const tabbarEl = container.querySelector<HTMLElement>('[data-role="tabbar"]')!;
    const pathBarEl = container.querySelector<HTMLInputElement>('[data-role="path-bar"]')!;
    const gutterEl = container.querySelector<HTMLElement>('[data-role="gutter"]')!;
    const textareaEl = container.querySelector<HTMLTextAreaElement>('[data-role="textarea"]')!;
    const statusPosEl = container.querySelector<HTMLElement>('[data-role="status-pos"]')!;
    const statusMetaEl = container.querySelector<HTMLElement>('[data-role="status-meta"]')!;
    const chmodRunBtnEl = container.querySelector<HTMLButtonElement>('[data-action="chmod-run"]')!;
    const vfsModalEl = container.querySelector<HTMLElement>('[data-role="vfs-modal"]')!;
    const vfsModalTitleEl = container.querySelector<HTMLElement>('[data-role="vfs-modal-title"]')!;
    const vfsModalInputEl = container.querySelector<HTMLInputElement>('[data-role="vfs-modal-input"]')!;
    const vfsModalListEl = container.querySelector<HTMLElement>('[data-role="vfs-modal-list"]')!;

    const getActiveTab = (): EditorTab | undefined =>
      tabs.find((t) => t.id === activeTabId) || tabs[0];

    const updateGutterAndStatus = () => {
      const tab = getActiveTab();
      const val = textareaEl.value;
      const lineCount = Math.max(1, val.split('\n').length);
      const nums: string[] = [];
      for (let i = 1; i <= lineCount; i++) {
        nums.push(String(i));
      }
      gutterEl.textContent = nums.join('\n');
      gutterEl.scrollTop = textareaEl.scrollTop;

      const selStart = textareaEl.selectionStart || 0;
      const uptoCursor = val.slice(0, selStart);
      const linesBefore = uptoCursor.split('\n');
      const ln = linesBefore.length;
      const col = linesBefore[linesBefore.length - 1].length + 1;
      statusPosEl.textContent = `Ln ${ln}, Col ${col} • ${val.length} chars`;

      const p = tab?.filePath || pathBarEl.value || '';
      const isShell = p.endsWith('.sh') || val.startsWith('#!/');
      statusMetaEl.textContent = `${isShell ? 'POSIX Shell (.sh)' : 'UTF-8 Text'} • LF${tab?.dirty ? ' • Modified' : ''}`;
      chmodRunBtnEl.style.background = isShell ? 'rgba(46, 194, 126, 0.16)' : '';
    };

    const renderTabs = () => {
      tabbarEl.innerHTML = '';
      const active = getActiveTab();

      for (const tab of tabs) {
        const btn = document.createElement('div');
        btn.className = 'mp-tab';
        if (tab.id === activeTabId) btn.classList.add('is-active');
        btn.dataset.tabId = tab.id;
        btn.innerHTML = `
          ${tab.dirty ? '<span class="mp-dirty-dot" title="Unsaved changes"></span>' : ''}
          <span class="mp-tab-label"></span>
          <button type="button" class="qt-tab-close" aria-label="Close tab" title="Close">×</button>
        `;
        btn.querySelector<HTMLElement>('.mp-tab-label')!.textContent = tab.title;

        btn.addEventListener('click', (e) => {
          if ((e.target as HTMLElement).closest('.qt-tab-close')) return;
          switchToTab(tab.id);
        });
        btn.querySelector<HTMLButtonElement>('.qt-tab-close')!.addEventListener('click', (e) => {
          e.stopPropagation();
          closeTab(tab.id);
        });

        tabbarEl.appendChild(btn);
      }

      if (active) {
        setTitle(`Mousepad — ${active.filePath || active.title}${active.dirty ? ' *' : ''}`);
      }
    };

    const switchToTab = (tabId: string) => {
      const current = getActiveTab();
      if (current) {
        current.content = textareaEl.value;
        current.scrollTop = textareaEl.scrollTop;
      }
      const next = tabs.find((t) => t.id === tabId);
      if (!next) return;
      activeTabId = next.id;
      textareaEl.value = next.content;
      pathBarEl.value = next.filePath || '';
      renderTabs();
      updateGutterAndStatus();
      textareaEl.scrollTop = next.scrollTop;
      gutterEl.scrollTop = next.scrollTop;
      textareaEl.focus();
    };

    const createBlankTab = (initialContent = '', filePath: string | null = null) => {
      const num = tabSeq++;
      const tab: EditorTab = {
        id: `mp-tab-${num}`,
        title: filePath ? basename(filePath) : `untitled-${num}.sh`,
        filePath,
        content: initialContent,
        dirty: false,
        scrollTop: 0,
      };
      tabs.push(tab);
      switchToTab(tab.id);
      return tab;
    };

    const openFileInTab = (filePath: string) => {
      const existing = tabs.find((t) => t.filePath === filePath);
      if (existing) {
        switchToTab(existing.id);
        return;
      }

      const text = os.kernel.readFileText(filePath);
      if (text === null) {
        // Might be a new file path requested
        createBlankTab('', filePath);
        return;
      }

      // Replace single clean untitled tab if untouched
      if (
        tabs.length === 1 &&
        !tabs[0].filePath &&
        !tabs[0].dirty &&
        tabs[0].content.trim() === ''
      ) {
        tabs[0].filePath = filePath;
        tabs[0].title = basename(filePath);
        tabs[0].content = text;
        tabs[0].dirty = false;
        activeTabId = tabs[0].id;
        textareaEl.value = text;
        pathBarEl.value = filePath;
        renderTabs();
        updateGutterAndStatus();
        return;
      }

      createBlankTab(text, filePath);
    };

    const closeTab = (tabId: string) => {
      if (tabs.length <= 1) {
        close();
        return;
      }
      const idx = tabs.findIndex((t) => t.id === tabId);
      if (idx === -1) return;
      tabs.splice(idx, 1);
      if (activeTabId === tabId) {
        const next = tabs[Math.max(0, idx - 1)];
        activeTabId = next.id;
        textareaEl.value = next.content;
        pathBarEl.value = next.filePath || '';
      }
      renderTabs();
      updateGutterAndStatus();
    };

    const saveTabToPath = (tab: EditorTab, targetPath: string): boolean => {
      const cleanPath = targetPath.trim();
      if (!cleanPath.startsWith('/')) {
        os.notify('Invalid Path', 'VFS path must start with "/".', 'warn');
        return false;
      }
      const dir = parentPath(cleanPath);
      if (dir !== '/' && !os.kernel.stat(dir)) {
        os.kernel.mkdir(dir);
      }
      tab.content = textareaEl.value;
      const existingStat = os.kernel.stat(cleanPath);
      const mode = existingStat
        ? existingStat.mode
        : cleanPath.endsWith('.sh')
          ? 0o755
          : 0o644;
      const ok = os.kernel.writeFileText(cleanPath, tab.content, mode);
      if (ok) {
        tab.filePath = cleanPath;
        tab.title = basename(cleanPath);
        tab.dirty = false;
        pathBarEl.value = cleanPath;
        renderTabs();
        updateGutterAndStatus();
        os.notify('File Saved', `Wrote ${tab.content.length} bytes to ${cleanPath}.`, 'success');
        return true;
      }
      os.notify('Save Failed', `Could not write to ${cleanPath}.`, 'error');
      return false;
    };

    const triggerSave = () => {
      const tab = getActiveTab();
      if (!tab) return;
      const candidatePath = pathBarEl.value.trim() || tab.filePath;
      if (candidatePath) {
        saveTabToPath(tab, candidatePath);
      } else {
        openVfsModal('save-as');
      }
    };

    const renderVfsBrowserList = () => {
      vfsModalListEl.innerHTML = '';
      if (!os.kernel.stat(browseDir)) {
        browseDir = '/home/kali';
      }

      if (browseDir !== '/') {
        const upRow = document.createElement('button');
        upRow.type = 'button';
        upRow.className = 'app-inline-row';
        upRow.innerHTML = `<span>📁 .. (Up to ${parentPath(browseDir)})</span><span>DIR</span>`;
        upRow.addEventListener('click', () => {
          browseDir = parentPath(browseDir);
          if (modalMode === 'save-as') {
            const fname = basename(vfsModalInputEl.value || 'script.sh');
            vfsModalInputEl.value = browseDir === '/' ? `/${fname}` : `${browseDir}/${fname}`;
          }
          renderVfsBrowserList();
        });
        vfsModalListEl.appendChild(upRow);
      }

      const items = (os.kernel.listDir(browseDir) || []).sort((a, b) => {
        if (a.kind === 'dir' && b.kind !== 'dir') return -1;
        if (a.kind !== 'dir' && b.kind === 'dir') return 1;
        return a.name.localeCompare(b.name);
      });

      for (const entry of items) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'app-inline-row';
        const prefix = entry.kind === 'dir' ? '📁' : '📄';
        row.innerHTML = `<span class="row-name"></span><span style="color:var(--kali-text-muted);">${entry.kind.toUpperCase()}</span>`;
        row.querySelector<HTMLElement>('.row-name')!.textContent = `${prefix} ${entry.name}`;
        row.addEventListener('click', () => {
          if (entry.kind === 'dir') {
            browseDir = entry.path;
            if (modalMode === 'save-as') {
              const fname = basename(vfsModalInputEl.value || 'script.sh');
              vfsModalInputEl.value = `${browseDir}/${fname}`;
            }
            renderVfsBrowserList();
          } else {
            vfsModalInputEl.value = entry.path;
            if (modalMode === 'open') {
              confirmVfsModal();
            }
          }
        });
        vfsModalListEl.appendChild(row);
      }
    };

    const openVfsModal = (mode: 'open' | 'save-as') => {
      modalMode = mode;
      const tab = getActiveTab();
      const currentP = tab?.filePath || pathBarEl.value.trim();
      browseDir = currentP ? parentPath(currentP) : '/home/kali/Desktop';
      if (!os.kernel.stat(browseDir)) browseDir = '/home/kali';

      vfsModalTitleEl.textContent = mode === 'open' ? 'Open File from VFS' : 'Save File As (VFS Path)';
      vfsModalInputEl.value =
        mode === 'open'
          ? currentP || '/home/kali/Desktop/README-CYBER-RANGE.md'
          : currentP || `/home/kali/Desktop/${tab?.title || 'script.sh'}`;

      renderVfsBrowserList();
      vfsModalEl.hidden = false;
      window.setTimeout(() => {
        vfsModalInputEl.focus();
        vfsModalInputEl.select();
      }, 15);
    };

    const confirmVfsModal = () => {
      const target = vfsModalInputEl.value.trim();
      if (!target) return;
      vfsModalEl.hidden = true;
      if (modalMode === 'open') {
        openFileInTab(target);
      } else {
        const tab = getActiveTab();
        if (tab) {
          saveTabToPath(tab, target);
        }
      }
    };

    // Editor Events
    textareaEl.addEventListener('input', () => {
      const tab = getActiveTab();
      if (tab) {
        tab.content = textareaEl.value;
        if (!tab.dirty) {
          tab.dirty = true;
          renderTabs();
        }
      }
      updateGutterAndStatus();
    });

    textareaEl.addEventListener('scroll', () => {
      gutterEl.scrollTop = textareaEl.scrollTop;
    });

    textareaEl.addEventListener('click', updateGutterAndStatus);
    textareaEl.addEventListener('keyup', updateGutterAndStatus);

    textareaEl.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
        e.preventDefault();
        triggerSave();
      } else if (e.key === 'Tab') {
        e.preventDefault();
        const start = textareaEl.selectionStart;
        const end = textareaEl.selectionEnd;
        const val = textareaEl.value;
        textareaEl.value = val.slice(0, start) + '  ' + val.slice(end);
        textareaEl.selectionStart = textareaEl.selectionEnd = start + 2;
        textareaEl.dispatchEvent(new Event('input'));
      }
    });

    // Toolbar Actions
    container.querySelector<HTMLButtonElement>('[data-action="new-tab"]')!.addEventListener('click', () => {
      createBlankTab('#!/bin/sh\n# New KaliWasm Shell Script\n\n', null);
    });
    container.querySelector<HTMLButtonElement>('[data-action="open-vfs"]')!.addEventListener('click', () => {
      openVfsModal('open');
    });
    container.querySelector<HTMLButtonElement>('[data-action="save"]')!.addEventListener('click', () => {
      triggerSave();
    });
    container.querySelector<HTMLButtonElement>('[data-action="save-as"]')!.addEventListener('click', () => {
      openVfsModal('save-as');
    });

    chmodRunBtnEl.addEventListener('click', () => {
      const tab = getActiveTab();
      if (!tab) return;
      const targetPath =
        pathBarEl.value.trim() ||
        tab.filePath ||
        `/home/kali/Desktop/${tab.title.endsWith('.sh') ? tab.title : `${tab.title}.sh`}`;

      if (saveTabToPath(tab, targetPath)) {
        os.kernel.chmod(targetPath, 0o755);
        os.runInTerminal(`sh "${targetPath}"`);
      }
    });

    container.querySelector<HTMLButtonElement>('[data-modal-btn="cancel"]')!.addEventListener('click', () => {
      vfsModalEl.hidden = true;
    });
    container
      .querySelector<HTMLButtonElement>('[data-modal-btn="confirm"]')!
      .addEventListener('click', confirmVfsModal);
    vfsModalInputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        confirmVfsModal();
      } else if (e.key === 'Escape') {
        vfsModalEl.hidden = true;
      }
    });

    // Open initial filePath if provided
    const initialPath =
      typeof ctx.args?.filePath === 'string'
        ? ctx.args.filePath
        : typeof ctx.args?.path === 'string'
          ? ctx.args.path
          : null;

    if (initialPath) {
      openFileInTab(initialPath);
    } else {
      createBlankTab(
        '#!/bin/sh\n# KaliWasm Quick Recon Script\necho "[*] Scanning Cyber Range..."\nnmap -sV 10.13.37.10\n',
        null
      );
    }

    return {
      onFocus() {
        textareaEl.focus();
      },
      openFile(filePath: string) {
        openFileInTab(filePath);
      },
    };
  },
};
