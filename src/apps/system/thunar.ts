import { KALI_ICONS } from '../../desktop/icons';
import type {
  AppDefinition,
  AppInstanceHandle,
  AppLaunchContext,
  VfsEntry,
} from '../../types/os';

interface PlaceItem {
  label: string;
  path: string;
  iconSvg: string;
}

const THUNAR_PLACES: PlaceItem[] = [
  { label: 'kali (/home/kali)', path: '/home/kali', iconSvg: KALI_ICONS.thunar },
  { label: 'Desktop', path: '/home/kali/Desktop', iconSvg: KALI_ICONS.showDesktop },
  { label: 'ELF & Wasm Samples (/opt/samples)', path: '/opt/samples', iconSvg: KALI_ICONS.kaliRe },
  { label: 'WASI Binaries (/usr/local/bin)', path: '/usr/local/bin', iconSvg: KALI_ICONS.wasmFile },
  { label: 'Wordlists (/usr/share/wordlists)', path: '/usr/share/wordlists', iconSvg: KALI_ICONS.cyberCrypt },
  { label: 'System Config (/etc)', path: '/etc', iconSvg: KALI_ICONS.textFile },
  { label: 'Kernel Procfs (/proc)', path: '/proc', iconSvg: KALI_ICONS.procNode },
  { label: 'Filesystem Root (/)', path: '/', iconSvg: KALI_ICONS.thunar },
];

function normalizePath(p: string): string {
  if (!p || p.trim() === '') return '/';
  const parts = p.trim().split('/').filter(Boolean);
  const resolved: string[] = [];
  for (const seg of parts) {
    if (seg === '.') continue;
    if (seg === '..') resolved.pop();
    else resolved.push(seg);
  }
  return '/' + resolved.join('/');
}

function parentDir(p: string): string {
  const norm = normalizePath(p);
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return idx <= 0 ? '/' : norm.slice(0, idx);
}

function joinPath(dir: string, name: string): string {
  const norm = normalizePath(dir);
  return norm === '/' ? `/${name}` : `${norm}/${name}`;
}

function formatSize(entry: VfsEntry): string {
  if (entry.kind === 'dir') return '—';
  const b = entry.size || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function getEntryIconSvg(entry: VfsEntry): string {
  if (entry.kind === 'dir') return KALI_ICONS.thunar;
  if (entry.kind === 'proc' || entry.kind === 'device') return KALI_ICONS.procNode;
  const lower = entry.name.toLowerCase();
  if (lower.endsWith('.elf') || lower.endsWith('.so') || lower.endsWith('.o')) return KALI_ICONS.kaliRe;
  if (lower.endsWith('.wasm')) return KALI_ICONS.wasmFile;
  if (lower.endsWith('.pcap') || lower.endsWith('.pcapng')) return KALI_ICONS.kaliShark;
  if (lower.endsWith('.sh')) return KALI_ICONS.scriptFile;
  if (lower.endsWith('.md')) return KALI_ICONS.guideDoc;
  return KALI_ICONS.textFile;
}

function isRunnableEntry(entry: VfsEntry): boolean {
  if (entry.kind !== 'file') return false;
  const lower = entry.name.toLowerCase();
  return (
    lower.endsWith('.sh') ||
    lower.endsWith('.wasm') ||
    (entry.mode & 0o111) !== 0 ||
    entry.path.startsWith('/usr/local/bin/')
  );
}

export const thunarApp: AppDefinition = {
  id: 'thunar',
  name: 'Thunar File Manager',
  genericName: 'VFS File Manager',
  description: 'Browse in-memory Linux VFS, ELF/Wasm samples, /proc telemetry & upload/download files',
  categories: ['favorites', '10-system-utilities'],
  iconSvg: KALI_ICONS.thunar,
  defaultWidth: 880,
  defaultHeight: 540,
  minWidth: 540,
  minHeight: 340,
  singleton: false,

  mount(ctx: AppLaunchContext): AppInstanceHandle {
    const { os, container, setTitle } = ctx;

    const initialArgPath =
      typeof ctx.args?.dirPath === 'string'
        ? ctx.args.dirPath
        : typeof ctx.args?.filePath === 'string'
          ? ctx.args.filePath
          : typeof ctx.args?.path === 'string'
            ? ctx.args.path
            : '/home/kali';

    const startStat = os.kernel.stat(initialArgPath);
    let currentPath =
      startStat && startStat.kind === 'dir'
        ? normalizePath(initialArgPath)
        : startStat
          ? parentDir(initialArgPath)
          : '/home/kali';

    const historyStack: string[] = [currentPath];
    let historyPos = 0;
    let viewMode: 'list' | 'grid' = 'list';
    let selectedPath: string | null = null;
    let entries: VfsEntry[] = [];

    container.innerHTML = `
      <div class="thunar-root">
        <div class="thunar-toolbar">
          <div class="thunar-nav-group">
            <button type="button" class="kali-btn kali-btn-sm" data-action="back" title="Back">←</button>
            <button type="button" class="kali-btn kali-btn-sm" data-action="up" title="Parent Directory">↑ Up</button>
          </div>
          <form class="thunar-path-form" data-role="path-form">
            <input
              type="text"
              class="kali-input thunar-path-input"
              data-role="path-input"
              aria-label="Current Directory Path"
              spellcheck="false"
            />
          </form>
          <button type="button" class="kali-btn kali-btn-sm" data-action="toggle-view" title="Switch List / Grid View">
            Grid View
          </button>
          <button type="button" class="kali-btn kali-btn-sm" data-action="new-folder" title="Create New Folder">
            + Folder
          </button>
          <button type="button" class="kali-btn kali-btn-sm" data-action="new-file" title="Create New File">
            + File
          </button>
          <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-action="upload-host" title="Upload Host File into Current Directory">
            Upload
          </button>
        </div>

        <div class="thunar-body">
          <aside class="thunar-sidebar" data-role="places-sidebar" aria-label="Places">
            <div class="thunar-sidebar-heading">Places</div>
            <div data-role="places-list"></div>
          </aside>

          <main class="thunar-main">
            <div class="thunar-action-strip" data-role="action-strip" hidden>
              <span class="mono" data-role="selected-label" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"></span>
              <div class="thunar-action-buttons" data-role="action-buttons"></div>
            </div>
            <div class="thunar-content" data-role="content"></div>
          </main>
        </div>

        <footer class="thunar-statusbar">
          <span data-role="status-left">0 items</span>
          <span class="mono" data-role="status-right">/home/kali</span>
        </footer>

        <div class="thunar-ctx-menu" data-role="ctx-menu" hidden></div>

        <div class="app-inline-modal" data-role="create-modal" hidden>
          <div class="app-inline-card">
            <div class="app-inline-title" data-role="create-modal-title">Create New Folder</div>
            <input type="text" class="kali-input mono" data-role="create-modal-input" spellcheck="false" />
            <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px;">
              <button type="button" class="kali-btn kali-btn-sm" data-modal-action="cancel">Cancel</button>
              <button type="button" class="kali-btn kali-btn-sm kali-btn-primary" data-modal-action="confirm">Create</button>
            </div>
          </div>
        </div>

        <input type="file" data-role="upload-input" multiple hidden />
      </div>
    `;

    const backBtnEl = container.querySelector<HTMLButtonElement>('[data-action="back"]')!;
    const upBtnEl = container.querySelector<HTMLButtonElement>('[data-action="up"]')!;
    const toggleViewBtnEl = container.querySelector<HTMLButtonElement>('[data-action="toggle-view"]')!;
    const pathFormEl = container.querySelector<HTMLFormElement>('[data-role="path-form"]')!;
    const pathInputEl = container.querySelector<HTMLInputElement>('[data-role="path-input"]')!;
    const placesListEl = container.querySelector<HTMLElement>('[data-role="places-list"]')!;
    const actionStripEl = container.querySelector<HTMLElement>('[data-role="action-strip"]')!;
    const selectedLabelEl = container.querySelector<HTMLElement>('[data-role="selected-label"]')!;
    const actionButtonsEl = container.querySelector<HTMLElement>('[data-role="action-buttons"]')!;
    const contentEl = container.querySelector<HTMLElement>('[data-role="content"]')!;
    const statusLeftEl = container.querySelector<HTMLElement>('[data-role="status-left"]')!;
    const statusRightEl = container.querySelector<HTMLElement>('[data-role="status-right"]')!;
    const ctxMenuEl = container.querySelector<HTMLElement>('[data-role="ctx-menu"]')!;
    const createModalEl = container.querySelector<HTMLElement>('[data-role="create-modal"]')!;
    const createModalTitleEl = container.querySelector<HTMLElement>('[data-role="create-modal-title"]')!;
    const createModalInputEl = container.querySelector<HTMLInputElement>('[data-role="create-modal-input"]')!;
    const uploadInputEl = container.querySelector<HTMLInputElement>('[data-role="upload-input"]')!;

    let modalMode: 'folder' | 'file' = 'folder';

    const navigateTo = (targetPath: string, pushHistory = true) => {
      const norm = normalizePath(targetPath);
      const st = os.kernel.stat(norm);
      if (!st || st.kind !== 'dir') {
        os.notify('Thunar Navigation', `Directory not found: ${norm}`, 'warn');
        pathInputEl.value = currentPath;
        return;
      }
      currentPath = norm;
      selectedPath = null;
      if (pushHistory && historyStack[historyPos] !== norm) {
        historyStack.splice(historyPos + 1);
        historyStack.push(norm);
        historyPos = historyStack.length - 1;
      }
      refreshView();
    };

    const runEntryInTerminal = (entry: VfsEntry) => {
      const lower = entry.name.toLowerCase();
      if (lower.endsWith('.wasm')) {
        if (entry.path.startsWith('/usr/local/bin/')) {
          os.runInTerminal(entry.name.replace(/\.wasm$/i, ''));
        } else {
          os.runInTerminal(entry.path);
        }
      } else if (lower.endsWith('.sh')) {
        os.runInTerminal(`sh "${entry.path}"`);
      } else {
        os.runInTerminal(`"${entry.path}"`);
      }
    };

    const downloadEntryToHost = (entry: VfsEntry) => {
      const bytes = os.kernel.readFileBytes(entry.path);
      if (!bytes) {
        const text = os.kernel.readFileText(entry.path);
        if (text === null) {
          os.notify('Download Failed', `Unable to read ${entry.name}.`, 'error');
          return;
        }
        const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        triggerBlobDownload(blob, entry.name);
        return;
      }
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      const blob = new Blob([copy], { type: 'application/octet-stream' });
      triggerBlobDownload(blob, entry.name);
    };

    const triggerBlobDownload = (blob: Blob, filename: string) => {
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      os.notify('Downloaded to Host', `Exported ${filename} (${blob.size} bytes).`, 'success');
    };

    const deleteEntry = (entry: VfsEntry) => {
      const ok = os.kernel.remove(entry.path);
      if (ok) {
        if (selectedPath === entry.path) selectedPath = null;
        os.notify('Deleted', `Removed ${entry.path}.`, 'info');
        refreshView();
      } else {
        os.notify('Delete Refused', `Cannot remove ${entry.path} (protected or non-empty).`, 'error');
      }
    };

    const renderPlaces = () => {
      placesListEl.innerHTML = '';
      for (const pl of THUNAR_PLACES) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'thunar-place-btn';
        if (currentPath === pl.path) btn.classList.add('is-active');
        btn.dataset.placePath = pl.path;
        btn.title = pl.path;
        btn.innerHTML = `${pl.iconSvg}<span class="thunar-place-label"></span>`;
        btn.querySelector<HTMLElement>('.thunar-place-label')!.textContent = pl.label;
        btn.addEventListener('click', () => navigateTo(pl.path));
        placesListEl.appendChild(btn);
      }
    };

    const renderActionStrip = () => {
      const sel = entries.find((e) => e.path === selectedPath);
      if (!sel) {
        actionStripEl.hidden = true;
        return;
      }

      actionStripEl.hidden = false;
      selectedLabelEl.textContent = `${sel.name} (${sel.modeStr} • inode ${sel.inode})`;
      actionButtonsEl.innerHTML = '';

      const addBtn = (label: string, cls: string, onClick: () => void) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = `kali-btn kali-btn-sm ${cls}`.trim();
        b.textContent = label;
        b.addEventListener('click', onClick);
        actionButtonsEl.appendChild(b);
      };

      if (sel.kind === 'dir') {
        addBtn('Open Folder', 'kali-btn-primary', () => navigateTo(sel.path));
      } else {
        addBtn('Analyze in KaliRE', '', () =>
          os.openApp('kali-re', { filePath: sel.path, path: sel.path })
        );
        addBtn('Edit in Mousepad', '', () =>
          os.openApp('mousepad', { filePath: sel.path, path: sel.path })
        );
        if (isRunnableEntry(sel)) {
          addBtn('Run in Terminal', '', () => runEntryInTerminal(sel));
        }
        addBtn('Download to Host', '', () => downloadEntryToHost(sel));
      }
      addBtn('Delete', 'kali-btn-danger', () => deleteEntry(sel));
    };

    const openRowContextMenu = (entry: VfsEntry, clientX: number, clientY: number) => {
      selectedPath = entry.path;
      renderEntries();
      renderActionStrip();

      ctxMenuEl.innerHTML = '';
      const list = document.createElement('div');
      list.className = 'kali-menu-list';

      const addItem = (label: string, danger: boolean, fn: () => void) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = danger ? 'kali-menu-item is-danger' : 'kali-menu-item';
        b.textContent = label;
        b.addEventListener('click', () => {
          ctxMenuEl.hidden = true;
          fn();
        });
        list.appendChild(b);
      };

      if (entry.kind === 'dir') {
        addItem('Open Directory', false, () => navigateTo(entry.path));
        addItem('Open Terminal Here', false, () => os.runInTerminal(`cd "${entry.path}" && ls -la`));
      } else {
        addItem('Open Default', false, () => os.openFileInApp(entry.path));
        addItem('Analyze in KaliRE', false, () =>
          os.openApp('kali-re', { filePath: entry.path, path: entry.path })
        );
        addItem('Edit in Mousepad', false, () =>
          os.openApp('mousepad', { filePath: entry.path, path: entry.path })
        );
        if (isRunnableEntry(entry)) {
          addItem('Run in Terminal', false, () => runEntryInTerminal(entry));
        }
        addItem('Download to Host', false, () => downloadEntryToHost(entry));
      }

      const sep = document.createElement('div');
      sep.className = 'kali-menu-sep';
      list.appendChild(sep);
      addItem('Delete', true, () => deleteEntry(entry));

      ctxMenuEl.appendChild(list);
      ctxMenuEl.hidden = false;
      const x = Math.min(clientX, window.innerWidth - 220);
      const y = Math.min(clientY, window.innerHeight - 220);
      ctxMenuEl.style.left = `${x}px`;
      ctxMenuEl.style.top = `${y}px`;
    };

    const activateEntry = (entry: VfsEntry) => {
      if (entry.kind === 'dir') {
        navigateTo(entry.path);
      } else {
        os.openFileInApp(entry.path);
      }
    };

    const renderEntries = () => {
      contentEl.innerHTML = '';

      if (entries.length === 0) {
        contentEl.innerHTML = `<div style="padding:32px;text-align:center;color:var(--kali-text-muted);">Directory is empty</div>`;
        return;
      }

      if (viewMode === 'grid') {
        const grid = document.createElement('div');
        grid.className = 'thunar-grid';

        for (const entry of entries) {
          const card = document.createElement('div');
          card.className = 'thunar-card';
          if (entry.path === selectedPath) card.classList.add('is-selected');
          card.dataset.entryPath = entry.path;
          card.tabIndex = 0;

          card.innerHTML = `
            <div class="thunar-card-icon">${getEntryIconSvg(entry)}</div>
            <div class="thunar-card-name"></div>
            <div class="thunar-card-meta">${formatSize(entry)} • ${entry.modeStr}</div>
          `;
          card.querySelector<HTMLElement>('.thunar-card-name')!.textContent = entry.name;

          card.addEventListener('click', (e) => {
            e.stopPropagation();
            selectedPath = entry.path;
            renderEntries();
            renderActionStrip();
          });
          card.addEventListener('dblclick', () => activateEntry(entry));
          card.addEventListener('contextmenu', (e) => {
            e.preventDefault();
            e.stopPropagation();
            openRowContextMenu(entry, e.clientX, e.clientY);
          });

          grid.appendChild(card);
        }
        contentEl.appendChild(grid);
        return;
      }

      // Detailed List View
      const table = document.createElement('table');
      table.className = 'kali-table';
      table.innerHTML = `
        <thead>
          <tr>
            <th>Name</th>
            <th>Size</th>
            <th>Permissions</th>
            <th>Owner</th>
            <th>Inode</th>
          </tr>
        </thead>
        <tbody></tbody>
      `;
      const tbody = table.querySelector('tbody')!;

      for (const entry of entries) {
        const tr = document.createElement('tr');
        if (entry.path === selectedPath) tr.classList.add('is-selected');
        tr.dataset.entryPath = entry.path;
        tr.style.cursor = 'pointer';

        tr.innerHTML = `
          <td>
            <div class="thunar-row-name">
              ${getEntryIconSvg(entry)}
              <span class="thunar-entry-label"></span>
            </div>
          </td>
          <td class="mono">${formatSize(entry)}</td>
          <td class="mono" style="color:var(--kali-cyan);">${entry.modeStr}</td>
          <td class="mono">${entry.owner}:${entry.group}</td>
          <td class="mono" style="color:var(--kali-text-muted);">${entry.inode}</td>
        `;
        tr.querySelector<HTMLElement>('.thunar-entry-label')!.textContent = entry.name;

        tr.addEventListener('click', (e) => {
          e.stopPropagation();
          selectedPath = entry.path;
          tbody.querySelectorAll('tr').forEach((r) => {
            r.classList.toggle('is-selected', r === tr);
          });
          renderActionStrip();
        });
        tr.addEventListener('dblclick', () => activateEntry(entry));
        tr.addEventListener('contextmenu', (e) => {
          e.preventDefault();
          e.stopPropagation();
          openRowContextMenu(entry, e.clientX, e.clientY);
        });

        tbody.appendChild(tr);
      }

      contentEl.appendChild(table);
    };

    const refreshView = () => {
      pathInputEl.value = currentPath;
      backBtnEl.disabled = historyPos <= 0;
      upBtnEl.disabled = currentPath === '/';
      toggleViewBtnEl.textContent = viewMode === 'list' ? 'Grid View' : 'List View';
      setTitle(`Thunar — ${currentPath}`);

      const rawList = os.kernel.listDir(currentPath) || [];
      entries = [...rawList].sort((a, b) => {
        if (a.kind === 'dir' && b.kind !== 'dir') return -1;
        if (a.kind !== 'dir' && b.kind === 'dir') return 1;
        return a.name.localeCompare(b.name);
      });

      if (selectedPath && !entries.some((e) => e.path === selectedPath)) {
        selectedPath = null;
      }

      renderPlaces();
      renderEntries();
      renderActionStrip();

      const dirCount = entries.filter((e) => e.kind === 'dir').length;
      const fileCount = entries.length - dirCount;
      const totalBytes = entries.reduce((sum, e) => sum + (e.kind === 'dir' ? 0 : e.size || 0), 0);
      statusLeftEl.textContent = `${dirCount} folders, ${fileCount} files (${totalBytes} bytes)`;
      statusRightEl.textContent = currentPath;
    };

    // Toolbar Events
    backBtnEl.addEventListener('click', () => {
      if (historyPos > 0) {
        historyPos--;
        currentPath = historyStack[historyPos];
        selectedPath = null;
        refreshView();
      }
    });

    upBtnEl.addEventListener('click', () => {
      if (currentPath !== '/') {
        navigateTo(parentDir(currentPath));
      }
    });

    pathFormEl.addEventListener('submit', (e) => {
      e.preventDefault();
      navigateTo(pathInputEl.value);
    });

    toggleViewBtnEl.addEventListener('click', () => {
      viewMode = viewMode === 'list' ? 'grid' : 'list';
      refreshView();
    });

    const openCreateModal = (mode: 'folder' | 'file') => {
      modalMode = mode;
      createModalTitleEl.textContent =
        mode === 'folder'
          ? `New Folder in ${currentPath}`
          : `New File in ${currentPath}`;
      createModalInputEl.value = mode === 'folder' ? 'loot' : 'notes.txt';
      createModalEl.hidden = false;
      window.setTimeout(() => {
        createModalInputEl.focus();
        createModalInputEl.select();
      }, 15);
    };

    const confirmCreateModal = () => {
      const name = createModalInputEl.value.trim().replace(/\//g, '');
      if (!name) return;
      const target = joinPath(currentPath, name);
      createModalEl.hidden = true;

      if (modalMode === 'folder') {
        if (os.kernel.mkdir(target)) {
          selectedPath = target;
          refreshView();
        } else {
          os.notify('mkdir Failed', `Could not create folder ${target}.`, 'error');
        }
      } else {
        const mode = name.endsWith('.sh') ? 0o755 : 0o644;
        const starter = name.endsWith('.sh') ? '#!/bin/sh\n\n' : '';
        if (os.kernel.writeFileText(target, starter, mode)) {
          selectedPath = target;
          refreshView();
          os.openApp('mousepad', { filePath: target, path: target });
        } else {
          os.notify('File Creation Failed', `Could not create ${target}.`, 'error');
        }
      }
    };

    container.querySelector<HTMLButtonElement>('[data-action="new-folder"]')!.addEventListener('click', () => {
      openCreateModal('folder');
    });
    container.querySelector<HTMLButtonElement>('[data-action="new-file"]')!.addEventListener('click', () => {
      openCreateModal('file');
    });
    container
      .querySelector<HTMLButtonElement>('[data-modal-action="cancel"]')!
      .addEventListener('click', () => {
        createModalEl.hidden = true;
      });
    container
      .querySelector<HTMLButtonElement>('[data-modal-action="confirm"]')!
      .addEventListener('click', confirmCreateModal);
    createModalInputEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        confirmCreateModal();
      } else if (e.key === 'Escape') {
        createModalEl.hidden = true;
      }
    });

    container.querySelector<HTMLButtonElement>('[data-action="upload-host"]')!.addEventListener('click', () => {
      uploadInputEl.value = '';
      uploadInputEl.click();
    });

    uploadInputEl.addEventListener('change', async () => {
      const files = uploadInputEl.files;
      if (!files || files.length === 0) return;
      for (const file of Array.from(files)) {
        const buf = await file.arrayBuffer();
        const dest = joinPath(currentPath, file.name.replace(/\//g, '_'));
        if (os.kernel.writeFileBytes(dest, new Uint8Array(buf), 0o755)) {
          selectedPath = dest;
          os.notify('Uploaded to VFS', `Wrote ${dest} (${buf.byteLength} bytes).`, 'success');
        } else {
          os.notify('Upload Failed', `Could not write ${dest}.`, 'error');
        }
      }
      refreshView();
    });

    // Dismiss row context menu on click outside
    const onDocPointerDown = (e: PointerEvent) => {
      if (!ctxMenuEl.hidden && !ctxMenuEl.contains(e.target as Node)) {
        ctxMenuEl.hidden = true;
      }
    };
    document.addEventListener('pointerdown', onDocPointerDown);

    contentEl.addEventListener('click', () => {
      selectedPath = null;
      renderEntries();
      renderActionStrip();
    });

    // Subscribe to live VFS updates
    const unsubVfs = os.kernel.onVfsChanged(() => {
      refreshView();
    });

    refreshView();

    return {
      destroy() {
        unsubVfs();
        document.removeEventListener('pointerdown', onDocPointerDown);
      },
    };
  },
};
