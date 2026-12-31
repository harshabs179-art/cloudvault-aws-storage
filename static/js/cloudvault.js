/* CloudVault Interactive Dashboard, AI Document Assistant & S3 File Manager */

const state = {
  currentView: window.INITIAL_VIEW || 'dashboard',
  currentFolder: '/',
  layoutMode: (typeof window !== 'undefined' && window.innerWidth < 768) ? 'grid' : 'list',
  dashboardData: null,
  isAdmin: false,
  driveLabel: 'Personal Drive',
  filesList: [],
  foldersList: [],
  teamFolders: [],
  selectedFileIds: new Set(),
  storageChart: null,
  storageDetailChart: null,
  dailyUploadsChart: null,
  searchTimer: null,
  page: 1,
  perPage: 24,
  totalPages: 1,
  totalFilesCount: 0,
};

const CATEGORY_META = {
  pdf: { label: 'PDF', icon: 'bi-file-earmark-pdf-fill', cls: 'cat-pdf' },
  image: { label: 'Image', icon: 'bi-file-earmark-image-fill', cls: 'cat-image' },
  word: { label: 'Word', icon: 'bi-file-earmark-word-fill', cls: 'cat-word' },
  excel: { label: 'Excel', icon: 'bi-file-earmark-spreadsheet-fill', cls: 'cat-excel' },
  powerpoint: { label: 'PPT', icon: 'bi-file-earmark-slides-fill', cls: 'cat-powerpoint' },
  text: { label: 'Text', icon: 'bi-file-earmark-code-fill', cls: 'cat-text' },
  zip: { label: 'ZIP', icon: 'bi-file-earmark-zip-fill', cls: 'cat-zip' },
  other: { label: 'File', icon: 'bi-file-earmark-fill', cls: 'cat-other' },
};

function jsArg(str) {
  return escapeHtml(JSON.stringify(String(str ?? '')));
}

const _pendingTrashIds = new Set();
const _pendingDeleteIds = new Set();

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = b;
  for (const u of units) {
    val /= 1024;
    if (val < 1024 || u === 'TB') {
      if (Math.abs(val - Math.round(val)) < 0.05 && val >= 1) {
        return `${Math.round(val)} ${u}`;
      }
      return `${val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${u}`;
    }
  }
  return `${val.toFixed(2)} TB`;
}

function toggleMobileSidebar(forceOpen) {
  const sb = document.getElementById('cvSidebar');
  const bd = document.getElementById('cvSidebarBackdrop');
  if (!sb) return;
  const isOpen = typeof forceOpen === 'boolean' ? forceOpen : !sb.classList.contains('open');
  sb.classList.toggle('open', isOpen);
  if (bd) bd.classList.toggle('show', isOpen);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, { credentials: 'same-origin', ...options });
  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    data = {};
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

// ------------------------------------------------------------------
// Navigation & View Switching
// ------------------------------------------------------------------
function switchView(view, options = {}) {
  if (view !== state.currentView || options.folder !== undefined || options.category !== undefined) {
    state.page = 1;
  }
  state.currentView = view;
  if (options.folder !== undefined) state.currentFolder = options.folder;
  if (options.category !== undefined) {
    const sel = document.getElementById('filterCategorySelect');
    if (sel) sel.value = options.category;
  }

  document.querySelectorAll('#sidebarNav .cv-nav-item[data-view]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });

  document.querySelectorAll('.cv-view').forEach((sec) => sec.classList.add('d-none'));
  toggleMobileSidebar(false);

  const aiFab = document.getElementById('cvAiFab');
  const aiDrawer = document.getElementById('cvAiDrawer');
  if (aiFab) aiFab.classList.toggle('d-none', view === 'ai');
  if (aiDrawer && view === 'ai') aiDrawer.classList.add('d-none');

  if (view === 'dashboard') {
    document.getElementById('view-dashboard').classList.remove('d-none');
    refreshDashboardData();
  } else if (['files', 'recent', 'starred', 'duplicates', 'trash'].includes(view)) {
    document.getElementById('view-files').classList.remove('d-none');
    configureFilesViewHeader(view);
    reloadFilesView();
  } else if (view === 'upload') {
    document.getElementById('view-upload').classList.remove('d-none');
    refreshDashboardData(true);
  } else if (view === 'ai') {
    document.getElementById('view-ai').classList.remove('d-none');
    loadAiWorkspace();
  } else if (view === 'shared') {
    document.getElementById('view-shared').classList.remove('d-none');
    loadSharedWithMeView();
  } else if (view === 'storage') {
    document.getElementById('view-storage').classList.remove('d-none');
    refreshDashboardData();
  } else if (view === 'settings') {
    document.getElementById('view-settings').classList.remove('d-none');
  }
}

function isUserAdmin() {
  return Boolean(state.dashboardData?.user?.is_admin ?? state.isAdmin);
}

function getDriveLabel() {
  if (state.dashboardData?.drive_label) return state.dashboardData.drive_label;
  if (state.driveLabel) return state.driveLabel;
  return isUserAdmin() ? 'Root Drive' : 'Personal Drive';
}

function isRestrictedAdminFolderPath(path) {
  const norm = String(path || '/').trim().replace(/\\/g, '/').toLowerCase();
  return norm === '/admin reports' || norm.startsWith('/admin reports/');
}

function configureFilesViewHeader(view) {
  const titles = {
    files: getDriveLabel(),
    recent: 'Recently Accessed Files',
    starred: 'Starred Files',
    duplicates: 'Duplicate Files (SHA-256 Match)',
    trash: 'Recycle Bin',
  };
  document.getElementById('filesViewTitle').textContent = titles[view] || 'My Files';
  const foldersSection = document.getElementById('foldersSection');
  const btnEmptyTrash = document.getElementById('btnEmptyTrash');
  const btnUploadShortcut = document.getElementById('btnViewUploadShortcut');

  if (view === 'trash') {
    foldersSection.classList.add('d-none');
    btnEmptyTrash.classList.remove('d-none');
    btnUploadShortcut.classList.add('d-none');
  } else if (view === 'files') {
    foldersSection.classList.remove('d-none');
    btnEmptyTrash.classList.add('d-none');
    btnUploadShortcut.classList.remove('d-none');
  } else {
    foldersSection.classList.add('d-none');
    btnEmptyTrash.classList.add('d-none');
    btnUploadShortcut.classList.remove('d-none');
  }
  state.selectedFileIds.clear();
  updateBulkZipButton();
  renderBreadcrumbs();
}

function renderBreadcrumbs() {
  const nav = document.getElementById('folderBreadcrumbs');
  if (!nav) return;
  if (state.currentView !== 'files') {
    nav.innerHTML = `<span class="small text-muted-cv">Filtered workspace view</span>`;
    return;
  }
  const parts = state.currentFolder.split('/').filter(Boolean);
  let html = `<ol class="breadcrumb mb-0 small"><li class="breadcrumb-item"><a href="#" class="text-decoration-none gradient-text fw-semibold" onclick="openFolder('/'); return false;">${escapeHtml(getDriveLabel())}</a></li>`;
  let acc = '';
  parts.forEach((p, idx) => {
    acc += '/' + p;
    const isLast = idx === parts.length - 1;
    if (isLast) {
      html += `<li class="breadcrumb-item active" style="color: var(--text-main);">${escapeHtml(p)}</li>`;
    } else {
      const target = acc;
      html += `<li class="breadcrumb-item"><a href="#" class="text-decoration-none" style="color: var(--text-soft);" onclick="openFolder('${escapeHtml(target)}'); return false;">${escapeHtml(p)}</a></li>`;
    }
  });
  html += `</ol>`;
  nav.innerHTML = html;
}

function openFolder(path) {
  state.currentFolder = path || '/';
  if (state.currentView !== 'files') {
    switchView('files', { folder: state.currentFolder });
  } else {
    renderBreadcrumbs();
    reloadFilesView();
  }
}

function toggleFilesLayout() {
  state.layoutMode = state.layoutMode === 'list' ? 'grid' : 'list';
  const icon = document.getElementById('layoutToggleIcon');
  if (icon) icon.className = state.layoutMode === 'list' ? 'bi bi-grid-3x3-gap-fill' : 'bi bi-list-ul';
  renderFilesContainer();
}

// ------------------------------------------------------------------
// Dashboard Data, Charts & Analytics
// ------------------------------------------------------------------
async function refreshDashboardData(foldersOnly = false) {
  try {
    const data = await apiFetch('/api/dashboard');
    state.dashboardData = data;
    state.isAdmin = Boolean(data.user?.is_admin);
    state.driveLabel = data.drive_label || (state.isAdmin ? 'Root Drive' : 'Personal Drive');
    state.foldersList = (data.folders || []).filter((f) => state.isAdmin || !isRestrictedAdminFolderPath(f.path));
    if (state.currentView === 'files') {
      document.getElementById('filesViewTitle').textContent = getDriveLabel();
      renderBreadcrumbs();
    }

    const u = data.user;
    document.getElementById('kpiTotalFiles').textContent = data.total_files;
    document.getElementById('kpiUsedStorage').textContent = u.used_fmt || fmtBytes(u.used_bytes);
    document.getElementById('kpiQuotaLabel').textContent = `of ${u.quota_fmt || fmtBytes(u.storage_quota_bytes)} (${u.quota_pct}%)`;
    document.getElementById('kpiStarredCount').textContent = data.starred_count;
    document.getElementById('kpiFolderCount').textContent = data.total_folders;
    document.getElementById('kpiShareCount').textContent = data.active_shares;
    document.getElementById('navTrashBadge').textContent = data.trash_count;
    document.getElementById('navSharedBadge').textContent = data.shared_with_me_count || 0;

    // Update storage summary strip & 80%/90%/100% warning banner
    const totalEl = document.getElementById('dashTotalQuota');
    if (totalEl) totalEl.textContent = u.quota_fmt || fmtBytes(u.storage_quota_bytes);
    const aiQuotaEl = document.getElementById('dashAiQuotaLabel');
    if (aiQuotaEl) aiQuotaEl.textContent = u.quota_fmt || fmtBytes(u.storage_quota_bytes);
    const usedEl = document.getElementById('dashUsedStorage');
    if (usedEl) usedEl.textContent = u.used_fmt || fmtBytes(u.used_bytes);
    const availEl = document.getElementById('dashAvailableStorage');
    if (availEl) availEl.textContent = u.available_fmt || fmtBytes(u.available_bytes);
    const pctEl = document.getElementById('dashQuotaPct');
    if (pctEl) pctEl.textContent = `${u.quota_pct}%`;
    const barEl = document.getElementById('dashQuotaBar');
    if (barEl) {
      barEl.style.width = `${u.quota_pct}%`;
      barEl.style.background = u.quota_pct >= 90 ? '#f43f5e' : (u.quota_pct >= 80 ? '#f59e0b' : 'var(--grad-primary)');
    }

    const warnBanner = document.getElementById('storageWarningBanner');
    const warnText = document.getElementById('storageWarningText');
    if (warnBanner && warnText) {
      if (u.warning_level === 'critical_100') {
        warnBanner.className = 'alert alert-danger d-flex rounded-4 mb-3 align-items-center justify-content-between';
        warnText.textContent = `Storage Full (100%): ${u.used_fmt} of ${u.quota_fmt} used. Delete files to free space before uploading.`;
      } else if (u.warning_level === 'danger_90') {
        warnBanner.className = 'alert alert-danger d-flex rounded-4 mb-3 align-items-center justify-content-between';
        warnText.textContent = `Critical Storage Warning (${u.quota_pct}%): Only ${u.available_fmt} remaining out of ${u.quota_fmt}.`;
      } else if (u.warning_level === 'warning_80') {
        warnBanner.className = 'alert alert-warning d-flex rounded-4 mb-3 align-items-center justify-content-between';
        warnText.textContent = `Storage Warning (${u.quota_pct}%): ${u.used_fmt} used, ${u.available_fmt} remaining out of ${u.quota_fmt}.`;
      } else {
        warnBanner.classList.add('d-none');
      }
    }

    const notifBadge = document.getElementById('notifUnreadBadge');
    if (notifBadge) {
      notifBadge.textContent = u.unread_notifications || 0;
      notifBadge.classList.toggle('d-none', !u.unread_notifications);
    }

    document.getElementById('sidebarQuotaPct').textContent = `${u.quota_pct}%`;
    document.getElementById('sidebarQuotaBar').style.width = `${u.quota_pct}%`;
    document.getElementById('sidebarQuotaText').textContent = `${u.used_fmt || fmtBytes(u.used_bytes)} of ${u.quota_fmt || fmtBytes(u.storage_quota_bytes)} used`;
    const sbAvail = document.getElementById('sidebarAvailableText');
    if (sbAvail) sbAvail.textContent = `Available: ${u.available_fmt || fmtBytes(u.available_bytes)}`;

    document.getElementById('welcomeUserName').textContent = u.full_name;
    document.getElementById('topbarUserName').textContent = u.full_name;
    document.getElementById('profileCardName').textContent = u.full_name;
    document.getElementById('profileCardRole').textContent = u.role;
    document.getElementById('topbarAvatar').textContent = (u.full_name[0] || 'U').toUpperCase();
    document.getElementById('profileCardAvatar').textContent = (u.full_name[0] || 'U').toUpperCase();

    populateFolderSelectors();

    if (!foldersOnly) {
      renderDashboardCategories(data.categories);
      renderRecentUploadsTable(data.recent_files);
      renderStorageCharts(data.categories, u, data.analytics);
      renderAuditLogs(data.logs || []);
      renderLoginHistory(data.login_history || []);
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function populateFolderSelectors() {
  const admin = isUserAdmin();
  const visibleFolders = state.foldersList.filter((f) => admin || !isRestrictedAdminFolderPath(f.path));
  const optionsHtml = [`<option value="/">/ (${escapeHtml(getDriveLabel())})</option>`]
    .concat(visibleFolders.map((f) => `<option value="${escapeHtml(f.path)}">${escapeHtml(f.path)}</option>`))
    .join('');

  const uploadSel = document.getElementById('uploadTargetFolder');
  if (uploadSel) {
    const prev = uploadSel.value || state.currentFolder || '/';
    uploadSel.innerHTML = optionsHtml;
    if ([...uploadSel.options].some((o) => o.value === prev)) uploadSel.value = prev;
  }
  const moveSel = document.getElementById('moveTargetFolderSelect');
  if (moveSel) moveSel.innerHTML = optionsHtml;
}

function renderDashboardCategories(categories) {
  const grid = document.getElementById('dashboardCategoriesGrid');
  if (!grid) return;
  const keys = ['pdf', 'image', 'word', 'excel', 'powerpoint', 'text', 'zip', 'other'];
  grid.innerHTML = keys.map((k) => {
    const item = categories[k];
    const meta = CATEGORY_META[k];
    return `
      <div class="col-6 col-sm-3">
        <div class="p-3 rounded-4 h-100 glass-card-hover" style="background: rgba(148,163,184,0.06); border: 1px solid var(--border-glass); cursor: pointer;"
             onclick="switchView('files', { category: '${k}' })">
          <div class="d-flex align-items-center justify-content-between mb-2">
            <span class="file-type-pill ${meta.cls}" style="width:34px;height:34px;font-size:1rem;"><i class="bi ${meta.icon}"></i></span>
            <span class="fw-bold small">${item.count}</span>
          </div>
          <div class="small fw-semibold text-truncate">${escapeHtml(item.label)}</div>
          <div class="text-muted-cv" style="font-size: 0.72rem;">${fmtBytes(item.bytes)}</div>
        </div>
      </div>`;
  }).join('');
}

function renderRecentUploadsTable(files) {
  const body = document.getElementById('dashboardRecentBody');
  if (!body) return;
  if (!files || !files.length) {
    body.innerHTML = `<tr><td colspan="6" class="text-center text-muted-cv py-4">No files uploaded yet. Click "Upload Files" to start.</td></tr>`;
    return;
  }
  body.innerHTML = files.map((f) => {
    const meta = CATEGORY_META[f.file_category] || CATEGORY_META.other;
    const tags = (f.ai_tags || []).slice(0, 2).map((t) => `<span class="cv-badge cv-badge-cyan me-1">${escapeHtml(t)}</span>`).join('');
    return `
      <tr>
        <td>
          <div class="d-flex align-items-center gap-2">
            <span class="file-type-pill ${meta.cls}" style="width:34px;height:34px;font-size:0.95rem;"><i class="bi ${meta.icon}"></i></span>
            <div>
              <a href="#" class="fw-semibold text-decoration-none" style="color: var(--text-main);" onclick="previewFile('${f.file_id}'); return false;">${escapeHtml(f.file_name)}</a>
              ${f.is_starred ? '<i class="bi bi-star-fill text-warning ms-1 small"></i>' : ''}
            </div>
          </div>
        </td>
        <td>${tags || `<span class="cv-badge cv-badge-purple">${meta.label}</span>`}</td>
        <td class="small">${escapeHtml(f.size_fmt)}</td>
        <td class="small mono text-muted-cv">${escapeHtml(f.folder_path)}</td>
        <td class="small text-muted-cv">${escapeHtml(f.upload_date_fmt)}</td>
        <td class="text-end">
          <div class="btn-group btn-group-sm">
            <button class="btn btn-cv-glass btn-sm" onclick="previewFile('${f.file_id}')" title="Preview"><i class="bi bi-eye"></i></button>
            <button class="btn btn-cv-glass btn-sm" onclick="downloadFile('${f.file_id}')" title="Download"><i class="bi bi-download"></i></button>
            <button class="btn btn-cv-glass btn-sm" onclick="toggleStar('${f.file_id}')" title="Star"><i class="bi ${f.is_starred ? 'bi-star-fill text-warning' : 'bi-star'}"></i></button>
            <button class="btn btn-cv-glass btn-sm text-danger" onclick="trashFile('${f.file_id}', ${jsArg(f.file_name)}, this)" title="Move to Trash"><i class="bi bi-trash3"></i></button>
          </div>
        </td>
      </tr>`;
  }).join('');
}

function renderStorageCharts(categories, user, analytics) {
  if (typeof Chart === 'undefined') return;
  const labels = [];
  const values = [];
  const colors = [];

  Object.entries(categories).forEach(([k, val]) => {
    if (val.bytes > 0) {
      labels.push(val.label);
      values.push(val.bytes);
      colors.push(val.color);
    }
  });
  if (values.length === 0) {
    labels.push('Free Quota');
    values.push(user.storage_quota_bytes || 1);
    colors.push('#334155');
  }

  const ctx1 = document.getElementById('dashboardStorageChart')?.getContext('2d');
  if (ctx1) {
    if (state.storageChart) state.storageChart.destroy();
    state.storageChart = new Chart(ctx1, {
      type: 'doughnut',
      data: { labels, datasets: [{ data: values, backgroundColor: colors, borderWidth: 0, hoverOffset: 6 }] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '66%',
        plugins: {
          legend: { position: 'right', labels: { color: '#94a3b8', boxWidth: 12, font: { size: 11 } } },
          tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${fmtBytes(ctx.raw)}` } },
        },
      },
    });
  }

  const ctx2 = document.getElementById('storageDetailChart')?.getContext('2d');
  if (ctx2) {
    if (state.storageDetailChart) state.storageDetailChart.destroy();
    state.storageDetailChart = new Chart(ctx2, {
      type: 'bar',
      data: {
        labels: Object.values(categories).map((c) => c.label),
        datasets: [{ label: 'Storage Used', data: Object.values(categories).map((c) => c.bytes), backgroundColor: Object.values(categories).map((c) => c.color), borderRadius: 8 }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => fmtBytes(ctx.raw) } } },
        scales: {
          x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
          y: { ticks: { color: '#94a3b8', callback: (v) => fmtBytes(v) }, grid: { color: 'rgba(148,163,184,0.12)' } },
        },
      },
    });
  }

  const ctx3 = document.getElementById('dailyUploadsChart')?.getContext('2d');
  if (ctx3 && analytics?.daily_uploads) {
    if (state.dailyUploadsChart) state.dailyUploadsChart.destroy();
    state.dailyUploadsChart = new Chart(ctx3, {
      type: 'line',
      data: {
        labels: analytics.daily_uploads.map((d) => d.date),
        datasets: [{
          label: 'Uploads',
          data: analytics.daily_uploads.map((d) => d.uploads),
          borderColor: '#06b6d4',
          backgroundColor: 'rgba(6, 182, 212, 0.18)',
          fill: true,
          tension: 0.35,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { stepSize: 1, color: '#94a3b8' }, grid: { color: 'rgba(148,163,184,0.12)' } },
        },
      },
    });
  }
}

function renderAuditLogs(logs) {
  const body = document.getElementById('storageLogsBody');
  if (!body) return;
  if (!logs.length) {
    body.innerHTML = `<tr><td colspan="5" class="text-center text-muted-cv py-3">No activity recorded yet.</td></tr>`;
    return;
  }
  body.innerHTML = logs.map((l) => {
    const dt = new Date((l.created_at || 0) * 1000).toLocaleString();
    const badgeCls = l.status === 'BLOCKED' ? 'cv-badge-rose' : 'cv-badge-green';
    return `
      <tr>
        <td><span class="mono small fw-semibold">${escapeHtml(l.action)}</span></td>
        <td class="small fw-medium">${escapeHtml(l.target_name)}</td>
        <td class="small text-muted-cv">${escapeHtml(l.details)}</td>
        <td><span class="cv-badge ${badgeCls}">${escapeHtml(l.status)}</span></td>
        <td class="small text-muted-cv">${escapeHtml(dt)}</td>
      </tr>`;
  }).join('');
}

function renderLoginHistory(history) {
  const body = document.getElementById('userLoginHistoryBody');
  if (!body) return;
  if (!history.length) {
    body.innerHTML = `<tr><td colspan="4" class="text-center text-muted-cv py-3">No login history yet.</td></tr>`;
    return;
  }
  body.innerHTML = history.map((h) => {
    const dt = new Date((h.created_at || 0) * 1000).toLocaleString();
    const cls = h.status === 'FAILED' ? 'cv-badge-rose' : (h.is_suspicious ? 'cv-badge-amber' : 'cv-badge-green');
    return `
      <tr>
        <td>${escapeHtml(h.device_label)}${h.is_suspicious ? ' <span class="text-warning">(New)</span>' : ''}</td>
        <td class="mono">${escapeHtml(h.ip_address)}</td>
        <td><span class="cv-badge ${cls}">${escapeHtml(h.status)}</span></td>
        <td class="text-muted-cv">${escapeHtml(dt)}</td>
      </tr>`;
  }).join('');
}

// ------------------------------------------------------------------
// Files & Folders Listing + Bulk Selection
// ------------------------------------------------------------------
async function reloadFilesView() {
  const q = (document.getElementById('globalSearchInput')?.value || '').trim();
  const category = document.getElementById('filterCategorySelect')?.value || 'all';
  const sort = document.getElementById('sortFilesSelect')?.value || 'date_desc';

  const params = new URLSearchParams({
    view: state.currentView,
    folder: state.currentFolder,
    category,
    q,
    sort,
    page: String(state.page || 1),
    per_page: String(state.perPage || 24),
  });

  try {
    const [filesRes, foldersRes] = await Promise.all([
      apiFetch(`/api/files?${params.toString()}`),
      apiFetch('/api/folders'),
    ]);
    state.filesList = filesRes.files || [];
    const pg = filesRes.pagination || { page: 1, per_page: state.filesList.length || 24, total: state.filesList.length, pages: 1 };
    state.page = pg.page || 1;
    state.totalPages = pg.pages || 1;
    state.totalFilesCount = pg.total ?? state.filesList.length;
    state.isAdmin = Boolean(foldersRes.is_admin ?? state.isAdmin);
    if (foldersRes.drive_label) state.driveLabel = foldersRes.drive_label;
    state.foldersList = (foldersRes.folders || []).filter((f) => state.isAdmin || !isRestrictedAdminFolderPath(f.path));
    state.teamFolders = (foldersRes.team_folders || []).filter((f) => state.isAdmin || !isRestrictedAdminFolderPath(f.path));
    if (state.currentView === 'files') {
      document.getElementById('filesViewTitle').textContent = getDriveLabel();
      renderBreadcrumbs();
    }
    populateFolderSelectors();
    renderFoldersGrid(q, category);
    renderFilesContainer();
    renderFilesPagination();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderFilesPagination() {
  const bar = document.getElementById('filesPaginationBar');
  const info = document.getElementById('filesPageInfo');
  const prevBtn = document.getElementById('btnFilesPrev');
  const nextBtn = document.getElementById('btnFilesNext');
  if (!bar) return;
  if ((state.totalPages || 1) <= 1 && (state.totalFilesCount || 0) <= (state.perPage || 24)) {
    bar.classList.add('d-none');
    return;
  }
  bar.classList.remove('d-none');
  if (info) info.textContent = `Page ${state.page} of ${state.totalPages} (${state.totalFilesCount} total files)`;
  if (prevBtn) prevBtn.disabled = state.page <= 1;
  if (nextBtn) nextBtn.disabled = state.page >= state.totalPages;
}

function changeFilesPage(delta) {
  const next = Math.max(1, Math.min(state.totalPages || 1, (state.page || 1) + delta));
  if (next === state.page) return;
  state.page = next;
  reloadFilesView();
}

function renderFoldersGrid(q, category) {
  const grid = document.getElementById('foldersGrid');
  const sec = document.getElementById('foldersSection');
  if (!grid || !sec) return;
  if (state.currentView !== 'files' || q || category !== 'all') {
    sec.classList.add('d-none');
    return;
  }
  sec.classList.remove('d-none');
  const admin = isUserAdmin();
  const visible = state.foldersList.filter(
    (f) => (f.parent_path || '/') === state.currentFolder && (admin || !isRestrictedAdminFolderPath(f.path))
  );
  if (!visible.length) {
    grid.innerHTML = `<div class="col-12"><div class="small text-muted-cv">No subfolders inside <span class="mono">${escapeHtml(state.currentFolder)}</span>.</div></div>`;
    return;
  }
  grid.innerHTML = visible.map((fld) => {
    const isAdminOnly = isRestrictedAdminFolderPath(fld.path);
    const iconCls = isAdminOnly ? 'bi-shield-lock-fill text-warning' : (fld.is_team ? 'bi-diagram-3-fill text-purple' : 'bi-folder-fill text-info');
    const badgeHtml = isAdminOnly
      ? '<span class="cv-badge cv-badge-amber ms-1">Admin Only</span>'
      : (fld.is_team ? '<span class="cv-badge cv-badge-purple ms-1">Team</span>' : '');
    return `
    <div class="col-12 col-sm-6 col-md-4 col-xl-3">
      <div class="glass-card glass-card-hover p-3 d-flex align-items-center justify-content-between gap-2">
        <div class="d-flex align-items-center gap-2 text-truncate" style="cursor:pointer; flex:1;" onclick="openFolder(${jsArg(fld.path)})">
          <i class="bi ${iconCls} fs-4"></i>
          <div class="text-truncate">
            <div class="fw-semibold text-truncate">${escapeHtml(fld.name)} ${badgeHtml}</div>
            <div class="text-muted-cv mono" style="font-size:0.7rem;">${escapeHtml(fld.path)}</div>
          </div>
        </div>
        <button class="btn btn-sm text-muted-cv border-0" onclick="deleteFolder('${fld.folder_id}', ${jsArg(fld.name)})" title="Delete empty folder">
          <i class="bi bi-x-lg"></i>
        </button>
      </div>
    </div>`;
  }).join('');
}

function toggleFileSelection(fileId, checked) {
  if (checked) state.selectedFileIds.add(fileId);
  else state.selectedFileIds.delete(fileId);
  updateBulkZipButton();
}

function updateBulkZipButton() {
  const btn = document.getElementById('btnBulkZipDownload');
  const cnt = document.getElementById('bulkSelectedCount');
  const trashBtn = document.getElementById('btnBulkTrash');
  const trashCnt = document.getElementById('bulkTrashCount');
  const hide = state.selectedFileIds.size === 0 || state.currentView === 'trash';
  if (btn && cnt) {
    cnt.textContent = state.selectedFileIds.size;
    btn.classList.toggle('d-none', hide);
  }
  if (trashBtn && trashCnt) {
    trashCnt.textContent = state.selectedFileIds.size;
    trashBtn.classList.toggle('d-none', hide);
  }
}

async function trashSelectedFiles() {
  const ids = Array.from(state.selectedFileIds);
  if (!ids.length) return;
  const trashBtn = document.getElementById('btnBulkTrash');
  if (trashBtn) trashBtn.disabled = true;
  try {
    await Promise.all(ids.map((id) => apiFetch(`/api/files/${id}`, { method: 'DELETE' })));
    state.selectedFileIds.clear();
    state.filesList = state.filesList.filter((f) => !ids.includes(f.file_id));
    if (state.dashboardData?.recent_files) {
      state.dashboardData.recent_files = state.dashboardData.recent_files.filter((f) => !ids.includes(f.file_id));
      renderRecentUploadsTable(state.dashboardData.recent_files);
    }
    updateBulkZipButton();
    renderFilesContainer();
    showToast(`Moved ${ids.length} file(s) to Trash`, 'info');
    await Promise.all([refreshDashboardData(), reloadFilesView()]);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (trashBtn) trashBtn.disabled = false;
  }
}

async function downloadSelectedZip() {
  const ids = Array.from(state.selectedFileIds);
  if (!ids.length) return;
  try {
    const res = await fetch('/api/files/bulk-download', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ file_ids: ids }),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.error || 'Bulk ZIP download failed');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cloudvault_files.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${ids.length} files as ZIP`, 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderFilesContainer() {
  const container = document.getElementById('filesContainer');
  const countLabel = document.getElementById('filesCountLabel');
  const layoutIcon = document.getElementById('layoutToggleIcon');
  if (layoutIcon) layoutIcon.className = state.layoutMode === 'list' ? 'bi bi-grid-3x3-gap-fill' : 'bi bi-list-ul';
  if (!container) return;

  const files = state.filesList;
  if (countLabel) countLabel.textContent = `Files (${files.length})`;

  if (!files.length) {
    container.innerHTML = `
      <div class="text-center py-5 text-muted-cv">
        <i class="bi bi-cloud-slash fs-1 d-block mb-2"></i>
        <div class="fw-semibold">No files found in this view</div>
        <div class="small">Upload a file or clear search/filters to see items.</div>
      </div>`;
    return;
  }

  if (state.layoutMode === 'grid') {
    container.innerHTML = `<div class="row g-3">${files.map((f) => renderFileCard(f)).join('')}</div>`;
  } else {
    container.innerHTML = `
      <div class="table-responsive">
        <table class="table cv-table align-middle">
          <thead>
            <tr>
              <th style="width:32px;"></th>
              <th>File Name</th>
              <th>AI Category &amp; Tags</th>
              <th>Size</th>
              <th>Class</th>
              <th>Upload Date</th>
              <th class="text-end">Actions</th>
            </tr>
          </thead>
          <tbody>${files.map((f) => renderFileRow(f)).join('')}</tbody>
        </table>
      </div>`;
  }
}

function renderFileActionsHtml(f) {
  if (state.currentView === 'trash') {
    return `
      <button class="btn btn-cv-glass btn-sm text-success" onclick="restoreFile('${f.file_id}')" title="Restore"><i class="bi bi-arrow-counterclockwise"></i> Restore</button>
      <button class="btn btn-outline-danger btn-sm" onclick="permanentDeleteFile('${f.file_id}', ${jsArg(f.file_name)}, this)" title="Delete Forever"><i class="bi bi-trash3-fill"></i></button>`;
  }
  return `
    <button class="btn btn-cv-glass btn-sm" onclick="previewFile('${f.file_id}')" title="Preview"><i class="bi bi-eye"></i></button>
    <button class="btn btn-cv-glass btn-sm" onclick="downloadFile('${f.file_id}')" title="Download via Pre-signed URL"><i class="bi bi-download"></i></button>
    <button class="btn btn-cv-glass btn-sm" onclick="toggleStar('${f.file_id}')" title="Star"><i class="bi ${f.is_starred ? 'bi-star-fill text-warning' : 'bi-star'}"></i></button>
    <button class="btn btn-cv-glass btn-sm text-danger" onclick="trashFile('${f.file_id}', ${jsArg(f.file_name)}, this)" title="Move to Trash"><i class="bi bi-trash3"></i></button>
    <div class="btn-group">
      <button class="btn btn-cv-glass btn-sm dropdown-toggle" data-bs-toggle="dropdown" data-bs-boundary="viewport" aria-expanded="false"></button>
      <ul class="dropdown-menu dropdown-menu-end glass-card p-1">
        <li><button class="dropdown-item rounded-2" onclick="openVersionHistory('${f.file_id}', ${jsArg(f.file_name)})"><i class="bi bi-clock-history me-2"></i>Version History</button></li>
        <li><button class="dropdown-item rounded-2" onclick="openExpiryModal('${f.file_id}', ${jsArg(f.file_name)})"><i class="bi bi-hourglass-split text-warning me-2"></i>Set Auto-Expiry</button></li>
        <li><button class="dropdown-item rounded-2" onclick="openRenameModal('${f.file_id}', ${jsArg(f.file_name)})"><i class="bi bi-pencil me-2"></i>Rename</button></li>
        <li><button class="dropdown-item rounded-2" onclick="openMoveModal('${f.file_id}', ${jsArg(f.file_name)}, ${jsArg(f.folder_path)})"><i class="bi bi-folder-symlink me-2"></i>Move to Folder</button></li>
        <li><button class="dropdown-item rounded-2" onclick="openShareModal('${f.file_id}', ${jsArg(f.file_name)})"><i class="bi bi-share me-2"></i>Share File</button></li>
        <li><hr class="dropdown-divider"></li>
        <li><button class="dropdown-item rounded-2 text-danger" onclick="trashFile('${f.file_id}', ${jsArg(f.file_name)}, this)"><i class="bi bi-trash3 me-2"></i>Move to Trash</button></li>
      </ul>
    </div>`;
}

function renderFileRow(f) {
  const meta = CATEGORY_META[f.file_category] || CATEGORY_META.other;
  const checked = state.selectedFileIds.has(f.file_id) ? 'checked' : '';
  const tagsHtml = (f.ai_tags || []).slice(0, 2).map((t) => `<span class="cv-badge cv-badge-cyan me-1">${escapeHtml(t)}</span>`).join('');
  const encBadge = `<span class="cv-badge cv-badge-green me-1" title="Encrypted at rest via AWS S3"><i class="bi bi-shield-lock-fill me-1"></i>${escapeHtml(f.encryption_algo === 'aws:kms' ? 'SSE-KMS' : 'SSE-S3')}</span>`;
  const expBadge = f.expires_at_fmt ? `<div class="text-warning mt-1" style="font-size:0.7rem;"><i class="bi bi-hourglass-split me-1"></i>Expires ${escapeHtml(f.expires_at_fmt)}</div>` : '';
  return `
    <tr>
      <td><input type="checkbox" class="form-check-input" ${checked} onchange="toggleFileSelection('${f.file_id}', this.checked)" /></td>
      <td>
        <div class="d-flex align-items-center gap-2">
          <span class="file-type-pill ${meta.cls}" style="width:36px;height:36px;font-size:1rem;"><i class="bi ${meta.icon}"></i></span>
          <div style="min-width: 0; max-width: 240px;">
            <a href="#" class="fw-semibold text-decoration-none d-block text-truncate" style="color: var(--text-main);" onclick="previewFile('${f.file_id}'); return false;">${escapeHtml(f.file_name)}</a>
            <div class="mono text-muted-cv text-truncate" style="font-size:0.68rem;">${escapeHtml(f.s3_key)}</div>
          </div>
        </div>
      </td>
      <td>
        <div class="small fw-medium">${escapeHtml(f.ai_category || meta.label)}</div>
        <div>${encBadge}${tagsHtml}</div>
      </td>
      <td class="small">${escapeHtml(f.size_fmt)}</td>
      <td><span class="cv-badge cv-badge-purple mono">${escapeHtml(f.storage_class || 'STANDARD')}</span></td>
      <td class="small text-muted-cv">${escapeHtml(f.upload_date_fmt)}${expBadge}</td>
      <td class="text-end"><div class="d-inline-flex gap-1">${renderFileActionsHtml(f)}</div></td>
    </tr>`;
}

function renderFileCard(f) {
  const meta = CATEGORY_META[f.file_category] || CATEGORY_META.other;
  const checked = state.selectedFileIds.has(f.file_id) ? 'checked' : '';
  const encShort = f.encryption_algo === 'aws:kms' ? 'SSE-KMS' : 'SSE-S3';
  const expText = f.expires_at_fmt ? `<div class="text-warning small mb-1" style="font-size:0.72rem;"><i class="bi bi-hourglass-split me-1"></i>Expires ${escapeHtml(f.expires_at_fmt)}</div>` : '';
  return `
    <div class="col-12 col-sm-6 col-lg-4 col-xl-3">
      <div class="glass-card glass-card-hover p-3 h-100 d-flex flex-column justify-content-between">
        <div>
          <div class="d-flex justify-content-between align-items-start mb-3">
            <div class="d-flex align-items-center gap-2">
              <input type="checkbox" class="form-check-input" ${checked} onchange="toggleFileSelection('${f.file_id}', this.checked)" />
              <span class="file-type-pill ${meta.cls}"><i class="bi ${meta.icon}"></i></span>
            </div>
            <button class="btn btn-sm border-0 p-1" onclick="toggleStar('${f.file_id}')" title="Star">
              <i class="bi ${f.is_starred ? 'bi-star-fill text-warning' : 'bi-star text-muted-cv'}"></i>
            </button>
          </div>
          <div class="fw-bold text-truncate mb-1" title="${escapeHtml(f.file_name)}" style="cursor:pointer;" onclick="previewFile('${f.file_id}')">${escapeHtml(f.file_name)}</div>
          <div class="small text-muted-cv mb-2">${escapeHtml(f.size_fmt)} • <span class="text-success">${escapeHtml(encShort)}</span></div>
          ${expText}
          <div class="small text-muted-cv mb-3" style="font-size:0.74rem;">${escapeHtml(f.upload_date_fmt)}</div>
        </div>
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 pt-2 border-top" style="border-color: var(--border-glass) !important;">
          <span class="mono text-muted-cv text-truncate" style="font-size:0.7rem; max-width:95px;">${escapeHtml(f.folder_path)}</span>
          <div class="d-flex flex-wrap gap-1">${renderFileActionsHtml(f)}</div>
        </div>
      </div>
    </div>`;
}

// ------------------------------------------------------------------
// Drag-and-Drop Upload with Real Progress Indicators
// ------------------------------------------------------------------
function initUploadDropzone() {
  const dz = document.getElementById('uploadDropzone');
  const inp = document.getElementById('uploadFileInput');
  if (!dz || !inp) return;

  ['dragenter', 'dragover'].forEach((evt) => {
    dz.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dz.classList.add('drag-over'); });
  });
  ['dragleave', 'drop'].forEach((evt) => {
    dz.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dz.classList.remove('drag-over'); });
  });
  dz.addEventListener('drop', (e) => {
    const files = e.dataTransfer?.files;
    if (files && files.length) handleFileUploadBatch(files);
  });
  inp.addEventListener('change', () => {
    if (inp.files && inp.files.length) {
      handleFileUploadBatch(inp.files);
      inp.value = '';
    }
  });
}

async function computeFileSha256(file) {
  if (!window.crypto?.subtle) return '';
  try {
    const buf = await file.arrayBuffer();
    const hashBuf = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch (e) {
    return '';
  }
}

function promptDuplicateDecision(dupRes) {
  return new Promise((resolve) => {
    const modalEl = document.getElementById('duplicateWarnModal');
    const listEl = document.getElementById('dupWarnList');
    const bytesEl = document.getElementById('dupWarnBytes');
    if (!modalEl || !listEl) {
      resolve('upload');
      return;
    }
    if (bytesEl) bytesEl.textContent = dupRes.total_duplicate_fmt || '0 B';
    listEl.innerHTML = (dupRes.duplicates || []).map((d) => `
      <div class="p-2 rounded-3 small" style="background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.35);">
        <div class="fw-bold text-truncate">${escapeHtml(d.filename)} (${escapeHtml(d.size_fmt)})</div>
        <div class="text-muted-cv" style="font-size:0.74rem;">Already stored as <strong>${escapeHtml(d.existing_file_name)}</strong> in <span class="mono">${escapeHtml(d.existing_folder_path)}</span></div>
      </div>`).join('');

    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    const btnSkip = document.getElementById('btnDupSkipSave');
    const btnAny = document.getElementById('btnDupUploadAnyway');
    const cleanup = (choice) => {
      btnSkip.onclick = null;
      btnAny.onclick = null;
      modal.hide();
      resolve(choice);
    };
    btnSkip.onclick = () => cleanup('skip');
    btnAny.onclick = () => cleanup('upload');
    modal.show();
  });
}

async function uploadSingleFileMultipart(file, { folderPath, expiresHours, sseMode, sha256_hash, rowId }) {
  const bar = document.getElementById(`${rowId}_bar`);
  const pctEl = document.getElementById(`${rowId}_pct`);
  const stEl = document.getElementById(`${rowId}_status`);
  const chunkSize = 5 * 1024 * 1024;
  const initData = await apiFetch('/api/files/multipart/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      filename: file.name,
      size_bytes: file.size,
      content_type: file.type || 'application/octet-stream',
      folder_path: folderPath,
      sse_mode: sseMode,
    }),
  });
  const totalParts = Math.ceil(file.size / chunkSize);
  const parts = [];
  try {
    for (let partNumber = 1; partNumber <= totalParts; partNumber++) {
      const start = (partNumber - 1) * chunkSize;
      const chunk = file.slice(start, Math.min(file.size, start + chunkSize));
      let uploadedPart = null;
      let lastErr = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          const fd = new FormData();
          fd.append('s3_key', initData.s3_key);
          fd.append('upload_id', initData.upload_id);
          fd.append('part_number', String(partNumber));
          fd.append('chunk', chunk, `${file.name}.part${partNumber}`);
          uploadedPart = await apiFetch('/api/files/multipart/part', { method: 'POST', body: fd });
          break;
        } catch (err) {
          lastErr = err;
          await new Promise((r) => setTimeout(r, 300 * attempt));
        }
      }
      if (!uploadedPart) throw lastErr || new Error(`Part ${partNumber} failed`);
      parts.push({ PartNumber: uploadedPart.PartNumber, ETag: uploadedPart.ETag });
      const pct = Math.min(99, Math.round((partNumber / totalParts) * 100));
      if (bar) bar.style.width = `${pct}%`;
      if (pctEl) pctEl.textContent = `${pct}%`;
      if (stEl) stEl.textContent = `Uploading multipart chunk ${partNumber}/${totalParts} to Amazon S3...`;
    }
    await apiFetch('/api/files/multipart/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        upload_id: initData.upload_id,
        s3_key: initData.s3_key,
        parts,
        filename: file.name,
        size_bytes: file.size,
        content_type: file.type || 'application/octet-stream',
        folder_path: folderPath,
        expires_in_hours: expiresHours,
        sse_mode: sseMode,
        sha256_hash: sha256_hash || '',
      }),
    });
    if (bar) {
      bar.classList.remove('progress-bar-animated', 'progress-bar-striped');
      bar.style.width = '100%';
      bar.style.background = '#10b981';
    }
    if (pctEl) pctEl.textContent = '100%';
    if (stEl) stEl.innerHTML = `<span class="text-success fw-semibold"><i class="bi bi-shield-lock-fill me-1"></i>Multipart (${totalParts} parts, ${escapeHtml(sseMode)}) stored in S3</span>`;
    showToast(`Uploaded ${file.name} (${totalParts} parts) to S3`, 'success');
    refreshDashboardData();
  } catch (err) {
    try {
      await apiFetch('/api/files/multipart/abort', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ upload_id: initData.upload_id, s3_key: initData.s3_key }),
      });
    } catch (e) {}
    if (bar) {
      bar.classList.remove('progress-bar-animated', 'progress-bar-striped');
      bar.style.background = '#f43f5e';
    }
    if (stEl) stEl.innerHTML = `<span class="text-danger">${escapeHtml(err.message)}</span>`;
    showToast(err.message, 'error');
  }
}

async function handleFileUploadBatch(fileList) {
  const queueEl = document.getElementById('uploadProgressList');
  const folderPath = document.getElementById('uploadTargetFolder')?.value || '/';
  const expiresHours = document.getElementById('uploadExpirySelect')?.value || '0';
  const sseMode = document.getElementById('uploadSseSelect')?.value || 'AES256';
  const filesArr = Array.from(fileList || []);
  if (!filesArr.length) return;

  // Pre-upload SHA-256 Duplicate File Detection & Warning before consuming S3 quota
  let skipHashSet = new Set();
  const candidates = [];
  for (const file of filesArr) {
    const h = await computeFileSha256(file);
    candidates.push({ file, sha256_hash: h, filename: file.name, size_bytes: file.size });
  }
  const hashed = candidates.filter((c) => c.sha256_hash);
  if (hashed.length) {
    try {
      const chk = await apiFetch('/api/files/check-duplicate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files: hashed.map((c) => ({ filename: c.filename, size_bytes: c.size_bytes, sha256_hash: c.sha256_hash })),
        }),
      });
      if (chk.has_duplicates) {
        const decision = await promptDuplicateDecision(chk);
        if (decision === 'skip') {
          (chk.duplicates || []).forEach((d) => skipHashSet.add(d.sha256_hash));
        }
      }
    } catch (e) {}
  }

  candidates.forEach(({ file, sha256_hash }) => {
    const rowId = `up_${Math.random().toString(36).slice(2, 9)}`;
    const card = document.createElement('div');
    card.id = rowId;
    card.className = 'glass-card p-3';
    if (sha256_hash && skipHashSet.has(sha256_hash)) {
      card.innerHTML = `
        <div class="d-flex justify-content-between align-items-center mb-1">
          <div class="fw-semibold text-truncate pe-2"><i class="bi bi-shield-check me-2 text-warning"></i>${escapeHtml(file.name)}</div>
          <span class="cv-badge cv-badge-amber">Skipped Duplicate</span>
        </div>
        <div class="small text-muted-cv">Skipped before upload to save ${fmtBytes(file.size)} of S3 storage.</div>`;
      queueEl.prepend(card);
      showToast(`Skipped duplicate: ${file.name}`, 'info');
      return;
    }

    card.innerHTML = `
      <div class="d-flex justify-content-between align-items-center mb-2">
        <div class="fw-semibold text-truncate pe-2"><i class="bi bi-file-earmark-arrow-up me-2 text-info"></i>${escapeHtml(file.name)}</div>
        <span class="small mono" id="${rowId}_pct">0%</span>
      </div>
      <div class="progress mb-1" style="height: 8px; background: rgba(148,163,184,0.18);">
        <div class="progress-bar progress-bar-striped progress-bar-animated" id="${rowId}_bar" style="width: 0%; background: var(--grad-primary);"></div>
      </div>
      <div class="small text-muted-cv" id="${rowId}_status">Encrypting (${escapeHtml(sseMode)}) &amp; uploading ${fmtBytes(file.size)} to Amazon S3 (${escapeHtml(folderPath)})...</div>`;
    queueEl.prepend(card);

    if (file.size > 5 * 1024 * 1024) {
      uploadSingleFileMultipart(file, { folderPath, expiresHours, sseMode, sha256_hash, rowId });
      return;
    }

    const formData = new FormData();
    formData.append('folder_path', folderPath);
    formData.append('expires_in_hours', expiresHours);
    formData.append('sse_mode', sseMode);
    formData.append('files', file);

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/files/upload', true);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        document.getElementById(`${rowId}_bar`).style.width = `${pct}%`;
        document.getElementById(`${rowId}_pct`).textContent = `${pct}%`;
      }
    };
    xhr.onload = () => {
      let resp = {};
      try { resp = JSON.parse(xhr.responseText); } catch (e) {}
      const bar = document.getElementById(`${rowId}_bar`);
      const st = document.getElementById(`${rowId}_status`);
      bar.classList.remove('progress-bar-animated', 'progress-bar-striped');
      if (xhr.status >= 200 && xhr.status < 300) {
        bar.style.width = '100%';
        bar.style.background = '#10b981';
        document.getElementById(`${rowId}_pct`).textContent = '100%';
        const dupInfo = resp.duplicates?.length ? ` <span class="text-warning">(Duplicate of ${escapeHtml(resp.duplicates[0].matches)})</span>` : '';
        st.innerHTML = `<span class="text-success fw-semibold"><i class="bi bi-shield-lock-fill me-1"></i>Encrypted (${escapeHtml(sseMode)}) &amp; stored in S3</span>${dupInfo}`;
        showToast(`Uploaded ${file.name} to S3`, 'success');
        refreshDashboardData();
      } else {
        bar.style.background = '#f43f5e';
        st.innerHTML = `<span class="text-danger">${escapeHtml(resp.error || 'Upload failed')}</span>`;
        showToast(resp.error || `Failed to upload ${file.name}`, 'error');
      }
    };
    xhr.onerror = () => {
      document.getElementById(`${rowId}_status`).innerHTML = `<span class="text-danger">Network error during upload</span>`;
    };
    xhr.send(formData);
  });
}

// ------------------------------------------------------------------
// AI Document Assistant
// ------------------------------------------------------------------
let _dashAiMode = 'auto';

function setDashboardAiMode(mode) {
  _dashAiMode = mode;
  document.querySelectorAll('#dashAiModeBar .cv-ai-mode-pill').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === mode);
  });
}

function clearDashAiAttachment() {
  const fi = document.getElementById('dashAiAttachInput');
  const badge = document.getElementById('dashAiAttachBadge');
  if (fi) fi.value = '';
  if (badge) badge.classList.add('d-none');
}

async function loadAiWorkspace() {
  try {
    const [filesRes, histRes] = await Promise.all([
      apiFetch('/api/files?view=all&sort=date_desc'),
      apiFetch('/api/ai/history'),
    ]);
    const docs = (filesRes.files || []).filter((f) => ['pdf', 'text'].includes(f.file_category));
    const picker = document.getElementById('aiDocumentPicker');
    if (picker) {
      if (!docs.length) {
        picker.innerHTML = `<div class="small text-muted-cv">No PDF or text documents uploaded yet. Upload or attach a PDF!</div>`;
      } else {
        picker.innerHTML = docs.map((d, idx) => `
          <label class="p-2 rounded-3 d-flex align-items-center gap-2 cv-ai-doc-item">
            <input type="checkbox" class="form-check-input flex-shrink-0 ai-doc-check" value="${d.file_id}" ${idx === 0 ? 'checked' : ''} />
            <div class="min-w-0 flex-grow-1">
              <div class="small fw-semibold text-truncate" title="${escapeHtml(d.file_name)}">${escapeHtml(d.file_name)}</div>
              <div class="text-muted-cv text-truncate" style="font-size:0.7rem;">${escapeHtml(d.size_fmt)} · ${escapeHtml(d.file_category.toUpperCase())}</div>
            </div>
          </label>`).join('');
      }
    }
    renderAiMessages(histRes.history || []);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function renderAiMessages(history, showLoading = false) {
  const box = document.getElementById('aiChatMessages');
  if (!box) return;
  if ((!history || !history.length) && !showLoading) {
    box.innerHTML = `<div class="small text-muted-cv text-center my-auto">Select a PDF, ask about your live S3 storage, or ask any AWS &amp; cloud computing question.</div>`;
    return;
  }
  const blocks = (history || []).map((m) => {
    const isUser = m.role === 'user';
    const sourcesHtml = (m.sources && m.sources.length)
      ? `<div class="mt-2 pt-2 border-top small text-muted-cv" style="border-color: var(--border-glass) !important;">Sources: ${m.sources.map((s) => `<span class="cv-badge cv-badge-purple me-1">${escapeHtml(s.file_name)} p.${s.page}</span>`).join('')}</div>`
      : '';
    const formatted = isUser
      ? `<div class="small" style="white-space: pre-wrap;">${escapeHtml(m.message)}</div>`
      : `<div class="small">${typeof renderAiMarkdown === 'function' ? renderAiMarkdown(m.message) : escapeHtml(m.message)}</div>`;
    return `
      <div class="p-3 rounded-4 ${isUser ? 'ms-auto cv-ai-bubble-user' : 'cv-ai-bubble-bot'}">
        <div class="small fw-bold mb-1 ${isUser ? 'cv-ai-sender-user' : 'gradient-text'}">${isUser ? 'You' : 'CloudVault AI Assistant'}</div>
        ${formatted}
        ${sourcesHtml}
      </div>`;
  });
  if (showLoading) {
    blocks.push(`
      <div class="p-3 rounded-4 cv-ai-bubble-bot" style="max-width: 60%;">
        <div class="small fw-bold mb-1 gradient-text">CloudVault AI Assistant</div>
        <div class="cv-typing-dots"><span></span><span></span><span></span></div>
      </div>`);
  }
  box.innerHTML = blocks.join('');
  box.scrollTop = box.scrollHeight;
}

async function runDashboardAiTool(tool) {
  const checkedIds = Array.from(document.querySelectorAll('.ai-doc-check:checked')).map((c) => c.value);
  const attachInp = document.getElementById('dashAiAttachInput');
  const lang = document.getElementById('dashAiLang')?.value || 'Spanish';
  try {
    let res;
    if (attachInp?.files?.length) {
      const fd = new FormData();
      fd.append('tool', tool);
      fd.append('target_language', lang);
      fd.append('file_ids', checkedIds.join(','));
      fd.append('file', attachInp.files[0]);
      const raw = await fetch('/api/ai/tools', { method: 'POST', body: fd });
      res = await raw.json();
      if (!raw.ok) throw new Error(res.error || 'Document tool failed');
    } else {
      res = await apiFetch('/api/ai/tools', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool, file_ids: checkedIds, target_language: lang }),
      });
    }
    clearDashAiAttachment();
    renderAiMessages(res.history || []);
    if (typeof renderFloatingMessages === 'function') renderFloatingMessages(res.history || []);
    if (res.attached_file) refreshDashboardData();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function runDashboardAiCategorize() {
  try {
    const res = await apiFetch('/api/ai/categorize', { method: 'POST' });
    showToast(`Categorized ${res.categorized_count} file(s); ${res.duplicates.length} duplicate group(s) detected.`, 'success');
    loadAiWorkspace();
    refreshDashboardData();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function askAiQuick(promptText) {
  const inp = document.getElementById('aiQuestionInput');
  if (!inp) return;
  inp.value = promptText;
  document.getElementById('aiQuestionForm')?.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
}

async function clearAiHistory() {
  try {
    await apiFetch('/api/ai/history', { method: 'DELETE' });
    renderAiMessages([]);
    showToast('AI conversation history cleared', 'info');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ------------------------------------------------------------------
// Shared With Me & Team Folders + Notifications
// ------------------------------------------------------------------
async function loadSharedWithMeView() {
  try {
    const [shRes, fldRes] = await Promise.all([
      apiFetch('/api/shares/shared-with-me'),
      apiFetch('/api/folders'),
    ]);
    const body = document.getElementById('sharedWithMeBody');
    const items = shRes.shared_files || [];
    if (body) {
      if (!items.length) {
        body.innerHTML = `<tr><td colspan="5" class="text-center text-muted-cv py-4">No files have been shared directly with your email yet.</td></tr>`;
      } else {
        body.innerHTML = items.map((s) => `
          <tr>
            <td class="fw-semibold">${escapeHtml(s.file_name)}</td>
            <td class="small text-muted-cv">${escapeHtml(s.owner_name)} (${escapeHtml(s.owner_email)})</td>
            <td><span class="cv-badge cv-badge-cyan">${escapeHtml((s.permission || 'download').toUpperCase())}</span></td>
            <td class="small">${escapeHtml(s.size_fmt)}</td>
            <td class="text-end"><a href="${escapeHtml(s.share_url)}" target="_blank" class="btn btn-cv-primary btn-sm">Open Share</a></td>
          </tr>`).join('');
      }
    }
    const tgrid = document.getElementById('teamFoldersGrid');
    const isAdmin = Boolean(fldRes.is_admin ?? state.isAdmin);
    const teams = (fldRes.team_folders || []).filter((tf) => isAdmin || !isRestrictedAdminFolderPath(tf.path));
    if (tgrid) {
      if (!teams.length) {
        tgrid.innerHTML = `<div class="col-12"><div class="small text-muted-cv">No team folders created yet.</div></div>`;
      } else {
        tgrid.innerHTML = teams.map((tf) => `
          <div class="col-sm-6 col-md-4">
            <div class="glass-card p-3">
              <div class="d-flex align-items-center gap-2 mb-1">
                <i class="bi bi-diagram-3-fill fs-4 text-info"></i>
                <div class="fw-bold text-truncate">${escapeHtml(tf.name)}</div>
              </div>
              <div class="small text-muted-cv">Owner: ${escapeHtml(tf.owner_name)}</div>
            </div>
          </div>`).join('');
      }
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openNotificationsModal() {
  try {
    const res = await apiFetch('/api/notifications');
    const body = document.getElementById('notificationsModalBody');
    const list = res.notifications || [];
    if (!list.length) {
      body.innerHTML = `<div class="small text-muted-cv text-center py-4">No notifications yet.</div>`;
    } else {
      body.innerHTML = list.map((n) => `
        <div class="p-3 rounded-4" style="background: ${n.is_read ? 'rgba(148,163,184,0.05)' : 'rgba(6,182,212,0.12)'}; border: 1px solid var(--border-glass);">
          <div class="d-flex justify-content-between align-items-center mb-1">
            <strong class="small">${n.is_announcement ? '<span class="cv-badge cv-badge-amber me-1">Announcement</span>' : ''}${escapeHtml(n.title)}</strong>
            <span class="text-muted-cv" style="font-size: 0.7rem;">${escapeHtml(n.created_at_fmt)}</span>
          </div>
          <div class="small text-muted-cv">${escapeHtml(n.message)}</div>
        </div>`).join('');
    }
    bootstrap.Modal.getOrCreateInstance(document.getElementById('notificationsModal')).show();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function markAllNotificationsRead() {
  try {
    await apiFetch('/api/notifications/read', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    document.getElementById('notifUnreadBadge')?.classList.add('d-none');
    bootstrap.Modal.getInstance(document.getElementById('notificationsModal'))?.hide();
    showToast('Notifications marked as read', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ------------------------------------------------------------------
// File Actions (Download, Preview, Versions, Star, Rename, Move, Share, Trash)
// ------------------------------------------------------------------
async function downloadFile(fileId) {
  try {
    const res = await apiFetch(`/api/files/${fileId}/download`);
    const a = document.createElement('a');
    a.href = res.presigned_url;
    a.download = res.file_name || 'download';
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast(`Downloading ${res.file_name} via pre-signed S3 URL`, 'info');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function previewFile(fileId) {
  try {
    const res = await apiFetch(`/api/files/${fileId}/preview`);
    const f = res.file;
    document.getElementById('previewFileTitle').textContent = f.file_name;
    document.getElementById('previewFileMeta').textContent = `${f.size_fmt} • ${f.mime_type} • S3 Key: ${f.s3_key}`;
    const body = document.getElementById('previewFileBody');
    document.getElementById('previewDownloadBtn').onclick = () => downloadFile(fileId);

    if (res.kind === 'image') {
      body.innerHTML = `<div class="text-center"><img src="${res.url}" loading="lazy" alt="${escapeHtml(f.file_name)}" class="img-fluid rounded-4" style="max-height: 65vh;" /></div>`;
    } else if (res.kind === 'pdf') {
      body.innerHTML = `<iframe src="${res.url}" class="w-100 rounded-4 border-0" style="height: 68vh;"></iframe>`;
    } else if (res.kind === 'text') {
      body.innerHTML = `<pre class="p-3 rounded-4 mono small mb-0" style="background: rgba(2,6,23,0.75); color:#e2e8f0; max-height: 62vh; overflow:auto; white-space:pre-wrap;">${escapeHtml(res.content)}</pre>`;
    } else {
      body.innerHTML = `
        <div class="text-center py-5">
          <i class="bi bi-file-earmark-lock2 fs-1 text-info d-block mb-2"></i>
          <h5 class="fw-bold">Binary / Archive Preview Not Rendered Inline</h5>
          <p class="text-muted-cv">Click Download below to retrieve this file securely via pre-signed S3 URL.</p>
        </div>`;
    }
    bootstrap.Modal.getOrCreateInstance(document.getElementById('previewFileModal')).show();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openVersionHistory(fileId, fileName) {
  try {
    const res = await apiFetch(`/api/files/${fileId}/versions`);
    document.getElementById('versionFileNameLabel').textContent = fileName;
    const body = document.getElementById('versionHistoryBody');
    body.innerHTML = (res.versions || []).map((v) => `
      <tr>
        <td><strong>v${v.version_number}</strong> ${v.is_latest ? '<span class="cv-badge cv-badge-green ms-1">Latest</span>' : ''}</td>
        <td>${escapeHtml(v.size_fmt)}</td>
        <td class="mono">${escapeHtml(v.storage_class)}</td>
        <td class="text-muted-cv">${escapeHtml(v.created_at_fmt)}</td>
        <td class="text-end">
          ${v.is_latest ? '<span class="small text-muted-cv">Active</span>' : `<button class="btn btn-cv-primary btn-sm" onclick="restoreFileVersion('${fileId}', '${v.version_id}')">Restore</button>`}
        </td>
      </tr>`).join('');
    bootstrap.Modal.getOrCreateInstance(document.getElementById('versionHistoryModal')).show();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function restoreFileVersion(fileId, versionId) {
  try {
    await apiFetch(`/api/files/${fileId}/versions/${versionId}/restore`, { method: 'POST' });
    bootstrap.Modal.getInstance(document.getElementById('versionHistoryModal'))?.hide();
    showToast('Restored selected S3 document version!', 'success');
    refreshDashboardData();
    reloadFilesView();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function toggleStar(fileId) {
  try {
    const res = await apiFetch(`/api/files/${fileId}/star`, { method: 'POST' });
    showToast(res.file.is_starred ? 'Added to Starred Files' : 'Removed from Starred Files', 'success');
    refreshDashboardData();
    if (['files', 'recent', 'starred', 'duplicates', 'trash'].includes(state.currentView)) reloadFilesView();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function openRenameModal(fileId, currentName) {
  document.getElementById('renameFileId').value = fileId;
  document.getElementById('renameFileNameInput').value = currentName;
  bootstrap.Modal.getOrCreateInstance(document.getElementById('renameFileModal')).show();
}

function openMoveModal(fileId, fileName, currentFolder) {
  document.getElementById('moveFileId').value = fileId;
  document.getElementById('moveFileNameLabel').textContent = fileName;
  const sel = document.getElementById('moveTargetFolderSelect');
  if (sel) sel.value = currentFolder || '/';
  bootstrap.Modal.getOrCreateInstance(document.getElementById('moveFileModal')).show();
}

function openShareModal(fileId, name) {
  document.getElementById('shareFileIdInput').value = fileId;
  document.getElementById('shareFileNameLabel').textContent = name;
  document.getElementById('shareRecipientEmail').value = '';
  document.getElementById('sharePasswordInput').value = '';
  document.getElementById('shareResultBox').classList.add('d-none');
  bootstrap.Modal.getOrCreateInstance(document.getElementById('shareFileModal')).show();
}

function copyShareUrl() {
  const inp = document.getElementById('shareGeneratedUrl');
  inp.select();
  navigator.clipboard?.writeText(inp.value);
  showToast('Share URL copied to clipboard!', 'success');
}

async function trashFile(fileId, name, btnEl = null) {
  if (_pendingTrashIds.has(fileId)) return;
  _pendingTrashIds.add(fileId);
  if (btnEl) btnEl.disabled = true;
  try {
    const res = await apiFetch(`/api/files/${fileId}`, { method: 'DELETE' });
    state.selectedFileIds.delete(fileId);
    state.filesList = state.filesList.filter((f) => f.file_id !== fileId);
    if (state.dashboardData?.recent_files) {
      state.dashboardData.recent_files = state.dashboardData.recent_files.filter((f) => f.file_id !== fileId);
      renderRecentUploadsTable(state.dashboardData.recent_files);
    }
    const badge = document.getElementById('navTrashBadge');
    if (badge && typeof res.trash_count === 'number') badge.textContent = res.trash_count;
    updateBulkZipButton();
    renderFilesContainer();
    showToast(`Moved "${name}" to Trash`, 'info');
    await Promise.all([refreshDashboardData(), reloadFilesView()]);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    _pendingTrashIds.delete(fileId);
    if (btnEl) btnEl.disabled = false;
  }
}

async function restoreFile(fileId) {
  try {
    await apiFetch(`/api/files/${fileId}/restore`, { method: 'POST' });
    state.filesList = state.filesList.filter((f) => f.file_id !== fileId);
    renderFilesContainer();
    showToast('File restored from Trash', 'success');
    await Promise.all([refreshDashboardData(), reloadFilesView()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function permanentDeleteFile(fileId, name, btnEl = null) {
  if (_pendingDeleteIds.has(fileId)) return;
  if (!confirm(`Permanently delete "${name}" from Amazon S3? This cannot be undone.`)) return;
  _pendingDeleteIds.add(fileId);
  if (btnEl) btnEl.disabled = true;
  try {
    await apiFetch(`/api/files/${fileId}/permanent`, { method: 'DELETE' });
    state.selectedFileIds.delete(fileId);
    state.filesList = state.filesList.filter((f) => f.file_id !== fileId);
    renderFilesContainer();
    showToast(`Permanently deleted "${name}"`, 'success');
    await Promise.all([refreshDashboardData(), reloadFilesView()]);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    _pendingDeleteIds.delete(fileId);
    if (btnEl) btnEl.disabled = false;
  }
}

async function emptyTrash() {
  if (!confirm('Permanently delete all files in Trash from Amazon S3?')) return;
  try {
    const res = await apiFetch('/api/trash/empty', { method: 'POST' });
    state.filesList = [];
    renderFilesContainer();
    showToast(`Purged ${res.purged} files from S3`, 'success');
    await Promise.all([refreshDashboardData(), reloadFilesView()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

let _upgradePricing = { price_per_gb: 0.99, currency: 'INR' };
let _addonBundlePrices = { 100: 99.0, 250: 220.0, 1024: 999.0 };
let _activeCheckoutOrder = null;

function openExpiryModal(fileId, fileName) {
  document.getElementById('expiryFileIdInput').value = fileId;
  document.getElementById('expiryFileNameLabel').textContent = fileName;
  document.getElementById('expiryHoursSelect').value = '24';
  document.getElementById('expiryCustomWrap').classList.add('d-none');
  bootstrap.Modal.getOrCreateInstance(document.getElementById('expiryModal')).show();
}

async function logoutAllSessions() {
  if (!confirm('Sign out from ALL browsers and devices? You will need to log in again.')) return;
  try {
    await apiFetch('/api/auth/logout-all', { method: 'POST' });
    showToast('Signed out from all active sessions', 'info');
    setTimeout(() => { window.location.href = '/login'; }, 600);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function clearFileExpiry() {
  const fileId = document.getElementById('expiryFileIdInput').value;
  if (!fileId) return;
  try {
    await apiFetch(`/api/files/${fileId}/expiry`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clear: true }),
    });
    bootstrap.Modal.getInstance(document.getElementById('expiryModal'))?.hide();
    showToast('Automatic expiry removed', 'info');
    reloadFilesView();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function setCheckoutBanner(msg, type = 'info') {
  const el = document.getElementById('checkoutStatusBanner');
  if (!el) return;
  if (!msg) {
    el.className = 'd-none';
    el.textContent = '';
    return;
  }
  const clsMap = { success: 'alert-success', warning: 'alert-warning', error: 'alert-danger', info: 'alert-info' };
  el.className = `alert ${clsMap[type] || 'alert-info'} py-2 px-3 rounded-3 small fw-semibold mb-0`;
  el.textContent = msg;
}

function onCheckoutMethodChange() {
  const m = document.getElementById('upgradePaymentMethod')?.value || 'upi';
  const appSel = document.getElementById('upgradeUpiApp');
  if (appSel) appSel.disabled = m !== 'upi';
}

async function openStorageUpgradeModal() {
  setCheckoutBanner('');
  onCheckoutMethodChange();
  bootstrap.Modal.getOrCreateInstance(document.getElementById('storageUpgradeModal')).show();
  await refreshStoragePlansAndTxns();
}

async function refreshStoragePlansAndTxns() {
  try {
    const res = await apiFetch('/api/storage/plans');
    _upgradePricing = res.pricing || _upgradePricing;
    if (res.addon_bundle_prices) {
      _addonBundlePrices = res.addon_bundle_prices;
    }
    const rateEl = document.getElementById('upgradeRateLabel');
    if (rateEl) rateEl.textContent = `${_upgradePricing.currency} ${Number(_upgradePricing.price_per_gb || 0).toFixed(2)}/GB`;
    const gwEl = document.getElementById('checkoutGatewayMode');
    if (gwEl && res.gateway) {
      const m = String(res.gateway.mode || 'razorpay_sandbox').replace('razorpay_', '').toUpperCase();
      gwEl.textContent = `${res.gateway.name} · ${m}`;
    }
    if (res.gateway && !res.gateway.configured && res.gateway.warning) {
      setCheckoutBanner(res.gateway.warning, 'error');
    }

    const curQuotaBytes = Number(res.user?.storage_quota_bytes || 0);
    const planGrid = document.getElementById('storagePlanCards');
    if (planGrid) {
      planGrid.innerHTML = (res.plans || []).map((p) => {
        const isCurrent = curQuotaBytes >= Number(p.storage_bytes) && Number(p.price_inr) === 0;
        const isActiveTier = curQuotaBytes >= Number(p.storage_bytes) && Number(p.price_inr) > 0;
        const durLabel = p.duration_days > 0 ? `${p.duration_days} Days` : 'Lifetime Base';
        const btnHtml = Number(p.price_inr) <= 0
          ? `<span class="cv-badge cv-badge-green w-100 justify-content-center py-2">${isCurrent ? 'Base Tier Active' : 'Included Base'}</span>`
          : `<button type="button" class="btn ${isActiveTier ? 'btn-cv-glass' : 'btn-cv-primary'} btn-sm w-100 fw-bold" onclick="startPlanCheckout('${escapeHtml(p.code)}')">
               <i class="bi bi-credit-card-2-front me-1"></i>${isActiveTier ? 'Renew' : 'Pay via Razorpay'} · ₹${Number(p.price_inr).toFixed(0)}
             </button>`;
        return `
          <div class="col-sm-6 col-lg-3">
            <div class="glass-card p-3 h-100 d-flex flex-column justify-content-between" style="${p.code === 'PREMIUM' ? 'border-color: rgba(6,182,212,0.5);' : ''}">
              <div>
                <div class="d-flex justify-content-between align-items-center mb-2">
                  <span class="cv-badge cv-badge-purple">${escapeHtml(p.code)}</span>
                  <span class="small text-muted-cv">${escapeHtml(durLabel)}</span>
                </div>
                <div class="fs-4 fw-bold gradient-text">${escapeHtml(p.storage_fmt)}</div>
                <div class="fw-semibold small mb-1">${escapeHtml(p.name)}</div>
                <div class="fs-5 fw-bold mb-2">₹${Number(p.price_inr).toFixed(0)} <span class="small fw-normal text-muted-cv">INR</span></div>
                <p class="small text-muted-cv mb-3">${escapeHtml(p.description)}</p>
              </div>
              ${btnHtml}
            </div>
          </div>`;
      }).join('');
    }

    const packsEl = document.getElementById('storagePresetPacks');
    if (packsEl) {
      packsEl.innerHTML = (res.preset_gb_packs || [10, 50, 100, 250, 500, 1024]).map((gb) => {
        const bPrice = _addonBundlePrices[String(gb)] ?? _addonBundlePrices[gb];
        const label = gb === 1024 ? '1 TB (1024 GB)' : `${gb} GB`;
        const tag = bPrice !== undefined ? ` · ₹${Number(bPrice).toFixed(0)}` : '';
        return `<button type="button" class="cv-ai-chip" onclick="selectPresetUpgradeGb(${gb})">+${label}${tag}</button>`;
      }).join('');
    }
    recalcUpgradePrice();
    renderStorageOrders(res.transactions || []);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function selectPresetUpgradeGb(gb) {
  const inp = document.getElementById('upgradeCustomGb');
  if (inp) inp.value = gb;
  recalcUpgradePrice();
}

function recalcUpgradePrice() {
  const gb = Math.max(0, Number(document.getElementById('upgradeCustomGb')?.value || 0));
  const rate = Number(_upgradePricing.price_per_gb || 0);
  const bundlePrice = _addonBundlePrices[String(gb)] ?? _addonBundlePrices[gb];
  const totalNum = gb > 0 ? (bundlePrice !== undefined ? Number(bundlePrice) : Math.max(1, gb * rate)) : 0;
  const total = totalNum.toFixed(2);
  const el = document.getElementById('upgradePriceTotal');
  if (el) el.textContent = `₹${total} (${_upgradePricing.currency || 'INR'})`;
  const btn = document.getElementById('btnUpgradeSubmit');
  if (btn) {
    btn.innerHTML = `<i class="bi bi-shield-check me-2"></i>Pay ₹${total} with Razorpay`;
  }
}

function renderStorageOrders(txns) {
  const body = document.getElementById('storageOrdersBody');
  if (!body) return;
  if (!txns.length) {
    body.innerHTML = `<tr><td colspan="7" class="text-center text-muted-cv py-3">No payment transactions yet.</td></tr>`;
    return;
  }
  const badgeMap = {
    paid: 'cv-badge-green',
    pending: 'cv-badge-amber',
    created: 'cv-badge-cyan',
    failed: 'cv-badge-rose',
    cancelled: 'cv-badge-rose',
    refunded: 'cv-badge-purple',
  };
  body.innerHTML = txns.map((t) => {
    const canRecover = t.status === 'created' || t.status === 'pending';
    const actBtn = canRecover
      ? `<button type="button" class="btn btn-cv-glass btn-sm py-0 px-2" onclick="recoverPaymentStatus('${escapeHtml(t.gateway_order_id)}')">Recover Status</button>`
      : `<span class="small text-muted-cv">${escapeHtml(t.settlement_status || '')}</span>`;
    return `
      <tr>
        <td class="mono small fw-semibold">${escapeHtml(t.txn_id)}</td>
        <td class="small">${escapeHtml(t.plan_name)}</td>
        <td class="fw-semibold">₹${Number(t.amount_inr || 0).toFixed(2)}</td>
        <td class="small">${escapeHtml((t.payment_method || '').toUpperCase())}${t.upi_app ? ` (${escapeHtml(t.upi_app)})` : ''}</td>
        <td><span class="cv-badge ${badgeMap[t.status] || 'cv-badge-cyan'}">${escapeHtml((t.status || '').toUpperCase())}</span></td>
        <td class="small text-muted-cv">${escapeHtml(t.created_at_fmt)}</td>
        <td class="text-end">${actBtn}</td>
      </tr>`;
  }).join('');
}

async function startPlanCheckout(planCode) {
  await initiateRazorpayCheckout({ upgrade_type: 'plan', plan_code: planCode });
}

async function initiateRazorpayCheckout(payload) {
  const payment_method = document.getElementById('upgradePaymentMethod')?.value || 'upi';
  const upi_app = payment_method === 'upi' ? (document.getElementById('upgradeUpiApp')?.value || 'Google Pay') : '';
  try {
    const orderRes = await apiFetch('/api/payments/create-order', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, payment_method, upi_app }),
    });
    _activeCheckoutOrder = { ...orderRes, payment_method, upi_app };

    if (orderRes.gateway_mode !== 'razorpay_sandbox') {
      if (typeof window.Razorpay !== 'function') {
        throw new Error('Official Razorpay Checkout script failed to load. Allow checkout.razorpay.com in your browser and try again.');
      }
      const options = {
        key: orderRes.key_id,
        amount: orderRes.amount_paise,
        currency: orderRes.currency || 'INR',
        name: orderRes.merchant_name || 'CloudVault',
        description: orderRes.plan_name,
        order_id: orderRes.order_id,
        prefill: {
          name: orderRes.customer?.name || '',
          email: orderRes.customer?.email || '',
          contact: orderRes.customer?.contact || '',
        },
        theme: { color: '#6366f1' },
        handler: async (response) => {
          try {
            const ver = await apiFetch('/api/payments/verify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                razorpay_order_id: response.razorpay_order_id,
                razorpay_payment_id: response.razorpay_payment_id,
                razorpay_signature: response.razorpay_signature,
                payment_method,
                upi_app,
              }),
            });
            setCheckoutBanner(`Payment Verified! Storage upgraded to ${ver.user.quota_fmt}.`, 'success');
            showToast(`Payment Verified! Storage upgraded to ${ver.user.quota_fmt}`, 'success');
            refreshStoragePlansAndTxns();
            refreshDashboardData();
          } catch (err) {
            setCheckoutBanner(err.message, 'error');
            showToast(err.message, 'error');
            refreshStoragePlansAndTxns();
          }
        },
        modal: {
          ondismiss: async () => {
            await apiFetch('/api/payments/fail-or-cancel', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ order_id: orderRes.order_id, status: 'cancelled', reason: 'Customer closed Razorpay checkout' }),
            }).catch(() => {});
            setCheckoutBanner('Checkout cancelled. No payment was captured and quota was unchanged.', 'warning');
            showToast('Checkout cancelled. No charges were made.', 'warning');
            refreshStoragePlansAndTxns();
          },
        },
      };
      const rzp = new window.Razorpay(options);
      rzp.on('payment.failed', async (resp) => {
        await apiFetch('/api/payments/fail-or-cancel', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ order_id: orderRes.order_id, status: 'failed', reason: resp.error?.description || 'Gateway declined payment' }),
        }).catch(() => {});
        setCheckoutBanner(resp.error?.description || 'Payment failed at gateway.', 'error');
        showToast(resp.error?.description || 'Payment failed', 'error');
        refreshStoragePlansAndTxns();
      });
      rzp.open();
      return;
    }

    // Razorpay Sandbox Simulator Modal: cleanly swap modals so Bootstrap never stacks two backdrops
    document.getElementById('sbxMerchantName').textContent = orderRes.merchant_name || 'CloudVault Storage Technologies';
    document.getElementById('sbxPlanTitle').textContent = `${orderRes.plan_name} → ${orderRes.target_quota_fmt}`;
    document.getElementById('sbxOrderId').textContent = `Order: ${orderRes.order_id} • TXN: ${orderRes.txn_id}`;
    document.getElementById('sbxAmountDisplay').textContent = `INR ${Number(orderRes.amount_inr || 0).toFixed(2)}`;
    document.getElementById('sbxMethodSummary').textContent = `${payment_method.toUpperCase()}${upi_app ? ` · ${upi_app}` : ''}`;

    const intentBox = document.getElementById('sbxUpiIntentBox');
    const intentLink = document.getElementById('sbxUpiIntentLink');
    if (orderRes.upi_intent_uri && intentBox && intentLink) {
      intentLink.href = orderRes.upi_intent_uri;
      intentBox.classList.remove('d-none');
    } else if (intentBox) {
      intentBox.classList.add('d-none');
    }
    const upgEl = document.getElementById('storageUpgradeModal');
    const sbxEl = document.getElementById('razorpaySandboxModal');
    const upgModal = upgEl ? bootstrap.Modal.getInstance(upgEl) : null;
    if (upgModal && upgEl.classList.contains('show')) {
      upgEl.addEventListener('hidden.bs.modal', () => {
        bootstrap.Modal.getOrCreateInstance(sbxEl).show();
      }, { once: true });
      upgModal.hide();
    } else {
      bootstrap.Modal.getOrCreateInstance(sbxEl).show();
    }
  } catch (err) {
    setCheckoutBanner(err.message, 'error');
    showToast(err.message, 'error');
  }
}

async function completeSandboxPayment(outcome) {
  if (!_activeCheckoutOrder) return;
  try {
    const res = await fetch('/api/payments/sandbox/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        order_id: _activeCheckoutOrder.order_id,
        outcome,
        payment_method: _activeCheckoutOrder.payment_method,
        upi_app: _activeCheckoutOrder.upi_app,
      }),
    });
    const data = await res.json();
    const sbxEl = document.getElementById('razorpaySandboxModal');
    const upgEl = document.getElementById('storageUpgradeModal');
    const sbxModal = sbxEl ? bootstrap.Modal.getInstance(sbxEl) : null;
    if (sbxModal && sbxEl.classList.contains('show')) {
      sbxEl.addEventListener('hidden.bs.modal', () => {
        bootstrap.Modal.getOrCreateInstance(upgEl).show();
      }, { once: true });
      sbxModal.hide();
    } else {
      bootstrap.Modal.getOrCreateInstance(upgEl).show();
    }
    if (outcome === 'success' && res.ok) {
      setCheckoutBanner(`Payment Verified (${data.transaction?.txn_id || ''})! Storage upgraded to ${data.user.quota_fmt}.`, 'success');
      showToast(`Payment Verified! Storage upgraded to ${data.user.quota_fmt}`, 'success');
      refreshDashboardData();
    } else if (outcome === 'pending') {
      setCheckoutBanner('Payment marked Pending — awaiting bank confirmation. Use Recover Status anytime.', 'warning');
      showToast('Payment marked Pending — use Recover Status anytime once confirmed.', 'warning');
    } else {
      setCheckoutBanner(data.error || `Checkout ${outcome}. No quota change made.`, 'error');
      showToast(data.error || `Payment ${outcome}`, 'error');
    }
    refreshStoragePlansAndTxns();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function recoverPaymentStatus(orderId) {
  try {
    const res = await apiFetch('/api/payments/status', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ order_id: orderId }),
    });
    showToast(`Order ${orderId} current status: ${(res.transaction?.status || 'unknown').toUpperCase()}`, res.recovered ? 'success' : 'info');
    refreshStoragePlansAndTxns();
    if (res.recovered) refreshDashboardData();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function openNewFolderModal(defaultTeam = false) {
  document.getElementById('newFolderParentLabel').textContent = state.currentFolder || '/';
  document.getElementById('newFolderNameInput').value = '';
  const chk = document.getElementById('newFolderIsTeam');
  if (chk) chk.checked = Boolean(defaultTeam);
  bootstrap.Modal.getOrCreateInstance(document.getElementById('newFolderModal')).show();
}

async function deleteFolder(folderId, name) {
  try {
    await apiFetch(`/api/folders/${folderId}`, { method: 'DELETE' });
    showToast(`Deleted folder "${name}"`, 'info');
    refreshDashboardData();
    reloadFilesView();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ------------------------------------------------------------------
// Event Listeners
// ------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  initUploadDropzone();

  document.getElementById('globalSearchInput')?.addEventListener('input', () => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => {
      state.page = 1;
      if (!['files', 'recent', 'starred', 'duplicates', 'trash'].includes(state.currentView)) {
        switchView('files');
      } else {
        reloadFilesView();
      }
    }, 220);
  });

  document.getElementById('expiryHoursSelect')?.addEventListener('change', (e) => {
    document.getElementById('expiryCustomWrap')?.classList.toggle('d-none', e.target.value !== 'custom');
  });

  document.getElementById('expiryUpdateForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fileId = document.getElementById('expiryFileIdInput').value;
    const sel = document.getElementById('expiryHoursSelect').value;
    const payload = sel === 'custom'
      ? { expires_at: document.getElementById('expiryCustomDatetime').value }
      : { expires_in_hours: Number(sel) };
    try {
      await apiFetch(`/api/files/${fileId}/expiry`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      bootstrap.Modal.getInstance(document.getElementById('expiryModal'))?.hide();
      showToast('Automatic file expiry updated', 'success');
      reloadFilesView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('storageUpgradeForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const extra_gb = parseInt(document.getElementById('upgradeCustomGb').value || '0', 10);
    const btn = document.getElementById('btnUpgradeSubmit');
    if (btn) btn.disabled = true;
    try {
      await initiateRazorpayCheckout({ upgrade_type: 'addon', extra_gb });
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById('newFolderForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('newFolderNameInput').value;
    const is_team = Boolean(document.getElementById('newFolderIsTeam')?.checked);
    try {
      await apiFetch('/api/folders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, parent_path: state.currentFolder || '/', is_team }),
      });
      bootstrap.Modal.getInstance(document.getElementById('newFolderModal')).hide();
      showToast(`Folder "${name}" created`, 'success');
      refreshDashboardData();
      if (state.currentView === 'files') reloadFilesView();
      if (state.currentView === 'shared') loadSharedWithMeView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('renameFileForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fileId = document.getElementById('renameFileId').value;
    const fileName = document.getElementById('renameFileNameInput').value;
    try {
      await apiFetch(`/api/files/${fileId}/rename`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file_name: fileName }),
      });
      bootstrap.Modal.getInstance(document.getElementById('renameFileModal')).hide();
      showToast('File renamed successfully', 'success');
      refreshDashboardData();
      reloadFilesView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('moveFileForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fileId = document.getElementById('moveFileId').value;
    const folderPath = document.getElementById('moveTargetFolderSelect').value;
    try {
      await apiFetch(`/api/files/${fileId}/move`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ folder_path: folderPath }),
      });
      bootstrap.Modal.getInstance(document.getElementById('moveFileModal')).hide();
      showToast(`Moved file to ${folderPath}`, 'success');
      refreshDashboardData();
      reloadFilesView();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('shareCreateForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/shares', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          file_id: document.getElementById('shareFileIdInput').value,
          shared_with_email: document.getElementById('shareRecipientEmail').value,
          permission: document.getElementById('sharePermissionSelect').value,
          expires_in_seconds: Number(document.getElementById('shareExpirySelect').value),
          share_password: document.getElementById('sharePasswordInput').value,
        }),
      });
      document.getElementById('shareGeneratedUrl').value = res.share.share_url;
      document.getElementById('shareResultBox').classList.remove('d-none');
      showToast('Secure share link created!', 'success');
      refreshDashboardData();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('dashAiAttachInput')?.addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    const badge = document.getElementById('dashAiAttachBadge');
    const lbl = document.getElementById('dashAiAttachName');
    if (f && badge && lbl) {
      lbl.textContent = `Attached: ${f.name}`;
      badge.classList.remove('d-none');
    }
  });

  document.getElementById('aiQuestionForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const inp = document.getElementById('aiQuestionInput');
    const attachInp = document.getElementById('dashAiAttachInput');
    const question = inp.value.trim();
    if (!question) return;
    const checkedIds = Array.from(document.querySelectorAll('.ai-doc-check:checked')).map((c) => c.value);
    const lang = document.getElementById('dashAiLang')?.value || 'Spanish';
    const btn = document.getElementById('aiAskBtn');
    btn.disabled = true;
    renderAiMessages([{ role: 'user', message: question }], true);
    try {
      let res;
      if (attachInp?.files?.length) {
        const fd = new FormData();
        fd.append('question', question);
        fd.append('mode', _dashAiMode);
        fd.append('target_language', lang);
        fd.append('file_ids', checkedIds.join(','));
        fd.append('file', attachInp.files[0]);
        const raw = await fetch('/api/ai/ask', { method: 'POST', body: fd });
        res = await raw.json();
        if (!raw.ok) throw new Error(res.error || 'AI query failed');
      } else {
        res = await apiFetch('/api/ai/ask', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ question, mode: _dashAiMode, file_ids: checkedIds, target_language: lang }),
        });
      }
      inp.value = '';
      clearDashAiAttachment();
      renderAiMessages(res.history || []);
      if (typeof renderFloatingMessages === 'function') renderFloatingMessages(res.history || []);
      if (res.attached_file) {
        loadAiWorkspace();
        refreshDashboardData();
      }
    } catch (err) {
      showToast(err.message, 'error');
      loadAiWorkspace();
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('settingsProfileForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const full_name = document.getElementById('setFullName').value;
    const phone_number = document.getElementById('setPhone')?.value || '';
    const role = document.getElementById('setRole').value;
    const two_factor_enabled = Boolean(document.getElementById('setTwoFactor')?.checked);
    const theme_pref = document.getElementById('setTheme').value;
    try {
      await apiFetch('/api/settings/profile', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ full_name, phone_number, role, two_factor_enabled, theme_pref }),
      });
      document.documentElement.classList.toggle('light-theme', theme_pref === 'light');
      document.body.classList.toggle('light-theme', theme_pref === 'light');
      showToast('Profile & 2FA settings saved', 'success');
      refreshDashboardData();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('settingsPasswordForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const current_password = document.getElementById('setCurrentPw').value;
    const new_password = document.getElementById('setNewPw').value;
    const confirm_password = document.getElementById('setConfirmPw').value;
    try {
      await apiFetch('/api/settings/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password, new_password, confirm_password }),
      });
      e.target.reset();
      showToast('Password updated successfully', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  switchView(state.currentView);
});
