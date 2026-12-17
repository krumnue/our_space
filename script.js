if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}

const STORAGE_BUCKET = 'private-photos';
const EMOJI_LIST = ['❤️', '😘', '🥺', '😂', '🫂', '🔥'];

const defaultState = {
  updatedAt: 0,
  dates: { start: '', next: '', updatedAt: 0 },
  appearance: { accent: '#ff6b8b', wallpaperDataUrl: '', wallpaperDim: 72 },
  miss: { count: 0, lastBy: '', lastAt: '' },
  sleep: { sleeping: false, since: null, sinceBy: '', lastDuration: '', logs: [] },
  status: { current: null, history: [] },
  cycle: { lastStart: '', length: 28, ownerId: null, updatedAt: 0 },
  movies: [],
  recipes: [],
  games: [],
  reminders: [],
  photos: [],
  custom: []
};

function mergeState(incoming) {
  if (!incoming || typeof incoming !== 'object') return structuredClone(defaultState);
  const base = structuredClone(defaultState);
  return {
    ...base,
    ...incoming,
    dates: { ...base.dates, ...(incoming.dates || {}) },
    appearance: {
      accent: incoming.appearance?.accent || '#ff6b8b',
      wallpaperDataUrl: incoming.appearance?.wallpaperDataUrl || '',
      wallpaperDim: Number.isFinite(Number(incoming.appearance?.wallpaperDim))
        ? Number(incoming.appearance.wallpaperDim)
        : 72
    },
    miss: { ...base.miss, ...(incoming.miss || {}) },
    sleep: { ...base.sleep, ...(incoming.sleep || {}), logs: incoming.sleep?.logs || [] },
    status: {
      current: incoming.status?.current || null,
      history: incoming.status?.history || []
    },
    cycle: { ...base.cycle, ...(incoming.cycle || {}) },
    movies: incoming.movies || [],
    recipes: incoming.recipes || [],
    games: incoming.games || [],
    reminders: incoming.reminders || [],
    photos: incoming.photos || [],
    custom: incoming.custom || []
  };
}

let state = mergeState(JSON.parse(localStorage.getItem('our_space_state') || 'null'));
let cfg = JSON.parse(localStorage.getItem('our_space_cfg') || '{"pass":"","sbUrl":"","sbKey":""}');
let sb = null;
let currentUser = null;
let realtimeChannel = null;
const photoUrlCache = new Map();
let viewerTarget = null;
let confirmResolver = null;
let lastImportedGithubGames = [];
let editingMediaCtx = null;
const capturedVideoBlobs = { recipe: null, movie: null, game: null, edit: null };

// === Оформление (акцентный цвет и обои) ===
function applyAppearance() {
  const app = state.appearance || { accent: '#ff6b8b', wallpaperDataUrl: '', wallpaperDim: 72 };
  const accent = app.accent || '#ff6b8b';
  document.documentElement.style.setProperty('--accent', accent);
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', accent);

  const layer = document.getElementById('wallpaperLayer');
  const scrim = document.getElementById('wallpaperScrim');
  const dim = Math.min(95, Math.max(0, Number(app.wallpaperDim ?? 72))) / 100;
  if (scrim) scrim.style.background = `rgba(15, 17, 23, ${dim})`;

  if (app.wallpaperDataUrl) {
    if (layer) layer.style.backgroundImage = `url("${app.wallpaperDataUrl}")`;
    document.body.classList.add('has-wallpaper');
  } else {
    if (layer) layer.style.backgroundImage = '';
    document.body.classList.remove('has-wallpaper');
  }
}

function resetAccentColor() {
  document.getElementById('setAccentColor').value = '#ff6b8b';
}

async function clearWallpaper() {
  state.appearance.wallpaperDataUrl = '';
  document.getElementById('setWallpaperFile').value = '';
  applyAppearance();
  await saveState('shared_bundle');
  showToast('Обои убраны');
}

// === Уведомления и строгая проверка удаления ===
function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove('show'), 2600);
}

function validateStrictDelete() {
  const checked = document.getElementById('confirmCheck').checked;
  const word = document.getElementById('confirmWordInput').value.trim().toUpperCase();
  document.getElementById('strictDeleteBtn').disabled = !(checked && word === 'УДАЛИТЬ');
}

function askStrictDelete(title, text) {
  return new Promise(resolve => {
    confirmResolver = resolve;
    document.getElementById('confirmTitle').textContent = title;
    document.getElementById('confirmText').textContent = text;
    document.getElementById('confirmCheck').checked = false;
    document.getElementById('confirmWordInput').value = '';
    validateStrictDelete();
    document.getElementById('confirmModal').classList.add('open');
  });
}

function resolveConfirm(val) {
  document.getElementById('confirmModal').classList.remove('open');
  if (confirmResolver) {
    const r = confirmResolver;
    confirmResolver = null;
    r(val);
  }
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function getActorLabel() {
  return currentUser?.email ? currentUser.email.split('@')[0] : 'Партнёр';
}

function getUserKey() {
  return currentUser?.email || 'local_user';
}

// === Клиентское E2EE шифрование (AES-GCM 256-bit) ===
async function getCryptoKey(pass) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pass || 'local-demo-key'), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('our-space-salt-v1'), iterations: 100000, hash: 'SHA-256' },
    keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

async function encryptBytes(bytes) {
  const key = await getCryptoKey(cfg.pass);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const buf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  const out = new Uint8Array(iv.length + buf.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(buf), iv.length);
  return out;
}

async function decryptBytes(raw) {
  const key = await getCryptoKey(cfg.pass);
  const iv = raw.slice(0, 12);
  const data = raw.slice(12);
  const buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  return new Uint8Array(buf);
}

async function encryptData(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  const enc = await encryptBytes(bytes);
  return btoa(String.fromCharCode(...enc));
}

async function decryptData(b64) {
  const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const dec = await decryptBytes(raw);
  return JSON.parse(new TextDecoder().decode(dec));
}

// === Автоочистка просроченных статусов (12ч / 24ч) ===
async function purgeExpiredStatuses() {
  const now = Date.now();
  let changed = false;
  const toRemovePaths = [];

  if (state.status.current && state.status.current.expiresAt && state.status.current.expiresAt <= now) {
    if (state.status.current.photoPath) toRemovePaths.push(state.status.current.photoPath);
    state.status.current = null;
    changed = true;
  }

  const keptHistory = [];
  for (const item of (state.status.history || [])) {
    if (item.expiresAt && item.expiresAt <= now) {
      if (item.photoPath) toRemovePaths.push(item.photoPath);
      changed = true;
    } else {
      keptHistory.push(item);
    }
  }
  state.status.history = keptHistory;

  if (toRemovePaths.length && sb && currentUser) {
    await sb.storage.from(STORAGE_BUCKET).remove(toRemovePaths).catch(() => {});
    for (const p of toRemovePaths) {
      if (photoUrlCache.has(p)) {
        URL.revokeObjectURL(photoUrlCache.get(p));
        photoUrlCache.delete(p);
      }
    }
  }
  return changed;
}

// === Синхронизация с Supabase ===
function canEditOwned(ownerId) {
  if (!ownerId) return true;
  if (!sb || !currentUser) return true;
  return currentUser.id === ownerId;
}

async function upsertWidgetRow(id, type, payloadObj, ownerId = null) {
  if (!sb || !currentUser) return;
  const payload_enc = await encryptData(payloadObj);
  const { error } = await sb.from('widgets').upsert({
    id,
    type,
    owner_id: ownerId,
    payload_enc,
    updated_at: new Date().toISOString()
  });
  if (error) throw error;
}

function buildLightStateForStorage() {
  const stripPhoto = item => {
    if (!item) return item;
    const copy = { ...item };
    if (copy.path || copy.photoPath) delete copy.dataUrl;
    return copy;
  };
  return {
    ...state,
    status: {
      current: stripPhoto(state.status.current),
      history: (state.status.history || []).map(stripPhoto)
    },
    photos: (state.photos || []).map(stripPhoto),
    movies: (state.movies || []).map(stripPhoto),
    recipes: (state.recipes || []).map(stripPhoto),
    games: (state.games || []).map(stripPhoto)
  };
}

async function saveState(specificSync = null, skipPullMerge = false) {
  await purgeExpiredStatuses();
  state.updatedAt = Date.now();
  const light = buildLightStateForStorage();
  localStorage.setItem('our_space_state', JSON.stringify(light));
  render();

  if (!sb || !currentUser || skipPullMerge) return;

  try {
    const targets = specificSync
      ? [specificSync]
      : ['shared_bundle', 'cycle_widget', 'private_custom'];

    for (const t of targets) {
      if (t === 'shared_bundle') {
        const sharedCustom = state.custom.filter(w => !w.privateEdit);
        await upsertWidgetRow('shared_bundle', 'bundle', {
          updatedAt: state.updatedAt,
          dates: state.dates,
          appearance: state.appearance,
          miss: state.miss,
          sleep: state.sleep,
          status: light.status,
          movies: light.movies,
          recipes: light.recipes,
          games: light.games,
          reminders: state.reminders,
          photos: light.photos,
          sharedCustom
        }, null);
      } else if (t === 'cycle_widget') {
        if (state.cycle.lastStart) {
          const ownerId = state.cycle.ownerId || currentUser.id;
          if (currentUser.id === ownerId) {
            await upsertWidgetRow('cycle_widget', 'cycle', state.cycle, ownerId);
          }
        }
      } else if (t === 'private_custom') {
        const myPrivate = state.custom.filter(w => w.privateEdit && w.ownerId === currentUser.id);
        await upsertWidgetRow(`private_custom_${currentUser.id}`, 'custom_private', myPrivate, currentUser.id);
      }
    }
    setBadge('Cloud E2EE', 'ok');
  } catch (e) {
    console.warn('Sync error:', e);
    setBadge('RLS / Sync err', 'warn');
  }
}

function setBadge(text, mode = 'offline') {
  const b = document.getElementById('syncBadge');
  b.textContent = text;
  b.classList.remove('offline', 'warn');
  if (mode === 'offline') b.classList.add('offline');
  if (mode === 'warn') b.classList.add('warn');
}

function openAuthModal() {
  document.getElementById('authError').textContent = '';
  document.getElementById('authModal').classList.add('open');
}

async function signInEmail() {
  if (!sb) return;
  const email = document.getElementById('authEmail').value.trim();
  const password = document.getElementById('authPassword').value;
  const errEl = document.getElementById('authError');
  errEl.textContent = '';
  const { data, error } = await sb.auth.signInWithPassword({ email, password });
  if (error) {
    errEl.textContent = error.message;
    return;
  }
  currentUser = data.user;
  closeModal('authModal');
  await pullCloudDataAndSubscribe();
}

async function signOutUser() {
  if (!sb) return;
  await sb.auth.signOut();
  currentUser = null;
  if (realtimeChannel) {
    sb.removeChannel(realtimeChannel);
    realtimeChannel = null;
  }
  closeModal('settingsModal');
  updateAuthUI();
  setBadge('Войдите в аккаунт', 'warn');
}

function updateAuthUI() {
  const authBtn = document.getElementById('authHeaderBtn');
  const info = document.getElementById('sessionInfo');
  const actions = document.getElementById('sessionActions');
  if (!cfg.sbUrl || !cfg.sbKey) {
    authBtn.style.display = 'none';
    info.textContent = 'Облако не настроено (локальный режим).';
    actions.style.display = 'none';
    return;
  }
  if (currentUser) {
    authBtn.style.display = 'none';
    info.textContent = `Вход выполнен: ${currentUser.email}`;
    actions.style.display = 'flex';
  } else {
    authBtn.style.display = 'inline-block';
    info.textContent = 'Не выполнен вход в Supabase Auth.';
    actions.style.display = 'none';
  }
}

async function applyWidgetRow(row) {
  if (!row || !row.payload_enc) return;
  const data = await decryptData(row.payload_enc);

  if (row.id === 'shared_bundle') {
    const priv = state.custom.filter(w => w.privateEdit);
    state.dates = {
      start: data.dates?.start || state.dates.start || '',
      next: data.dates?.next || state.dates.next || '',
      updatedAt: Math.max(data.dates?.updatedAt || 0, state.dates.updatedAt || 0)
    };
    if (data.appearance) {
      state.appearance = {
        accent: data.appearance.accent || state.appearance.accent || '#ff6b8b',
        wallpaperDataUrl: data.appearance.wallpaperDataUrl || state.appearance.wallpaperDataUrl || '',
        wallpaperDim: Number.isFinite(Number(data.appearance.wallpaperDim))
          ? Number(data.appearance.wallpaperDim)
          : (state.appearance.wallpaperDim ?? 72)
      };
    }
    state.miss = data.miss || state.miss;
    state.sleep = data.sleep || state.sleep;
    state.status = {
      current: data.status?.current || null,
      history: data.status?.history || []
    };
    state.movies = data.movies || [];
    state.recipes = data.recipes || [];
    state.games = data.games || [];
    state.reminders = data.reminders || [];
    state.photos = data.photos || [];
    state.custom = [...(data.sharedCustom || []), ...priv];
    await purgeExpiredStatuses();
  } else if (row.id === 'cycle_widget') {
    const incomingCycle = { ...data, ownerId: row.owner_id || data.ownerId || null };
    if (incomingCycle.lastStart) state.cycle = incomingCycle;
  } else if (row.type === 'custom_private') {
    const others = state.custom.filter(w => !(w.privateEdit && w.ownerId === row.owner_id));
    const list = (Array.isArray(data) ? data : []).map(w => ({ ...w, privateEdit: true, ownerId: row.owner_id || w.ownerId }));
    state.custom = [...others, ...list];
  }
}

async function pullCloudDataAndSubscribe() {
  if (!sb || !currentUser) return;
  updateAuthUI();
  setBadge('Синхронизация...', 'ok');

  const { data: rows, error } = await sb.from('widgets').select('id, type, owner_id, payload_enc');
  if (error) {
    console.warn(error);
    setBadge('Ошибка чтения', 'warn');
    return;
  }
  for (const r of (rows || [])) {
    try { await applyWidgetRow(r); } catch (e) { console.warn('Decrypt err:', e); }
  }

  localStorage.setItem('our_space_state', JSON.stringify(buildLightStateForStorage()));
  render();
  setBadge('Cloud E2EE', 'ok');

  if (realtimeChannel) sb.removeChannel(realtimeChannel);
  realtimeChannel = sb.channel('widgets-sync')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'widgets' }, async (payload) => {
      if (payload.new) {
        try {
          await applyWidgetRow(payload.new);
          localStorage.setItem('our_space_state', JSON.stringify(buildLightStateForStorage()));
          render();
        } catch (e) { console.warn('Realtime decrypt err:', e); }
      }
    })
    .subscribe();
}

async function initSupabase() {
  if (realtimeChannel && sb) {
    sb.removeChannel(realtimeChannel);
    realtimeChannel = null;
  }
  sb = null;
  currentUser = null;

  if (!cfg.sbUrl || !cfg.sbKey) {
    setBadge('Local E2EE', 'offline');
    updateAuthUI();
    return;
  }

  sb = supabase.createClient(cfg.sbUrl, cfg.sbKey);
  const { data } = await sb.auth.getSession();
  currentUser = data?.session?.user || null;
  updateAuthUI();

  if (!currentUser) {
    setBadge('Нужен вход', 'warn');
    openAuthModal();
    return;
  }
  await pullCloudDataAndSubscribe();
}

// === Фото и вытягивание кадра из видео ===
async function compressImageToJpegBlob(fileOrBlob, maxSize = 900, quality = 0.72) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        const c = document.createElement('canvas');
        const scale = Math.min(1, maxSize / Math.max(img.width, img.height));
        c.width = Math.round(img.width * scale);
        c.height = Math.round(img.height * scale);
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        c.toBlob(b => b ? resolve(b) : reject(new Error('Canvas error')), 'image/jpeg', quality);
      };
      img.onerror = reject;
      img.src = e.target.result;
    };
    reader.onerror = reject;
    reader.readAsDataURL(fileOrBlob);
  });
}

function getVideoIdsByScope(scope) {
  if (scope === 'edit') {
    return { inputId: 'editMediaVideoFile', secId: 'editMediaVideoSec', previewId: 'editFramePreview' };
  }
  return { inputId: `${scope}VideoFile`, secId: `${scope}VideoSec`, previewId: `${scope}FramePreview` };
}

function prepareVideoFrame(scope) {
  const { inputId } = getVideoIdsByScope(scope);
  const file = document.getElementById(inputId)?.files?.[0];
  capturedVideoBlobs[scope] = null;
  if (file) {
    showToast('Видео выбрано — укажи секунду и нажми «Взять кадр»');
  }
}

async function captureVideoFrame(scope) {
  const { inputId, secId, previewId } = getVideoIdsByScope(scope);
  const file = document.getElementById(inputId)?.files?.[0];
  if (!file) return showToast('Сначала выбери видеофайл');
  const sec = Math.max(0, Number(document.getElementById(secId)?.value) || 0);

  const video = document.createElement('video');
  video.muted = true;
  video.playsInline = true;
  const objUrl = URL.createObjectURL(file);
  video.src = objUrl;

  try {
    await new Promise((resolve, reject) => {
      video.onloadedmetadata = resolve;
      video.onerror = () => reject(new Error('Не удалось прочитать видео'));
    });

    const targetTime = Math.min(sec, Math.max(0, (video.duration || sec) - 0.05));
    await new Promise((resolve, reject) => {
      video.onseeked = resolve;
      video.onerror = () => reject(new Error('Ошибка перемотки видео'));
      video.currentTime = targetTime;
    });

    const canvas = document.createElement('canvas');
    const max = 900;
    const scale = Math.min(1, max / Math.max(video.videoWidth || 640, video.videoHeight || 360));
    canvas.width = Math.round((video.videoWidth || 640) * scale);
    canvas.height = Math.round((video.videoHeight || 360) * scale);
    canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);

    const blob = await new Promise((resolve, reject) =>
      canvas.toBlob(b => b ? resolve(b) : reject(new Error('Не удалось снять кадр')), 'image/jpeg', 0.78)
    );

    capturedVideoBlobs[scope] = blob;
    const prevImg = document.getElementById(previewId);
    if (prevImg) {
      prevImg.src = URL.createObjectURL(blob);
      prevImg.style.display = 'block';
    }
    showToast('Кадр из видео готов');
  } catch (e) {
    showToast('Ошибка кадра: ' + e.message);
  } finally {
    URL.revokeObjectURL(objUrl);
  }
}

async function resolvePhotoInput(fileInputId, videoScope) {
  const file = document.getElementById(fileInputId)?.files?.[0];
  if (file) return uploadEncryptedPhotoFile(file);
  if (videoScope && capturedVideoBlobs[videoScope]) {
    const up = await uploadEncryptedPhotoFile(capturedVideoBlobs[videoScope]);
    capturedVideoBlobs[videoScope] = null;
    const { previewId } = getVideoIdsByScope(videoScope);
    const prevImg = document.getElementById(previewId);
    if (prevImg) {
      prevImg.src = '';
      prevImg.style.display = 'none';
    }
    return up;
  }
  return null;
}

async function uploadEncryptedPhotoFile(fileOrBlob) {
  const jpegBlob = await compressImageToJpegBlob(fileOrBlob);
  const plainBytes = new Uint8Array(await jpegBlob.arrayBuffer());
  const encBytes = await encryptBytes(plainBytes);

  if (sb && currentUser) {
    const filePath = `${currentUser.id}/${Date.now()}_${crypto.randomUUID()}.bin`;
    const { error } = await sb.storage.from(STORAGE_BUCKET).upload(
      filePath,
      new Blob([encBytes], { type: 'application/octet-stream' }),
      { upsert: false }
    );
    if (error) throw error;
    const url = URL.createObjectURL(jpegBlob);
    photoUrlCache.set(filePath, url);
    return { path: filePath, dataUrl: null, url };
  }

  const dataUrl = await new Promise(res => {
    const r = new FileReader();
    r.onload = () => res(r.result);
    r.readAsDataURL(jpegBlob);
  });
  return { path: null, dataUrl, url: dataUrl };
}

async function removeStoragePhotoIfAny(photoPath) {
  if (photoPath && sb && currentUser) {
    await sb.storage.from(STORAGE_BUCKET).remove([photoPath]).catch(() => {});
    if (photoUrlCache.has(photoPath)) {
      URL.revokeObjectURL(photoUrlCache.get(photoPath));
      photoUrlCache.delete(photoPath);
    }
  }
}

async function ensurePhotoUrl(photoPath, fallbackDataUrl) {
  if (fallbackDataUrl) return fallbackDataUrl;
  if (!photoPath) return '';
  if (photoUrlCache.has(photoPath)) return photoUrlCache.get(photoPath);
  if (!sb || !currentUser) return '';
  try {
    const { data: blob, error } = await sb.storage.from(STORAGE_BUCKET).download(photoPath);
    if (error) throw error;
    const encBytes = new Uint8Array(await blob.arrayBuffer());
    const decBytes = await decryptBytes(encBytes);
    const url = URL.createObjectURL(new Blob([decBytes], { type: 'image/jpeg' }));
    photoUrlCache.set(photoPath, url);
    return url;
  } catch (e) {
    console.warn('Photo download error:', e);
    return '';
  }
}

async function openPhotoViewer(title, desc, src, deleteCallback = null) {
  document.getElementById('viewerTitle').textContent = title || 'Фото';
  document.getElementById('viewerDesc').textContent = desc || '';
  document.getElementById('viewerImg').src = src || '';
  const delBtn = document.getElementById('viewerDeleteBtn');
  if (deleteCallback) {
    delBtn.style.display = 'inline-block';
    viewerTarget = deleteCallback;
  } else {
    delBtn.style.display = 'none';
    viewerTarget = null;
  }
  document.getElementById('photoViewerModal').classList.add('open');
}

async function triggerViewerDelete() {
  if (!viewerTarget) return;
  const ok = await askStrictDelete('Удалить фото?', 'Введите «УДАЛИТЬ» и отметьте галочку для удаления фото.');
  if (!ok) return;
  const fn = viewerTarget;
  viewerTarget = null;
  closeModal('photoViewerModal');
  await fn();
}

// === Рендер ===
function daysBetween(d1, d2) {
  return Math.floor((d2 - d1) / 86400000);
}

function render() {
  applyAppearance();
  const now = new Date();

  if (state.dates.start) {
    const s = new Date(state.dates.start + 'T00:00:00');
    document.getElementById('daysTogether').textContent = Math.max(0, daysBetween(s, now)) + ' д';
    document.getElementById('sinceLabel').textContent = 'с ' + state.dates.start;
  } else {
    document.getElementById('daysTogether').textContent = '0 д';
    document.getElementById('sinceLabel').textContent = 'укажи дату в ⚙️';
  }

  if (state.dates.next) {
    const n = new Date(state.dates.next + 'T00:00:00');
    const left = Math.ceil((n - now) / 86400000);
    document.getElementById('daysLeft').textContent = left >= 0 ? left + ' д' : 'сегодня!';
    document.getElementById('nextLabel').textContent = state.dates.next;
  } else {
    document.getElementById('daysLeft').textContent = '—';
    document.getElementById('nextLabel').textContent = 'дата не задана';
  }

  renderStatusBox();

  document.getElementById('missCount').textContent = state.miss.count || 0;
  document.getElementById('missInfo').textContent = state.miss.lastBy
    ? `Последний раз нажал(а): ${state.miss.lastBy} в ${state.miss.lastAt}`
    : 'Пока никто не нажимал';

  const sbBtn = document.getElementById('sleepBtn');
  sbBtn.textContent = state.sleep.sleeping ? '☀️ Проснулся(ась)' : '🌙 Ложусь спать';
  if (state.sleep.sleeping && state.sleep.since) {
    const t = new Date(state.sleep.since).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    document.getElementById('sleepLiveInfo').textContent = `${state.sleep.sinceBy || 'Партнёр'} спит с ${t}`;
  } else if (state.sleep.lastDuration) {
    document.getElementById('sleepLiveInfo').textContent = `Последний сон: ${state.sleep.lastDuration}`;
  } else {
    document.getElementById('sleepLiveInfo').textContent = 'Сон не активен';
  }
  renderSleepStatsAndLogs();

  const cycleAllowed = canEditOwned(state.cycle.ownerId);
  document.getElementById('cycleDate').disabled = !cycleAllowed;
  document.getElementById('cycleLen').disabled = !cycleAllowed;
  document.getElementById('cycleSaveBtn').disabled = !cycleAllowed;
  document.getElementById('cycleLockLabel').textContent = cycleAllowed ? 'владелец' : 'только чтение';

  if (state.cycle.lastStart) {
    const last = new Date(state.cycle.lastStart + 'T00:00:00');
    const len = Number(state.cycle.length) || 28;
    const next = new Date(last.getTime() + len * 86400000);
    const day = daysBetween(last, now) + 1;
    const left = Math.ceil((next - now) / 86400000);
    document.getElementById('cycleView').textContent = `День цикла: ${day} • след. ~${next.toLocaleDateString()} (через ${left} д)`;
    document.getElementById('cycleDate').value = state.cycle.lastStart;
    document.getElementById('cycleLen').value = len;
  }

  renderCustomWidgets();
  renderPhotos();
  renderRecipes();
  renderMovies();
  renderGames();
  renderReminders();
}

// === Статус и реакции ===
function renderStatusBox() {
  const box = document.getElementById('statusBox');
  const cur = state.status.current;
  if (!cur) {
    box.innerHTML = '<div class="sub">Активного статуса нет</div>';
    return;
  }
  const leftHours = Math.max(0, Math.ceil(((cur.expiresAt || 0) - Date.now()) / 3600000));
  const createdTime = cur.createdAt ? new Date(cur.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
  const me = getUserKey();
  const reactions = cur.reactions || {};

  box.innerHTML = `
    <div style="font-size:16px; font-weight:600">${escapeHtml(cur.text)}</div>
    <div class="sub">от ${escapeHtml(cur.by || 'Партнёр')} • ${createdTime} • исчезнет через ~${leftHours}ч</div>
    ${cur.desc ? `<div class="sub" style="color:var(--text)">${escapeHtml(cur.desc)}</div>` : ''}
    <div id="curStatusPhotoSlot"></div>
    <div class="reactions">
      ${EMOJI_LIST.map(em => {
        const users = reactions[em] || [];
        const active = users.includes(me);
        return `<button class="react-btn ${active ? 'active' : ''}" onclick="toggleStatusReaction('${em}')">${em} ${users.length || ''}</button>`;
      }).join('')}
    </div>
  `;

  if (cur.photoPath || cur.photoDataUrl) {
    ensurePhotoUrl(cur.photoPath, cur.photoDataUrl).then(url => {
      const slot = document.getElementById('curStatusPhotoSlot');
      if (!slot || !url) return;
      slot.innerHTML = `<img src="${url}" class="status-photo" alt="Фото статуса" />`;
      slot.querySelector('img').onclick = () => openPhotoViewer(cur.text, cur.desc || '', url, null);
    });
  }
}

async function postStatus() {
  const text = document.getElementById('statusInput').value.trim();
  const desc = document.getElementById('statusDesc').value.trim();
  const ttlHours = Number(document.getElementById('statusTtl').value) || 24;
  const fileInput = document.getElementById('statusPhotoFile');
  const file = fileInput.files[0];

  if (!text && !file) return showToast('Введи текст статуса или выбери фото');

  const btn = document.getElementById('postStatusBtn');
  btn.disabled = true;
  try {
    let photoPath = null, photoDataUrl = null;
    if (file) {
      const up = await uploadEncryptedPhotoFile(file);
      photoPath = up.path;
      photoDataUrl = up.dataUrl;
    }

    if (state.status.current) {
      state.status.history = state.status.history || [];
      state.status.history.unshift(state.status.current);
      state.status.history = state.status.history.slice(0, 30);
    }

    const now = Date.now();
    state.status.current = {
      id: String(now),
      text: text || 'Фото-статус',
      desc,
      photoPath,
      photoDataUrl,
      by: getActorLabel(),
      createdAt: now,
      expiresAt: now + ttlHours * 3600000,
      reactions: {}
    };

    document.getElementById('statusInput').value = '';
    document.getElementById('statusDesc').value = '';
    fileInput.value = '';
    await saveState('shared_bundle');
    showToast('Статус обновлён');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function toggleStatusReaction(emoji) {
  if (!state.status.current) return;
  const me = getUserKey();
  state.status.current.reactions = state.status.current.reactions || {};
  const list = state.status.current.reactions[emoji] || [];
  state.status.current.reactions[emoji] = list.includes(me)
    ? list.filter(x => x !== me)
    : [...list, me];
  await saveState('shared_bundle');
}

async function openStatusHistory() {
  await purgeExpiredStatuses();
  const listEl = document.getElementById('statusHistoryList');
  const hist = state.status.history || [];
  if (!hist.length) {
    listEl.innerHTML = '<div class="sub">История пуста</div>';
  } else {
    listEl.innerHTML = hist.map(h => {
      const t = h.createdAt ? new Date(h.createdAt).toLocaleString([], { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
      return `<div class="item">
        <div><strong>${escapeHtml(h.text)}</strong> <span class="sub">(${escapeHtml(h.by || '')}, ${t})</span></div>
        ${h.desc ? `<div class="sub">${escapeHtml(h.desc)}</div>` : ''}
      </div>`;
    }).join('');
  }
  document.getElementById('statusHistoryModal').classList.add('open');
}

// === Скучаю и Сон ===
async function sendMiss() {
  state.miss.count = (Number(state.miss.count) || 0) + 1;
  state.miss.lastBy = getActorLabel();
  state.miss.lastAt = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  await saveState('shared_bundle');
  showToast('Отправлено: я скучаю 💓');
}

async function toggleSleep() {
  const actor = getActorLabel();
  if (!state.sleep.sleeping) {
    state.sleep.sleeping = true;
    state.sleep.since = Date.now();
    state.sleep.sinceBy = actor;
  } else {
    const mins = Math.max(1, Math.round((Date.now() - (state.sleep.since || Date.now())) / 60000));
    const hoursNum = Number((mins / 60).toFixed(1));
    state.sleep.lastDuration = `${Math.floor(mins / 60)}ч ${mins % 60}м (${actor})`;
    state.sleep.logs = state.sleep.logs || [];
    state.sleep.logs.unshift({
      date: new Date().toISOString().slice(0, 10),
      hours: hoursNum,
      by: state.sleep.sinceBy || actor,
      note: 'Трекер отбоя/подъёма'
    });
    state.sleep.sleeping = false;
    state.sleep.since = null;
    state.sleep.sinceBy = '';
  }
  await saveState('shared_bundle');
}

async function addSleepLog() {
  const date = document.getElementById('sleepDateInput').value || new Date().toISOString().slice(0, 10);
  const hours = Number(document.getElementById('sleepHoursInput').value);
  const note = document.getElementById('sleepNoteInput').value.trim();
  if (!hours || hours <= 0 || hours > 24) return showToast('Укажи часы сна от 0.5 до 24');
  state.sleep.logs = state.sleep.logs || [];
  state.sleep.logs.unshift({ date, hours, by: getActorLabel(), note });
  state.sleep.logs = state.sleep.logs.slice(0, 40);
  document.getElementById('sleepHoursInput').value = '';
  document.getElementById('sleepNoteInput').value = '';
  await saveState('shared_bundle');
  showToast('Запись сна сохранена');
}

function renderSleepStatsAndLogs() {
  const logs = state.sleep.logs || [];
  const statsEl = document.getElementById('sleepStatsBox');
  const listEl = document.getElementById('sleepLogsList');

  if (!logs.length) {
    statsEl.textContent = 'Статистика сна появится после записей';
    listEl.innerHTML = '';
    return;
  }

  const avgAll = (logs.reduce((acc, x) => acc + (Number(x.hours) || 0), 0) / logs.length).toFixed(1);
  const byPartner = {};
  for (const x of logs) {
    const k = x.by || 'Партнёр';
    byPartner[k] = byPartner[k] || [];
    byPartner[k].push(Number(x.hours) || 0);
  }
  const partnerSummary = Object.entries(byPartner)
    .map(([name, arr]) => `${name}: ср. ${(arr.reduce((a, b) => a + b, 0) / arr.length).toFixed(1)}ч (${arr.length} зап.)`)
    .join(' • ');

  const shortSleepCount = logs.filter(x => Number(x.hours) < 6.5).length;
  const corrText = logs.length >= 2
    ? `Корреляция: записей <6.5ч — ${shortSleepCount} из ${logs.length}; нажатий «скучаю» всего — ${state.miss.count || 0}.`
    : 'Добавь ещё запись для оценки корреляции.';

  statsEl.innerHTML = `<strong>Общее среднее: ${avgAll}ч</strong> • ${escapeHtml(partnerSummary)}<br>${escapeHtml(corrText)}`;

  listEl.innerHTML = logs.slice(0, 5).map((l, idx) =>
    `<div class="item">
      <div class="item-top">
        <span><strong>${l.hours}ч</strong> • <span class="sub">${escapeHtml(l.date)} • ${escapeHtml(l.by || '')}</span></span>
        <button class="small" onclick="deleteSleepLog(${idx})">×</button>
      </div>
      ${l.note ? `<div class="sub">${escapeHtml(l.note)}</div>` : ''}
    </div>`
  ).join('');
}

async function deleteSleepLog(idx) {
  const ok = await askStrictDelete('Удалить запись сна?', `Удалить запись за ${state.sleep.logs[idx]?.date || ''}?`);
  if (!ok) return;
  state.sleep.logs.splice(idx, 1);
  await saveState('shared_bundle');
}

// === Цикл и пользовательские трекеры ===
async function saveCycle() {
  if (!canEditOwned(state.cycle.ownerId)) return showToast('Этот трекер принадлежит другому аккаунту');
  const lastStart = document.getElementById('cycleDate').value;
  if (!lastStart) return showToast('Выбери дату');
  state.cycle = {
    lastStart,
    length: Number(document.getElementById('cycleLen').value) || 28,
    ownerId: state.cycle.ownerId || (currentUser ? currentUser.id : null),
    updatedAt: Date.now()
  };
  await saveState('cycle_widget');
  showToast('Цикл сохранён');
}

function openNewWidget() { document.getElementById('widgetModal').classList.add('open'); }

async function createWidget() {
  const title = document.getElementById('nwTitle').value.trim();
  const desc = document.getElementById('nwDesc').value.trim();
  if (!title) return showToast('Введите название трекера');
  const privateEdit = document.getElementById('nwPrivateEdit').checked;
  const ownerId = privateEdit ? (currentUser ? currentUser.id : 'local-owner') : null;
  state.custom.push({
    title,
    desc,
    type: document.getElementById('nwType').value,
    privateEdit,
    ownerId,
    val: 0
  });
  document.getElementById('nwTitle').value = '';
  document.getElementById('nwDesc').value = '';
  document.getElementById('nwPrivateEdit').checked = false;
  closeModal('widgetModal');
  await saveState(privateEdit ? 'private_custom' : 'shared_bundle');
}

function renderCustomWidgets() {
  const cw = document.getElementById('customWidgets');
  cw.innerHTML = '';
  state.custom.forEach((w, i) => {
    const div = document.createElement('div');
    div.className = 'card';
    const allowed = canEditOwned(w.ownerId);
    const lock = w.privateEdit ? (allowed ? '🔐' : '🔒') : '';
    const dis = allowed ? '' : 'disabled';
    const descHtml = w.desc ? `<div class="sub">${escapeHtml(w.desc)}</div>` : '';

    if (w.type === 'counter') {
      div.innerHTML = `<h3>${escapeHtml(w.title)} <span>${lock}</span></h3>${descHtml}<div class="big">${w.val || 0}</div>
        <div class="row"><button class="small" ${dis} onclick="updCustom(${i},-1)">−</button>
        <button class="small primary" ${dis} onclick="updCustom(${i},1)">+1</button>
        <button class="small" ${dis} onclick="delCustom(${i})">×</button></div>`;
    } else if (w.type === 'toggle') {
      div.innerHTML = `<h3>${escapeHtml(w.title)} <span>${lock}</span></h3>${descHtml}
        <button class="small ${w.val ? 'primary' : ''}" style="width:100%" ${dis} onclick="togCustom(${i})">${w.val ? '✅ Выполнено' : 'Отметить'}</button>
        <button class="small" style="margin-top:6px;width:100%" ${dis} onclick="delCustom(${i})">Удалить</button>`;
    } else {
      div.innerHTML = `<h3>${escapeHtml(w.title)} <span>${lock}</span></h3>${descHtml}<div class="sub" style="color:var(--text)">${escapeHtml(w.val || '—')}</div>
        <div class="row"><button class="small" ${dis} onclick="editCustomText(${i})">Изменить</button>
        <button class="small" ${dis} onclick="delCustom(${i})">×</button></div>`;
    }
    cw.appendChild(div);
  });
}

function syncCustomItem(i) {
  return saveState(state.custom[i]?.privateEdit ? 'private_custom' : 'shared_bundle');
}
function updCustom(i, d) {
  if (!canEditOwned(state.custom[i].ownerId)) return;
  state.custom[i].val = Math.max(0, (Number(state.custom[i].val) || 0) + d);
  syncCustomItem(i);
}
function togCustom(i) {
  if (!canEditOwned(state.custom[i].ownerId)) return;
  state.custom[i].val = !state.custom[i].val;
  syncCustomItem(i);
}
function editCustomText(i) {
  if (!canEditOwned(state.custom[i].ownerId)) return;
  const t = prompt('Новое значение:', state.custom[i].val || '');
  if (t !== null) { state.custom[i].val = t; syncCustomItem(i); }
}
async function delCustom(i) {
  if (!canEditOwned(state.custom[i].ownerId)) return;
  const ok = await askStrictDelete('Удалить трекер?', `Удалить трекер «${state.custom[i].title}»?`);
  if (!ok) return;
  const wasPriv = state.custom[i].privateEdit;
  state.custom.splice(i, 1);
  await saveState(wasPriv ? 'private_custom' : 'shared_bundle');
}

// === Галерея фото ===
function renderPhotos() {
  const pg = document.getElementById('photosGrid');
  pg.innerHTML = '';
  (state.photos || []).forEach((p, i) => {
    const box = document.createElement('div');
    box.className = 'photo-box';
    const ph = document.createElement('div');
    ph.className = 'photo-placeholder';
    ph.textContent = '🔒 Загрузка...';
    box.appendChild(ph);

    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = `${p.date || ''} ${p.note || ''}`.trim();
    box.appendChild(meta);

    ensurePhotoUrl(p.path, p.dataUrl).then(url => {
      if (!url) {
        ph.textContent = 'Нет фото';
        return;
      }
      const img = document.createElement('img');
      img.src = url;
      img.alt = p.note || 'Фото';
      ph.replaceWith(img);
      box.onclick = () => openPhotoViewer(
        `${p.date || ''} ${p.note || 'Фото'}`.trim(),
        p.desc || '',
        url,
        async () => {
          await removeStoragePhotoIfAny(p.path);
          state.photos.splice(i, 1);
          await saveState('shared_bundle');
          showToast('Фото удалено');
        }
      );
    });

    pg.appendChild(box);
  });
}

async function addPhoto() {
  const fileInput = document.getElementById('photoFile');
  const file = fileInput.files[0];
  if (!file) return showToast('Выбери фото');

  const btn = document.getElementById('addPhotoBtn');
  btn.disabled = true;
  btn.textContent = 'Шифрую...';

  try {
    const up = await uploadEncryptedPhotoFile(file);
    const dateVal = document.getElementById('photoDate').value || new Date().toISOString().slice(0, 10);
    const noteVal = document.getElementById('photoNote').value.trim();
    const descVal = document.getElementById('photoDesc').value.trim();

    state.photos.unshift({
      id: up.path || String(Date.now()),
      path: up.path,
      dataUrl: up.dataUrl,
      date: dateVal,
      note: noteVal,
      desc: descVal
    });

    fileInput.value = '';
    document.getElementById('photoNote').value = '';
    document.getElementById('photoDesc').value = '';
    await saveState('shared_bundle');
    showToast('Фото загружено');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Зашифровать и загрузить';
  }
}

// === Медиа: Рецепты, Фильмы, Игры + Редактирование ===
function switchMediaTab(name) {
  ['recipes', 'movies', 'games'].forEach(k => {
    document.getElementById('subtab-' + k).classList.toggle('active', k === name);
    document.getElementById('media-' + k).style.display = (k === name) ? 'block' : 'none';
  });
}

function openEditMedia(kind, index) {
  const list = kind === 'recipe' ? state.recipes : (kind === 'movie' ? state.movies : state.games);
  const item = list[index];
  if (!item) return;

  editingMediaCtx = { kind, index };
  capturedVideoBlobs.edit = null;
  const prevImg = document.getElementById('editFramePreview');
  if (prevImg) { prevImg.src = ''; prevImg.style.display = 'none'; }

  const titles = { recipe: 'Редактировать рецепт', movie: 'Редактировать фильм', game: 'Редактировать игру' };
  document.getElementById('editMediaTitleHeader').textContent = titles[kind];
  document.getElementById('editMediaTitle').value = item.title || '';
  document.getElementById('editMediaLink').value = item.link || '';
  document.getElementById('editMediaDesc').value = item.desc || '';
  document.getElementById('editMediaPhotoFile').value = '';
  document.getElementById('editMediaVideoFile').value = '';
  document.getElementById('editMediaVideoSec').value = '1';

  document.getElementById('editMediaModal').classList.add('open');
}

async function saveEditedMedia() {
  if (!editingMediaCtx) return;
  const { kind, index } = editingMediaCtx;
  const list = kind === 'recipe' ? state.recipes : (kind === 'movie' ? state.movies : state.games);
  const item = list[index];
  if (!item) return;

  const title = document.getElementById('editMediaTitle').value.trim();
  if (!title) return showToast('Название не может быть пустым');

  const btn = document.getElementById('saveEditMediaBtn');
  btn.disabled = true;
  try {
    const newPhoto = await resolvePhotoInput('editMediaPhotoFile', 'edit');
    if (newPhoto) {
      if (item.photoPath && item.photoPath !== newPhoto.path) {
        await removeStoragePhotoIfAny(item.photoPath);
      }
      item.photoPath = newPhoto.path;
      item.photoDataUrl = newPhoto.dataUrl;
    }

    item.title = title;
    item.link = document.getElementById('editMediaLink').value.trim();
    item.desc = document.getElementById('editMediaDesc').value.trim();

    closeModal('editMediaModal');
    editingMediaCtx = null;
    await saveState('shared_bundle');
    showToast('Изменения сохранены');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

// Рецепты
async function addRecipe() {
  const title = document.getElementById('recipeTitle').value.trim();
  const link = document.getElementById('recipeLink').value.trim();
  const desc = document.getElementById('recipeBody').value.trim();
  if (!title) return showToast('Введи название рецепта');

  const btn = document.getElementById('addRecipeBtn');
  btn.disabled = true;
  try {
    const photo = await resolvePhotoInput('recipePhotoFile', 'recipe');
    state.recipes.unshift({
      id: String(Date.now()),
      title,
      link,
      desc,
      photoPath: photo?.path || null,
      photoDataUrl: photo?.dataUrl || null,
      by: getActorLabel()
    });
    document.getElementById('recipeTitle').value = '';
    document.getElementById('recipeLink').value = '';
    document.getElementById('recipeBody').value = '';
    document.getElementById('recipePhotoFile').value = '';
    document.getElementById('recipeVideoFile').value = '';
    await saveState('shared_bundle');
    showToast('Рецепт добавлен');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

function renderRecipes() {
  const el = document.getElementById('recipesList');
  if (!state.recipes.length) {
    el.innerHTML = '<div class="sub">Рецептов пока нет</div>';
    return;
  }
  el.innerHTML = '';
  state.recipes.forEach((r, i) => {
    const div = document.createElement('div');
    div.className = 'item';
    div.innerHTML = `
      <div class="item-top">
        <div class="row" style="margin:0; align-items:flex-start; flex:1">
          <span class="recipe-thumb-slot"></span>
          <div style="flex:1">
            <strong>🍳 ${escapeHtml(r.title)}</strong>
            ${r.desc ? `<div class="sub" style="color:var(--text); white-space:pre-line">${escapeHtml(r.desc)}</div>` : ''}
            ${r.link ? `<div class="sub"><a href="${escapeHtml(r.link)}" target="_blank" rel="noopener" style="color:var(--accent-2)">Открыть ссылку ↗</a></div>` : ''}
            <div class="sub">Добавил(а): ${escapeHtml(r.by || '')}</div>
          </div>
        </div>
        <div class="row" style="margin:0; gap:4px">
          <button class="small" onclick="openEditMedia('recipe', ${i})">✎</button>
          <button class="small" onclick="delRecipe(${i})">×</button>
        </div>
      </div>
    `;
    if (r.photoPath || r.photoDataUrl) {
      ensurePhotoUrl(r.photoPath, r.photoDataUrl).then(url => {
        if (!url) return;
        const slot = div.querySelector('.recipe-thumb-slot');
        if (!slot) return;
        slot.innerHTML = `<img src="${url}" class="media-thumb" alt="" />`;
        slot.querySelector('img').onclick = () => openPhotoViewer(r.title, r.desc || '', url, null);
      });
    }
    el.appendChild(div);
  });
}

async function delRecipe(i) {
  const r = state.recipes[i];
  const ok = await askStrictDelete('Удалить рецепт?', `Удалить рецепт «${r?.title || ''}»?`);
  if (!ok) return;
  await removeStoragePhotoIfAny(r?.photoPath);
  state.recipes.splice(i, 1);
  await saveState('shared_bundle');
  showToast('Рецепт удалён');
}

// Фильмы
async function addMovie() {
  const title = document.getElementById('movieTitle').value.trim();
  const link = document.getElementById('movieLink').value.trim();
  const desc = document.getElementById('movieDesc').value.trim();
  if (!title) return showToast('Введи название фильма');

  const btn = document.getElementById('addMovieBtn');
  btn.disabled = true;
  try {
    const photo = await resolvePhotoInput('moviePhotoFile', 'movie');
    const me = getUserKey();
    state.movies.unshift({
      id: String(Date.now()),
      title,
      link,
      desc,
      photoPath: photo?.path || null,
      photoDataUrl: photo?.dataUrl || null,
      ratings: { [me]: { status: 'хочу посмотреть', score: '' } }
    });
    document.getElementById('movieTitle').value = '';
    document.getElementById('movieLink').value = '';
    document.getElementById('movieDesc').value = '';
    document.getElementById('moviePhotoFile').value = '';
    document.getElementById('movieVideoFile').value = '';
    await saveState('shared_bundle');
    showToast('Фильм добавлен');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function updateMovieRating(i, field, val) {
  const me = getUserKey();
  state.movies[i].ratings = state.movies[i].ratings || {};
  state.movies[i].ratings[me] = {
    status: 'хочу посмотреть',
    score: '',
    ...(state.movies[i].ratings[me] || {}),
    [field]: val
  };
  await saveState('shared_bundle');
}

function renderMovies() {
  const el = document.getElementById('moviesList');
  if (!state.movies.length) {
    el.innerHTML = '<div class="sub">Список фильмов пуст</div>';
    return;
  }
  const me = getUserKey();
  el.innerHTML = '';
  state.movies.forEach((m, i) => {
    const ratings = m.ratings || {};
    const myR = ratings[me] || { status: 'хочу посмотреть', score: '' };
    const otherEntries = Object.entries(ratings).filter(([k]) => k !== me);
    const otherSummary = otherEntries.map(([k, r]) =>
      `${k.split('@')[0]}: ${r.status || ''}${r.score ? ` (${r.score}/10)` : ''}`
    ).join(' • ');

    const div = document.createElement('div');
    div.className = 'item';
    div.innerHTML = `
      <div class="item-top">
        <div class="row" style="margin:0; align-items:flex-start; flex:1">
          <span class="movie-thumb-slot"></span>
          <div style="flex:1">
            <strong>🎬 ${escapeHtml(m.title)}</strong>
            ${m.desc ? `<div class="sub" style="color:var(--text)">${escapeHtml(m.desc)}</div>` : ''}
            ${m.link ? `<div class="sub"><a href="${escapeHtml(m.link)}" target="_blank" rel="noopener" style="color:var(--accent-2)">Открыть ссылку ↗</a></div>` : ''}
          </div>
        </div>
        <div class="row" style="margin:0; gap:4px">
          <button class="small" onclick="openEditMedia('movie', ${i})">✎</button>
          <button class="small" onclick="delMovie(${i})">×</button>
        </div>
      </div>
      <div class="row wrap" style="margin-top:4px">
        <select style="flex:1; min-width:140px; margin-top:0; padding:6px 8px; font-size:12px" onchange="updateMovieRating(${i}, 'status', this.value)">
          <option value="хочу посмотреть" ${myR.status === 'хочу посмотреть' ? 'selected' : ''}>Хочу посмотреть</option>
          <option value="просмотрено" ${myR.status === 'просмотрено' ? 'selected' : ''}>Просмотрено</option>
          <option value="не хочу смотреть" ${myR.status === 'не хочу смотреть' ? 'selected' : ''}>Не хочу смотреть</option>
        </select>
        <input type="number" min="1" max="10" placeholder="Оценка 1-10" value="${escapeHtml(myR.score || '')}" style="max-width:105px; margin-top:0; padding:6px 8px; font-size:12px" onchange="updateMovieRating(${i}, 'score', this.value)" />
      </div>
      ${otherSummary ? `<div class="sub">Партнёр — ${escapeHtml(otherSummary)}</div>` : ''}
    `;

    if (m.photoPath || m.photoDataUrl) {
      ensurePhotoUrl(m.photoPath, m.photoDataUrl).then(url => {
        if (!url) return;
        const slot = div.querySelector('.movie-thumb-slot');
        if (!slot) return;
        slot.innerHTML = `<img src="${url}" class="media-thumb" alt="" />`;
        slot.querySelector('img').onclick = () => openPhotoViewer(m.title, m.desc || '', url, null);
      });
    }
    el.appendChild(div);
  });
}

async function delMovie(i) {
  const m = state.movies[i];
  const ok = await askStrictDelete('Удалить фильм?', `Удалить фильм «${m?.title || ''}»?`);
  if (!ok) return;
  await removeStoragePhotoIfAny(m?.photoPath);
  state.movies.splice(i, 1);
  await saveState('shared_bundle');
  showToast('Фильм удалён');
}

function pickRandomMovie() {
  const me = getUserKey();
  const candidates = state.movies.filter(m => (m.ratings?.[me]?.status || 'хочу посмотреть') !== 'просмотрено');
  const pool = candidates.length ? candidates : state.movies;
  if (!pool.length) return showToast('Нет фильмов в списке');
  const pick = pool[Math.floor(Math.random() * pool.length)];
  showToast('Сегодня смотрим: ' + pick.title);
}

// Игры + импорт с GitHub
async function addGame() {
  const title = document.getElementById('gameTitle').value.trim();
  const link = document.getElementById('gameLink').value.trim();
  const desc = document.getElementById('gameDesc').value.trim();
  if (!title) return showToast('Введи название игры');

  const btn = document.getElementById('addGameBtn');
  btn.disabled = true;
  try {
    const photo = await resolvePhotoInput('gamePhotoFile', 'game');
    state.games.unshift({
      id: String(Date.now()),
      title,
      link,
      desc,
      photoPath: photo?.path || null,
      photoDataUrl: photo?.dataUrl || null,
      by: getActorLabel()
    });
    document.getElementById('gameTitle').value = '';
    document.getElementById('gameLink').value = '';
    document.getElementById('gameDesc').value = '';
    document.getElementById('gamePhotoFile').value = '';
    document.getElementById('gameVideoFile').value = '';
    await saveState('shared_bundle');
    showToast('Игра добавлена');
  } catch (e) {
    showToast('Ошибка: ' + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function importGithubGames() {
  const user = document.getElementById('ghUserInput').value.trim();
  if (!user) return showToast('Введи логин GitHub');
  const prev = document.getElementById('ghGamesPreview');
  prev.innerHTML = '<div class="sub">Загрузка репозиториев с GitHub...</div>';

  try {
    const res = await fetch(`https://api.github.com/users/${encodeURIComponent(user)}/repos?per_page=30&sort=updated`);
    if (!res.ok) throw new Error('Пользователь или репозитории не найдены');
    const repos = await res.json();
    lastImportedGithubGames = repos.map(r => ({
      title: r.name,
      link: r.homepage || r.html_url,
      desc: r.description || `GitHub репозиторий (${r.language || 'code'})`
    }));

    if (!lastImportedGithubGames.length) {
      prev.innerHTML = '<div class="sub">Публичных репозиториев не найдено</div>';
      return;
    }

    prev.innerHTML = lastImportedGithubGames.map((g, idx) =>
      `<div class="item">
        <div class="item-top">
          <div>
            <strong>${escapeHtml(g.title)}</strong>
            <div class="sub">${escapeHtml(g.desc)}</div>
          </div>
          <button class="small primary" onclick="addImportedGithubGame(${idx})">+ В игры</button>
        </div>
      </div>`
    ).join('');
  } catch (e) {
    prev.innerHTML = `<div class="err">${escapeHtml(e.message)}</div>`;
  }
}

async function addImportedGithubGame(idx) {
  const g = lastImportedGithubGames[idx];
  if (!g) return;
  state.games.unshift({
    id: String(Date.now()) + '_' + idx,
    title: g.title,
    link: g.link,
    desc: g.desc,
    photoPath: null,
    photoDataUrl: null,
    by: getActorLabel()
  });
  await saveState('shared_bundle');
  showToast('Добавлено: ' + g.title);
}

function renderGames() {
  const el = document.getElementById('gamesList');
  if (!state.games.length) {
    el.innerHTML = '<div class="sub">Игр пока нет</div>';
    return;
  }
  el.innerHTML = '';
  state.games.forEach((g, i) => {
    const div = document.createElement('div');
    div.className = 'item';
    div.innerHTML = `
      <div class="item-top">
        <div class="row" style="margin:0; align-items:flex-start; flex:1">
          <span class="game-thumb-slot"></span>
          <div style="flex:1">
            <strong>🎮 ${escapeHtml(g.title)}</strong>
            ${g.desc ? `<div class="sub" style="color:var(--text)">${escapeHtml(g.desc)}</div>` : ''}
            ${g.link ? `<div class="sub"><a href="${escapeHtml(g.link)}" target="_blank" rel="noopener" style="color:var(--accent-2)">Играть / Ссылка ↗</a></div>` : ''}
          </div>
        </div>
        <div class="row" style="margin:0; gap:4px">
          <button class="small" onclick="openEditMedia('game', ${i})">✎</button>
          <button class="small" onclick="delGame(${i})">×</button>
        </div>
      </div>
    `;

    if (g.photoPath || g.photoDataUrl) {
      ensurePhotoUrl(g.photoPath, g.photoDataUrl).then(url => {
        if (!url) return;
        const slot = div.querySelector('.game-thumb-slot');
        if (!slot) return;
        slot.innerHTML = `<img src="${url}" class="media-thumb" alt="" />`;
        slot.querySelector('img').onclick = () => openPhotoViewer(g.title, g.desc || '', url, null);
      });
    }
    el.appendChild(div);
  });
}

async function delGame(i) {
  const g = state.games[i];
  const ok = await askStrictDelete('Удалить игру?', `Удалить игру «${g?.title || ''}»?`);
  if (!ok) return;
  await removeStoragePhotoIfAny(g?.photoPath);
  state.games.splice(i, 1);
  await saveState('shared_bundle');
  showToast('Игра удалена');
}

// === Напоминания ===
async function addReminder() {
  const title = document.getElementById('remInput').value.trim();
  const date = document.getElementById('remDate').value;
  const desc = document.getElementById('remDesc').value.trim();
  if (!title) return showToast('Введи текст напоминания');
  state.reminders.push({ id: String(Date.now()), title, date, desc, done: false });
  document.getElementById('remInput').value = '';
  document.getElementById('remDesc').value = '';
  await saveState('shared_bundle');
  showToast('Напоминание добавлено');
}

function renderReminders() {
  const rl = document.getElementById('remList');
  if (!state.reminders.length) {
    rl.innerHTML = '<div class="sub">Нет напоминаний</div>';
    return;
  }
  rl.innerHTML = state.reminders.map((r, i) =>
    `<div class="item">
      <div class="item-top">
        <span onclick="toggleRem(${i})" style="flex:1; cursor:pointer; ${r.done ? 'text-decoration:line-through; color:var(--muted)' : ''}">
          ${r.done ? '✅ ' : '• '}<strong>${escapeHtml(r.title)}</strong>
          ${r.date ? `<span class="pill" style="margin-left:6px">${escapeHtml(r.date)}</span>` : ''}
        </span>
        <button class="small" onclick="delRem(${i})">×</button>
      </div>
      ${r.desc ? `<div class="sub">${escapeHtml(r.desc)}</div>` : ''}
    </div>`
  ).join('');
}

async function toggleRem(i) {
  state.reminders[i].done = !state.reminders[i].done;
  await saveState('shared_bundle');
}

async function delRem(i) {
  const ok = await askStrictDelete('Удалить напоминание?', `Удалить «${state.reminders[i]?.title || ''}»?`);
  if (!ok) return;
  state.reminders.splice(i, 1);
  await saveState('shared_bundle');
}

// === Навигация и настройки ===
function switchTab(id, btn) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.nav button').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
}

function openSettings() {
  const app = state.appearance || { accent: '#ff6b8b', wallpaperDataUrl: '', wallpaperDim: 72 };
  document.getElementById('setStart').value = state.dates.start || '';
  document.getElementById('setNext').value = state.dates.next || '';
  document.getElementById('setAccentColor').value = app.accent || '#ff6b8b';
  document.getElementById('setWallpaperFile').value = '';
  document.getElementById('setWallpaperDim').value = app.wallpaperDim ?? 72;
  document.getElementById('setPass').value = cfg.pass || '';
  document.getElementById('setSbUrl').value = cfg.sbUrl || '';
  document.getElementById('setSbKey').value = cfg.sbKey || '';
  updateAuthUI();
  document.getElementById('settingsModal').classList.add('open');
}

async function saveSettings() {
  const prevSbUrl = cfg.sbUrl;
  const prevSbKey = cfg.sbKey;

  state.dates.start = document.getElementById('setStart').value;
  state.dates.next = document.getElementById('setNext').value;
  state.dates.updatedAt = Date.now();

  state.appearance = state.appearance || { accent: '#ff6b8b', wallpaperDataUrl: '', wallpaperDim: 72 };
  state.appearance.accent = document.getElementById('setAccentColor').value || '#ff6b8b';
  state.appearance.wallpaperDim = Number(document.getElementById('setWallpaperDim').value) || 72;

  const wpFile = document.getElementById('setWallpaperFile')?.files?.[0];
  if (wpFile) {
    const jpegBlob = await compressImageToJpegBlob(wpFile, 1280, 0.75);
    state.appearance.wallpaperDataUrl = await new Promise((res, rej) => {
      const r = new FileReader();
      r.onload = () => res(r.result);
      r.onerror = rej;
      r.readAsDataURL(jpegBlob);
    });
  }

  applyAppearance();

  cfg = {
    pass: document.getElementById('setPass').value,
    sbUrl: document.getElementById('setSbUrl').value.trim(),
    sbKey: document.getElementById('setSbKey').value.trim()
  };
  localStorage.setItem('our_space_cfg', JSON.stringify(cfg));
  closeModal('settingsModal');

  const cloudChanged = (prevSbUrl !== cfg.sbUrl) || (prevSbKey !== cfg.sbKey);
  if (cloudChanged) {
    await saveState('shared_bundle', true);
    await initSupabase();
    if (sb && currentUser) await saveState('shared_bundle');
  } else {
    await saveState('shared_bundle');
  }
  showToast('Настройки сохранены');
}

function closeModal(id) {
  document.getElementById(id).classList.remove('open');
}

(async function boot() {
  await purgeExpiredStatuses();
  render();
  await initSupabase();
  setInterval(async () => {
    if (await purgeExpiredStatuses()) {
      await saveState('shared_bundle');
    }
  }, 300000);
})();
