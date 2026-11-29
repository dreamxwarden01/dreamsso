const CLIENT = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const ASSET = /^[0-9a-f]{64}\.webp$/;

export const appIconUrl = asset => typeof asset === 'string' && ASSET.test(asset) ? '/api/app-icons/' + asset : null;
export const appLaunchUrl = id => typeof id === 'string' && CLIENT.test(id) ? '/api/apps/' + encodeURIComponent(id) + '/launch' : null;
export function appInitials(name) {
  const words = String(name || '').trim().split(/\s+/).filter(Boolean);
  if (!words.length) return '?';
  if (words.length > 1) return (Array.from(words[0])[0] + Array.from(words[words.length - 1])[0]).toUpperCase();
  const capitals = words[0].match(/[A-Z]/g);
  return capitals?.length > 1 ? capitals.slice(0, 2).join('') : Array.from(words[0])[0].toUpperCase();
}
export function parseAppDirectory(data) {
  if (!data || !Array.isArray(data.apps) || typeof data.welcome_dismissed !== 'boolean') throw Error('invalid_apps');
  const seen = new Set();
  const apps = data.apps.map(app => {
    if (!app || typeof app.client_id !== 'string' || !CLIENT.test(app.client_id) || seen.has(app.client_id)
      || typeof app.name !== 'string' || !app.name.trim() || app.name.length > 500
      || app.description != null && (typeof app.description !== 'string' || app.description.length > 1000)
      || app.icon_asset != null && !appIconUrl(app.icon_asset)
      || typeof app.launch_uri !== 'string' || /[\x00-\x20\x7f\\]/.test(app.launch_uri)) throw Error('invalid_apps');
    const target = new URL(app.launch_uri);
    if (target.protocol !== 'https:' || target.username || target.password) throw Error('invalid_apps');
    seen.add(app.client_id);
    return { client_id: app.client_id, name: app.name, description: app.description || null,
      icon_asset: app.icon_asset || null, host: target.hostname };
  });
  apps.sort((a, b) => a.name.localeCompare(b.name) || a.client_id.localeCompare(b.client_id));
  return { apps, welcomeDismissed: data.welcome_dismissed };
}
export function filterApps(apps, query) {
  const q = query.trim().toLocaleLowerCase();
  return q ? apps.filter(app => [app.name, app.description || '', app.host || ''].join(' ').toLocaleLowerCase().includes(q)) : apps;
}

// An identity-scoped store: no persistent browser authorization cache. Every
// response is generation-fenced, including a GET racing a welcome dismissal.
export function createAppDirectoryStore({ fetchCatalog, dismissWelcome }) {
  let state = { status: 'loading', apps: [], welcomeDismissed: null, error: false, refreshing: false,
    dismissing: false, dismissError: false };
  const listeners = new Set();
  let generation = 0, preference = 0, controller = null, flight = null, dismissFlight = null, stopped = false;
  const emit = patch => { if (!stopped) { state = { ...state, ...patch }; for (const listener of listeners) listener(); } };
  function refresh({ supersede = false } = {}) {
    if (stopped) return Promise.resolve();
    if (flight && !supersede) return flight;
    controller?.abort(); controller = new AbortController();
    const request = ++generation, pref = preference, signal = controller.signal;
    const keep = state.status === 'ready';
    emit({ status: keep ? 'ready' : 'loading', refreshing: true, error: false });
    const pending = Promise.resolve().then(() => fetchCatalog({ signal })).then(data => {
      if (stopped || request !== generation) return;
      const parsed = parseAppDirectory(data);
      emit({ status: 'ready', apps: parsed.apps, refreshing: false, error: false,
        ...(pref === preference ? { welcomeDismissed: parsed.welcomeDismissed } : {}) });
    }).catch(error => {
      if (stopped || request !== generation || signal.aborted) return;
      const denied = error?.status === 401 || error?.status === 403 || error?.message === 'unauthenticated';
      emit({ status: keep && !denied ? 'ready' : 'error', refreshing: false, error: true,
        ...(denied ? { apps: [] } : {}) });
    }).finally(() => { if (request === generation) flight = null; });
    flight = pending; return pending;
  }
  function dismiss() {
    if (stopped || state.welcomeDismissed === true) return Promise.resolve();
    if (dismissFlight) return dismissFlight;
    const version = ++preference;
    emit({ dismissing: true, dismissError: false });
    dismissFlight = Promise.resolve().then(dismissWelcome).then(reply => {
      if (stopped || version !== preference) return;
      if (reply?.welcome_dismissed !== true) throw Error('invalid_preference');
      preference++; // GETs started while this write was pending may still contain the old value.
      emit({ welcomeDismissed: true, dismissing: false });
    }).catch(() => { if (!stopped && version === preference) emit({ dismissing: false, dismissError: true }); })
      .finally(() => { dismissFlight = null; });
    return dismissFlight;
  }
  return { getSnapshot: () => state, subscribe: listener => { listeners.add(listener); return () => listeners.delete(listener); },
    refresh, dismiss, stop() { stopped = true; generation++; controller?.abort(); listeners.clear(); } };
}
