import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react';
import { useLocation } from 'react-router-dom';
import { getApps, dismissAppsWelcome } from '../../api.js';
import { createAppDirectoryStore } from './appDirectory';

const Directory = createContext(null);
export function AppDirectoryProvider({ children }) {
  const [store] = useState(() => createAppDirectoryStore({ fetchCatalog: getApps, dismissWelcome: dismissAppsWelcome }));
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const [open, setOpen] = useState(false), [pageQuery, setPageQuery] = useState('');
  const triggerRef = useRef(null), shellRef = useRef(null), restoreRef = useRef(true), mounts = useRef(0);
  const location = useLocation();
  useEffect(() => {
    // StrictMode's immediate cleanup/remount must not retire the active store.
    const mount = ++mounts.current;
    store.refresh();
    const focus = () => { if (document.visibilityState !== 'hidden') store.refresh(); };
    window.addEventListener('focus', focus); document.addEventListener('visibilitychange', focus);
    return () => {
      window.removeEventListener('focus', focus); document.removeEventListener('visibilitychange', focus);
      queueMicrotask(() => { if (mounts.current === mount) store.stop(); });
    };
  }, [store]);
  useLayoutEffect(() => { restoreRef.current = false; setOpen(false); }, [location.pathname]);
  const show = trigger => { triggerRef.current = trigger; restoreRef.current = true; setOpen(true); store.refresh(); };
  const close = (restore = true) => { restoreRef.current = restore; setOpen(false); };
  return <Directory.Provider value={{ ...state, refresh: store.refresh, dismiss: store.dismiss,
    open, show, close, triggerRef, shellRef, restoreRef, pageQuery, setPageQuery }}>{children}</Directory.Provider>;
}
export const useAppDirectory = () => useContext(Directory);
