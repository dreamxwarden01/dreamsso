import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useLocation, useNavigate } from 'react-router-dom';
import Icon from '../Icon';
import { useAppDirectory } from './AppDirectoryContext';
import { filterApps } from './appDirectory';
import { APP_SEARCH_THRESHOLD, AppLink, AppsEmpty, AppsSkeleton, RefreshError } from './AppsUi';

const focusable = root => [...root.querySelectorAll('button,input,a[href],[tabindex="0"]')].filter(el => !el.disabled && el.getClientRects().length);
function launcherPosition(trigger) {
  const mobile = window.matchMedia('(max-width:720px)').matches;
  if (mobile) return { mobile: true, style: {} };
  // The original trigger can become hidden when crossing the mobile breakpoint.
  const current = document.querySelector('[data-apps-trigger="rail"]');
  const anchor = current?.getClientRects().length ? current : trigger;
  const bounds = anchor?.getBoundingClientRect(), top = bounds?.top ?? window.innerHeight - 50;
  const available = top - 72, width = Math.min(340, window.innerWidth - 16);
  const style = { left: Math.max(8, Math.min(bounds?.left || 12, window.innerWidth - width - 8)) };
  return { mobile: false, style: available >= 220
    ? { ...style, bottom: window.innerHeight - top + 8, maxHeight: Math.min(560, available) }
    : { ...style, top: 64, maxHeight: Math.max(80, window.innerHeight - 72) } };
}
function OpenLauncher({ open, onExited, currentRoute, openedRoute }) {
  const directory = useAppDirectory(), navigate = useNavigate();
  const dialog = useRef(null), search = useRef(null), close = useRef(null), previousFocus = useRef(null);
  const [query, setQuery] = useState(''), [position, setPosition] = useState(() => launcherPosition(directory.triggerRef.current));
  const positionRef = useRef(position), openRef = useRef(open), motion = useRef(0);
  openRef.current = open;
  const big = directory.apps.length > APP_SEARCH_THRESHOLD, apps = big ? filterApps(directory.apps, query) : directory.apps;
  const latest = useRef(directory); latest.current = directory;
  useLayoutEffect(() => {
    const generation = ++motion.current;
    if (open) return;
    const reduced = window.matchMedia('(prefers-reduced-motion:reduce)').matches;
    if (reduced || !latest.current.restoreRef.current || Number(getComputedStyle(dialog.current).opacity) <= .001) {
      onExited(); return;
    }
    const timeout = setTimeout(() => {
      if (motion.current === generation && !openRef.current) onExited();
    }, 210); // Transition-end is primary; this also handles interrupted transitions.
    return () => { motion.current++; clearTimeout(timeout); };
  }, [open, onExited]);
  useLayoutEffect(() => {
    const background = directory.shellRef.current, wasInert = background?.inert, overflow = document.documentElement.style.overflow;
    if (background) background.inert = true;
    document.documentElement.style.overflow = 'hidden';
    const initial = big && !positionRef.current.mobile ? search.current : dialog.current.querySelector('[data-app-id]') || dialog.current.querySelector('.ap-state button') || close.current;
    initial?.focus({ preventScroll: true });
    let resizeFrame;
    const resized = () => {
      if (resizeFrame !== undefined) return;
      resizeFrame = requestAnimationFrame(() => {
        resizeFrame = undefined;
        const next = launcherPosition(latest.current.triggerRef.current), previous = positionRef.current;
        // Mobile keyboard/browser chrome can emit many resize events without
        // changing this fixed popup's geometry. Do not rerender for those.
        if (previous.mobile === next.mobile && Object.keys(previous.style).length === Object.keys(next.style).length
          && Object.keys(next.style).every(key => previous.style[key] === next.style[key])) return;
        positionRef.current = next; setPosition(next);
      });
    };
    const keys = event => {
      if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); latest.current.close(); return; }
      if (event.key !== 'Tab') return;
      const nodes = focusable(dialog.current), first = nodes[0], last = nodes[nodes.length - 1], current = document.activeElement;
      if (!nodes.length) return;
      if (event.shiftKey && (current === first || !dialog.current.contains(current))) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && (current === last || !dialog.current.contains(current))) { event.preventDefault(); first.focus(); }
    };
    window.addEventListener('resize', resized); window.visualViewport?.addEventListener('resize', resized);
    document.addEventListener('keydown', keys, true);
    return () => {
      window.removeEventListener('resize', resized); window.visualViewport?.removeEventListener('resize', resized);
      cancelAnimationFrame(resizeFrame);
      document.removeEventListener('keydown', keys, true);
      if (background) background.inert = wasInert;
      document.documentElement.style.overflow = overflow;
      if (currentRoute.current === openedRoute && latest.current.restoreRef.current && background?.isConnected) {
        const old = latest.current.triggerRef.current;
        const target = old?.isConnected && old.getClientRects().length ? old
          : background.querySelector(window.matchMedia('(max-width:720px)').matches ? '[data-apps-trigger="mobile"]' : '[data-apps-trigger="rail"]');
        target?.focus({ preventScroll: true });
      }
    };
  }, []);
  useLayoutEffect(() => {
    const old = previousFocus.current;
    if (old && (!old.isConnected || !old.getClientRects().length) && (document.activeElement === document.body || document.activeElement === old)) {
      (big && !positionRef.current.mobile ? search.current : dialog.current.querySelector('[data-app-id]') || close.current)?.focus({ preventScroll: true });
    }
  }, [directory.apps, directory.status, big]);
  function itemKeys(event) {
    const nodes = [...dialog.current.querySelectorAll('[data-app-id]')], i = nodes.indexOf(document.activeElement);
    if (!nodes.length) return;
    if (event.key === 'ArrowDown' && (i >= 0 || document.activeElement === search.current)) {
      event.preventDefault(); nodes[Math.min(i + 1, nodes.length - 1)].focus();
    } else if (event.key === 'ArrowUp' && i >= 0) {
      event.preventDefault(); (i === 0 && big ? search.current : nodes[Math.max(0, i - 1)]).focus();
    } else if (['Home', 'End'].includes(event.key) && i >= 0) {
      event.preventDefault(); nodes[event.key === 'Home' ? 0 : nodes.length - 1].focus();
    }
  }
  return createPortal(<>
    <div className="ap-backdrop" onClick={() => directory.close()} />
    <section id="ap-launcher" className={`ap-launcher${position.mobile ? ' ap-launcher-mobile' : ''}`} style={position.style}
      inert={!open}
      data-visible={open} onTransitionEnd={event => {
        if (event.target === event.currentTarget && event.propertyName === 'opacity' && !openRef.current
          && Number(getComputedStyle(event.currentTarget).opacity) <= .001) onExited();
      }}
      role="dialog" aria-modal="true" aria-labelledby="ap-launcher-title" ref={dialog} onKeyDown={itemKeys}
      onFocusCapture={event => { previousFocus.current = event.target; }}>
      <header className="ap-launcher-head"><h2 id="ap-launcher-title">Your apps</h2><button type="button" className="ap-icon-button" aria-label="Close" ref={close} onClick={() => directory.close()}><Icon name="close" size={18} /></button></header>
      <div className="ap-launcher-search" hidden={!big}><label className="ap-sr" htmlFor="ap-launcher-query">Search your apps</label>
        <div className="ap-search-wrap"><Icon name="search" size={16} /><input ref={search} id="ap-launcher-query" type="search" className="input" placeholder="Search apps"
          autoComplete="off" spellCheck={false} value={query} onChange={event => setQuery(event.target.value)} /></div></div>
      {directory.error && directory.status === 'ready' && <RefreshError retry={directory.refresh} />}
      <div className="ap-launcher-body" aria-busy={directory.status === 'loading'}>
        {directory.status === 'loading' ? <AppsSkeleton list count={4} /> : directory.status === 'error' ? <AppsEmpty compact error retry={directory.refresh} />
          : apps.length ? <ul className="ap-launcher-list">{apps.map(app => <li key={app.client_id}><AppLink app={app} variant="list" onLaunch={() => directory.close()} /></li>)}</ul>
            : <AppsEmpty compact query={big ? query : ''} clear={() => { setQuery(''); search.current?.focus(); }} />}
      </div>
      {big && <footer className="ap-launcher-foot"><button type="button" className="ap-text-link" onClick={() => {
        directory.setPageQuery(query); directory.close(false); navigate('/apps');
      }}>View all apps</button></footer>}
      {big && <p className="ap-sr" role="status">{apps.length} {apps.length === 1 ? 'app' : 'apps'}</p>}
    </section>
  </>, document.body);
}
export function AppsTrigger({ mobile = false }) {
  const directory = useAppDirectory();
  return <button type="button" className={mobile ? 'ap-mobile-trigger ap-icon-button' : 'nav ap-rail-trigger'}
    data-apps-trigger={mobile ? 'mobile' : 'rail'} aria-label={mobile ? 'Your apps' : undefined}
    aria-haspopup="dialog" aria-expanded={directory.open} aria-controls={directory.open ? 'ap-launcher' : undefined}
    title={mobile ? 'Your apps' : undefined} onClick={event => directory.show(event.currentTarget)}>
    <Icon name="grid" size={mobile ? 20 : 19} />{!mobile && 'Your apps'}
  </button>;
}
export default function AppLauncher() {
  const { open } = useAppDirectory(), { pathname } = useLocation();
  const [presentRoute, setPresentRoute] = useState(null);
  const openRef = useRef(open), currentRoute = useRef(pathname);
  openRef.current = open; currentRoute.current = pathname;
  const onExited = useCallback(() => { if (!openRef.current) setPresentRoute(null); }, []);
  useLayoutEffect(() => {
    if (presentRoute !== null && presentRoute !== pathname) setPresentRoute(null);
    else if (open) setPresentRoute(pathname);
  }, [open, pathname, presentRoute]);
  // Navigation cleans up the modal immediately, before the next page takes focus.
  // Ordinary closes retain the hit area and focus guard until the panel fades out.
  return presentRoute === pathname ? <OpenLauncher open={open} onExited={onExited} currentRoute={currentRoute} openedRoute={presentRoute} /> : null;
}
