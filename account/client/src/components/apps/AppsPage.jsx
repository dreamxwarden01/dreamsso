import { useEffect, useLayoutEffect, useRef } from 'react';
import { useAppDirectory } from './AppDirectoryContext';
import { filterApps } from './appDirectory';
import { APP_SEARCH_THRESHOLD, AppLink, AppsEmpty, AppsSkeleton, RefreshError } from './AppsUi';
import Icon from '../Icon';

export default function AppsPage() {
  const directory = useAppDirectory(), title = useRef(null), search = useRef(null), results = useRef(null);
  const previousFocus = useRef(null);
  const big = directory.apps.length > APP_SEARCH_THRESHOLD;
  const apps = big ? filterApps(directory.apps, directory.pageQuery) : directory.apps;
  useEffect(() => { title.current?.focus(); directory.refresh(); }, []);
  useLayoutEffect(() => {
    const old = previousFocus.current;
    if (old && (!old.isConnected || !old.getClientRects().length) && (!document.activeElement || document.activeElement === document.body || document.activeElement === old)) {
      (big ? search.current : results.current?.querySelector('a,button') || title.current)?.focus();
    }
  }, [directory.apps, directory.status, big]);
  return <div className="ap-page" onFocusCapture={event => { previousFocus.current = event.target; }}>
    <h1 ref={title} tabIndex={-1}>Your apps</h1><p className="sub">Apps you can open with this account.</p>
    <div className="ap-page-search" hidden={!big}><label className="ap-sr" htmlFor="ap-page-query">Search your apps</label>
      <div className="ap-search-wrap"><Icon name="search" size={16} /><input id="ap-page-query" type="search" className="input" placeholder="Search apps"
        autoComplete="off" spellCheck={false} ref={search} value={directory.pageQuery} onChange={event => directory.setPageQuery(event.target.value)} /></div></div>
    {directory.error && directory.status === 'ready' && <RefreshError retry={directory.refresh} />}
    <div ref={results} aria-busy={directory.status === 'loading'}>
      {directory.status === 'loading' ? <AppsSkeleton count={4} /> : directory.status === 'error' ? <AppsEmpty error retry={directory.refresh} />
        : apps.length ? <div className="ap-app-grid">{apps.map(app => <AppLink key={app.client_id} app={app} variant="card" />)}</div>
          : <AppsEmpty query={big ? directory.pageQuery : ''} clear={() => { directory.setPageQuery(''); search.current?.focus(); }} />}
    </div>
    {big && <p className="ap-sr" role="status">{apps.length} {apps.length === 1 ? 'app' : 'apps'}</p>}
  </div>;
}
