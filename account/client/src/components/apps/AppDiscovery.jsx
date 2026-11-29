import { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { useAppDirectory } from './AppDirectoryContext';
import { AppLink, AppsEmpty, AppsSkeleton, RefreshError } from './AppsUi';
import Icon from '../Icon';

// Two placements preserve the accepted Profile layout: first-visit discovery at
// the top, and a quiet returning-user card below the existing account summary.
export default function AppDiscovery({ welcome = false }) {
  const directory = useAppDirectory(), { user } = useAuth();
  const heading = useRef(null), dismissedHere = useRef(null);
  const first = directory.welcomeDismissed === false;
  const visible = welcome ? first : !first;
  useEffect(() => {
    if (welcome && dismissedHere.current && !first) {
      const button = dismissedHere.current; dismissedHere.current = null;
      if (document.activeElement === document.body || document.activeElement === button) {
        document.querySelector('.content-inner > h1')?.focus({ preventScroll: true });
      }
    }
  }, [first, welcome]);
  if (!visible || (!welcome && directory.status === 'ready' && !directory.apps.length)) return null;
  const name = user.profile.display_name || user.profile.username;
  const dismiss = event => {
    dismissedHere.current = event.currentTarget;
    directory.dismiss();
  };
  return <section className={`card ap-discovery${welcome ? ' ap-welcome' : ''}`} aria-labelledby={welcome ? 'ap-welcome-heading' : 'ap-card-heading'}>
    <div className="ap-card-head"><h2 id={welcome ? 'ap-welcome-heading' : 'ap-card-heading'} ref={heading}>
      {welcome ? name ? `Welcome, ${name}` : 'Welcome' : 'Your apps'}</h2>
      {welcome ? <button type="button" className="ap-icon-button" aria-label="Dismiss welcome" title="Dismiss" disabled={directory.dismissing} onClick={dismiss}><Icon name="close" size={18} /></button>
        : directory.apps.length > 4 && <Link className="ap-text-link" to="/apps">View all {directory.apps.length}</Link>}
    </div>
    {welcome && <p className="k ap-lead">Your account is ready.{directory.apps.length ? ' Open an app to get started.' : ''}</p>}
    {directory.status === 'loading' ? <AppsSkeleton /> : directory.status === 'error' ? <AppsEmpty error retry={directory.refresh} compact />
      : directory.apps.length ? <div className="ap-quick-grid">{directory.apps.slice(0, 4).map(app => <AppLink key={app.client_id} app={app} />)}</div>
        : <AppsEmpty compact />}
    {directory.error && directory.status === 'ready' && <RefreshError retry={directory.refresh} />}
    {welcome && directory.dismissError && <p className="ap-error" role="alert">Couldn’t save this preference. Please try again.</p>}
    {welcome && directory.apps.length > 0 && <div className="ap-welcome-foot"><span className="k">Find your apps any time in <b>Your apps</b>.</span>
      {directory.apps.length > 4 && <Link className="ap-text-link" to="/apps">View all {directory.apps.length}</Link>}</div>}
  </section>;
}
