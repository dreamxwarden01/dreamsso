import Icon from '../Icon';
import AppIcon from './AppIcon';
import { appLaunchUrl } from './appDirectory';

export const APP_SEARCH_THRESHOLD = 6;
export function AppLink({ app, variant = 'quick', onLaunch }) {
  return <a className={`ap-link ap-link-${variant}`} href={appLaunchUrl(app.client_id)} target="_blank" rel="noopener noreferrer"
    data-app-id={app.client_id} onClick={onLaunch} title={app.name}>
    <AppIcon name={app.name} asset={app.icon_asset} size={variant === 'card' ? 40 : 32} />
    <span className="ap-link-text"><span className="ap-name">{app.name}</span>
      {app.description && <span className="ap-purpose">{app.description}</span>}
      {variant === 'card' && <span className="ap-host">{app.host}</span>}</span>
    <span className="ap-sr"> (opens in a new tab)</span>
    {variant !== 'quick' && <Icon name="external" size={15} className="ap-external" />}
  </a>;
}
export function AppsSkeleton({ count = 2, list = false }) {
  return <div className={list ? 'ap-loading-list' : 'ap-quick-grid'} aria-label="Loading your apps" role="status">
    {Array.from({ length: count }, (_, i) => <div className="ap-loading-item" key={i} aria-hidden="true">
      <span className="skeleton ap-loading-icon" /><span className="ap-loading-lines"><span className="skeleton" /><span className="skeleton" /></span>
    </div>)}
  </div>;
}
export function AppsEmpty({ query, clear, retry, error = false, compact = false }) {
  return <div className={`ap-state${compact ? ' ap-state-compact' : ''}`} role={error ? 'alert' : undefined}>
    <p className="ap-state-title">{error ? 'Couldn’t load your apps.' : query ? `No apps match “${query.trim()}”.` : 'No apps available yet.'}</p>
    {!error && !query && <p className="k">Contact your administrator if you expected access.</p>}
    {error && <button className="btn" type="button" onClick={() => retry()}>Retry</button>}
    {query && !error && <button className="btn" type="button" onClick={clear}>Clear search</button>}
  </div>;
}
export function RefreshError({ retry }) {
  return <div className="ap-refresh-error" role="status"><span>Couldn’t refresh your apps.</span><button className="linkbtn" type="button" onClick={() => retry()}>Retry</button></div>;
}
