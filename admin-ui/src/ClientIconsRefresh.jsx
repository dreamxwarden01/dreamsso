import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import IconDialog from './IconDialog.jsx';
import IconNotice from './IconNotice.jsx';
import ClientIcon from './ClientIcon.jsx';
import useIconRefresh from './useIconRefresh.js';
import { iconFailure, iconSummary } from './clientIcons.js';

export default function ClientIconsRefresh({ clients, owner, onComplete }) {
  const [notice, setNotice] = useState(null), [open, setOpen] = useState(false);
  const refresh = useIconRefresh(owner, null, operation => {
    onComplete();
    const counts = iconSummary(operation);
    setNotice({ kind: counts.failed || counts.superseded ? 'error' : 'success', title: 'Icon refresh finished',
      message: counts.total ? `${counts.ready} refreshed${counts.failed ? ` · ${counts.failed} failed` : ''}${counts.superseded ? ` · ${counts.superseded} replaced by newer changes` : ''}.` : 'No eligible apps to refresh.', details: true });
  });
  useEffect(() => { if (refresh.error) setNotice({ kind: 'error', title: "Couldn't confirm icon refresh", message: iconFailure(refresh.error).message, details: true }); }, [refresh.error]);
  useEffect(() => { if (!refresh.busy && refresh.pending && !refresh.error) setNotice({ kind: 'status', title: 'Icon refresh is still running', message: 'Check status to see the latest results.', details: true }); }, [refresh.busy, refresh.pending, refresh.error]);
  const counts = iconSummary(refresh.operation);
  const byId = new Map((clients || []).map(client => [client.client_id, client]));
  return <>
    <button className="btn" disabled={!clients || !refresh.pending && clients.length === 0} aria-disabled={refresh.busy}
      onClick={() => { if (!refresh.busy) { setNotice(null); void (refresh.pending ? refresh.check() : refresh.start()); } }}>{refresh.busy ? `Refreshing${counts.total ? ` ${counts.ready + counts.failed + counts.superseded}/${counts.total}` : ''}…` : refresh.pending ? 'Check icon refresh' : 'Refresh all icons'}</button>
    <IconDialog open={open} title="Icon refresh results" onClose={() => setOpen(false)}>
      <p className="hint">{refresh.operation?.status === 'complete' ? `${counts.ready} of ${counts.total} icons refreshed.` : 'Some results are still awaiting confirmation.'} Existing icons are kept when a refresh fails.</p>
      {refresh.error && <div className="app-icon-error-panel"><p>{iconFailure(refresh.error).message}</p></div>}
      <ul className="app-icon-results">{refresh.operation?.results.filter(result => result.status !== 'ready').map(result => {
        const client = byId.get(result.client_id) || { name: result.name || result.client_id };
        const error = result.status === 'failed' ? iconFailure(result.error) : result.status === 'superseded' ? iconFailure({ code: 'superseded' }) : null;
        return <li key={result.client_id}><ClientIcon client={client} /><div className="app-icon-result-content"><strong>{client.name}</strong>
          <p className="k mono">{result.client_id}</p>
          <p className={error ? 'app-icon-result-error' : 'hint'}>{error?.message || ({ ready: 'Refreshed', running: 'Refreshing…', queued: 'Waiting to refresh' })[result.status]}</p>
          {error?.technical && <details className="app-icon-technical"><summary>Technical details</summary><p className="mono">{error.technical}</p></details>}
          {error && <Link className="app-icon-settings-link" to={'/clients/' + encodeURIComponent(result.client_id)}>Open settings</Link>}
        </div></li>;
      })}</ul>
      <div className="app-icon-dialog-actions">{refresh.pending && <button className="btn" disabled={refresh.busy} onClick={refresh.check}>{refresh.busy ? 'Checking…' : 'Check status'}</button>}
        <button className="btn" autoFocus onClick={() => setOpen(false)}>Close</button></div>
    </IconDialog>
    <IconNotice notice={notice} onDetails={() => setOpen(true)} onDismiss={() => { refresh.dismiss(); setNotice(null); }} />
  </>;
}
