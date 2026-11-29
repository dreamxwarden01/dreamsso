import { useEffect, useRef, useState } from 'react';
import { listClients, removeClientIcon } from './api.js';
import ClientIcon from './ClientIcon.jsx';
import IconDialog from './IconDialog.jsx';
import IconNotice from './IconNotice.jsx';
import useIconRefresh from './useIconRefresh.js';
import { iconFailure, iconRemovalIntent } from './clientIcons.js';

export default function ClientIconControls({ client, owner, sourceDirty, locked, onClientChange, onBusyChange }) {
  const mounted = useRef(true), removing = useRef(false), removeIntent = useRef(null);
  const [removeBusy, setRemoveBusy] = useState(false), [confirm, setConfirm] = useState(false);
  const [removeError, setRemoveError] = useState(null);
  const refreshButton = useRef(null);
  const [notice, setNotice] = useState(null), [details, setDetails] = useState(false);
  const [detail, setDetail] = useState(null);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const reloadIcon = async () => {
    try { const data = await listClients(); const next = data.clients.find(row => row.client_id === client.client_id);
      if (mounted.current && next) onClientChange(next); } catch { /* preserve the last confirmed display */ }
  };
  const showError = (error, title = "Couldn't refresh icon", preserved = true) => {
    const data = iconFailure(error); setDetail({ title, ...data, preserved: preserved && !error?.uncertain });
    setNotice({ kind: 'error', title, message: data.message, details: true });
  };
  const refresh = useIconRefresh(owner, client.client_id, operation => {
    void reloadIcon();
    const result = operation.results.find(item => item.client_id === client.client_id);
    if (result?.status === 'ready') setNotice({ kind: 'success', title: 'Icon refreshed', message: '' });
    else if (result?.status === 'superseded') showError({ code: 'superseded' });
    else showError(result?.error || { code: 'invalid_response' });
  });
  useEffect(() => { onBusyChange(refresh.busy || removeBusy); }, [refresh.busy, removeBusy]);
  useEffect(() => { if (refresh.error) showError(refresh.error); }, [refresh.error]);
  const remove = async () => {
    if (removing.current) return;
    removing.current = true; setRemoveBusy(true); setRemoveError(null);
    removeIntent.current = iconRemovalIntent(removeIntent.current);
    try {
      const next = await removeClientIcon(client.client_id, removeIntent.current);
      if (!mounted.current) return;
      onClientChange(next); removeIntent.current = null; refresh.clear(); setConfirm(false);
      setNotice({ kind: 'success', title: next.icon_asset ? 'Earlier removal confirmed' : 'Icon removed',
        message: next.icon_asset ? 'A newer icon is now in use and was kept.' : 'The app now uses its initials. Refresh icon to fetch it again.' });
    } catch (error) {
      if (!mounted.current || ['unauthenticated', 'step_up_required'].includes(error.code)) return;
      setRemoveError(error);
      if (!error.uncertain) removeIntent.current = null;
    } finally { removing.current = false; if (mounted.current) setRemoveBusy(false); }
  };
  const unavailable = locked || removeBusy || refresh.busy;
  return <>
    <div className="app-icon-controls">
      <ClientIcon client={client} large />
      <div className="app-icon-control-content">
        <p className="card-title">App icon</p>
        <p className="hint">{sourceDirty ? 'Save or undo the icon source changes before refreshing.' : 'Refresh and Remove apply now. Field changes need Save changes.'}</p>
        {client.icon_status === 'failed' && client.icon_error && <p className="app-icon-result-error">Last refresh: {iconFailure(client.icon_error).message}</p>}
        {client.icon_status === 'refreshing' && <p className="hint">A refresh is in progress.</p>}
        <div className="app-icon-actions">
          <button type="button" className="btn" ref={refreshButton} disabled={locked || removeBusy || sourceDirty && !refresh.pending}
            aria-disabled={refresh.busy} onClick={() => { if (!unavailable) void (refresh.pending ? refresh.check() : refresh.start()); }}>
            {refresh.busy ? 'Refreshing…' : refresh.pending ? 'Check status' : 'Refresh icon'}
          </button>
          <button type="button" className="btn btn-danger" disabled={unavailable || !client.icon_asset}
            onClick={() => { removeIntent.current = iconRemovalIntent(removeIntent.current, { newConfirmation: true }); setRemoveError(null); setConfirm(true); }}>Remove icon…</button>
        </div>
        {refresh.pending && !refresh.busy && <p className="hint">The refresh is still unconfirmed. Check status to continue.</p>}
      </div>
    </div>
    <IconDialog open={confirm} title="Remove app icon?" busy={removeBusy} fallbackFocus={refreshButton} onClose={() => setConfirm(false)}>
      <p>The icon for <strong>{client.name}</strong> will be replaced by its initials everywhere it appears.</p>
      <p className="hint">The saved icon URL is kept. Refresh icon can fetch it again.</p>
      {removeError && <div className="app-icon-error-panel" role="alert"><p>{removeError.uncertain ? "The removal result could not be confirmed. Try again to check the same request." : "Couldn't remove the icon. " + iconFailure(removeError).message}</p></div>}
      <div className="app-icon-dialog-actions"><button type="button" className="btn" autoFocus disabled={removeBusy} onClick={() => setConfirm(false)}>Cancel</button>
        <button type="button" className="btn btn-danger" disabled={removeBusy} onClick={remove}>{removeBusy ? 'Removing…' : 'Remove icon'}</button></div>
    </IconDialog>
    <IconDialog open={details} title={detail?.title || 'Icon refresh'} onClose={() => setDetails(false)}>
      <div className="app-icon-error-panel"><p>{detail?.message}</p>
        {detail?.preserved && <p className="hint">The current icon was kept.</p>}
        {detail?.technical && <details className="app-icon-technical"><summary>Technical details</summary><p className="mono">{detail.technical}</p></details>}
      </div>
      <div className="app-icon-dialog-actions"><button type="button" className="btn" autoFocus onClick={() => setDetails(false)}>Close</button></div>
    </IconDialog>
    <IconNotice notice={notice} onDetails={() => setDetails(true)} onDismiss={() => { refresh.dismiss(); setNotice(null); }} />
  </>;
}
