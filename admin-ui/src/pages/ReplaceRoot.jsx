import { useEffect, useRef, useState } from 'react';
import { replaceClientRoot } from '../api.js';
import { hasPrivateMaterial, PRIVATE_MATERIAL } from '../directoryRoot.js';
import { normalizedFingerprint, rootChange } from '../rootReplacement.js';
import IconDialog from '../IconDialog.jsx';
import { DirectoryReview, Fingerprint, directoryError } from './ClientDirectory.jsx';

const noop = () => {};
const empty = {proof:'', fingerprint:'', clientId:''};

// The replacement and confirmation fields never enter the editable client
// record, the form recovery draft, browser storage or the navigation state.
export default function ReplaceRoot({ peer, locked, onUpdated, onReload, onBusyChange }) {
  const [open, setOpen] = useState(false);
  const [generation, setGeneration] = useState(0);
  const [mode, setMode] = useState('planned');
  const [approval, setApproval] = useState(null);
  const [confirming, setConfirming] = useState(false);
  const [entry, setEntry] = useState(empty);
  const [error, setError] = useState('');
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const mounted = useRef(false), sending = useRef(false);
  const heading = useRef(null);
  const previousStep = useRef(null);
  useEffect(() => {
    mounted.current = true;
    const clear = () => {
      setOpen(false);
      setApproval(null);
      setEntry(empty);
      setGeneration(value => value + 1);
    };
    window.addEventListener('pagehide', clear);
    return () => {mounted.current = false; window.removeEventListener('pagehide', clear);};
  }, []);
  useEffect(() => {
    if (open && confirming) heading.current?.focus();
    if (open && !confirming) previousStep.current?.querySelector('input:checked')?.focus();
  }, [open, confirming]);

  const select = next => {
    setMode(next);
    setEntry(empty);
    setApproval(null);
    setError('');
    setConfirming(false);
    setGeneration(value => value + 1);
  };
  const update = (key, value) => {
    const privateInput = hasPrivateMaterial(value);
    setError(privateInput ? PRIVATE_MATERIAL : '');
    setEntry(current => ({...current, [key]:privateInput ? '' : value}));
  };
  const recovery = mode === 'recovery';
  const {body, rootError, fingerprintError, proofError} = rootChange(peer, approval, {...entry,mode});
  const matched = approval && normalizedFingerprint(entry.fingerprint) === approval.fingerprint;
  const submit = async () => {
    if (locked || sending.current || !confirming || !body || uncertain) return;
    sending.current = true;
    setBusy(true); onBusyChange(true); setError('');
    try {
      const updated = await replaceClientRoot(peer,body,()=>mounted.current);
      if (!mounted.current) return;
      onUpdated(updated);
      setOpen(false);
      setStatus('Root replaced. Enable the client when the app is ready to reconnect.');
    } catch (e) {
      if (!mounted.current || ['unauthenticated','step_up_required'].includes(e.code)) return;
      if (e.uncertain || e.code === 'directory_client_changed' || e.code === 'directory_root_changed') {
        setUncertain(true);
        setOpen(false);
      } else {
        if (e.code === 'directory_review_expired') select(mode);
        setError(directoryError(e));
      }
    } finally {
      sending.current = false;
      if (mounted.current) { setBusy(false); onBusyChange(false); }
    }
  };
  return <section className="card pad key-change" aria-label="Directory root replacement">
    <div className="rp-root-line">
      <div>
        <h2 className="row-title">Replace directory root</h2>
        <p className="hint">Keep the client ID, role catalog and grants when rotating or recovering an app’s identity.</p>
      </div>
      <button type="button" className="btn" disabled={locked || uncertain}
        onClick={() => {select('planned'); setStatus(''); setOpen(true);}}>Replace root…</button>
    </div>
    {status && <p role="status" className="key-notice">{status}</p>}
    {uncertain && <div className="form-actions">
      <p role="alert" className="err">The directory may have changed. Reload the registration and check its root before continuing.</p>
      <button className="btn" disabled={locked} onClick={onReload}>Reload registration</button>
    </div>}
    <IconDialog open={open} title="Replace directory root" onClose={() => setOpen(false)}
      busy={busy} onAfterClose={() => {setApproval(null); setEntry(empty); setConfirming(false); setGeneration(value=>value+1);}}>
      <p><b>{peer.issuer}</b> · {new URL(peer.origin).host}</p>
      <div className="root-change-flow">
        <div hidden={confirming} tabIndex={-1} ref={previousStep}>
          <div role="radiogroup" aria-label="Reason for replacement" className="radio-line">
            <label><input type="radio" name="replacement-mode" checked={!recovery} onChange={() => select('planned')} />Planned rotation</label>
            <label><input type="radio" name="replacement-mode" checked={recovery} onChange={() => select('recovery')} />Recovery</label>
          </div>
          <p className="hint">{recovery
            ? 'For a lost or compromised root, obtain the new fingerprint independently from the app operator.'
            : 'Use a transition proof signed by the existing and new directory roots.'}</p>
          <DirectoryReview key={generation} form={{client_id:peer.issuer,hostname:new URL(peer.origin).host}}
            approval={approval} setApproval={setApproval} disabled={busy || !open || confirming}
            onFields={noop} onDirty={noop} replace={peer} recovery={recovery} />
          {rootError && <p className="err" role="alert">{rootError}</p>}
        </div>
        {confirming && <div className="key-change-step">
          <h3 tabIndex={-1} ref={heading}>{recovery ? 'Verify the new root' : 'Confirm the transition'}</h3>
          <Fingerprint title="Current fingerprint" showCopy={false} value={peer.fingerprint} />
          {(!recovery || matched) && approval &&
            <Fingerprint title="New fingerprint" showCopy={false} value={approval.fingerprint} />}
          {recovery ? <>
            <label className="field">
              <span>New fingerprint from the app operator</span>
              <textarea className="input mono" spellCheck={false} autoComplete="off"
                placeholder="64 hexadecimal characters" disabled={busy} value={entry.fingerprint}
                onChange={event=>update('fingerprint',event.target.value)} />
            </label>
            {fingerprintError && <p className="err" role="alert">{fingerprintError}</p>}
            {matched && <p className="hint" role="status">Fingerprints match.</p>}
          </> : <>
            <label className="field">
              <span>Signed transition proof</span>
              <textarea className="input mono" spellCheck={false} autoComplete="off"
                placeholder="Paste the public proof as JSON" disabled={busy} value={entry.proof}
                onChange={event=>update('proof',event.target.value)} />
            </label>
            {proofError && <p className="err" role="alert">{proofError}</p>}
          </>}
          <p className="note-warn">The previous root will no longer be trusted. This client stays disabled. Users will need to sign in again after it is enabled.</p>
          <label className="field">
            <span>Type <strong className="mono">{peer.issuer}</strong> to confirm</span>
            <input className="input mono" disabled={busy} autoCapitalize="none" autoComplete="off" spellCheck={false}
              value={entry.clientId} onChange={event=>update('clientId',event.target.value)} />
          </label>
        </div>}
      </div>
      {error && <p className="err" role="alert">{error}</p>}
      <div className="app-icon-dialog-actions">
        {confirming && <button type="button" className="btn" disabled={busy}
          onClick={() => {setEntry(empty); setError(''); setConfirming(false);}}>Back</button>}
        <button type="button" className="btn" disabled={busy} onClick={()=>setOpen(false)}>Cancel</button>
        {confirming
          ? <button type="button" className="btn btn-danger" disabled={busy || locked || !body} onClick={submit}>
            {busy ? 'Replacing…' : 'Replace root'}</button>
          : <button type="button" className="btn btn-primary" disabled={!approval || !!rootError}
            onClick={()=>{setError(''); setConfirming(true);}}>Continue</button>}
      </div>
    </IconDialog>
  </section>;
}
