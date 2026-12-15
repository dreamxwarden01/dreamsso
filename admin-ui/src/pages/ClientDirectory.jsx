import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { signingLabel } from '../clientDirectory.js';
import { apiErrorMessage, refreshClientDirectory, reviewClientDirectory, reviewReplacement } from '../api.js';
import { hasPrivateMaterial, pastedRoot, PRIVATE_MATERIAL, ROOT_PATH, rootSource } from '../directoryRoot.js';
import { ErrorInput } from '../SaveFeedback.jsx';

export function KeyMode({ mode, onChange }) {
  const group = useId();
  return <div className="radio-line" role="radiogroup" aria-label="Public key source">
    <label><ErrorInput type="radio" name={group} checked={mode === 'uri'} onChange={() => onChange('uri')} />
      Fetch from jwks_uri</label>
    <label><ErrorInput type="radio" name={group} checked={mode === 'inline'} onChange={() => onChange('inline')} />
      Paste public JWKS</label>
  </div>;
}

export function CopyValue({ value, label, showCopy = true, format = value }) {
  const [message, setMessage] = useState('');
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(''), 1800);
    return () => clearTimeout(timer);
  }, [message]);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setMessage('Copied'); }
    catch { setMessage('Select to copy'); }
  };
  return <div className="rp-root-line">
    <code>{format}</code>
    {showCopy && <button type="button" className="addlink" aria-label={'Copy ' + label} onClick={copy}>
      <span aria-live="polite">{message || 'Copy'}</span>
    </button>}
  </div>;
}

export function Fingerprint({value, title='Root fingerprint', showCopy=true}) {
  return <div className="rp-root-fingerprint">
    <div className="k">{title} · SHA-256</div>
    <CopyValue key={value} value={value} label={title.toLowerCase()} showCopy={showCopy}
      format={value.match(/.{1,8}/g).join(' ')} />
  </div>;
}

function DirectoryHeading({ children }) {
  return <div className="rp-root-line"><h2>Signing directory</h2>{children}</div>;
}

export function directoryError(error) {
  const fields = error.data?.errors;
  return fields?.jwks_uri || fields?.jwks || fields?.client_id || (error.code === 'directory_root_changed'
    ? 'The directory root changed. Your original pin is intact. Verify the replacement separately.'
    : apiErrorMessage({code:error.code,status:error.status}));
}

// Keep the public key and confirmation out of drafts. Only changing the
// identity or source invalidates a result while this form stays open.
export function DirectoryReview({ form, approval, setApproval, disabled, onFields, onDirty, replace, recovery = false }) {
  const [mode, setMode] = useState('uri');
  const [paste, setPaste] = useState('');
  const [customUrl, setUrl] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const sequence = useRef(0);
  const {client_id: clientId, hostname} = form;
  const url = customUrl ?? (hostname ? 'https://' + hostname + ROOT_PATH : '');
  const isUrl = mode === 'uri';
  useLayoutEffect(() => {
    setBusy(false);
    setError('');
    return () => { ++sequence.current; };
  }, [clientId, hostname]);
  useEffect(() => {
    const hide = () => {
      ++sequence.current;
      setApproval(null); setPaste(''); setUrl(null); setBusy(false); setError(''); onDirty(false);
    };
    window.addEventListener('pagehide', hide);
    return () => window.removeEventListener('pagehide', hide);
  }, [setApproval, onDirty]);
  useEffect(() => {
    if (isUrl || !paste.trim() || !clientId || !hostname) return;
    const seq = ++sequence.current;
    pastedRoot(paste, clientId, hostname, replace?.anchorEpoch).then(result => {
      if (seq === sequence.current) setApproval(result);
    }).catch(e => {
      if (seq === sequence.current) setError(e.message);
    });
  }, [isUrl, paste, clientId, hostname, setApproval, replace?.anchorEpoch]);
  const edit = () => {
    ++sequence.current;
    setApproval(null); setBusy(false); setError(''); onDirty(true);
  };
  const changeSource = value => {
    edit();
    if (isUrl) setUrl(value);
    else if (hasPrivateMaterial(value)) { setPaste(''); setError(PRIVATE_MATERIAL); }
    else setPaste(value);
  };
  const canFetch = isUrl && !disabled && !busy && clientId && hostname && url.trim();
  const fetchRoot = async () => {
    if (!canFetch) return;
    const seq = ++sequence.current;
    setApproval(null); setBusy(true); setError(''); onFields(null);
    try {
      const directory = rootSource('uri', url, clientId, hostname);
      const body = { client_id:clientId, hostname, directory };
      const valid = () => seq === sequence.current;
      const reply = replace ? await reviewReplacement(replace, directory.jwks_uri, valid)
        : await reviewClientDirectory(body, valid);
      if (seq !== sequence.current) return;
      onDirty(true);
      setApproval({ clientId, hostname, directory:{...directory, ticket:reply.ticket}, fingerprint:reply.fingerprint });
    } catch (e) {
      if (seq !== sequence.current || ['unauthenticated','step_up_required'].includes(e.code)) return;
      if (!e.code) setError(e.message);
      else if (replace) setError(directoryError(e));
      else if (e.status === 422 && e.data?.errors && Object.keys(e.data.errors).some(key => !['jwks','jwks_uri'].includes(key)))
        onFields(e.data.errors);
      else setError(directoryError(e));
    } finally { if (seq === sequence.current) setBusy(false); }
  };
  return <section className="rp-root" aria-label="Signing directory">
    {replace
      ? <h3>New directory root <span className="k mono">ML-DSA-87</span></h3>
      : <>
        <DirectoryHeading><span className="k mono">ML-DSA-87</span></DirectoryHeading>
        <p className="hint">Choose the directory root to pin. DreamSSO will follow signing key rotations automatically.</p>
      </>}
    <KeyMode mode={mode} onChange={value => { edit(); setMode(value); setPaste(''); }} />
    <div className={isUrl ? 'rp-root-source' : 'rp-root-paste'}>
      {isUrl ? <>
        <ErrorInput type="url" className="input mono" errorKey="jwks_path" aria-label="Root JWKS URL"
          spellCheck={false} autoComplete="off" value={url} placeholder={ROOT_PATH} onChange={e => changeSource(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter' && !e.nativeEvent.isComposing) { e.preventDefault(); void fetchRoot(); } }} />
        <button type="button" className="btn" disabled={!canFetch} onClick={fetchRoot}>
          {busy ? 'Fetching…' : approval ? 'Fetch again' : 'Fetch'}
        </button>
      </> : <ErrorInput as="textarea" className="input mono" errorKey="jwks" aria-label="Public directory root JWK or JWKS"
          spellCheck={false} autoComplete="off" value={paste} onChange={e => changeSource(e.target.value)}
          placeholder='{"keys":[{"kty":"AKP","alg":"ML-DSA-87","pub":"…"}]}' />}
    </div>
    <p className="hint">{isUrl ? 'Use an HTTPS URL on the client’s host.' : 'Paste one public root JWK or JWKS. The app can be offline. Never paste a private key.'}</p>
    {error && <p role="alert" className="err">{error}</p>}
    <div aria-live="polite">
      {approval && <div className="rp-root-review">
        <div className="rp-root-line"><strong>{hostname}</strong><span className="pill pill-mut">{isUrl ? 'Fetched' : 'Pasted'}</span></div>
        {recovery ? <p>Verify the fingerprint independently in the next step.</p>
          : <Fingerprint title={replace ? 'New fingerprint' : undefined} value={approval.fingerprint} showCopy={!replace} />}
        {!replace && <>
          <p>Registering pins this root to <b>{clientId}</b>. A different root requires a separate review.</p>
          <p className="hint">DreamSSO will check the signing keys in the background after registration.</p>
        </>}
      </div>}
    </div>
  </section>;
}

export default function ClientDirectory({ peer, isNew, showRefresh, onRefresh, locked, onBusyChange }) {
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const mounted = useRef(true), refreshing = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; onBusyChange(false); };
  }, [onBusyChange]);
  const refresh = async () => {
    if (locked || refreshing.current) return;
    refreshing.current = true;
    onBusyChange(true); setMessage('Checking…'); setError('');
    try {
      const next = await refreshClientDirectory(peer.issuer, () => mounted.current);
      if (!mounted.current) return;
      if (next.fingerprint !== peer.fingerprint || next.origin !== peer.origin) {
        setMessage(''); setError('The directory identity changed. Reload the client and review its registration.');
        return;
      }
      onRefresh(next);
      setMessage(next.ready ? 'Verified the current signing keys.' : 'The client is still preparing its signing key.');
    } catch (e) {
      if (mounted.current) { setMessage(''); setError(directoryError(e)); }
    } finally {
      refreshing.current = false;
      if (mounted.current) onBusyChange(false);
    }
  };
  return <section className="rp-root" aria-label="Signing directory">
    <DirectoryHeading><span className={'pill ' + (peer.ready && peer.rolloutState!=='waiting' && peer.rolloutState!=='paused' ? 'pill-ok' : 'pill-warn')}>{signingLabel({},peer)}</span></DirectoryHeading>
    <p className="hint mono">{peer.origin}</p>
    <Fingerprint value={peer.fingerprint} />
    <p className="hint">ML-DSA-87 root{peer.trustGeneration && <> · Trust generation {peer.trustGeneration}</>} · Received revision {peer.receivedRevision} · Published revision {peer.publishedRevision}
      {peer.rotation && <> · SSO key rotation {peer.rotation.phase}</>}</p>
    {peer.state === 'removed' ? <p className="hint">This identity has been retired. Use a new client ID for a new registration.</p>
      : peer.state === 'suspended' ? <p className="hint">{peer.managed || peer.replaceable ? 'Signing is suspended. Enable this client to restore access.' : 'An operator must resume this directory identity before you can enable access.'}</p>
      : isNew && peer.managed ? <p className="hint">Finish registration with the pinned root. The app can be offline.</p>
      : peer.rolloutState === 'paused' ? <p className="hint">Signing resumes once the app verifies the current key.</p>
      : peer.rolloutState === 'waiting' ? <p className="hint">This app is still using the previous signing key. DreamSSO will retry verification.</p>
      : !peer.ready ? <p className="hint">{peer.managed || peer.replaceable ? 'DreamSSO checks the signing keys in the background. You can also check now.' : 'Activate the client’s signing key, then refresh the keys.'}</p>
      : isNew ? <p className="hint">Registration uses the pinned directory root.</p> : null}
    {showRefresh && <div className="form-actions">
      <button className="btn" type="button" onClick={refresh} disabled={locked}>Refresh keys</button>
      <span className="hint" role="status">{message}</span>
    </div>}
    {error && <p role="alert" className="err">{error}</p>}
  </section>;
}
