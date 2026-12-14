import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { signingLabel } from '../clientDirectory.js';
import { apiErrorMessage, refreshClientDirectory, reviewClientDirectory } from '../api.js';
import { hasPrivateMaterial, PRIVATE_MATERIAL, ROOT_PATH, rootSource } from '../directoryRoot.js';
import { ErrorInput } from '../SaveFeedback.jsx';

export function KeyMode({ mode, onChange }) {
  return <div className="radio-line" role="radiogroup" aria-label="Public key source">
    <label><ErrorInput type="radio" name="directory-source" checked={mode === 'uri'} onChange={() => onChange('uri')} />
      Fetch from jwks_uri</label>
    <label><ErrorInput type="radio" name="directory-source" checked={mode === 'inline'} onChange={() => onChange('inline')} />
      Paste public JWKS</label>
  </div>;
}

function Fingerprint({ value }) {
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
  return <div className="rp-root-fingerprint">
    <div className="k">Root fingerprint · SHA-256</div>
    <div className="rp-root-line">
      <code>{value.match(/.{1,8}/g).join(' ')}</code>
      <button type="button" className="addlink" aria-label="Copy root fingerprint" onClick={copy}>
        <span aria-live="polite">{message || 'Copy'}</span>
      </button>
    </div>
  </div>;
}

function DirectoryHeading({ children }) {
  return <div className="rp-root-line"><h2>Signing directory</h2>{children}</div>;
}

function directoryError(error) {
  const fields = error.data?.errors;
  return fields?.jwks_uri || fields?.jwks || fields?.client_id || (error.code === 'directory_root_changed'
    ? 'The directory root changed. Your original pin is intact. Verify the replacement separately.'
    : apiErrorMessage({code:error.code,status:error.status}));
}

// Keep root text and proof out of the ordinary registration draft. Every review
// belongs to exactly one source, one form object and one bounded lifetime.
export function DirectoryReview({ form, buildBody, approval, setApproval, disabled, onFields, onDirty }) {
  const [mode, setMode] = useState('uri');
  const [paste, setPaste] = useState('');
  const [customUrl, setUrl] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const sequence = useRef(0);
  const url = customUrl ?? (form.hostname ? 'https://' + form.hostname + ROOT_PATH : '');
  const isUrl = mode === 'uri';
  const input = isUrl ? url : paste;
  useLayoutEffect(() => {
    ++sequence.current;
    setBusy(false);
    setError('');
    return () => { ++sequence.current; };
  }, [form]);
  useEffect(() => {
    const hide = () => {
      ++sequence.current;
      setApproval(null); setPaste(''); setUrl(null); setBusy(false); setError(''); onDirty(false);
    };
    window.addEventListener('pagehide', hide);
    return () => window.removeEventListener('pagehide', hide);
  }, [setApproval, onDirty]);
  useEffect(() => {
    if (!approval) return;
    const expire = () => {
      setApproval(null); setError('This review expired. Verify the directory root again.');
    };
    const timer = setTimeout(expire, Math.max(0, approval.deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [approval, setApproval]);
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
  const check = async () => {
    if (disabled || busy || !input.trim()) return;
    const seq = ++sequence.current;
    setApproval(null); setBusy(true); setError(''); onFields(null);
    try {
      const directory = rootSource(isUrl ? 'uri' : 'paste', input, form.client_id, form.hostname);
      const body = { client_id: form.client_id, ...buildBody(), directory };
      const started = Date.now();
      const reply = await reviewClientDirectory(body, () => seq === sequence.current);
      if (seq !== sequence.current) return;
      const deadline = started + reply.expires_in * 1000;
      if (Date.now() >= deadline) { setError('This review expired. Verify the directory root again.'); return; }
      onDirty(true);
      setApproval({ form, directory, ticket: reply.ticket, fingerprint: reply.fingerprint, ready: reply.ready, deadline });
    } catch (e) {
      if (seq !== sequence.current || ['unauthenticated','step_up_required'].includes(e.code)) return;
      if (!e.code) setError(e.message);
      else if (e.status === 422 && e.data?.errors && Object.keys(e.data.errors).some(key => !['jwks','jwks_uri'].includes(key)))
        onFields(e.data.errors);
      else setError(directoryError(e));
    } finally { if (seq === sequence.current) setBusy(false); }
  };
  return <section className="rp-root" aria-label="Verify signing directory">
    <DirectoryHeading><span className="k mono">ML-DSA-87</span></DirectoryHeading>
    <p className="hint">Verify the directory root once. DreamSSO will follow signing key rotations automatically.</p>
    <KeyMode mode={mode} onChange={value => { edit(); setMode(value); setPaste(''); }} />
    <div className={isUrl ? 'rp-root-source' : 'rp-root-paste'}>
      {isUrl ?
        <ErrorInput type="url" className="input mono" errorKey="jwks_path" aria-label="Root JWKS URL"
          spellCheck={false} autoComplete="off" value={url} placeholder={ROOT_PATH} onChange={e => changeSource(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter' && !e.nativeEvent.isComposing) { e.preventDefault(); void check(); } }} />
        : <ErrorInput as="textarea" className="input mono" errorKey="jwks" aria-label="Public directory root JWK or JWKS"
          spellCheck={false} autoComplete="off" value={paste} onChange={e => changeSource(e.target.value)}
          placeholder='{"keys":[{"kty":"AKP","alg":"ML-DSA-87","pub":"…"}]}' />}
      <button type="button" className="btn" disabled={busy || disabled || !input.trim()} onClick={check}>
        {busy ? 'Checking…' : isUrl ? 'Fetch & verify' : 'Verify key'}
      </button>
    </div>
    <p className="hint">{isUrl ? 'Use the root JWKS URL on the client’s HTTPS host.' : 'Paste one public directory root. Never paste a private key.'}</p>
    {error && <p role="alert" className="err">{error}</p>}
    <div aria-live="polite">
      {approval && <div className="rp-root-review">
        <div className="rp-root-line"><strong>{form.hostname}</strong><span className="pill pill-ok">Root verified</span></div>
        <Fingerprint value={approval.fingerprint} />
        <p>Registering pins this root to <b>{form.client_id}</b>. A different root requires a separate review.</p>
        {!approval.ready && <p className="hint">Sign-in stays off until the app activates its signing key and registration finishes.</p>}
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
    <DirectoryHeading><span className={'pill ' + (peer.ready ? 'pill-ok' : 'pill-warn')}>{signingLabel({},peer)}</span></DirectoryHeading>
    <p className="hint mono">{peer.origin}</p>
    <Fingerprint value={peer.fingerprint} />
    <p className="hint">ML-DSA-87 root · Received revision {peer.receivedRevision} · Published revision {peer.publishedRevision}
      {peer.rotation && <> · SSO key rotation {peer.rotation.phase}</>}</p>
    {peer.state === 'removed' ? <p className="hint">This identity has been retired. Use a new client ID for a new registration.</p>
      : peer.state === 'suspended' ? <p className="hint">{peer.managed ? 'Signing is suspended. Enable this client to verify both sides and restore access.' : 'An operator must resume this directory identity before you can enable access.'}</p>
      : !peer.ready ? <p className="hint">{peer.managed && isNew ? 'The root is pinned. Activate the client’s signing key and choose Check & register.' : 'The root is pinned. Activate the client’s signing key, then check readiness again.'}</p>
      : isNew ? <p className="hint">Saving verifies the client using its pinned directory.</p> : null}
    {showRefresh && <div className="form-actions">
      <button className="btn" type="button" onClick={refresh} disabled={locked}>{peer.ready ? 'Refresh keys' : 'Check readiness'}</button>
      <span className="hint" role="status">{message}</span>
    </div>}
    {error && <p role="alert" className="err">{error}</p>}
  </section>;
}
