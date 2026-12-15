import { useEffect, useRef, useState } from 'react';
import { getKeys, rotateKeys, revokeSigningKey, apiErrorMessage } from '../api.js';
import Icon from '../Icon.jsx';
import IconDialog from '../IconDialog.jsx';
import { SkelListRow } from '../Skel.jsx';
import { canRevoke, hasOperation, keyLabel, pendingRotation, rolloutSummary, rotationMessage } from '../keyRotation.js';
import SigningProgress, { DirectoryRoot } from './SigningProgress.jsx';

const fmt = iso => iso ? new Date(iso).toLocaleString(undefined, {
  year:'numeric', month:'short', day:'numeric', hour:'numeric', minute:'2-digit',
}) : '—';

function statusPill(key, rollout) {
  if (['active','staged','retiring'].includes(key.status))
    return <span className={'pill ' + (key.status==='active' ? 'pill-ok' : 'pill-warn')}>{keyLabel(key,rollout)}</span>;
  if (key.status==='current') return <span className="pill pill-ok">current</span>;
  if (key.status==='next') return <span className="pill pill-warn">scheduled</span>;
  return key.in_jwks ? <span className="pill pill-warn">retired · verifying</span> :
    <span className="pill pill-mut">retired</span>;
}

function describeKey(key, data) {
  if (data.profile!=='pq') {
    if (key.status==='next') return key.activate_after ? 'starts no earlier than ' + fmt(key.activate_after) : 'publishing';
    return 'activated ' + fmt(key.activated_at) + (key.retired_at ? ' · retired ' + fmt(key.retired_at) : '');
  }
  if (key.status==='retiring') return 'verifies previously signed tokens';
  if (key.status==='staged') return 'checking with connected apps';
  return keyLabel(key,data.rollout)==='previous' ? 'still available during the grace period' : 'available for signing';
}

export default function KeysPage() {
  const [data, setData] = useState(null);
  const [err, setErr] = useState(false);
  const [modal, setModal] = useState(null);
  const [confirmation, setConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [actErr, setActErr] = useState(null);
  const [notice, setNotice] = useState('');
  const [uncertain, setUncertain] = useState(false);
  const readGeneration = useRef(0);
  const requested = useRef(null);
  const sending = useRef(false);
  const mounted = useRef(false);
  const heading = useRef(null);
  const status = data?.profile==='pq' ? data : data?.rotation;
  const pending = pendingRotation(status);
  const rollout = data?.rollout;
  const monitor = !!pending || uncertain || !!(rollout && rolloutSummary(rollout).retry);
  const selected = modal?.kid;
  const allowed = !busy && !uncertain && !err;

  const load = async () => {
    const generation=++readGeneration.current;
    try {
      const value=await getKeys();
      if (generation!==readGeneration.current) return;
      setData(value); setErr(false); setUncertain(false);
      const action=requested.current;
      if (!action) return;
      const confirmed = value.profile==='pq'
        ? hasOperation(value,action.id)
        : value.rotation?.rotation || value.rotation?.kid!==action.previousKid;
      if (confirmed) {
        requested.current=null;
        setActErr(null);
        if (action.kid) setNotice(previous=>previous?.includes('audit log') ? previous : 'Key revocation confirmed.');
        else setNotice(null);
      } else if (action.kid && !canRevoke(value, action.kid)) {
        requested.current=null;
        setActErr('The selected key is no longer available. Check the current keys before taking another action.');
      } else if (action.uncertain) {
        setActErr('The request could not be confirmed. Review the current state before retrying.');
      }
    } catch (e) {
      if (generation===readGeneration.current && e.code!=='unauthenticated') setErr(true);
    }
  };

  useEffect(() => {
    mounted.current=true;
    void load();
    return () => {mounted.current=false; readGeneration.current++;};
  }, []);
  useEffect(() => {
    if (!monitor) return;
    const check = () => {if (document.visibilityState==='visible' && !sending.current) void load();};
    const timer=setInterval(check,15000);
    document.addEventListener('visibilitychange', check);
    return () => {clearInterval(timer); document.removeEventListener('visibilitychange',check);};
  }, [monitor]);

  const submit = async () => {
    if (!modal || !allowed || sending.current) return;
    if (selected ? !canRevoke(data,selected) || confirmation!==selected : pending) return;
    sending.current=true;
    setBusy(true); setActErr(null); setNotice('');
    ++readGeneration.current;
    try {
      // A retry of an uncertain result reuses only that operation's ID. A
      // confirmation for a different key cannot accidentally replay it.
      if (!requested.current || requested.current.kid!==selected)
        requested.current={id:crypto.randomUUID(),kid:selected,previousKid:data?.rotation?.kid};
      const op=requested.current;
      const result=selected ? await revokeSigningKey(op.id,selected,confirmation) : await rotateKeys(op.id);
      if (!mounted.current) return;
      ++readGeneration.current;
      if(result.accepted&&result.refreshRequired){
        requested.current.uncertain=true;
        setNotice(result.auditPending?'Key revoked. The audit log needs operator review.':'Change accepted. Refreshing signing status…');
        return;
      }
      setData(current=>result.profile==='pq' ? result : {...current,rotation:result});
      requested.current=null;
      if (selected) setNotice('The key was revoked. Apps must verify a trusted key to resume signing.');
    } catch (e) {
      if (!mounted.current || e.code==='unauthenticated' || e.code==='step_up_required') return;
      if (e.uncertain && requested.current) requested.current.uncertain=true;
      else requested.current=null;
      setActErr(apiErrorMessage(e));
    } finally {
      if (mounted.current) {
        setUncertain(true);
        setModal(null);
        await load();
        sending.current=false;
        setBusy(false);
      }
    }
  };

  return <>
    <div className="rp-root-line signer-heading">
      <h1 ref={heading} tabIndex={-1}>Signing keys</h1>
      <button type="button" className="btn btn-primary" onClick={()=>setModal({type:'rotate'})}
        disabled={!data || !allowed || !!pending}>
        <Icon name="key" size={14} />{pending ? 'Rotation in progress' : 'Rotate key'}
      </button>
    </div>
    <p className="sub">Keys used to sign tokens and events for connected apps.</p>
    {err && <p className="err" role="alert">Couldn’t load the current keys.</p>}
    {actErr && <p className="err" role="alert">{actErr}</p>}
    {notice && <p className="key-notice" role="status">{notice}</p>}
    {(uncertain || err) && <button type="button" disabled={busy} className="btn" onClick={()=>void load()}>Refresh status</button>}
    {data?.directoryRoot && <>
      <DirectoryRoot root={data.directoryRoot} />
      <h2 className="section">Signing keys for apps</h2>
    </>}
    {data?.emergencyAvailable===false && <p className="hint">Emergency revocation is unavailable during initial setup or an earlier coordinated rotation. Check the operation with the SSO operator.</p>}
    {pending && !rollout && <p className="hint" role="status">{rotationMessage(status)}</p>}
    <div className="card signer-keys">
      {!data && <SkelListRow icon="key" tileStyle={{background:'var(--blue-bg)',color:'var(--blue)'}} />}
      {data?.keys.map(key=>{
        const dim=key.status==='retired' || key.status==='retiring';
        return <div className="row signer-key" key={key.kid}>
          <div className="lhs">
            <span className="tile" style={dim ? {color:'var(--faint)'} : {background:'var(--blue-bg)',color:'var(--blue)'}}>
              <Icon name="key" size={17} />
            </span>
            <div style={{minWidth:0}}>
              <p className="row-title mono" style={dim ? {color:'var(--mut)'} : undefined}>{key.kid}</p>
              <p className="k">{key.alg} · {describeKey(key,data)}</p>
            </div>
          </div>
          <div className="signer-actions">
            {statusPill(key,rollout)}
            {canRevoke(data,key.kid) && <button type="button" className="btn btn-danger" disabled={!allowed}
              aria-label={'Revoke signing key ' + key.kid}
              onClick={()=>{setConfirmation(''); setModal({type:'revoke',kid:key.kid});}}>Revoke…</button>}
          </div>
        </div>;
      })}
      {data && !data.keys.length && <p className="pad">No signing keys available.</p>}
    </div>
    <p className="hint">
      {data?.profile==='pq'
        ? 'Public signing keys are available at /pq-directory/v1/jwks. Retired keys can verify existing tokens for at least 24 hours. Revocation skips this window.'
        : 'The JWKS is published at /jwks. A retired key keeps verifying existing tokens for 24 hours, then drops out of the published set.'}
    </p>
    {rollout && <SigningProgress key={rollout.operationId} rollout={rollout}/>}
    <IconDialog open={modal?.type==='rotate'} title="Rotate the signing key?" busy={busy}
      onClose={()=>setModal(null)} fallbackFocus={heading}>
      <p>{data?.directoryRoot
        ? 'Apps switch as they verify the new key. An app that cannot be reached can keep using the previous key for up to 24 hours. Signing then pauses for that app until verification succeeds.'
        : data?.profile==='pq' ? 'The new key is checked with connected apps before it begins signing.'
          : 'The new public key is published first and can start signing after at least five minutes. The current key remains available to verify existing tokens for 24 hours after activation.'}</p>
      <div className="app-icon-dialog-actions">
        <button type="button" className="btn" onClick={()=>setModal(null)} disabled={busy}>Cancel</button>
        <button type="button" className="btn btn-primary" onClick={submit} disabled={!allowed || !!pending}>
          {busy ? 'Scheduling…' : 'Schedule rotation'}</button>
      </div>
    </IconDialog>
    <IconDialog open={modal?.type==='revoke'} title="Revoke this signing key?" busy={busy}
      onClose={()=>setModal(null)} fallbackFocus={heading} onAfterClose={()=>setConfirmation('')}>
      <p>Revoke a compromised key immediately, even if some apps are offline. Apps that rely on it may stop signing or reject existing tokens. Users may need to sign in again.</p>
      <p className="note-warn">This action is permanent. For a routine change, use Rotate key.</p>
      <p><code className="signer-selection">{selected}</code></p>
      <label className="field">
        <span>Enter the full key ID to confirm</span>
        <input className="input mono" value={confirmation} onChange={e=>setConfirmation(e.target.value)}
          disabled={busy} spellCheck={false} autoComplete="off" autoCapitalize="none"/>
      </label>
      {selected && !canRevoke(data,selected) && <p role="alert" className="err">The selected key is no longer available.</p>}
      <div className="app-icon-dialog-actions">
        <button type="button" className="btn" onClick={()=>setModal(null)} disabled={busy}>Cancel</button>
        <button type="button" className="btn btn-danger" onClick={submit}
          disabled={!allowed || !canRevoke(data,selected) || confirmation!==selected}>
          {busy ? 'Revoking…' : 'Revoke immediately'}</button>
      </div>
    </IconDialog>
  </>;
}
