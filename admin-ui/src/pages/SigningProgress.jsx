import { useState } from 'react';
import { rolloutSummary } from '../keyRotation.js';
import { CopyValue, Fingerprint } from './ClientDirectory.jsx';

const fmt = time => typeof time === 'number' && Number.isFinite(time)
  ? new Date(time).toLocaleString(undefined,{day:'numeric',month:'short',hour:'numeric',minute:'2-digit',second:'2-digit'}) : null;
const labels = {
  current: ['Current', 'pill-ok'],
  waiting: ['Waiting', 'pill-warn'],
  paused: ['Signing paused', 'pill-bad'],
  inactive: ['Inactive', 'pill-mut'],
};

export function DirectoryRoot({root}) {
  return <section className="card pad signer-root" aria-label="DreamSSO directory root">
    <div className="rp-root-line">
      <h2 className="row-title">DreamSSO directory root</h2>
      <span className="k">{root.algorithm} · Epoch {root.epoch}</span>
    </div>
    <div className="k mono">{root.issuer}</div>
    <Fingerprint value={root.fingerprint} />
    <div className="rp-root-fingerprint">
      <div className="k">Public root JWKS URL</div>
      <CopyValue value={root.jwks_uri} label="root JWKS URL" />
    </div>
  </section>;
}

function AppRow({peer}) {
  const [state,badge] = labels[peer.state];
  const last = fmt(peer.lastAttemptWallMs), next = fmt(peer.nextAttemptWallMs);
  const retry = ['waiting','paused'].includes(peer.state);
  return <li className="signer-app">
    <div>
      <span className="mono">{peer.issuer}</span>
      <p className="k">
        {peer.state==='inactive' && 'No active signing relationship'}
        {last && peer.state!=='inactive' && 'Last check ' + last}
        {retry && <>{last && ' · '}{next ? 'Next check ' + next : 'Awaiting verification'}</>}
        {peer.state==='current' && !last && 'Using the current key'}
      </p>
    </div>
    <span className={'pill ' + badge}>{state}</span>
  </li>;
}

export default function SigningProgress({rollout}) {
  const {current, waiting, paused, inactive, count, total} = rolloutSummary(rollout);
  // Keep outstanding checks visible even in a large directory.
  const [expanded,setExpanded]=useState(false);
  const otherCount=current.length+inactive.length;
  const collapse=otherCount>6;
  const deadline=fmt(rollout.deadlineWallMs);
  return <section className="card pad signer-progress" aria-label="Signing progress">
    <div className="rp-root-line">
      <h2 className="row-title">Signing progress</h2>
      <span className="k" role="status">
        {total ? count + ' of ' + total + ' current' : 'No active apps'}
      </span>
    </div>
    {rollout.emergencyKid && <p className="hint">Revoked <code>{rollout.emergencyKid}</code></p>}
    {waiting.length>0 && <p className="hint">
      {rollout.emergencyKid ? 'Apps are verifying the replacement key.' :
        <>Waiting apps may still use the previous key during the 24-hour grace period{deadline && ' ending ' + deadline}.</>}
    </p>}
    {paused.length>0 && <p className="note-warn">Signing resumes automatically when each paused app verifies the current key.</p>}
    {paused.length+waiting.length>0 &&
      <ul className="signer-apps">{[...paused,...waiting].map(peer=><AppRow key={peer.issuer} peer={peer} />)}</ul>}
    {collapse && <button type="button" className="addlink" aria-expanded={expanded} aria-controls="signer-other-apps" onClick={()=>setExpanded(!expanded)}>
      {expanded ? 'Hide' : 'Show'} current and inactive apps ({otherCount})</button>}
    {otherCount>0 && <ul className="signer-apps" id="signer-other-apps" hidden={collapse && !expanded}>
      {[...current,...inactive].map(peer=><AppRow key={peer.issuer} peer={peer}/>)}
    </ul>}
    {!rollout.peers.length && <p className="hint">No app is currently using this signing key.</p>}
  </section>;
}
