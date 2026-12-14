import { signingLabel } from '../clientDirectory.js';

export default function ClientDirectory({ peer, isNew }) {
  if (!peer) return <div className="field">
    <span>Signing directory</span>
    <p className="hint">Enter the client ID from the trusted directory. A server operator must verify the app’s fingerprint before registration.</p>
  </div>;
  return <div className="field">
    <span>Signing directory</span>
    <div style={{display:'flex', flexWrap:'wrap', gap:8, alignItems:'center'}}>
      <span className={'pill ' + (peer.ready ? 'pill-ok' : 'pill-warn')}>{signingLabel({},peer)}</span>
      <span className="k mono" style={{overflowWrap:'anywhere'}}>{peer.origin}</span>
    </div>
    <p className="hint">Directory fingerprint · ML-DSA-87 · SHA-256</p>
    <code style={{overflowWrap:'anywhere', userSelect:'all'}}>{peer.fingerprint}</code>
    <p className="hint">Received revision {peer.receivedRevision} · Published revision {peer.publishedRevision}
      {peer.rotation && <> · SSO key rotation {peer.rotation.phase}</>}</p>
    {peer.state === 'removed' ? <p className="hint">This identity has been retired. Use a new client ID for a new registration.</p>
      : peer.state === 'suspended' ? <p className="hint">A server operator must resume trust and verify both sides before access can be enabled.</p>
      : !peer.ready ? <p className="hint">Waiting for both signing directions to be activated.</p>
      : isNew ? <p className="hint">Saving verifies the client using its pinned directory.</p> : null}
  </div>;
}
