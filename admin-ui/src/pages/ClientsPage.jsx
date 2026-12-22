import { pendingPeers } from '../directoryRoot.js';
import { awaitingContact, signingLabel } from '../clientDirectory.js';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router-dom';
import { apiErrorMessage, listClients } from '../api.js';
import Icon from '../Icon.jsx';
import { SkelListRow } from '../Skel.jsx';
import ClientIcon from '../ClientIcon.jsx';
import ClientIconsRefresh from '../ClientIconsRefresh.jsx';

export default function ClientsPage() {
  const nav = useNavigate();
  const { subject } = useOutletContext();
  const [clients, setClients] = useState(null);
  const [pending, setPending] = useState([]);
  const [err, setErr] = useState(null);
  const sequence = useRef(0);

  const load = useCallback(() => {
    const request = ++sequence.current;
    setErr(null);
    listClients()
      .then(d => {
        if (request !== sequence.current) return;
        const peers = new Map(d.directory?.map(p => [p.issuer, p]));
        setClients(d.clients.map(client => ({...client, peer:peers.get(client.client_id)})));
        setPending(pendingPeers(d.clients,d.directory));
      })
      .catch((e) => {
        if (request === sequence.current && !['unauthenticated', 'step_up_required'].includes(e.code || e.message)) setErr(e);
      });
  }, []);
  useEffect(() => {
    load();
    return () => { sequence.current++; };
  }, [load]);

  return (
    <>
      <div className="app-clients-toolbar">
        <h1>Clients</h1>
        <div>
        <ClientIconsRefresh clients={clients} owner={subject} onComplete={load} />
        <button className="btn btn-primary" onClick={() => nav('/clients/new')}>
          <Icon name="plus" size={14} />
          Register client
        </button>
        </div>
      </div>
      <p className="sub">Applications that sign in through DreamSSO.</p>
      {err && <div role="alert">
        <p className="err">Couldn't load clients. {apiErrorMessage(err)}</p>
        <button className="btn" onClick={load}>Retry</button>
      </div>}

      {pending.length > 0 && <>
        <h2 className="section">Pending registration</h2>
        <div className="card">
          {pending.map(peer => <button key={peer.issuer} className="row row-link"
            onClick={() => nav('/clients/new?pending=' + encodeURIComponent(peer.issuer))}>
            <span className="lhs">
              <span className="tile"><Icon name="key" size={17} /></span>
              <span style={{ minWidth:0, overflowWrap:'anywhere' }}>
                <span className="row-title">{peer.issuer}</span><br />
                <span className="k mono">{peer.origin}</span>
              </span>
            </span>
            <span className="lhs"><span className="pill pill-warn">Finish registration</span>
              <Icon name="chevron" size={16} className="chev" /></span>
          </button>)}
        </div>
        <h2 className="section">Registered clients</h2>
      </>}
      {clients === null && !err ? (
        <div className="card">
          <SkelListRow icon="appwindow" chevron />
          <SkelListRow icon="appwindow" chevron />
        </div>
      ) : clients !== null ? (
        <div className="card">
          {clients.map((c) => (
            <button key={c.client_id} className="row row-link" onClick={() => nav('/clients/' + encodeURIComponent(c.client_id))}>
              <span className="lhs">
                <ClientIcon client={c} />
                <span style={{ minWidth: 0 }}>
                  <p className="row-title" style={c.disabled_at ? { color: 'var(--mut)' } : undefined}>{c.name}</p>
                  <p className="k mono">
                    {c.client_id} · {signingLabel(c,c.peer)}
                  </p>
                  {c.failed_logouts > 0 && <span className="pill pill-warn"
                    style={{ display: 'inline-block', marginTop: 6 }}>
                    {c.failed_logouts.toLocaleString()} failed sign-out notice{c.failed_logouts === 1 ? '' : 's'}
                  </span>}
                </span>
              </span>
              <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {c.is_system && <span className="pill pill-mut">System</span>}
                {c.disabled_at ? (
                  <span className="pill pill-warn">Disabled</span>
                ) : c.peer?.rolloutState === 'paused' ? (
                  <span className="pill pill-warn">Check signing keys</span>
                ) : awaitingContact(c.peer) ? (
                  <span className="pill pill-warn">Awaiting first contact</span>
                ) : (
                  <span className="pill pill-ok">Active</span>
                )}
                <Icon name="chevron" size={15} className="chev" />
              </span>
            </button>
          ))}
          {clients.length === 0 && (
            <div className="row">
              <p className="k">No clients registered yet.</p>
            </div>
          )}
        </div>
      ) : null}
    </>
  );
}
