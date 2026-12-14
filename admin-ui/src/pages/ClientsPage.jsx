import { signingLabel } from '../clientDirectory.js';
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
  const [err, setErr] = useState(null);
  const sequence = useRef(0);

  const load = useCallback(() => {
    const request = ++sequence.current;
    setErr(null);
    listClients()
      .then((d) => { if (request === sequence.current) setClients(d.clients.map(client => ({...client, peer:d.directory?.find(p=>p.issuer===client.client_id)}))); })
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
                </span>
              </span>
              <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {c.is_system && <span className="pill pill-mut">System</span>}
                {c.disabled_at ? (
                  <span className="pill pill-warn">Disabled</span>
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
