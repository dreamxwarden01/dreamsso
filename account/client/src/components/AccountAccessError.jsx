import { useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import AuthCard from './AuthCard.jsx';

export default function AccountAccessError({ error, retry }) {
  const location = useLocation();
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const denied = error?.status === 403;
  const title = denied ? 'Account unavailable' : 'Unable to load your account';
  const check = async () => {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    try { await retry(); }
    catch { /* Keep the current recovery screen if rechecking also fails. */ }
    finally { pending.current = false; setBusy(false); }
  };

  return (
    <AuthCard docTitle={title} title={title}>
      <p className="auth-msg" role="alert">
        {denied
          ? 'Your account is unavailable or you no longer have access. Contact your administrator if you need help.'
          : 'We couldn’t connect to your account. Please try again.'}
      </p>
      <button className="auth-btn" type="button" disabled={busy} onClick={check}>
        {busy ? 'Checking…' : denied ? 'Check again' : 'Try again'}
      </button>
      <p className="auth-msg" style={{ marginTop: 16, marginBottom: 0 }}>
        <a href={'/auth/login?returnTo=' + encodeURIComponent(location.pathname + location.search)}>Sign in again</a>
      </p>
    </AuthCard>
  );
}
