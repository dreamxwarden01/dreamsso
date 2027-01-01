import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useSite } from '../context/SiteContext.jsx';
import AuthCard from '../components/AuthCard.jsx';
import Turnstile from '../components/Turnstile.jsx';
import Icon from '../components/Icon.jsx';
import PasswordRules, { passwordValid } from '../components/PasswordRules.jsx';
import { registerValidate, registerComplete } from '../api.js';
import { invitationStatus, invitationErrorStatus, registrationMessage } from '../components/registration/invitation.js';
import { InvitationMeta, LockedEmail, RecipientButton, RecipientError, RecipientNotice, useRecipientFeedback } from '../components/registration/RecipientUi.jsx';

// The link proves the email address used to sign in. The display name is
// independent of the optional login alias a member can set later.

export default function RegisterCompletePage() {
  const { turnstileSiteKey, refreshSite } = useSite();
  const [params] = useSearchParams();
  const queryEmail = (params.get('email') || '').trim();
  const [registration, setRegistration] = useState(null);
  const [accountCreated, setAccountCreated] = useState(false);
  const [handoff, setHandoff] = useState(null);
  const navigatedHandoff = useRef(null);
  const [notice, setNotice] = useState(null);
  const [now, setNow] = useState(Date.now());
  const email = registration?.bound_email || registration?.email || queryEmail;
  const feedback = useRecipientFeedback();
  const mounted = useRef(true);
  const token = params.get('token') || '';
  const proofContext = queryEmail + '\0' + token;
  const proofContextRef = useRef(proofContext);
  proofContextRef.current = proofContext;

  const [phase, setPhase] = useState('loading'); // loading | invalid | closed | form | redirect
  const [displayName, setDisplayName] = useState('');
  const [pw, setPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [nameErr, setNameErr] = useState(null);
  const [pwBad, setPwBad] = useState(false);
  const [cfErr, setCfErr] = useState(null);
  const [formErr, setFormErr] = useState(null);
  const busy = feedback.held;
  const [turnstileToken, setTurnstileToken] = useState(null);
  const resetRef = useRef(null);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  const [validationAttempt, setValidationAttempt] = useState(0);
  useEffect(() => {
    let alive = true;
    feedback.reset();
    setPhase('loading'); setNotice(null); setRegistration(null); setAccountCreated(false); setHandoff(null);
    setDisplayName(''); setPw(''); setConfirm('');
    setNameErr(null); setPwBad(false); setCfErr(null); setFormErr(null);
    if (!queryEmail || !token) { setNotice('link'); setPhase('invalid'); return undefined; }
    (async () => {
      try {
        const data = await registerValidate(queryEmail, token);
        if (!alive) return;
        if (!data?.email || (data.bound_email && data.email.toLowerCase() !== data.bound_email.toLowerCase())) throw new Error('invalid_response');
        setRegistration(data);
        const status = invitationStatus(data.invitation);
        if (status && status !== 'unused') { setNotice(status); setPhase('invalid'); }
        else setPhase('form');
      } catch (err) {
        if (!alive) return;
        setRegistration(err.data || null);
        setNotice(err.code === 'registration_closed' ? 'closed' : invitationErrorStatus(err) || (err.code === 'invalid_token' ? 'link' : 'unreachable'));
        setPhase('invalid');
      }
    })();
    return () => { alive = false; };
  }, [queryEmail, token, validationAttempt]);

  // Commit the successful screen before navigating. The one-use welcome URL
  // is followed once, without keeping a success button visible for two seconds.
  useEffect(() => {
    if (phase !== 'redirect' || !handoff || handoff.context !== proofContext || navigatedHandoff.current === handoff) return;
    navigatedHandoff.current = handoff;
    window.location.replace(handoff.url);
  }, [phase, handoff, proofContext]);

  const nameOk = displayName.trim().length > 0 && displayName.trim().length <= 100;
  const pwOk = passwordValid(pw) && !/\s/.test(pw);
  const canSubmit =
    phase === 'form' && !accountCreated && !busy && nameOk && pwOk &&
    confirm.length > 0 && confirm === pw && (!turnstileSiteKey || turnstileToken);

  const submit = async (e) => {
    e.preventDefault();
    if (!canSubmit) return;
    const operationContext = proofContext;
    if (!feedback.start()) return;
    setFormErr(null);
    try {
      const d = await registerComplete({
        email, token,
        display_name: displayName.trim(),
        password: pw, confirm_password: confirm,
        turnstile_token: turnstileToken ?? undefined,
      });
      if (!mounted.current || operationContext !== proofContextRef.current) return;
      if (typeof d?.complete_url !== 'string' || !d.complete_url) throw new Error('missing_complete_url');
      setAccountCreated(true);
      setHandoff({ context: operationContext, url: d.complete_url });
      setPhase('redirect');
    } catch (err) {
      if (!mounted.current || operationContext !== proofContextRef.current) return;
      feedback.finish('fail');
      const errs = err.data?.errors || {};
      if (err.data?.invitation) setRegistration((old) => ({ ...old, invitation: err.data.invitation }));
      const ended = invitationErrorStatus(err);
      if (ended) { setNotice(ended); setPhase('invalid'); }
      // Turnstile is verified first, so any non-2xx means the single-use token is
      // spent — reset the widget so a retry re-solves for a fresh one.
      setTurnstileToken(null);
      resetRef.current?.();
      if (err.status === 403 && err.code === 'turnstile_failed') {
        setFormErr({ msg: 'Human verification failed — try again.', code: err.code });
        if (!turnstileSiteKey) refreshSite();
      } else if (err.status === 403 && err.code === 'registration_closed') {
        setNotice('closed'); setPhase('invalid');
      } else if (err.code === 'invalid_token') {
        setNotice('link'); setPhase('invalid');
      } else if (err.code === 'invitation_gone') {
        setFormErr({ msg: 'Your invitation was withdrawn — contact the person who invited you.', code: err.code });
      } else if (Object.keys(errs).length) {
        setFormErr({ msg: 'Check the highlighted fields and try again.' });
        if (errs.display_name) setNameErr('Display names are 1–100 characters.');
        if (errs.password) setPwBad(true);
        if (errs.email) setFormErr({ msg: 'This email address is already registered.', code: 'email_taken' });
        if (errs.confirm) setCfErr('Passwords do not match.');
      } else if (err.code === 'timeout') {
        setFormErr({ msg: 'That took too long — try again.', code: 'timeout' });
      } else {
        setFormErr({ msg: registrationMessage(err), code: err.code || 'http_' + (err.status ?? 'network') });
      }
    }
  };

  if (phase === 'loading') {
    return (
      <AuthCard motionKey={notice || phase} docTitle="Create account">
        <div className="auth-spinner" aria-hidden="true" />
        <p className="auth-wait">Checking your registration link…</p>
      </AuthCard>
    );
  }

  const currentStatus = invitationStatus(registration?.invitation, now);
  const ended = !accountCreated && currentStatus && currentStatus !== 'unused' ? currentStatus : null;
  if (phase === 'invalid' || ended) return <AuthCard motionKey={ended || notice || phase} docTitle="Create account">
    <RecipientNotice status={ended || notice || 'link'} invitation={registration?.invitation}
      onRetry={(ended || notice) === 'unreachable' ? () => setValidationAttempt((value) => value + 1) : undefined} />
  </AuthCard>;

  if (phase === 'redirect') {
    return (
      <AuthCard motionKey={notice || phase} docTitle="Create account">
        <div className="auth-done"><Icon name="check" size={26} /></div>
        <h1 className="auth-h1">Account created</h1>
        <p className="auth-msg">Signing you in…</p>
        <div className="auth-spinner" aria-hidden="true" />
      </AuthCard>
    );
  }

  const invitation = registration?.invitation;
  const intro = invitation ? (invitation.role?.name ? `You are invited as a ${invitation.role.name}. ` : 'You are invited. ') : '';
  return (
    <AuthCard motionKey={notice || phase}
      docTitle="Create account"
      title="Choose your details"
      sub={`${intro}Choose a display name and password. You’ll sign in with your email address.`}
    >
      <form className="recipient-form" onSubmit={submit} noValidate>
        <LockedEmail email={email} hint={registration?.invitation ? 'This invitation is for this address and cannot be changed.' : 'This address was verified by your registration link.'} />
        <div className={'auth-grp' + (nameErr ? ' bad' : '')}>
          <label htmlFor="reg-name">Display Name</label>
          <input
            id="reg-name" className="auth-input" autoFocus
            autoCorrect="off" autoComplete="name" maxLength={100}
            value={displayName} readOnly={busy}
            onChange={(e) => { setDisplayName(e.target.value); setNameErr(null); }}
            onBlur={() => { const v = displayName.trim(); if (displayName && !v) setNameErr('Display names are 1–100 characters.'); }}
          />
          <span className="auth-ferr">{nameErr || 'Display names are 1–100 characters.'}</span>
        </div>
        <div className={'auth-grp' + (pwBad ? ' bad' : '')}>
          <label htmlFor="reg-pw">Password</label>
          <input
            id="reg-pw" className="auth-input" type="password" autoComplete="new-password"
            value={pw} readOnly={busy}
            onChange={(e) => { setPw(e.target.value.replace(/\s/g, '')); setPwBad(false); }}
            onBlur={() => { if (pw && !pwOk) setPwBad(true); }}
          />
          <PasswordRules password={pw} />
        </div>
        <div className={'auth-grp' + (cfErr ? ' bad' : '')}>
          <label htmlFor="reg-cf">Confirm Password</label>
          <input
            id="reg-cf" className="auth-input" type="password" autoComplete="new-password"
            value={confirm} readOnly={busy}
            onChange={(e) => { setConfirm(e.target.value.replace(/\s/g, '')); setCfErr(null); }}
            onBlur={() => { if (confirm && confirm !== pw) setCfErr('Passwords do not match.'); }}
          />
          <span className="auth-ferr">{cfErr || 'Passwords do not match.'}</span>
        </div>
        <Turnstile
          onToken={setTurnstileToken}
          onExpire={() => setTurnstileToken(null)}
          onError={() => setTurnstileToken(null)}
          resetRef={resetRef}
        />
        <RecipientButton type="submit" feedback={feedback} rest="Create account" busy="Creating account…" done="Account created" disabled={!canSubmit} />
        <RecipientError error={formErr} />
      </form>
      <InvitationMeta invitation={registration?.invitation} expiresAt={registration?.expires_at} />
    </AuthCard>
  );
}
