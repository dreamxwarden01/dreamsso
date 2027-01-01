import { useLayoutEffect, useRef, useState, useId } from 'react';
import { orgApi } from '../../api.js';
import { toast } from '../../components/Toast.jsx';
import './UserStatusDialog.css';

const STATUS = {
  suspend: {
    title: 'Suspend this account?', label: 'Suspend account', pending: 'Suspending…', status: 'disabled',
    consequence: 'This blocks sign-in and signs the user out of their sessions. Their account and app data are kept.',
    success: 'Account suspended.',
  },
  reactivate: {
    title: 'Reactivate this account?', label: 'Reactivate account', pending: 'Reactivating…', status: 'active',
    consequence: 'This lets the user sign in again with their existing access. Previously ended sessions stay signed out.',
    success: 'Account reactivated.',
  },
};
const UNCONFIRMED = 'The result couldn’t be confirmed. Check the current account status before trying again.';

function errorMessage(error) {
  if (error?.code === 'permission_denied') return 'You no longer have permission to change this account.';
  if (error?.status === 404) return 'This account is no longer available to you.';
  return `Couldn’t change this account. Please try again.${error?.code ? ` [${error.code}]` : ''}`;
}

// A separate, narrowly scoped dialog leaves existing profile/security dialogs
// unchanged. Native modality traps focus; only Cancel or Escape dismisses it.
export default function UserStatusDialog({ target, action, onClose, onCommitted, onReadback, onUncertain, initialCheckRequired = false, returnFocus }) {
  const policy = STATUS[action], titleId = useId(), descriptionId = useId();
  const dialog = useRef(null), cancel = useRef(null), mounted = useRef(false), locked = useRef(false);
  const requiresCheck = useRef(initialCheckRequired);
  const closing = useRef(false), timer = useRef(null), closeCallback = useRef(onClose);
  closeCallback.current = onClose;
  const [phase, setPhase] = useState(initialCheckRequired ? 'uncertain' : 'confirm');
  const [error, setError] = useState(initialCheckRequired ? UNCONFIRMED : ''), [leaving, setLeaving] = useState(false);
  const busy = phase === 'sending' || phase === 'checking';

  const close = (immediate = false) => {
    if (closing.current || locked.current && !immediate) return;
    closing.current = true;
    if (immediate) {
      dialog.current?.close();
      closeCallback.current();
      return;
    }
    setLeaving(true);
    const duration = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 160;
    timer.current = setTimeout(() => closeCallback.current(), duration);
  };

  const nativeClosed = () => {
    const node = dialog.current;
    if (!mounted.current || closing.current || !node?.isConnected || node.open) return;
    // Some native close gestures (including repeated Escape) can bypass a
    // cancelled cancel event. Keep an in-flight operation visible and modal.
    // A stale queued close event from cleanup/reopening must do nothing.
    if (locked.current) node.showModal();
    else close(true);
  };

  useLayoutEffect(() => {
    mounted.current = true;
    const node = dialog.current, opener = document.activeElement;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    node.showModal();
    cancel.current?.focus({ preventScroll: true });
    return () => {
      mounted.current = false;
      clearTimeout(timer.current);
      node.close();
      document.body.style.overflow = overflow;
      const focus = opener?.isConnected && !opener.disabled ? opener : returnFocus?.current;
      if (focus?.isConnected) focus.focus({ preventScroll: true });
    };
  }, []);

  const interrupted = (cause) => {
    if (cause?.message !== 'unauthenticated' && cause?.code !== 'step_up_required') return false;
    // OrgGate uses its own verification overlay. Remove native modality before
    // handing over, and never replay the status change after verification.
    close(true);
    return true;
  };

  const submit = async () => {
    if (locked.current || closing.current || requiresCheck.current) return;
    locked.current = true;
    setPhase('sending'); setError('');
    try {
      await orgApi('POST', `/users/${encodeURIComponent(target.sub)}/${action}`, {});
      if (!mounted.current) return;
      // This is a confirmed server response, not an optimistic status toggle.
      onCommitted(policy.status);
      toast.success(policy.success);
      locked.current = false;
      close();
    } catch (cause) {
      if (!mounted.current || interrupted(cause)) return;
      if (cause?.uncertain || !cause?.status || cause.status >= 500) {
        requiresCheck.current = true;
        onUncertain();
        setPhase('uncertain');
        setError(UNCONFIRMED);
      } else {
        setPhase('confirm'); setError(errorMessage(cause));
      }
    } finally {
      locked.current = false;
    }
  };

  const check = async () => {
    if (locked.current || closing.current) return;
    locked.current = true;
    setPhase('checking'); setError('');
    try {
      const detail = await orgApi('GET', `/users/${encodeURIComponent(target.sub)}`);
      if (!mounted.current) return;
      if (detail?.profile?.sub !== target.sub || !['active', 'disabled', 'locked'].includes(detail.profile.status)) {
        throw new Error('invalid_status_response');
      }
      requiresCheck.current = false;
      onReadback(detail);
      if (detail.profile.status === policy.status) {
        toast.success(detail.profile.status === 'active' ? 'Account is active.' : 'Account is suspended.');
        locked.current = false;
        close();
      } else {
        setPhase('confirm');
        const statusLabel = detail.profile.status === 'disabled' ? 'suspended' : detail.profile.status;
        setError(`The account is currently ${statusLabel}. Review and confirm to try again.`);
      }
    } catch (cause) {
      if (!mounted.current || interrupted(cause)) return;
      requiresCheck.current = true;
      onUncertain();
      setPhase('uncertain');
      setError('Couldn’t check the account status. Please check again when the connection is available.');
    } finally {
      locked.current = false;
    }
  };

  return <dialog ref={dialog} className="user-status-dialog" data-closing={leaving || undefined}
    aria-labelledby={titleId} aria-describedby={descriptionId} aria-busy={busy || undefined} inert={leaving}
    onCancel={event => { event.preventDefault(); close(); }} onClose={nativeClosed}>
    <h3 id={titleId} className="modal-title">{policy.title}</h3>
    <p className="user-status-target"><strong>{target.display_name || target.username || 'User'}</strong>
      {target.username ? <span>@{target.username}</span> : target.email ? <span>{target.email}</span> : null}</p>
    <p id={descriptionId} className="modal-msg">{policy.consequence}</p>
    {error && <p className="user-status-error" role="alert">{error}</p>}
    <div className="modal-actions">
      <button ref={cancel} type="button" className="btn" disabled={busy} onClick={() => close()}>Cancel</button>
      {phase === 'uncertain' || phase === 'checking'
        ? <button type="button" className="btn btn-primary" disabled={busy} onClick={check}>{busy ? 'Checking…' : 'Check status'}</button>
        : <button type="button" className={'btn ' + (action === 'suspend' ? 'btn-danger' : 'btn-primary')} disabled={busy} onClick={submit}>
            {busy ? policy.pending : policy.label}
          </button>}
    </div>
  </dialog>;
}
