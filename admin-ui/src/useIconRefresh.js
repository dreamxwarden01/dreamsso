import { useEffect, useRef, useState } from 'react';
import { refreshClientIcon, getClientIconOperation } from './api.js';
import { observeIconRefresh } from './clientIcons.js';
import { readIconOperation, retainIconOperation, clearIconOperation, dismissCompletedIconOperation, canForgetRejectedIconOperation } from './iconOperationStorage.js';

export default function useIconRefresh(owner, clientId, onComplete) {
  clientId = clientId ?? null;
  const [operation, setOperation] = useState(null), [error, setError] = useState(null), [busy, setBusy] = useState(false), [restored, setRestored] = useState(false);
  const intent = useRef(null), active = useRef(null), mounted = useRef(true), completeCallback = useRef(onComplete);
  completeCallback.current = onComplete;
  useEffect(() => {
    mounted.current = true; active.current = null;
    try { intent.current = readIconOperation(sessionStorage, owner, clientId); } catch { intent.current = null; }
    setRestored(Boolean(intent.current)); setOperation(null); setError(null); setBusy(false);
    return () => { mounted.current = false; active.current?.abort(); };
  }, [owner, clientId]);
  const forgetRetained = () => {
    try { clearIconOperation(sessionStorage, owner, clientId, intent.current?.requestId); } catch {}
    setRestored(false);
  };
  const dismiss = () => {
    try { if (dismissCompletedIconOperation(sessionStorage, owner, clientId, intent.current)) setRestored(false); } catch {}
  };
  const clear = () => {
    active.current?.abort(); active.current = null; forgetRetained(); intent.current = null;
    setOperation(null); setError(null); setBusy(false);
  };
  const run = async (fresh = false) => {
    if (active.current) return;
    if (fresh || !intent.current || intent.current.clientId !== clientId) {
      const next = { requestId: crypto.randomUUID(), clientId, operation: null, dispatched: false };
      let saved = false;
      try { saved = retainIconOperation(sessionStorage, owner, clientId, next.requestId); } catch {}
      if (!saved) { setError({ code: 'icon_storage_unavailable', status: 0 }); return; }
      intent.current = next; setOperation(null); setRestored(false);
    }
    const own = intent.current, submitting = !own.dispatched, signal = new AbortController(); active.current = signal;
    setBusy(true); setError(null);
    try {
      const result = await observeIconRefresh(own, { signal: signal.signal,
        submit: requestId => refreshClientIcon(clientId, requestId), read: getClientIconOperation,
        onProgress: value => { if (mounted.current && !signal.signal.aborted) setOperation(value); } });
      if (mounted.current && !signal.signal.aborted && result.status === 'complete') { forgetRetained(); completeCallback.current?.(result); }
    } catch (err) {
      if (mounted.current && !signal.signal.aborted) {
        if (canForgetRejectedIconOperation(own, err, submitting)) { forgetRetained(); intent.current = null; }
        if (!['unauthenticated', 'step_up_required'].includes(err.code)) setError(err);
      }
    } finally {
      if (active.current === signal) active.current = null;
      if (mounted.current && !signal.signal.aborted) setBusy(false);
    }
  };
  const pending = Boolean(intent.current && operation?.status !== 'complete');
  return { operation, error, busy, pending, restored, dismiss, clear, start: () => run(true), check: () => run(false) };
}
