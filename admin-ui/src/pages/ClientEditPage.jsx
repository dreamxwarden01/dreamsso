import ClientDirectory, { DirectoryReview, KeyMode } from './ClientDirectory.jsx';
import { currentApproval, hasPrivateMaterial, pendingPeers, PRIVATE_MATERIAL } from '../directoryRoot.js';
import ReplaceRoot from './ReplaceRoot.jsx';
import { canReplaceRoot } from '../rootReplacement.js';
import { showPinned } from '../pinTransition.js';
import { awaitingContact, directoryActions, directorySelection } from '../clientDirectory.js';
import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams, useOutletContext, useSearchParams } from 'react-router-dom';
import {
  listClients, createClient, updateClient, disableClient, enableClient, deleteClient, deletePendingDirectory, apiErrorMessage, beforeAuthBounce,
} from '../api.js';
import Icon from '../Icon.jsx';
import { writeClientDraft, readClientDraft, restoreClientDraft, clearClientDraft, clientDraftAuthUncertain, settleClientDraft, rebaseClientDraftForm, observeClientDraftSettlement } from '../clientDraft.js';
import { ClientErrorContext, ErrorInput, ErrorGroup, OutcomePanel, SaveButton, useSaveFeedback, useScrollReserve } from '../SaveFeedback.jsx';
import { feedbackTechnical, keyFieldFeedback } from '../saveFeedback.js';
import { SkelInput, Ph } from '../Skel.jsx';
import ClientDelivery from '../ClientDelivery.jsx';
import ClientIcon from '../ClientIcon.jsx';
import ClientIconControls from '../ClientIconControls.jsx';
import { validateAppUrl } from '../clientIcons.js';
import { normalizeClientErrors, activeClientErrors, hasBlockingClientErrors, clientErrorsForDisplay,
  clearEditedServerErrors, changedClientFields, missingClientFields, removeRedirectErrors, clientErrorLabel } from '../clientFormErrors.js';
// The SHARED normalization module — the same file the admin API runs server-side.
import {
  normalizeHostname, normalizePath, normalizeSlug, normalizeName, composeUrl, decomposeUrl,
} from '../../../src/clientNormalize.ts';

const SCOPES = ['openid', 'profile', 'email'];
// First-party path conventions (the "fill standard paths" helper).
const STD = { callback: '/auth/callback', events: '/backchannel/events', jwks: '/.well-known/jwks.json' };

function Field({ label, note, children }) {
  return (
    <label className="field">
      <span>
        {label} {note && <span className="note">({note})</span>}
      </span>
      {children}
    </label>
  );
}

function Modal({ title, children, onClose }) {
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <h3 className="modal-title">{title}</h3>
        {children}
      </div>
    </div>
  );
}

const emptyForm = {
  client_id: '', name: '', hostname: '', redirect_paths: [''], events_path: '',
  key_mode: 'uri', jwks_path: '', jwks_text: '',
  allowed_scopes: [...SCOPES], is_first_party: true, entry_policy: 'opt_in',
  launch_uri: '', description: '', app_icon_url: '',
};

// What "dirty" compares (the submittable surface of the form).
const surface = (f) => JSON.stringify([
  f.client_id, f.name, f.hostname, f.redirect_paths, f.events_path,
  f.key_mode, f.jwks_path, f.jwks_text, f.allowed_scopes, f.is_first_party, f.entry_policy,
  f.launch_uri, f.description, f.app_icon_url,
]);

function clientFormFromRow(c) {
  const jwksPath = c.jwks_uri ? decomposeUrl(c.jwks_uri, c.hostname) : null;
  return {
    client_id: c.client_id,
    name: c.name,
    hostname: c.hostname,
    redirect_paths: c.redirect_paths.length ? c.redirect_paths : [''],
    events_path: c.events_path ?? '',
    key_mode: c.jwks_uri ? 'uri' : 'inline',
    jwks_path: jwksPath ?? '',
    // Show the registered public JWKS (it's public material) — an empty
    // box here read as "no key configured".
    jwks_text: c.jwks ? JSON.stringify(c.jwks, null, 2) : '',
    allowed_scopes: c.allowed_scopes,
    is_first_party: c.is_first_party,
    entry_policy: c.entry_policy,
    launch_uri: c.launch_uri ?? '', description: c.description ?? '', app_icon_url: c.app_icon_url ?? '',
  };
}

export default function ClientEditPage() {
  const { id } = useParams(); // undefined for /clients/new
  const { subject } = useOutletContext();
  const [search] = useSearchParams();
  const pendingId = !id && search.get('pending');
  // Only the public response is handed to the destination, in this document.
  // Root input and review tickets never enter history or draft storage.
  const handoff = useRef(null);
  const initial = handoff.current && handoff.current.subject === subject && handoff.current.client.client_id === id ? handoff.current : null;
  useEffect(() => { handoff.current = null; }, [subject, id, pendingId]);
  return <ClientEditForm key={JSON.stringify([subject, id ?? 'new', pendingId])}
    id={id} subject={subject} pendingId={pendingId} handoff={handoff} initial={initial} />;
}

function ClientEditForm({ id, subject, pendingId, handoff, initial }) {
  const isNew = !id;
  const initialForm = initial ? clientFormFromRow(initial.client) : null;
  const draftRoute = isNew ? 'new' : 'client:' + id;
  const baseForm = useRef(initialForm ?? emptyForm);
  const heading = useRef(null);
  const [review, setReview] = useState(null);
  const [sourceDirty, setSourceDirty] = useState(false);
  const [directoryBusy, setDirectoryBusy] = useState(false);
  const [sourceRevision, resetSource] = useState(0);
  const [pendingIds, setPendingIds] = useState([]);
  const [pinAccepted, setPinAccepted] = useState(false);
  const draftState = useRef(null);
  const draftDisabled = useRef(false);
  const recoveredObservation = useRef(null);
  const [draftSettled, setDraftSettled] = useState(false);
  const stopRecoveredObservation = () => {
    recoveredObservation.current?.();
    recoveredObservation.current = null;
    if (draftState.current) draftState.current.restoredOperationId = null;
  };
  const [draftNotice, setDraftNotice] = useState('');
  const [draftStorageNotice, setDraftStorageNotice] = useState('');
  const [omittedFields, setDraftOmitted] = useState([]);
  const draftWarning = (result) => [
    result.restored.length ? 'Unsaved edits restored in this tab. Review them before saving.' : '',
    result.conflicts.length ? 'Some edits were discarded because the registration changed. Review the current server values.' : '',
    result.discarded ? 'The registration is disabled; its draft was discarded.' : '',
    result.uncertain ? 'The previous result could not be confirmed. Check the client list or current registration before manually trying again.' : '',
  ].filter(Boolean).join(' ');
  const restore = (current, disabled = false) => {
    const d = readClientDraft({ owner: subject, route: draftRoute });
    const result = restoreClientDraft(d, current, { isNew, disabled });
    setDraftNotice(draftWarning(result));
    setDraftOmitted(result.discarded ? [] : result.omitted);
    if (result.discarded || result.conflicts.length) clearClientDraft(subject, draftRoute);
    stopRecoveredObservation();
    setDraftSettled(false);
    const interrupted = !result.discarded && d?.operationId;
    if (interrupted) recoveredObservation.current = observeClientDraftSettlement({ owner: subject, route: draftRoute, operationId: interrupted }, (event) => {
      const current = draftState.current;
      if (!current || current.restoredOperationId !== interrupted) return;
      stopRecoveredObservation();
      setSaveUncertain(event.uncertain);
      if (event.success) {
        draftDisabled.current = true;
        draftState.current = null;
        setDraftSettled(true);
        setDraftOmitted([]);
        setDraftStorageNotice('');
        setDraftNotice('The previous action completed successfully. Check the client list or reload this registration before making another change.');
      } else {
        draftState.current = { ...current, operationId: null, restoredOperationId: null,
          uncertain: event.uncertain, priorUnknown: event.uncertain };
        setDraftNotice(draftWarning({ ...result, uncertain: event.uncertain }));
      }
    });
    return { ...result, restoredOperationId: interrupted || null, createdAt: result.discarded ? undefined : d?.savedAt };
  };
  const nav = useNavigate();
  const mounted = useRef(true);
  const loadSequence = useRef(0);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; stopRecoveredObservation(); };
  }, []);

  const [row, setRow] = useState(initial?.client ?? null);
  const [directory, setDirectory] = useState(initial ? [initial.peer] : null);
  const [f, setF] = useState(initialForm);
  const latestForm = useRef(f);
  latestForm.current = f;
  const [snap, setSnap] = useState(initialForm ? surface(initialForm) : isNew ? surface(emptyForm) : null);
  const [errs, setErrs] = useState({});
  const [serverErrs, setServerErrs] = useState({});
  const [busy, setBusy] = useState(false); // lifecycle actions only
  const [deliveryBusy, setDeliveryBusy] = useState(false);
  const [iconBusy, setIconBusy] = useState(false);
  const feedback = useSaveFeedback();
  const scrollReserve = useScrollReserve();
  const [outcomeErrors, setOutcomeErrors] = useState({});
  const [technical, setTechnical] = useState('');
  const [outcomeOpen, setOutcomeOpen] = useState(false);
  const [outcomeKind, setOutcomeKind] = useState('save');
  const [alertMessage, setAlertMessage] = useState('');
  const saveLocked = feedback.state === 'pending' || feedback.state === 'success';
  const formLocked = busy || saveLocked || deliveryBusy || directoryBusy;
  const [loadErr, setLoadErr] = useState(null);
  const [saveErr, setSaveErr] = useState(null);
  const [saveUncertain, setSaveUncertain] = useState(false);
  const [existingClientId, setExistingClientId] = useState(null);
  const [modal, setModal] = useState(null); // 'disable' | 'enable' | 'delete'
  const [deleteConfirm, setDeleteConfirm] = useState('');
  // jwks_uri that doesn't live on the client's hostname (e.g. a dev loopback) —
  // shown as-is; entering a path replaces it, leaving blank keeps it.
  const [externalJwksUri, setExternalJwksUri] = useState(null);

  const persistDraft = (bounce) => {
    const current = draftState.current;
    if (!current?.form || draftDisabled.current) return;
    const mutationPath = isNew ? '/clients' : '/clients/' + encodeURIComponent(id);
    current.uncertain = clientDraftAuthUncertain(current.uncertain, bounce, mutationPath, current.priorUnknown);
    const result = writeClientDraft({ owner: subject, route: draftRoute, ...current, operationId: current.operationId ?? current.restoredOperationId ?? null });
    if (result.savedAt !== undefined) current.createdAt = result.savedAt;
    setDraftStorageNotice(result.reason === 'expired'
      ? 'Draft recovery has expired. Keep this page open until you save, or copy the public configuration before signing in again.'
      : result.reason === 'size' ? 'This draft is too large for sign-in recovery. Keep this page open until you save.'
      : !result.saved && result.reason !== 'empty'
        ? 'Draft recovery is unavailable in this tab. Keep this page open until you save; these edits may be lost when you sign in again.'
        : result.omitted.length
          ? `These fields cannot be kept for sign-in recovery: ${result.omitted.map((key) => clientErrorLabel(key === 'jwks_text' ? 'jwks' : key)).join(', ')}. Re-enter them after returning. Their current values are unchanged.` : '');
  };
  const beginMutation = () => {
    stopRecoveredObservation();
    setDraftSettled(false);
    const operation = { id: crypto.randomUUID(), priorUnknown: Boolean(draftState.current?.uncertain) };
    draftDisabled.current = false;
    draftState.current = { ...draftState.current, form: f, base: baseForm.current, externalJwksUri,
      operationId: operation.id, priorUnknown: operation.priorUnknown, uncertain: true };
    persistDraft();
    return operation;
  };
  const settleMutation = (operation, success, uncertain = false) => {
    settleClientDraft({ owner: subject, route: draftRoute, operationId: operation.id, success, uncertain });
    if (draftState.current?.operationId !== operation.id) return;
    if (success) {
      draftDisabled.current = true;
      draftState.current = null;
    } else {
      draftState.current = { ...draftState.current, operationId: null,
        uncertain: Boolean(operation.priorUnknown || uncertain), priorUnknown: Boolean(operation.priorUnknown || uncertain) };
    }
  };
  useEffect(() => {
    const off = beforeAuthBounce(persistDraft);
    window.addEventListener('pagehide', persistDraft);
    return () => { off(); window.removeEventListener('pagehide', persistDraft); };
  }, [subject, draftRoute]);

  const load = ({ recover = true } = {}) => {
    const sequence = ++loadSequence.current;
    setLoadErr(null);
    setF(null);
    return listClients()
      .then((d) => {
        if (!mounted.current || sequence !== loadSequence.current) return;
        setDirectory(d.directory ?? null);
        if (isNew) {
          const pending = pendingPeers(d.clients,d.directory);
          setPendingIds(pending.map(peer => peer.issuer));
          const selected = pending.find(peer => peer.issuer === pendingId);
          if (pendingId && !selected) {
            if (d.clients.some(c => c.client_id === pendingId))
              return nav('/clients/' + encodeURIComponent(pendingId), { replace:true });
            throw Object.assign(new Error('client_not_found'), {code:'client_not_found'});
          }
          const current = selected ? { ...emptyForm, client_id:selected.issuer, hostname:new URL(selected.origin).hostname } : emptyForm;
          const draft = pendingId ? readClientDraft({owner:subject, route:draftRoute}) : null;
          const recovered = pendingId && draft && (draft.changes.client_id ?? draft.base.client_id) !== pendingId
            ? restoreClientDraft(null,current) : restore(current);
          if (selected) {
            recovered.form = {...recovered.form, client_id:current.client_id, hostname:current.hostname};
            setSnap(surface(current));
          }
          baseForm.current = current;
          draftState.current = { form: recovered.form, base: current, uncertain: recovered.uncertain, priorUnknown: recovered.priorUnknown, operationId: null, restoredOperationId: recovered.restoredOperationId, omitted: recovered.omitted, createdAt: recovered.createdAt };
          setF(recovered.form);
          setSaveUncertain(recovered.uncertain);
          return;
        }
        const c = d.clients.find((x) => x.client_id === id);
        if (!c) {
          const error = new Error('client_not_found');
          error.code = 'client_not_found';
          error.status = 404;
          throw error;
        }
        const jwksPath = c.jwks_uri ? decomposeUrl(c.jwks_uri, c.hostname) : null;
        setExternalJwksUri(c.jwks_uri && !jwksPath ? c.jwks_uri : null);
        const form = clientFormFromRow(c);
        baseForm.current = form;
        const recovered = recover ? restore(form, Boolean(c.disabled_at)) : restoreClientDraft(null, form);
        draftDisabled.current = false;
        draftState.current = { form: recovered.form, base: form, externalJwksUri: c.jwks_uri && !jwksPath ? c.jwks_uri : null, uncertain: recovered.uncertain, priorUnknown: recovered.priorUnknown, operationId: null, restoredOperationId: recovered.restoredOperationId, omitted: recovered.omitted, createdAt: recovered.createdAt };
        setRow(c);
        setF(recovered.form);
        setSnap(surface(form));
        setErrs({});
        setServerErrs({});
        setSaveErr(null);
        setSaveUncertain(recovered.uncertain);
        setOutcomeOpen(false);
        setOutcomeErrors({});
        setTechnical('');
        setAlertMessage('');
      })
      .catch((e) => {
        if (!mounted.current || sequence !== loadSequence.current) return;
        if (e.code === 'client_not_found') {
          clearClientDraft(subject, draftRoute);
          draftState.current = null;
        }
        if (!['unauthenticated', 'step_up_required'].includes(e.code || e.message)) setLoadErr(e);
      });
  };
  useEffect(() => {
    if (!initial) load();
  }, [id, subject, pendingId]);

  const set = (patch) => {
    const changed = changedClientFields(f, patch);
    if (Object.keys(changed).length === 0) return;
    if (Object.hasOwn(changed, 'client_id') || Object.hasOwn(changed, 'hostname')) setReview(null);
    stopRecoveredObservation();
    setDraftSettled(false);
    const next = { ...f, ...changed };
    draftDisabled.current = false;
    draftState.current = { ...draftState.current, form: next, base: baseForm.current, externalJwksUri, operationId: null, uncertain: draftState.current?.uncertain ?? false, omitted: (draftState.current?.omitted ?? []).filter((key) => !Object.hasOwn(changed, key)) };
    setDraftOmitted((keys) => keys.filter((key) => !Object.hasOwn(changed, key)));
    persistDraft();
    latestForm.current = next;
    setF(next);
    setServerErrs((cur) => clearEditedServerErrors(cur, changed));
    if (Object.hasOwn(changed, 'client_id')) setExistingClientId(null);
    // The last outcome stays readable while individual field marks clear.
  };
  const setErr = (key, msg) => setErrs((cur) => ({ ...cur, [key]: msg || undefined }));

  // --- blur normalization (shared rules; red border on error) ---
  const blurSlug = () => {
    const r = normalizeSlug(f.client_id);
    set({ client_id: r.value });
    setErr('client_id', r.error);
  };
  const blurName = () => {
    const r = normalizeName(f.name);
    set({ name: r.value });
    setErr('name', r.error);
  };
  const blurHostname = () => {
    const r = normalizeHostname(f.hostname);
    set({ hostname: r.value });
    setErr('hostname', r.error);
    // A hostname change can validate/invalidate already-entered paths — re-check.
    if (!r.error) {
      f.redirect_paths.forEach((p, i) => {
        if (p) setErr(`redirect_paths.${i}`, normalizePath(p, r.value, { required: true }).error);
      });
      if (f.events_path) setErr('events_path', normalizePath(f.events_path, r.value).error);
      if (f.jwks_path) setErr('jwks_path', normalizePath(f.jwks_path, r.value).error);
      if (f.launch_uri) setErr('launch_uri', validateAppUrl(f.launch_uri, 'launch', r.value).error);
    }
  };
  const blurPath = (key, i) => {
    const raw = i == null ? f[key] : f.redirect_paths[i];
    const required = key === 'redirect_paths';
    const r = normalizePath(raw, f.hostname, { required });
    if (i == null) set({ [key]: r.value });
    else set({ redirect_paths: f.redirect_paths.map((p, j) => (j === i ? r.value : p)) });
    setErr(i == null ? key : `redirect_paths.${i}`, r.error);
  };
  const blurJwksText = () => {
    if (!f.jwks_text.trim()) return setErr('jwks', null);
    try {
      const j = JSON.parse(f.jwks_text);
      if (!Array.isArray(j.keys) || j.keys.length === 0) throw new Error();
      setErr('jwks', null);
    } catch {
      setErr('jwks', 'Must be a JWKS JSON object with a non-empty "keys" array');
    }
  };
  const blurAppUrl = (key, kind) => {
    const result = validateAppUrl(f[key], kind, f.hostname);
    set({ [key]: result.value }); setErr(key, result.error);
  };

  const fillStandard = () => {
    set({
      redirect_paths: [STD.callback],
      events_path: STD.events,
      ...(signing.legacy && f.key_mode === 'uri' && !externalJwksUri ? { jwks_path: STD.jwks } : {}),
    });
    setErrs((cur) => {
      const next = { ...cur };
      Object.keys(next).forEach((k) => {
        if (k.startsWith('redirect_paths') || k === 'events_path' || k === 'jwks_path') delete next[k];
      });
      return next;
    });
  };

  // --- validity + dirty gating ---
  const approval = currentApproval(review,f);
  const signing = directorySelection(directory, row, f, isNew, !!approval);
  const directoryControls = directoryActions(signing,row,isNew);
  const pending = isNew && signing.dynamic && pendingIds.includes(signing.peer.issuer);
  const setPeer = peer => setDirectory(previous => [...(previous ?? []).filter(item => item.issuer !== peer.issuer),peer]);
  const draftOmitted = signing.legacy ? omittedFields : omittedFields.filter(key => !['key_mode','jwks_path','jwks_text'].includes(key));
  const displayErrs = clientErrorsForDisplay(errs, serverErrs);
  const summaryErrors = clientErrorsForDisplay(activeClientErrors(errs, f?.key_mode), serverErrs);
  const hasErrors = hasBlockingClientErrors(errs, f?.key_mode);
  const formMissing = missingClientFields(f, { isNew, externalJwksUri, hasInlineJwks: row?.has_inline_jwks, directoryOnly:!signing.legacy });
  const missing = [...formMissing, ...signing.missing];
  const requiredOk = Boolean(f) && missing.length === 0;
  const dirty = f && surface(f) !== snap;
  const canSave = directoryControls.edit && !directoryBusy && !busy && !deliveryBusy && !iconBusy && feedback.state === 'idle' && !hasErrors && requiredOk && draftOmitted.length === 0 && !draftSettled && (isNew || dirty);
  const panelErrors = { ...outcomeErrors, ...activeClientErrors(errs, f?.key_mode) };
  const errorItems = Object.entries(panelErrors).filter(([, message]) => message);
  const errorMarks = Object.fromEntries(errorItems.flatMap(([key, message], index) =>
    summaryErrors[key] === message ? [[key, { number: index + 1, id: `rp-error-${index + 1}` }]] : []));
  const showOutcome = outcomeOpen || hasErrors;
  const canFocusError = (key) => {
    if (key === 'jwks') return f?.key_mode === 'inline';
    if (key === 'jwks_path') return f?.key_mode === 'uri';
    if (key === 'client_id') return isNew;
    const path = /^redirect_paths\.(\d+)$/.exec(key);
    if (path) return Number(path[1]) < (f?.redirect_paths.length || 0);
    return ['name', 'hostname', 'redirect_paths', 'events_path', 'allowed_scopes', 'is_first_party', 'entry_policy', 'launch_uri', 'description', 'app_icon_url'].includes(key);
  };
  const focusField = (key) => {
    const input = [...document.querySelectorAll('[data-error-key]')].find((node) => node.dataset.errorKey === key);
    if (input && !input.disabled) input.focus();
  };


  const buildBody = () => {
    const body = {
      name: f.name,
      hostname: f.hostname,
      redirect_paths: f.redirect_paths.filter((p) => p),
      events_path: f.events_path || null,
      allowed_scopes: f.allowed_scopes,
      is_first_party: f.is_first_party,
      entry_policy: f.entry_policy,
      launch_uri: f.launch_uri.trim() || null, description: f.description.trim() || null, app_icon_url: f.app_icon_url.trim() || null,
    };
    if (!signing.legacy) return body;
    // The selected radio is the MODE applied on save: fetch = jwks_uri active
    // (the server snapshots the fetched keys into jwks for the paste view);
    // paste = keys pinned inline, jwks_uri cleared -> automatic fetch off.
    if (f.key_mode === 'uri') {
      if (f.jwks_path) {
        body.jwks_uri = composeUrl(f.hostname, f.jwks_path);
        // jwks omitted: the server keeps/refreshes the fetched snapshot itself
      } else if (isNew) {
        body.jwks_uri = null;
        body.jwks = null;
      } // edit + blank path + external uri -> omit, PATCH keeps the current value
    } else {
      if (f.jwks_text.trim()) {
        body.jwks = JSON.parse(f.jwks_text);
        body.jwks_uri = null;
      } else if (isNew) {
        body.jwks = null;
        body.jwks_uri = null;
      } else {
        body.jwks_uri = null; // blank box: keep the stored keys, but fetch goes off
      }
    }
    return body;
  };

  const reviewFields = errors => {
    const fields = normalizeClientErrors(errors);
    setServerErrs(fields); setOutcomeErrors(fields);
    setOutcomeOpen(!!errors);
    setTechnical(''); setSaveErr(errors ? 'Review the marked fields before fetching the root.' : null);
    setAlertMessage(errors ? 'Review the marked fields.' : '');
  };
  const save = async () => {
    if (signing.enroll && !currentApproval(review,f)) {
      setReview(null);
      return;
    }
    if (!canSave || !feedback.begin()) return;
    ++loadSequence.current;
    // A reload while a mutation is in flight must retain its ambiguous outcome.
    const operation = beginMutation();
    setPinAccepted(false);
    setOutcomeKind('save');
    setOutcomeOpen(false);
    setOutcomeErrors({});
    setTechnical('');
    setAlertMessage('');
    setSaveErr(null);
    setSaveUncertain(false);
    setExistingClientId(null);
    setServerErrs({});
    try {
      if (isNew) {
        const body = { client_id: f.client_id, ...buildBody() };
        if (signing.enroll) body.directory = approval.directory;
        else if (signing.legacy) {
          if (body.jwks_uri === undefined) body.jwks_uri = null;
          if (body.jwks === undefined) body.jwks = null;
        }
        const created = await createClient(body, { pinned: signing.managed });
        // Older servers may return a pin without an OAuth registration.
        // Keep the non-key fields available to finish that registration.
        settleMutation(operation, !created.pending);
        if (!mounted.current) return;
        if (created.pending) {
          setReview(null); setSourceDirty(false); setPinAccepted(true);
          setPeer(created.peer);
          setPendingIds(previous => [...new Set([...previous,created.peer.issuer])]);
          setDraftNotice('Root pinned. Sign-in stays off until registration finishes.');
          feedback.finish('success');
          return;
        }
        setDraftNotice(''); setDraftStorageNotice('');
        const reveal = () => {
          if (!mounted.current) return;
          if (created.peer) handoff.current = {subject, client:created.client, peer:created.peer};
          nav('/clients/' + encodeURIComponent(created.client.client_id), { replace:true });
        };
        if (signing.managed) {
          const stage = heading.current?.closest('.content-inner');
          feedback.finish('success', () => {
            if (mounted.current) void showPinned(stage, reveal);
          }, true, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 480);
        } else feedback.finish('success', reveal, true);
      } else {
        await updateClient(id, buildBody());
        settleMutation(operation, true);
        if (!mounted.current) return;
        baseForm.current = f;
        setDraftNotice(''); setDraftStorageNotice('');
        setSnap(surface(f));
        // Refresh server metadata without replacing the successful form with a skeleton.
        const sequence = ++loadSequence.current;
        listClients().then((data) => {
          if (!mounted.current || sequence !== loadSequence.current) return;
          setDirectory(data.directory ?? null);
          const current = data.clients.find((client) => client.client_id === id);
          if (current) {
            const canonical = clientFormFromRow(current);
            const rebased = rebaseClientDraftForm(latestForm.current ?? f, f, canonical);
            baseForm.current = canonical;
            latestForm.current = rebased;
            setF(rebased);
            setSnap(surface(canonical));
            if (draftState.current) {
              draftState.current = { ...draftState.current, form: rebased, base: canonical };
              persistDraft();
            }
            setRow(current);
            const path = current.jwks_uri ? decomposeUrl(current.jwks_uri, current.hostname) : null;
            setExternalJwksUri(current.jwks_uri && !path ? current.jwks_uri : null);
          }
        }).catch(() => { /* The save itself succeeded; metadata refresh is optional. */ });
        feedback.finish('success');
      }
    } catch (e) {
      settleMutation(operation, false, Boolean(e.uncertain));
      if (!mounted.current) return;
      if (signing.enroll && approval.directory.mode === 'uri' &&
          ['directory_review_expired','directory_root_changed','directory_client_changed'].includes(e.code)) setReview(null);
      if (['unauthenticated', 'step_up_required'].includes(e.code || e.message)) { feedback.reset(); return; }
      setSaveUncertain(Boolean(draftState.current?.uncertain));
      setTechnical(feedbackTechnical(e));
      setOutcomeOpen(true);
      setOutcomeErrors({});
      setAlertMessage(e.uncertain ? 'The save result could not be confirmed. Details follow the save button.'
        : "Couldn't save. Details follow the save button.");
      feedback.finish('error');
      if (e.status === 422 && e.data?.errors) {
        const fieldErrors = normalizeClientErrors(e.data.errors);
        setServerErrs(fieldErrors);
        setOutcomeErrors(fieldErrors);
        setSaveErr(Object.keys(fieldErrors).length
          ? "Couldn't save. Review the errors below, then try again."
          : `Couldn't save. ${apiErrorMessage(e)}`);
      } else if (isNew && e.status === 409 && (e.code === 'client_id_taken' || e.data?.error === 'client_id_taken')) {
        setExistingClientId(normalizeSlug(f.client_id).value);
        setServerErrs({ client_id: 'This client ID is already taken' });
        setOutcomeErrors({ client_id: 'This client ID is already taken' });
        setSaveErr("Couldn't save. This client ID is already taken. Open its existing registration or choose another ID.");
      } else {
        setSaveUncertain(Boolean(draftState.current?.uncertain));
        setSaveErr(e.uncertain
          ? `The save result could not be confirmed. ${apiErrorMessage(e)}`
          : `Couldn't save. ${apiErrorMessage(e)}`);
      }
    }
  };

  const lifecycle = async (action) => {
    if (busy || directoryBusy || deliveryBusy || iconBusy || feedback.state !== 'idle') return;
    const operation = beginMutation();
    setOutcomeKind('action');
    setBusy(true);
    setSaveErr(null);
    setSaveUncertain(false);
    setOutcomeOpen(false);
    setOutcomeErrors({});
    setTechnical('');
    setAlertMessage('');
    try {
      if (action === 'disable') await disableClient(id);
      if (action === 'enable') await enableClient(id);
      if (action === 'delete') {
        if (pending) await deletePendingDirectory(signing.peer.issuer);
        else await deleteClient(id);
        settleMutation(operation, true);
        if (!mounted.current) return;
        nav('/', { replace: true });
        return;
      }
      settleMutation(operation, true);
      if (!mounted.current) return;
      setModal(null);
      await load();
    } catch (e) {
      settleMutation(operation, false, Boolean(e.uncertain));
      if (!mounted.current) return;
      if (!['unauthenticated', 'step_up_required'].includes(e.code || e.message)) {
        setOutcomeOpen(true);
        setTechnical(feedbackTechnical(e));
        setAlertMessage(e.uncertain ? 'The action result could not be confirmed. Details follow the save button.' : 'Action failed. Details follow the save button.');
        setSaveUncertain(Boolean(draftState.current?.uncertain));
        setSaveErr(e.uncertain
          ? `The action result could not be confirmed. ${apiErrorMessage(e)}`
          : `Action failed. ${apiErrorMessage(e)}`);
      }
      setModal(null);
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  if (loadErr) {
    return (
      <>
        <button className="back" onClick={() => nav('/clients')}>
          <Icon name="chevron" size={15} className="back-chev" />
          Clients
        </button>
        <p className="err" role="alert">Couldn't load this client. {loadErr.code === 'client_not_found'
          ? 'This client registration could not be found.' : apiErrorMessage(loadErr)}</p>
        {saveUncertain && <p className="err">{saveErr}</p>}
        <button className="btn" onClick={load}>Retry</button>
      </>
    );
  }
  if (!f) {
    // Field-mirroring skeleton (edit mode only — "new" initializes instantly):
    // real labels/notes/buttons, shimmer only the name and input values.
    return (
      <>
        <button className="back" onClick={() => nav('/clients')}>
          <Icon name="chevron" size={15} className="back-chev" />
          Clients
        </button>
        <h1><Ph w={220} /></h1>
        <p className="sub">OIDC client registration.</p>
        <div className="card pad">
          <div className="form">
            <div className="grid2">
              <Field label="Client ID"><SkelInput /></Field>
              <Field label="Display name"><SkelInput /></Field>
            </div>
            <div className="inline-row">
              <div className="grow">
                <Field label="Hostname" note="https only — no scheme, path, or port"><SkelInput /></Field>
              </div>
              <button className="btn" style={{ marginTop: 22 }} disabled>Fill standard paths</button>
            </div>
            <ErrorGroup errorKey="redirect_paths">
          <Field label="Redirect paths" note="the app's callback endpoint — exact match"><SkelInput /></Field>
            </ErrorGroup>
          <Field label="Back-channel events path" note="logout + role changes; optional"><SkelInput /></Field>
            <div className="grid2">
              <Field label="Allowed scopes"><SkelInput width={200} /></Field>
              <Field label="Trust &amp; entry"><SkelInput width={200} /></Field>
            </div>
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <button className="back" onClick={() => nav('/clients')}>
        <Icon name="chevron" size={15} className="back-chev" />
        Clients
      </button>
      <h1 ref={heading} tabIndex={-1} className="app-client-heading">
        {!isNew && row && <ClientIcon client={row} />}
        {isNew ? 'Register client' : row?.name}{' '}
        {!isNew && row?.is_system && <span className="pill pill-mut">System</span>}{' '}
        {!isNew &&
          (row?.disabled_at ? <span className="pill pill-warn">Disabled</span>
            : signing.peer?.rolloutState === 'paused' ? <span className="pill pill-warn">Signing paused</span>
            : awaitingContact(signing.peer) ? <span className="pill pill-warn">Awaiting first contact</span>
            : <span className="pill pill-ok">Active</span>)}
      </h1>
      <p className="sub">{isNew ? 'Register an application to sign in through DreamSSO.' : 'OIDC client registration.'}</p>

      <ClientErrorContext.Provider value={errorMarks}>
      <div className="card pad rp-client-form">
        <fieldset className="form" disabled={formLocked || (!isNew && !directoryControls.edit)} aria-busy={formLocked} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
          <div className="grid2">
            {isNew ? (
              <Field label="Client ID" note="immutable — lowercase slug" error={displayErrs.client_id}>
                <ErrorInput
                  className={'input mono' + (errorMarks.client_id ? ' bad' : '')}
                  errorKey="client_id"
                  value={f.client_id} readOnly={!!pendingId}
                  placeholder="e.g. videosite"
                  onChange={(e) => { set({ client_id: e.target.value }); setErr('client_id', null); }}
                  onBlur={blurSlug}
                />
              </Field>
            ) : (
              <Field label="Client ID">
                <span className="locked-val mono">
                  {f.client_id}
                  <Icon name="lock" size={13} className="chev" style={{ marginLeft: 'auto' }} />
                </span>
                <span className="hint">Can't be changed after creation</span>
              </Field>
            )}
            <Field label="Display name" error={displayErrs.name}>
              <ErrorInput
                className={'input' + (errorMarks.name ? ' bad' : '')}
                errorKey="name"
                  value={f.name}
                onChange={(e) => { set({ name: e.target.value }); setErr('name', null); }}
                onBlur={blurName}
              />
            </Field>
          </div>

          <div className="inline-row">
            <div className="grow">
              <Field label="Hostname" note="https only — no scheme, path, or port" error={displayErrs.hostname}>
                <ErrorInput
                  className={'input mono'}
                  errorKey="hostname"
                  value={f.hostname} readOnly={!!pendingId}
                  placeholder="app.dreamxwarden.ca"
                  onChange={(e) => { set({ hostname: e.target.value }); setErr('hostname', null); }}
                  onBlur={blurHostname}
                />
              </Field>
            </div>
            <button className="btn rp-standard-paths" onClick={fillStandard} disabled={!f.hostname || !!displayErrs.hostname}>
              Fill standard paths
            </button>
          </div>

          <section className="app-appearance" aria-labelledby="app-appearance-title">
            <h2 id="app-appearance-title">App appearance</h2>
            <p className="hint">How this app appears in Account.</p>
            <Field label="Homepage URL" note="optional">
              <ErrorInput className="input" type="url" errorKey="launch_uri" value={f.launch_uri}
                placeholder={f.hostname ? `https://${f.hostname}/` : 'https://app.example/'}
                onChange={e => { set({ launch_uri: e.target.value }); setErr('launch_uri', null); }} onBlur={() => blurAppUrl('launch_uri', 'launch')} />
              <span className="hint">Where users go when they open this app. Leave blank to keep it out of Your apps.</span>
            </Field>
            <Field label="Description" note="optional">
              <ErrorInput className="input" errorKey="description" value={f.description}
                placeholder="A short description of this app"
                onChange={e => { set({ description: e.target.value }); setErr('description', Array.from(e.target.value.trim()).length > 240 ? 'Keep the description to 240 characters or fewer.' : null); }} />
            </Field>
            <Field label="App icon URL" note="optional">
              <ErrorInput className="input" type="url" errorKey="app_icon_url" value={f.app_icon_url}
                placeholder="https://app.example/icon.png"
                onChange={e => { set({ app_icon_url: e.target.value }); setErr('app_icon_url', null); }} onBlur={() => blurAppUrl('app_icon_url', 'icon')} />
              <span className="hint">Leave blank to find the app's favicon. Save changes, then refresh the icon.</span>
            </Field>
            {!isNew && row ? <ClientIconControls key={row.client_id} client={row} owner={subject}
              sourceDirty={f.app_icon_url !== baseForm.current.app_icon_url || !baseForm.current.app_icon_url &&
                (f.hostname !== baseForm.current.hostname || f.launch_uri !== baseForm.current.launch_uri)}
              locked={busy || saveLocked || deliveryBusy || Boolean(modal) || feedback.state !== 'idle'}
              onBusyChange={setIconBusy} onClientChange={current => { ++loadSequence.current; setRow(current); }} />
              : <p className="hint">Register this client before refreshing its icon.</p>}
          </section>

          <ErrorGroup errorKey="redirect_paths">
          <Field label="Redirect paths" note="the app's callback endpoint — exact match" error={displayErrs.redirect_paths}>
            {f.redirect_paths.map((p, i) => (
              <div className="uri-row" key={i}>
                <div style={{ flex: 1 }}>
                  <ErrorInput
                    className={'input mono'}
                    errorKey={`redirect_paths.${i}`}
                    value={p}
                    placeholder="/auth/callback"
                    onChange={(e) => {
                      set({ redirect_paths: f.redirect_paths.map((x, j) => (j === i ? e.target.value : x)) });
                      setErr(`redirect_paths.${i}`, null);
                      setErr('redirect_paths', null);
                    }}
                    onBlur={() => blurPath('redirect_paths', i)}
                  />
                </div>
                {f.redirect_paths.length > 1 && (
                  <button
                    className="iconbtn"
                    title="Remove"
                    aria-label="Remove redirect path"
                    onClick={() => {
                      set({ redirect_paths: f.redirect_paths.filter((_, j) => j !== i) });
                      setErrs((cur) => removeRedirectErrors(cur, i));
                    }}
                  >
                    <Icon name="trash" size={15} />
                  </button>
                )}
              </div>
            ))}
            <button className="addlink" onClick={() => set({ redirect_paths: [...f.redirect_paths, ''] })}>
              <Icon name="plus" size={12} />
              Add path
            </button>
          </Field>

          </ErrorGroup>
          <Field label="Back-channel events path" note="logout + role changes; optional" error={displayErrs.events_path}>
            <ErrorInput
              className={'input mono'}
              errorKey="events_path"
                  value={f.events_path}
              placeholder="/api/backchannel-logout"
              onChange={(e) => { set({ events_path: e.target.value }); setErr('events_path', null); }}
              onBlur={() => blurPath('events_path')}
            />
          </Field>

          {signing.managed && signing.peer && <ClientDirectory key={signing.peer.issuer} peer={signing.peer} isNew={isNew} showRefresh={directoryControls.refresh}
            locked={formLocked || iconBusy || feedback.state !== 'idle' || !!modal}
            onBusyChange={setDirectoryBusy} onRefresh={setPeer} />}
          {signing.legacy && <LegacyRegistration managed={signing.managed}>
          <div className="field">
            {!signing.managed && <span>Client key</span>}
            <KeyMode mode={f.key_mode} onChange={key_mode => set({ key_mode })} />
            {/* mode flips on save — call it out when the selection differs from the saved mode */}
            {!isNew && f.key_mode !== (row?.jwks_uri ? 'uri' : 'inline') && (
              <p className="hint" style={{ marginBottom: 8 }}>
                {f.key_mode === 'uri'
                  ? 'Saving turns ON automatic key fetching from this URL.'
                  : 'Saving pins these keys and turns OFF automatic fetching from the jwks_uri.'}
              </p>
            )}
            {f.key_mode === 'uri' ? (
              <>
                <ErrorInput
                  className={'input mono'}
                  errorKey="jwks_path"
                  value={f.jwks_path}
                  placeholder="/.well-known/jwks.json"
                  onChange={(e) => { set({ jwks_path: e.target.value }); setErr('jwks_path', null); }}
                  onBlur={() => blurPath('jwks_path')}
                />
                {externalJwksUri && !f.jwks_path && (
                  <p className="hint">
                    Currently external: <span className="mono">{externalJwksUri}</span> — enter a path to replace it, or
                    leave blank to keep.
                  </p>
                )}
              </>
            ) : (
              <>
                <ErrorInput as="textarea"
                  className={'input mono'}
                  errorKey="jwks"
                  value={f.jwks_text}
                  placeholder='{"keys":[…]}'
                  onChange={e => {
                    const rejected = hasPrivateMaterial(e.target.value);
                    set({ jwks_text: rejected ? '' : e.target.value });
                    setErr('jwks', rejected ? PRIVATE_MATERIAL : null);
                  }}
                  onBlur={blurJwksText}
                />
                {row?.jwks_uri && f.jwks_text.trim() && f.jwks_text === baseForm.current.jwks_text && (
                  <p className="hint">Registration snapshot. The remote keys may have changed.</p>
                )}
                {row?.has_inline_jwks && !f.jwks_text.trim() && (
                  <p className="hint">Leaving this blank keeps the currently registered keys.</p>
                )}
              </>
            )}
          </div>
          </LegacyRegistration>}

          <div className="grid2">
            <div className="field">
              <span>Allowed scopes</span>
              <ErrorGroup errorKey="allowed_scopes" className="checks">
                {SCOPES.map((s) => (
                  <label key={s}>
                    <ErrorInput
                      type="checkbox"
                      checked={f.allowed_scopes.includes(s)}
                      disabled={s === 'openid'}
                      onChange={(e) => {
                        set({
                          allowed_scopes: e.target.checked
                            ? [...f.allowed_scopes, s]
                            : f.allowed_scopes.filter((x) => x !== s),
                        });
                        setErr('allowed_scopes', null);
                      }}
                    />
                    {s}
                  </label>
                ))}
              </ErrorGroup>
            </div>
            <div className="field">
              <span>Trust &amp; entry</span>
              <div className="checks">
                <ErrorGroup errorKey="is_first_party"><label>
                  <ErrorInput
                    type="checkbox"
                    checked={f.is_first_party}
                    onChange={(e) => { set({ is_first_party: e.target.checked }); setErr('is_first_party', null); }}
                  />
                  First-party
                </label></ErrorGroup>
                <ErrorGroup errorKey="entry_policy"><label>
                  Entry:&nbsp;
                  <select
                    className="input"
                    style={{ width: 'auto', padding: '4px 8px' }}
                    value={f.entry_policy}
                    onChange={(e) => { set({ entry_policy: e.target.value }); setErr('entry_policy', null); }}
                  >
                    <option value="opt_in">opt_in</option>
                    <option value="baseline">baseline</option>
                  </select>
                </label></ErrorGroup>
              </div>
            </div>
          </div>

          {signing.enroll && <DirectoryReview key={sourceRevision}
            form={f} approval={approval} setApproval={setReview}
            disabled={formLocked || !!errs.client_id || !!errs.hostname || draftSettled}
            onFields={reviewFields} onDirty={setSourceDirty} />}
        </fieldset>
          <div className="form-actions rp-form-actions">
            <SaveButton state={feedback.state} label={signing.enroll ? 'Register & pin root' : pending ? 'Finish registration' : isNew ? 'Register client' : 'Save changes'}
              disabled={!canSave} onClick={save} describedBy={'rp-action-note' + (showOutcome ? ' rp-outcome-title' : '')} />
            <span className="rp-action-note" id="rp-action-note">
              {draftSettled ? 'Previous action confirmed. Check the registration before editing.' : draftOmitted.length > 0 ? 'Re-enter the omitted fields or discard this draft.' : missing.length > 0 ? `Required: ${missing.join(', ')}.`
                : hasErrors ? 'Correct the marked fields before saving.'
                  : !isNew && !dirty ? 'No unsaved changes' : ''}
            </span>
          </div>
          <OutcomePanel open={showOutcome && feedback.state !== 'pending'}
            title={saveUncertain ? 'Could not confirm the result' : saveErr ? (outcomeKind === 'action' ? 'Action failed' : "Couldn't save") : 'Review these fields'}
            technical={technical} reserve={scrollReserve.reserve} release={scrollReserve.release}>
            {saveErr && <p>{saveErr}</p>}
            {saveUncertain && isNew && <p><Link to="/clients">Check the client list</Link> before trying again; the registration may already exist.</p>}
            {saveUncertain && !isNew && <p><button className="btn" onClick={load} disabled={formLocked}>Reload registration</button></p>}
            {existingClientId && <p><Link to={'/clients/' + encodeURIComponent(existingClientId)}>Open existing registration</Link></p>}
            {errorItems.length > 0 && <ol className="rp-error-list">{errorItems.map(([key, message], index) => (
              <li key={key} id={`rp-error-${index + 1}`} className={errorMarks[key] ? '' : 'rp-error-edited'}>
                <span className="rp-error-number" aria-hidden="true">{index + 1}</span>
                <div>{canFocusError(key) ? <button type="button" className="rp-error-link" onClick={() => focusField(key)}>{clientErrorLabel(key)}</button> : <strong>{clientErrorLabel(key)}</strong>}
                  {!errorMarks[key] && <span className="rp-edited-tag">Edited</span>}
                  <p>{keyFieldFeedback(key, message).message}</p></div>
              </li>
            ))}</ol>}
          </OutcomePanel>
      <div className="rp-draft-recovery" role="status" style={{ marginTop: 14 }}>
        {draftNotice && <p>{draftNotice}</p>}
        {draftOmitted.length > 0 && <p>Some fields could not be kept safely: {draftOmitted.map((key) => clientErrorLabel(key === 'jwks_text' ? 'jwks' : key)).join(', ')}. Re-enter these fields before saving; public keys and URL values must be reviewed.</p>}
        {draftStorageNotice && <p>{draftStorageNotice}</p>}
        {draftSettled && <p><Link to="/clients">Check the client list</Link>{!isNew && <> or <button className="btn" onClick={load}>Reload registration</button></>}</p>}
        <button className="btn" disabled={formLocked || (!dirty && !draftNotice && !sourceDirty)} onClick={() => {
          stopRecoveredObservation();
          setDraftSettled(false);
          const cleared = clearClientDraft(subject, draftRoute);
          draftDisabled.current = true;
          draftState.current = null;
          setDraftNotice(''); setDraftStorageNotice(cleared ? '' : 'The saved draft could not be removed. Close this tab to discard its recovery data.'); setDraftOmitted([]);
          setErrs({}); setServerErrs({}); setSaveErr(null); setSaveUncertain(false);
          setOutcomeOpen(false); setOutcomeErrors({}); setTechnical(''); setAlertMessage('');
          if (isNew) {
            setReview(null); setSourceDirty(false); resetSource(value => value+1);
            setF(baseForm.current); setSnap(surface(baseForm.current));
          }
          else load({ recover: false });
        }}>Discard unsaved edits</button>
      </div>


          <div className="rp-sr-only" role="status">{feedback.state === 'pending' ? (isNew ? 'Registering client…' : 'Saving changes…') : feedback.state === 'success' ? (pinAccepted ? 'Root pinned. Registration is pending.' : isNew ? 'Client registered.' : 'Changes saved.') : ''}</div>
          <div className="rp-sr-only" role="alert">{feedback.state === 'pending' ? '' : alertMessage}</div>
      </div>

      </ClientErrorContext.Provider>

      {!isNew && row && <ClientDelivery client={row} owner={subject} dirty={Boolean(dirty)}
        locked={formLocked || iconBusy || Boolean(dirty) || Boolean(modal) || feedback.state !== 'idle'} onBusyChange={setDeliveryBusy} />}

      {!isNew && canReplaceRoot(row,signing.peer) && <ReplaceRoot key={row.client_id}
        peer={signing.peer} locked={formLocked || iconBusy || !!dirty || !!modal || feedback.state !== 'idle'}
        onBusyChange={setDirectoryBusy} onUpdated={setPeer} onReload={() => load({recover:false})} />}
      {!isNew && row?.is_system && (
        <div className="card pad">
          <p style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Icon name="lock" size={14} className="chev" />
            System client — the account portal is part of DreamSSO itself, so this registration can't be disabled
            or deleted.
          </p>
        </div>
      )}
      {pending && <div className="card pad danger-zone">
        <p className="dz-title">Cancel pending registration</p>
        <p>Retire the pinned identity and stop setup for this client.</p>
        <button className="btn btn-danger" type="button" disabled={formLocked || feedback.state !== 'idle'}
          onClick={() => { setDeleteConfirm(''); setModal('delete'); }}>Retire identity…</button>
      </div>}
      {!isNew && !row?.is_system && (
        <div className="card pad danger-zone">
          <p className="dz-title">Danger zone</p>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 14 }}>
            <p style={{ flex: '1 1 320px' }}>
              Disabling blocks all sign-ins for this app immediately. A client must be disabled before it can be
              deleted — deletion is permanent and removes its registration and grants.
              {signing.managed && !signing.dynamic && signing.peer?.state !== 'removed' && ' A server operator must retire the directory identity before deletion.'}
              {signing.peer?.replaceable && !row?.disabled_at && ' Disable this client to replace its directory root.'}
            </p>
            <span style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
              {row?.disabled_at ? (
                <button className="btn" onClick={() => setModal('enable')} disabled={!directoryControls.enable || busy || directoryBusy || deliveryBusy || iconBusy || feedback.state !== 'idle'}>
                  Enable
                </button>
              ) : (
                <button className="btn btn-danger" onClick={() => setModal('disable')} disabled={busy || directoryBusy || deliveryBusy || iconBusy || feedback.state !== 'idle'}>
                  Disable
                </button>
              )}
              <button
                className="btn btn-danger"
                onClick={() => { setDeleteConfirm(''); setModal('delete'); }}
                disabled={busy || directoryBusy || deliveryBusy || iconBusy || feedback.state !== 'idle' || !directoryControls.remove}
                title={!row?.disabled_at ? 'Disable first' : signing.managed && !signing.dynamic && signing.peer?.state !== 'removed' ? 'Retire the directory identity first' : undefined}
              >
                Delete…
              </button>
            </span>
          </div>
        </div>
      )}

      {modal === 'disable' && (
        <Modal title={`Disable ${row?.name}?`} onClose={() => setModal(null)}>
          <p className="modal-msg">
            All sign-ins to this application stop immediately. Existing app sessions are not terminated.
            {signing.dynamic && ' Directory signing will be suspended. The root stays pinned.'}
          </p>
          <div className="modal-actions">
            <button className="btn btn-danger" onClick={() => lifecycle('disable')} disabled={busy || feedback.state !== 'idle'}>
              {busy ? 'Disabling…' : 'Disable'}
            </button>
            <button className="btn" onClick={() => setModal(null)} disabled={busy || feedback.state !== 'idle'}>
              Cancel
            </button>
          </div>
        </Modal>
      )}
      {modal === 'enable' && (
        <Modal title={`Enable ${row?.name}?`} onClose={() => setModal(null)}>
          <p className="modal-msg">{signing.dynamic || signing.peer?.replaceable ? 'The directory root stays pinned. DreamSSO checks the signing keys when the app connects.' : 'Sign-ins to this application resume immediately.'}</p>
          <div className="modal-actions">
            <button className="btn btn-primary" onClick={() => lifecycle('enable')} disabled={busy || feedback.state !== 'idle'}>
              {busy ? 'Enabling…' : 'Enable'}
            </button>
            <button className="btn" onClick={() => setModal(null)} disabled={busy || feedback.state !== 'idle'}>
              Cancel
            </button>
          </div>
        </Modal>
      )}
      {modal === 'delete' && (
        <Modal title={pending ? `Retire ${signing.peer.issuer}?` : `Delete ${row?.name}?`} onClose={() => setModal(null)}>
          <p className="modal-msg">
            {pending ? 'This permanently retires the pending identity.' : 'This permanently deletes the registration and all related grants.'}{' '}
            {signing.dynamic && 'The directory identity cannot be used again. '}
            <strong>This cannot be undone.</strong> Type <span className="mono">{pending ? signing.peer.issuer : id}</span> to confirm.
          </p>
          <ErrorInput
            className="input mono"
            value={deleteConfirm}
            autoFocus
            placeholder={pending ? signing.peer.issuer : id}
            onChange={(e) => setDeleteConfirm(e.target.value)}
          />
          <div className="modal-actions">
            <button
              className="btn btn-danger"
              onClick={() => lifecycle('delete')}
              disabled={busy || feedback.state !== 'idle' || deleteConfirm !== (pending ? signing.peer.issuer : id)}
            >
              {busy ? 'Deleting…' : pending ? 'Retire permanently' : 'Delete permanently'}
            </button>
            <button className="btn" onClick={() => setModal(null)} disabled={busy || feedback.state !== 'idle'}>
              Cancel
            </button>
          </div>
        </Modal>
      )}
      <div ref={scrollReserve.spacer} aria-hidden="true" />
    </>
  );
}


function LegacyRegistration({managed,children}) {
  if (!managed) return children;
  return <details className="field">
    <summary style={{cursor:'pointer'}}>Legacy JWKS settings</summary>
    <p className="hint">These registration settings are kept for compatibility. They cannot override the signing directory.</p>
    {children}
  </details>;
}
