export function signingLabel(client, peer) {
  if (!peer) return client.jwks_uri ? 'jwks_uri' : client.has_inline_jwks ? 'inline key' : 'no key';
  if (peer.state !== 'active') return 'Directory · ' + peer.state;
  return peer.ready ? 'ML-DSA-65 · v2' : 'Directory · pending';
}

export function directorySelection(directory, row, form, isNew, reviewed = false) {
  const id = (isNew ? form?.client_id : row?.client_id)?.trim().toLowerCase();
  const peer = directory?.find(entry => entry.issuer === id);
  const managed = Array.isArray(directory) && (isNew || !!peer);
  const legacy = !managed || (!isNew && !!(row?.jwks_uri || row?.has_inline_jwks));
  const ready = !!peer?.ready && peer.state === 'active';
  const enroll = managed && isNew && !peer;
  const dynamic = !!peer?.managed;
  const missing = [];
  if (managed && isNew && (enroll ? !reviewed : !ready && !(dynamic && peer.state === 'active')))
    missing.push('Verified signing directory');
  if (managed && isNew && peer && form?.hostname && peer.origin !== 'https://' + form.hostname.trim().toLowerCase())
    missing.push('Registered hostname');
  return { peer, managed, legacy, missing, ready, enroll, dynamic };
}

// A suspended web-managed pin resumes through Enable. It cannot be activated
// by a refresh action. Static pins still require operator reactivation.
export function directoryActions({peer, managed, dynamic, ready},row,isNew) {
  const disabled = !!row?.disabled_at;
  const active = peer?.state === 'active';
  const registered = !!row && !isNew;
  return {
    edit: !managed || !peer || active,
    refresh: active && (!dynamic || (registered && !disabled)),
    enable: registered && disabled && !row.is_system &&
      (!managed || (dynamic ? (active || peer?.state === 'suspended') : ready)),
    remove: registered && disabled && !row.is_system &&
      (!managed || dynamic || peer?.state === 'removed'),
  };
}
