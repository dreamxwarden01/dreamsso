export function signingLabel(client, peer) {
  if (!peer) return client.jwks_uri ? 'jwks_uri' : client.has_inline_jwks ? 'inline key' : 'no key';
  if (peer.state !== 'active') return 'Directory · ' + peer.state;
  if (peer.rolloutState === 'paused') return 'Signing paused';
  if (peer.rolloutState === 'waiting') return 'Rotation pending';
  return peer.ready ? 'ML-DSA-65 · v2' : peer.managed ? 'Root pinned' : 'Directory · pending';
}

export function awaitingContact(peer) {
  return !!(peer?.managed || peer?.replaceable) && peer.state === 'active' && !peer.ready &&
    peer.rolloutState !== 'paused' && peer.rolloutState !== 'waiting';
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
  if (managed && isNew && (enroll ? !reviewed : peer.state !== 'active'))
    missing.push(enroll ? 'Directory root' : 'Active signing directory');
  if (managed && isNew && peer && form?.hostname && peer.origin !== 'https://' + form.hostname.trim().toLowerCase())
    missing.push('Registered hostname');
  return { peer, managed, legacy, missing, ready, enroll, dynamic };
}

// A local suspension can be lifted by Enable. Operator suspensions stay locked.
export function directoryActions({peer, managed, dynamic},row,isNew) {
  const disabled = !!row?.disabled_at;
  const active = peer?.state === 'active';
  const registered = !!row && !isNew;
  return {
    edit: !managed || !peer || active,
    refresh: active && !disabled && (!dynamic || registered),
    enable: registered && disabled && !row.is_system &&
      (!managed || active || ((dynamic || peer?.replaceable === true) && peer?.state === 'suspended')),
    remove: registered && disabled && !row.is_system &&
      (!managed || dynamic || peer?.state === 'removed'),
  };
}
