export function signingLabel(client, peer) {
  if (!peer) return client.jwks_uri ? 'jwks_uri' : client.has_inline_jwks ? 'inline key' : 'no key';
  if (peer.state !== 'active') return 'Directory · ' + peer.state;
  return peer.ready ? 'ML-DSA-65 · v2' : 'Directory · pending';
}

export function directorySelection(directory, row, form, isNew) {
  const id = (isNew ? form?.client_id : row?.client_id)?.trim().toLowerCase();
  const peer = directory?.find(entry => entry.issuer === id);
  const managed = Array.isArray(directory) && (isNew || !!peer);
  const legacy = !managed || (!isNew && !!(row?.jwks_uri || row?.has_inline_jwks));
  const ready = !!peer?.ready && peer.state === 'active';
  const missing = [];
  if (managed && isNew && !ready) missing.push('Verified signing directory');
  if (managed && isNew && peer && form?.hostname && peer.origin !== 'https://' + form.hostname.trim().toLowerCase())
    missing.push('Registered hostname');
  return { peer, managed, legacy, missing, ready };
}
