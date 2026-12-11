export function pendingRotation(status) {
  return status?.profile === 'pq' ? status.rotation?.phase === 'complete' ? null : status.rotation : status?.rotation;
}
export function rotationMessage(status) {
  const operation = pendingRotation(status);
  if (!operation) return '';
  if (status?.profile !== 'pq') return operation.activate_after
    ? `Starts no earlier than ${new Date(operation.activate_after).toLocaleString()}` : 'Publishing the new key…';
  if (operation.phase === 'stalled') return 'Rotation is paused. Review its saved state before trying again.';
  if (operation.reason === 'capacity_wait') return 'Waiting for the 24-hour verification window to end.';
  if (operation.phase === 'prepared') return 'Preparing to publish the new key…';
  if (operation.phase === 'staged') return 'Checking the new key with connected apps…';
  return 'Confirming availability and switching connected apps to the new key…';
}
