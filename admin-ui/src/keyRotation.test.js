import test from 'node:test';
import assert from 'node:assert/strict';
import { pendingRotation, rotationMessage } from './keyRotation.js';

test('PQ progress stops polling when complete and reports paused/retention states without a fictional five-minute deadline', () => {
  const value = { profile: 'pq', rotation: { operationId: 'operation', phase: 'complete' } };
  assert.equal(pendingRotation(value), null);
  value.rotation.phase = 'stalled'; assert.equal(pendingRotation(value), value.rotation);
  assert.match(rotationMessage(value), /paused/);
  value.rotation.phase = 'prepared'; value.rotation.reason = 'capacity_wait';
  assert.match(rotationMessage(value), /24-hour/); assert.equal(rotationMessage(value).includes('five'), false);
  const legacy = { rotation: { activate_after: null } };
  assert.equal(pendingRotation(legacy), legacy.rotation); assert.match(rotationMessage(legacy), /Publishing/);
});
