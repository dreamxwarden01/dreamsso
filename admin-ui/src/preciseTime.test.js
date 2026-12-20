import test from 'node:test';
import assert from 'node:assert/strict';
import { fmtTimestamp } from '../../account/client/src/format.js';

test('SSO and Account timestamps use local date, 12-hour time, seconds and the short zone', () => {
  const local = new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' });
  for (const [hour, time] of [[0, '12:04:06 AM'], [1, '01:04:06 AM'], [12, '12:04:06 PM'], [23, '11:04:06 PM']]) {
    const date = new Date(2026, 0, 8, hour, 4, 6, 513);
    const zone = local.formatToParts(date).find(p => p.type === 'timeZoneName').value;
    const expected = `2026-01-08 ${time} ${zone}`;
    assert.equal(fmtTimestamp(date.toISOString()), expected);
    assert.equal(fmtTimestamp(date.getTime()), expected);
  }
});

test('missing or invalid precise timestamps keep their context-specific fallback', () => {
  assert.equal(fmtTimestamp(null), '—');
  assert.equal(fmtTimestamp(undefined, 'never'), 'never');
  assert.equal(fmtTimestamp('invalid', null), null);
  assert.equal(fmtTimestamp(NaN), '—');
  assert.equal(fmtTimestamp(''), '—');
});
