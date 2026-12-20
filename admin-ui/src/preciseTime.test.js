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

test('unavailable browser time zones convert the whole instant to UTC, including the date', async () => {
  const originalZone = process.env.TZ;
  const DateTimeFormat = Intl.DateTimeFormat;
  const instant = '2024-01-01T00:04:06.513Z';
  const utc = '2024-01-01 12:04:06 AM UTC';
  // Even on UTC CI runners, keeping local fields and appending UTC must fail.
  process.env.TZ = 'America/Vancouver';
  try {
    const zone = new DateTimeFormat('en-US', { timeZoneName: 'short' })
      .formatToParts(new Date(instant)).find(p => p.type === 'timeZoneName').value;
    const local = `2023-12-31 04:04:06 PM ${zone}`;
    assert.equal(fmtTimestamp(instant), local);
    for (const invalid of [undefined, '', 'Unknown', 'Invalid/Zone']) {
      Intl.DateTimeFormat = function (locale, options) {
        if (options?.timeZone) return new DateTimeFormat(locale, options);
        return { resolvedOptions: () => ({ timeZone: invalid }) };
      };
      assert.equal(fmtTimestamp(instant), utc);
      assert.equal(fmtTimestamp(Date.parse(instant)), utc);
    }
    Intl.DateTimeFormat = function () { throw new RangeError('Date formatting unavailable'); };
    assert.equal(fmtTimestamp(instant), utc);
    Intl.DateTimeFormat = undefined;
    const fresh = await import('../../account/client/src/format.js?without-intl');
    assert.equal(fresh.fmtTimestamp(instant), utc);
    assert.equal(fresh.fmtTimestamp('invalid', 'never'), 'never');
    Intl.DateTimeFormat = DateTimeFormat;
    assert.equal(fmtTimestamp(instant), local);
  } finally {
    Intl.DateTimeFormat = DateTimeFormat;
    if (originalZone === undefined) delete process.env.TZ;
    else process.env.TZ = originalZone;
  }
});
