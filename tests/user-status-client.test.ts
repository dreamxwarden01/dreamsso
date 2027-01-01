import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';

const root = new URL('../', import.meta.url);
const A = '11111111-1111-4111-8111-111111111111', B = '22222222-2222-4222-8222-222222222222';
const detail = (sub = A, status = 'active') => ({ profile: { sub, username: sub === A ? 'member_a' : 'member_b',
  display_name: 'Sample member', email: 'member@example.test', status }, org_role: { label: 'Member' } });
function deferred() { let resolve!: (value?: any) => void, reject!: (error: any) => void;
  return { promise: new Promise((yes, no) => { resolve = yes; reject = no; }), resolve, reject }; }

// Exercise actual component handlers with synthetic transport and deterministic
// hook/DOM adapters. Browser modality, layout and animation are checked separately.
function fixture(component: 'dialog' | 'profile' | 'page' | 'users' = 'dialog', options: any = {}) {
  let index = 0, dirty = true, tree: any, sub = A, closed = 0, updates = 0, uncertain = 0, shown = 0, focus: any;
  const slots: any[] = [], effects: Function[] = [], calls: any[] = [], notices: string[] = [], committed: string[] = [], readbacks: any[] = [];
  const timers = new Map<number, Function>(); let timerId = 0;
  const same = (a: any[], b: any[]) => a.length === b.length && a.every((v, i) => Object.is(v, b[i]));
  const effect = (fn: Function, deps: any[]) => { const n = index++, previous = slots[n];
    if (!previous || !same(previous.deps, deps)) effects.push(() => { previous?.cleanup?.(); slots[n] = { deps, cleanup: fn() }; }); };
  const react = {
    useState(value: any) { const n = index++; slots[n] ??= { value: typeof value === 'function' ? value() : value };
      return [slots[n].value, (next: any) => { const value = typeof next === 'function' ? next(slots[n].value) : next;
        if (!Object.is(value, slots[n].value)) { slots[n].value = value; dirty = true; updates++; } }]; },
    useRef(value: any) { return slots[index++] ??= { current: value }; },
    useCallback(fn: Function, deps: any[]) { const n = index++; if (!slots[n] || !same(slots[n].deps, deps)) slots[n] = { value: fn, deps }; return slots[n].value; },
    useEffect: effect, useLayoutEffect: effect, useId: () => 'synthetic-title',
  };
  const jsx = (type: any, props: any, key?: any) => ({ type, key, props: props || {} });
  const node = { open: false, isConnected: true, disabled: false, showModal() { this.open = true; shown++; }, close() { this.open = false; }, focus() { focus = this; } };
  const opener = { isConnected: true, disabled: false, focus() { focus = this; } };
  const body = { style: { overflow: 'auto' } };
  const api = { orgApi: async (...args: any[]) => { calls.push(args); return options.api ? options.api(...args) : args[0] === 'GET' ? detail(sub) : undefined; }, avatarUrl: (value: any) => value };
  const leaf = (name: string) => ({ __esModule: true, default: name });
  const deps: any = { react, 'react/jsx-runtime': { jsx, jsxs: jsx, Fragment: 'fragment' },
    '../../api.js': api, '../../components/Toast.jsx': { toast: { success: (text: string) => notices.push(text) } }, './UserStatusDialog.css': {},
    'react-router-dom': { Link: 'link', useParams: () => ({ sub }), useNavigate: () => () => {} },
    '../../components/Pager.jsx': leaf('pager'),
    '../../context/AuthContext.jsx': { useAuth: () => ({ can: () => true }) },
    '../../components/Icon.jsx': leaf('icon'), '../../components/Modal.jsx': leaf('modal'), '../../components/ActionChallengeModal.jsx': leaf('challenge'),
    '../../components/PasswordRules.jsx': { ...leaf('password-rules'), passwordValid: () => true }, '../../format.js': { fmtLocation: () => 'Somewhere' },
    '../../components/Skeleton.jsx': { Ph: 'placeholder', Skeleton: 'skeleton' }, '../../components/Avatar.jsx': { initials: () => 'SM' },
    '../../components/SaveBar.jsx': leaf('save-bar'), './UserStatusDialog.jsx': leaf('status-dialog') };
  let props: any = component === 'dialog'
    ? { target: detail().profile, action: 'suspend', onClose: () => { closed++; }, onCommitted: (s: string) => committed.push(s), onReadback: (d: any) => readbacks.push(d), onUncertain: () => { uncertain++; }, returnFocus: { current: opener } }
    : { d: detail(), can: () => true, act: async (fn: Function) => fn(), onStatusCommitted() {}, onStatusReadback() {}, onStatusUncertain() {}, statusCheckRequired: false };
  props = { ...props, ...options.props };
  const path = 'account/client/src/pages/org/' + (component === 'dialog' ? 'UserStatusDialog.jsx' : component === 'users' ? 'OrgUsersPage.jsx' : 'OrgUserDetailPage.jsx');
  const source = readFileSync(new URL(path, root), 'utf8') + (component === 'profile' ? '\nexport { ProfileSection };' : '');
  const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true } }).outputText;
  const exports: any = {};
  vm.runInNewContext(js, { exports, require: (name: string) => { assert.ok(Object.hasOwn(deps, name), name); return deps[name]; },
    document: { activeElement: opener, body }, matchMedia: () => ({ matches: false }),
    URLSearchParams, window: Object.assign(new EventTarget(), { innerHeight: 720 }),
    setTimeout: (fn: Function) => { const id = ++timerId; timers.set(id, fn); return id; }, clearTimeout: (id: number) => timers.delete(id), console });
  const Component = component === 'profile' ? exports.ProfileSection : exports.default;
  function walk(n: any, predicate: Function): any[] {
    if (Array.isArray(n)) return n.flatMap(value => walk(value, predicate));
    if (!n || typeof n !== 'object') return [];
    return [...(predicate(n) ? [n] : []), ...walk(n.props.children, predicate)];
  }
  const text = (n: any): string => Array.isArray(n) ? n.map(text).join(' ') : n && typeof n === 'object' ? text(n.props.children) : n == null || n === false ? '' : String(n);
  return {
    calls, notices, committed, readbacks, node, body, closed: () => closed, updates: () => updates, uncertain: () => uncertain, shown: () => shown, focus: () => focus,
    nodes: (predicate: Function) => walk(tree, predicate), text: () => text(tree),
    button(label: string) { const n = walk(tree, (n: any) => n.type === 'button' && text(n).trim() === label)[0]; assert.ok(n, label); return n; },
    async flush() { for (let i = 0; i < 30; i++) { if (dirty) { dirty = false; index = 0; tree = Component(props);
      walk(tree, (n: any) => n.props.cardRef).forEach(n => {
        n.props.cardRef.current = { querySelector: () => null, getBoundingClientRect: () => ({ top: 100 }) };
      });
      walk(tree, (n: any) => n.props.ref).forEach(n => { n.props.ref.current = node; }); effects.splice(0).forEach(fn => fn()); }
      await new Promise(resolve => setImmediate(resolve)); if (!dirty && !effects.length) return; } throw new Error('render did not settle'); },
    async click(label: string) { await this.button(label).props.onClick(); await this.flush(); },
    async render(patch: any) { props = { ...props, ...patch }; dirty = true; await this.flush(); },
    async navigate(next: string) { sub = next; dirty = true; await this.flush(); },
    runTimers() { const pending = [...timers.values()]; timers.clear(); pending.forEach(fn => fn()); },
    unmount() { slots.forEach(slot => slot?.cleanup?.()); dirty = false; },
  };
}

for (const [status, label, action] of [['active', 'Suspend', 'suspend'], ['disabled', 'Reactivate', 'reactivate']]) {
  test(label + ' opens a target-specific confirmation without posting', async () => {
    const h = fixture('profile', { props: { d: detail(A, status) } }); await h.flush(); await h.click(label);
    const dialog = h.nodes((n: any) => n.type === 'status-dialog')[0]; assert.equal(dialog.props.action, action); assert.equal(dialog.props.target.sub, A);
    assert.equal(h.calls.length, 0); h.unmount();
  });
}

test('status-only updates preserve unsaved profile input', async () => {
  const h = fixture('profile'); await h.flush();
  h.nodes((n: any) => n.type === 'input')[0].props.onChange({ target: { value: 'Unsaved display name' } }); await h.flush();
  await h.render({ d: detail(A, 'disabled') });
  assert.equal(h.nodes((n: any) => n.type === 'input')[0].props.value, 'Unsaved display name'); h.unmount();
});

test('cancel and Escape do not mutate; cleanup restores scroll and focus', async () => {
  const h = fixture(); await h.flush(); assert.equal(h.node.open, true); assert.equal(h.body.style.overflow, 'hidden');
  const dialog = h.nodes((n: any) => n.type === 'dialog')[0]; assert.equal(dialog.props.onClick, undefined);
  let prevented = false; dialog.props.onCancel({ preventDefault() { prevented = true; } }); await h.flush();
  assert.ok(prevented); assert.equal(h.closed(), 0); h.runTimers(); assert.equal(h.closed(), 1); assert.equal(h.calls.length, 0);
  h.unmount(); assert.equal(h.body.style.overflow, 'auto'); assert.equal(h.node.open, false); assert.ok(h.focus());
});

test('pending mutation is single-flight and cannot be dismissed or reported successful early', async () => {
  const wait = deferred(), h = fixture('dialog', { api: () => wait.promise }); await h.flush();
  const submit = h.button('Suspend account').props.onClick;
  const pending = submit(); await submit(); await h.flush();
  assert.equal(h.calls.length, 1); assert.equal(h.button('Cancel').props.disabled, true); assert.equal(h.committed.length, 0);
  h.nodes((n: any) => n.type === 'dialog')[0].props.onCancel({ preventDefault() {} }); h.runTimers(); assert.equal(h.closed(), 0);
  wait.resolve(); await pending; await h.flush(); assert.deepEqual(h.committed, ['disabled']); assert.equal(h.notices.length, 1);
  h.runTimers(); assert.equal(h.closed(), 1); h.unmount();
});

test('definitive rejection keeps confirmation open and allows an explicit retry', async () => {
  let attempt = 0; const h = fixture('dialog', { api: async () => { if (++attempt === 1) throw { status: 403, code: 'permission_denied' }; } });
  await h.flush(); await h.click('Suspend account'); assert.match(h.text(), /no longer have permission/);
  assert.equal(h.closed(), 0); assert.equal(h.committed.length, 0); await h.click('Suspend account');
  assert.equal(h.calls.length, 2); assert.deepEqual(h.committed, ['disabled']); h.unmount();
});

for (const action of ['suspend', 'reactivate']) test(action + ' uncertain reply checks by GET without replaying the mutation', async () => {
  const status = action === 'suspend' ? 'disabled' : 'active';
  const h = fixture('dialog', { props: { action }, api: async (method: string) => {
    if (method === 'POST') throw { status: 0, code: 'network_error', uncertain: true }; return detail(A, status);
  } });
  await h.flush(); await h.click(action === 'suspend' ? 'Suspend account' : 'Reactivate account');
  assert.equal(h.committed.length, 0); assert.equal(h.notices.length, 0); await h.click('Check status');
  assert.deepEqual(h.calls.map(c => c[0]), ['POST', 'GET']); assert.equal(h.readbacks.length, 1); assert.equal(h.readbacks[0].profile.status, status);
  h.runTimers(); assert.equal(h.closed(), 1); h.unmount();
});

test('a readback with unchanged status requires fresh confirmation before a new POST', async () => {
  const h = fixture('dialog', { api: async (method: string) => { if (method === 'POST') throw { status: 503 }; return detail(); } });
  await h.flush(); await h.click('Suspend account'); await h.click('Check status');
  assert.match(h.text(), /currently active/); assert.equal(h.calls.filter(c => c[0] === 'POST').length, 1);
  await h.click('Suspend account'); assert.equal(h.calls.filter(c => c[0] === 'POST').length, 2); h.unmount();
});

test('failed or wrong-subject readback cannot report or update a successful change', async () => {
  const h = fixture('dialog', { api: async (method: string) => { if (method === 'POST') throw { status: 503 }; return detail(B, 'disabled'); } });
  await h.flush(); await h.click('Suspend account'); await h.click('Check status');
  assert.match(h.text(), /Couldn’t check/); assert.equal(h.readbacks.length, 0); assert.equal(h.notices.length, 0); assert.equal(h.closed(), 0); h.unmount();
});

for (const cause of [{ code: 'step_up_required', status: 403 }, { message: 'unauthenticated' }]) test('authentication interruption closes native modality without replay', async () => {
  const h = fixture('dialog', { api: async () => { throw cause; } }); await h.flush(); await h.click('Suspend account');
  assert.equal(h.node.open, false); assert.equal(h.closed(), 1); assert.equal(h.calls.length, 1); assert.equal(h.committed.length, 0); h.unmount();
});

test('a late reply after dialog unmount has no UI or status side effects', async () => {
  const wait = deferred(), h = fixture('dialog', { api: () => wait.promise }); await h.flush();
  const pending = h.button('Suspend account').props.onClick(); await h.flush(); h.unmount(); const before = h.updates();
  wait.resolve(); await pending; assert.equal(h.updates(), before); assert.equal(h.committed.length, 0); assert.equal(h.notices.length, 0);
});

test('a late old-user GET cannot restore the previous form after navigation', async () => {
  const old = deferred(); const h = fixture('page', { api: async (_method: string, path: string) => path.endsWith(A) ? old.promise : detail(B) });
  await h.flush(); await h.navigate(B); assert.match(h.text(), /member_b/); old.resolve(detail(A)); await h.flush();
  assert.match(h.text(), /member_b/); assert.doesNotMatch(h.text(), /member_a/); h.unmount();
});

test('old mutation completion cannot invalidate a newer user read or reload after unmount', async () => {
  const readB = deferred(), mutation = deferred(); const h = fixture('page', { api: async (_method: string, path: string) => path.endsWith(B) ? readB.promise : detail(A) });
  await h.flush(); const profile = h.nodes((n: any) => n.type?.name === 'ProfileSection')[0];
  const pending = profile.props.act(() => mutation.promise, 'Saved'); await h.navigate(B); mutation.resolve(); await pending; await h.flush();
  readB.resolve(detail(B)); await h.flush(); assert.match(h.text(), /member_b/); assert.equal(h.calls.length, 2);
  const current = h.nodes((n: any) => n.type?.name === 'ProfileSection')[0], later = deferred();
  const late = current.props.act(() => later.promise); h.unmount(); later.resolve(); await late; assert.equal(h.calls.length, 2);
});

test('confirmed status and status readback fence earlier same-user reloads', async () => {
  const first = deferred(), second = deferred(); let reads = 0;
  const h = fixture('page', { api: async () => ++reads === 1 ? detail(A) : reads === 2 ? first.promise : second.promise });
  const profile = () => h.nodes((n: any) => n.type?.name === 'ProfileSection')[0];
  await h.flush(); await profile().props.act(async () => undefined); await h.flush();
  profile().props.onStatusCommitted('disabled'); await h.flush(); assert.equal(profile().props.d.profile.status, 'disabled');
  first.resolve(detail(A, 'active')); await h.flush(); assert.equal(profile().props.d.profile.status, 'disabled');
  await profile().props.act(async () => undefined); await h.flush();
  profile().props.onStatusReadback(detail(A, 'active')); await h.flush(); assert.equal(profile().props.d.profile.status, 'active');
  second.resolve(detail(A, 'disabled')); await h.flush(); assert.equal(profile().props.d.profile.status, 'active'); h.unmount();
});


test('unexpected native close during POST or status check reopens once; stale close events do nothing', async () => {
  const send = deferred(), read = deferred();
  const h = fixture('dialog', { api: (method: string) => method === 'POST' ? send.promise : read.promise });
  const nativeClose = () => h.nodes((n: any) => n.type === 'dialog')[0].props.onClose();
  await h.flush(); const pending = h.button('Suspend account').props.onClick(); await h.flush();
  h.node.close(); nativeClose(); assert.equal(h.node.open, true); assert.equal(h.shown(), 2);
  nativeClose(); assert.equal(h.shown(), 2); assert.equal(h.closed(), 0);
  send.reject({ uncertain: true, status: 0 }); await pending; await h.flush(); assert.equal(h.uncertain(), 1);
  const checking = h.button('Check status').props.onClick(); await h.flush();
  h.node.close(); nativeClose(); assert.equal(h.node.open, true); assert.equal(h.shown(), 3);
  read.resolve(detail(A, 'disabled')); await checking; await h.flush();
  h.node.close(); nativeClose(); assert.equal(h.shown(), 3); // Intentional success exit never reopens.
  h.runTimers(); h.unmount(); nativeClose(); assert.equal(h.shown(), 3); assert.equal(h.body.style.overflow, 'auto');
});

test('an idle native close cleans up instead of leaving an invisible mounted dialog', async () => {
  const h = fixture(); await h.flush(); h.node.close();
  h.nodes((n: any) => n.type === 'dialog')[0].props.onClose();
  assert.equal(h.closed(), 1); assert.equal(h.shown(), 1); h.unmount(); assert.equal(h.body.style.overflow, 'auto');
});

test('reopened uncertain confirmation is GET-only until a valid readback', async () => {
  const first = fixture('dialog', { api: async () => { throw { uncertain: true, status: 0 }; } });
  await first.flush(); const oldSubmit = first.button('Suspend account').props.onClick;
  await first.click('Suspend account'); await oldSubmit(); assert.equal(first.calls.length, 1);
  assert.equal(first.uncertain(), 1); await first.click('Cancel'); first.runTimers(); first.unmount();
  const reopened = fixture('dialog', { props: { initialCheckRequired: true } }); await reopened.flush();
  assert.match(reopened.text(), /result couldn’t be confirmed/);
  assert.equal(reopened.nodes((n: any) => n.type === 'button' && n.props.children === 'Suspend account').length, 0);
  await reopened.click('Check status'); assert.deepEqual(reopened.calls.map(c => c[0]), ['GET']);
  await reopened.click('Suspend account'); assert.deepEqual(reopened.calls.map(c => c[0]), ['GET', 'POST']); reopened.unmount();
});

test('the per-user parent retains uncertainty across sections and clears it only after readback or route change', async () => {
  const h = fixture('page'); await h.flush();
  const profile = () => h.nodes((n: any) => n.type?.name === 'ProfileSection')[0];
  profile().props.onStatusUncertain(); await h.flush(); assert.equal(profile().props.statusCheckRequired, true);
  await h.click('Security'); await h.click('Profile'); assert.equal(profile().props.statusCheckRequired, true);
  profile().props.onStatusReadback(detail(A)); await h.flush(); assert.equal(profile().props.statusCheckRequired, false);
  profile().props.onStatusUncertain(); await h.flush(); await h.navigate(B); assert.equal(profile().props.statusCheckRequired, false);
  h.unmount();
});

test('closing and reopening the profile confirmation carries the parent recovery requirement into the new dialog', async () => {
  const h = fixture('profile', { props: { statusCheckRequired: true } }); await h.flush(); await h.click('Suspend');
  let dialog = h.nodes((n: any) => n.type === 'status-dialog')[0]; assert.equal(dialog.props.initialCheckRequired, true);
  dialog.props.onClose(); await h.flush(); assert.equal(h.nodes((n: any) => n.type === 'status-dialog').length, 0);
  await h.click('Suspend'); dialog = h.nodes((n: any) => n.type === 'status-dialog')[0]; assert.equal(dialog.props.initialCheckRequired, true);
  assert.equal(h.calls.length, 0); h.unmount();
});

test('a null username does not block unrelated edits or leak into the profile patch', async () => {
  const d = { profile: { ...detail().profile, username: null } };
  const h = fixture('profile', { props: { d, can: (key: string) => key !== 'org.users.edit.username' } });
  await h.flush(); const inputs = h.nodes((n: any) => n.type === 'input');
  assert.equal(inputs[2].props.value, ''); assert.equal(inputs[2].props.disabled, true);
  assert.equal(h.button('Save changes').props.disabled, true);
  inputs[0].props.onChange({ target: { value: 'Updated member' } }); await h.flush();
  assert.equal(h.button('Save changes').props.disabled, false); await h.click('Save changes');
  assert.deepEqual(Object.keys(h.calls[0][2]), ['display_name']); h.unmount();
});

test('profile editing blocks clearing the only address or an assigned name', async () => {
  const h = fixture('profile', { props: { d: { profile: { ...detail().profile, username: null } } } });
  const edit = async (n: number, value: string) => {
    h.nodes((node: any) => node.type === 'input')[n].props.onChange({ target: { value } }); await h.flush();
  };
  await h.flush(); await edit(1, ''); assert.match(h.text(), /Set a username/); await h.click('Save changes');
  assert.equal(h.calls.length, 0); await edit(2, 'new-name'); await h.click('Save changes');
  assert.deepEqual(JSON.parse(JSON.stringify(h.calls[0][2])), { email: '', username: 'new-name' });
  await h.render({ d: detail() }); await edit(2, ''); assert.equal(h.button('Save changes').props.disabled, true);
  assert.match(h.text(), /cannot be removed/); h.unmount();
});

test('account details and status confirmation omit username punctuation without an alias', async () => {
  const target = { ...detail().profile, username: null };
  const page = fixture('page', { api: () => ({ profile: target }) });
  await page.flush(); assert.match(page.text(), /Sample member/); assert.doesNotMatch(page.text(), /·\s*member@example|@null/); page.unmount();
  const dialog = fixture('dialog', { props: { target } });
  await dialog.flush(); assert.match(dialog.text(), /member@example.test/); assert.doesNotMatch(dialog.text(), /@\s|@null/); dialog.unmount();
});

test('directory omits absent aliases and sends literal search terms, omitting whitespace-only filters', async () => {
  const user = { ...detail().profile, username: null, role: { label: 'Member' } };
  const h = fixture('users', { api: async () => ({ users: [user], total: 1 }) });
  await h.flush(); h.runTimers(); await h.flush();
  assert.match(h.text(), /Sample member/); assert.doesNotMatch(h.text(), /·\s*Member|@null/);
  for (const [entered, expected] of [[' a_b ', 'a_b'], ['a%b', 'a%b'], [' \t\u3000', null]]) {
    h.nodes((n: any) => n.type === 'input')[0].props.onChange({ target: { value: entered } });
    await h.flush(); h.runTimers(); await h.flush();
    assert.equal(new URL(h.calls.at(-1)[1], 'https://example.test').searchParams.get('query'), expected);
  }
  h.unmount();
});
