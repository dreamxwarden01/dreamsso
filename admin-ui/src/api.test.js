import test from 'node:test';
import assert from 'node:assert/strict';
import { getMe, listClients, createClient, updateClient, apiErrorMessage, beforeAuthBounce, getClientDelivery, recoverClientDelivery } from './api.js';

const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json; charset=utf-8' },
});
const tick = () => new Promise((resolve) => setImmediate(resolve));

function fixture(t, fetch) {
  t.mock.method(globalThis, 'fetch', fetch);
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'location');
  Object.defineProperty(globalThis, 'location', { configurable: true, value: {
    pathname: '/admin/clients/new', href: '', reload: t.mock.fn(),
  } });
  t.after(() => previous ? Object.defineProperty(globalThis, 'location', previous) : delete globalThis.location);
}

test('valid create uses canonical server ID and sends the synchronizer token', async (t) => {
  const calls = [];
  fixture(t, async (url, opts) => {
    calls.push({ url, opts });
    return url.endsWith('/me') ? json({ csrf: 'synthetic-csrf', sub: 'synthetic-sub' }) : json({ client: { client_id: 'canonical-id' } }, 201);
  });
  await getMe();
  assert.equal((await createClient({ client_id: 'INPUT' })).client.client_id, 'canonical-id');
  assert.equal(calls[1].opts.headers['x-csrf-token'], 'synthetic-csrf');
  assert.equal(calls[1].opts.credentials, 'same-origin');
});

test('422 field errors survive without converting a rejection into an uncertain save', async (t) => {
  fixture(t, async () => json({ errors: { jwks_uri: 'JWKS endpoint unreachable' } }, 422));
  await assert.rejects(createClient({}), (e) => {
    assert.equal(e.status, 422);
    assert.equal(e.data.errors.jwks_uri, 'JWKS endpoint unreachable');
    assert.equal(e.uncertain, false);
    return true;
  });
});

test('fetch rejection is typed and no mutation is retried automatically', async (t) => {
  let count = 0;
  fixture(t, async () => { count++; throw new TypeError('offline'); });
  await assert.rejects(createClient({}), (e) => e.code === 'network_error' && e.status === 0 && e.uncertain);
  assert.equal(count, 1);
});

test('deadline ends a hanging fetch and ignores late success', async (t) => {
  let finish;
  let signal;
  fixture(t, (_, opts) => { signal = opts.signal; return new Promise((resolve) => { finish = resolve; }); });
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const p = assert.rejects(createClient({}), (e) => e.code === 'request_timeout' && e.uncertain);
  t.mock.timers.tick(15_000);
  await p;
  assert.equal(signal.aborted, true);
  finish(json({ client: { client_id: 'late' } }, 201));
  await tick();
  assert.equal(location.href, '');
});

test('deadline includes a stalled response body and prevents late auth side effects', async (t) => {
  let finish;
  fixture(t, async () => ({ status: 403, ok: false, headers: new Headers({ 'content-type': 'application/json' }),
    json: () => new Promise((resolve) => { finish = resolve; }) }));
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const p = assert.rejects(createClient({}), (e) => e.code === 'request_timeout' && e.status === 403);
  await tick();
  t.mock.timers.tick(15_000);
  await p;
  finish({ error: 'step_up_required' });
  await tick();
  assert.equal(location.reload.mock.callCount(), 0);
});

test('malformed/HTML/wrong-shape success is uncertain, never a successful create', async (t) => {
  const replies = [new Response('<html>gateway</html>', { status: 201, headers: { 'content-type': 'text/html' } }),
    new Response('{', { status: 201, headers: { 'content-type': 'application/json' } }),
    json({}, 201), json({ client: {} }, 201), json({ client: { client_id: 'x' } }, 200),
    new Response(null, { status: 204 })];
  fixture(t, async () => replies.shift());
  while (replies.length) await assert.rejects(createClient({}), (e) => e.code === 'invalid_response' && e.uncertain);
});

test('Cloudflare challenge and ordinary 403 do not redirect to login', async (t) => {
  fixture(t, async () => new Response('<html>challenge</html>', { status: 403,
    headers: { 'content-type': 'text/html', 'cf-mitigated': 'challenge' } }));
  await assert.rejects(createClient({}), (e) => e.code === 'challenge_required' && !e.uncertain);
  t.mock.method(globalThis, 'fetch', async () => json({ error: 'permission_denied' }, 403));
  await assert.rejects(getMe(), (e) => e.code === 'permission_denied' && /permission/.test(apiErrorMessage(e)));
  assert.equal(location.href, '');
  assert.equal(location.reload.mock.callCount(), 0);
});

test('401 redirects to login with route; step-up keeps its existing verification bounce', async (t) => {
  fixture(t, async () => json({ error: 'unauthenticated' }, 401));
  await assert.rejects(getMe(), (e) => e.code === 'unauthenticated' && e.status === 401);
  assert.equal(location.href, '/admin/start-login?next=%2Fadmin%2Fclients%2Fnew');
  t.mock.method(globalThis, 'fetch', async () => json({ error: 'step_up_required' }, 403));
  await assert.rejects(createClient({}), (e) => e.code === 'step_up_required' && !e.uncertain);
  assert.equal(location.reload.mock.callCount(), 1);
});

test('read schema failures are visible and valid 204 updates remain supported', async (t) => {
  fixture(t, async () => json({}));
  await assert.rejects(getMe(), (e) => e.code === 'invalid_response' && !e.uncertain);
  await assert.rejects(listClients(), (e) => e.code === 'invalid_response' && !e.uncertain);
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
  assert.equal(await updateClient('x', {}), null);
});

test('5xx mutation failure may follow a commit and must not claim it was not saved', async (t) => {
  fixture(t, async () => json({ error: 'internal_error' }, 500));
  await assert.rejects(createClient({}), (e) => e.uncertain && /may already/.test(apiErrorMessage(e)));
});


test('unknown safe error codes stay diagnosable without reflecting arbitrary server text', () => {
  assert.match(apiErrorMessage({ code: 'key_not_ready', status: 422 }), /key_not_ready/);
  assert.doesNotMatch(apiErrorMessage({ code: 'https://example.invalid/?token=secret', status: 422 }), /token=secret/);
  assert.match(apiErrorMessage({ code: 'request_timeout', uncertain: true }), /timed out.*may already/);
});

test('RP recovery listeners run synchronously before auth navigation and failures cannot block it', async (t) => {
  fixture(t, async () => json({ error: 'unauthenticated' }, 401));
  const seen = [], contexts = [];
  const off = beforeAuthBounce((context) => { seen.push(location.href); contexts.push(context); });
  const fail = beforeAuthBounce(() => { throw new Error('storage unavailable'); });
  t.after(() => { off(); fail(); });
  await assert.rejects(createClient({}), (e) => e.code === 'unauthenticated');
  assert.deepEqual(seen, ['']);
  assert.deepEqual(contexts[0], { reason: 'unauthenticated', mutating: true, path: '/clients' });
  assert.match(location.href, /start-login/);
  location.href = '';
  t.mock.method(globalThis, 'fetch', async () => json({ error: 'step_up_required' }, 403));
  await assert.rejects(createClient({}), (e) => e.code === 'step_up_required');
  assert.equal(seen.length, 2);
  assert.deepEqual(contexts[1], { reason: 'step_up_required', mutating: true, path: '/clients' });
  assert.equal(location.reload.mock.callCount(), 1);
  off(); fail();
});

test('me requires stable authenticated subject before RP restoration is possible', async (t) => {
  fixture(t, async () => json({ csrf: 'synthetic' }));
  await assert.rejects(getMe(), (e) => e.code === 'invalid_response');
});

test('client list accepts older responses and only valid sign-out counts', async t => {
  const app = { client_id: 'app', name: 'App', hostname: 'app.invalid', redirect_paths: [], allowed_scopes: [] };
  fixture(t, async () => json({ clients: [app] }));
  assert.deepEqual((await listClients()).clients, [app]);
  app.failed_logouts = 2;
  assert.equal((await listClients()).clients[0].failed_logouts, 2);
  for (const bad of ['2', -1, 1.5, null]) {
    app.failed_logouts = bad;
    await assert.rejects(listClients(), e => e.code === 'invalid_response');
  }
});

const delivery = () => ({ state: 'ready', counts: { pending: 1, paused: 0, dead: 0, delivered: 4 }, last_outcome: null, can_recover: true });
const recovery = () => ({ logout_requeued: 1, role_snapshots: 2, role_superseded: 3, other_retained: 0 });
test('delivery APIs use encoded client paths, CSRF and the supplied idempotency key; responses expose aggregates only', async (t) => {
  const calls = [];
  fixture(t, async (url, opts) => {
    calls.push({ url, opts });
    if (url.endsWith('/me')) return json({ csrf: 'fixture-csrf', sub: 'actor' });
    return json({ delivery: { ...delivery(), payload: 'must not pass through' }, recovery: recovery(), subjects: ['private'] });
  });
  await getMe();
  assert.deepEqual(await getClientDelivery('app/one'), { delivery: delivery() });
  assert.equal(calls[1].url, '/admin/api/clients/app%2Fone/delivery');
  const requestId = '11111111-1111-4111-8111-111111111111';
  assert.deepEqual(await recoverClientDelivery('app/one', requestId), { delivery: delivery(), recovery: recovery() });
  assert.equal(calls[2].url, '/admin/api/clients/app%2Fone/delivery/recover');
  assert.equal(calls[2].opts.headers['x-csrf-token'], 'fixture-csrf');
  assert.deepEqual(JSON.parse(calls[2].opts.body), { request_id: requestId });
});
test('malformed delivery reads fail visibly; malformed recovery success is uncertain and never automatically retried', async (t) => {
  let calls = 0;
  fixture(t, async () => { calls++; return json({ delivery: delivery(), recovery: { ...recovery(), other_retained: '0' } }); });
  await assert.rejects(recoverClientDelivery('app', 'fixture'), (e) => e.code === 'invalid_response' && e.uncertain);
  assert.equal(calls, 1);
  t.mock.method(globalThis, 'fetch', async () => json({ delivery: { ...delivery(), counts: {} } }));
  await assert.rejects(getClientDelivery('app'), (e) => e.code === 'invalid_response' && !e.uncertain);
});

test('icon refresh, status and removal keep request identity and validate receipts', async t => {
  const { refreshClientIcon, getClientIconOperation, removeClientIcon } = await import('./api.js');
  const id = '00000000-0000-4000-8000-000000000001', calls = [];
  fixture(t, async (url, options) => {
    calls.push({ url, options });
    if (url.endsWith('/remove')) return json({ client: { client_id: 'app/name', icon_asset: null } });
    return json({ operation: { id, status: 'complete', results: [{ client_id: 'app/name', status: 'ready', error: null }] } }, options.method === 'POST' ? 202 : 200);
  });
  assert.equal((await refreshClientIcon('app/name', id)).id, id);
  assert.equal(calls[0].url, '/admin/api/clients/app%2Fname/icon/refresh');
  assert.deepEqual(JSON.parse(calls[0].options.body), { request_id: id });
  assert.equal((await getClientIconOperation(id)).status, 'complete');
  assert.equal((await removeClientIcon('app/name', id)).icon_asset, null);
  assert.equal(calls[2].options.headers.accept, 'application/json');
});

test('icon operations reject malformed success and never substitute an unrelated removal receipt', async t => {
  const { refreshClientIcon, removeClientIcon } = await import('./api.js');
  fixture(t, async () => json({ operation: { id: 'wrong', status: 'complete', results: [{ client_id: 'app', status: 'queued' }] } }, 202));
  await assert.rejects(refreshClientIcon('app', 'request'), e => e.code === 'invalid_response' && e.uncertain);
  fixture(t, async () => json({ client: { client_id: 'other', icon_asset: null } }));
  await assert.rejects(removeClientIcon('app', 'request'), e => e.code === 'invalid_response' && e.uncertain);
});

test('completed refresh200 and remove replay carrying a newer icon are valid current results', async t => {
  const { refreshClientIcon, removeClientIcon } = await import('./api.js');
  const id='00000000-0000-4000-8000-000000000001', asset='a'.repeat(64)+'.webp';
  fixture(t, async url => url.endsWith('/refresh') ? json({operation:{id,status:'complete',results:[{client_id:'app',status:'ready',error:null}]}})
    : json({client:{client_id:'app',icon_asset:asset}}));
  assert.equal((await refreshClientIcon('app',id)).status,'complete');
  assert.equal((await removeClientIcon('app',id)).icon_asset,asset);
});

test('uncertain removal retries keep one intent; Cancel then Refresh then a new Remove uses a new intent', async t => {
  const { removeClientIcon } = await import('./api.js');
  const { iconRemovalIntent } = await import('./clientIcons.js');
  let sequence=0, lose=true, currentAsset='a'.repeat(64)+'.webp'; const applied=new Set(), calls=[];
  const uuid=()=>`00000000-0000-4000-8000-${String(++sequence).padStart(12,'0')}`;
  fixture(t, async (_url, options) => {
    const requestId=JSON.parse(options.body).request_id; calls.push(requestId);
    if (!applied.has(requestId)) {applied.add(requestId);currentAsset=null;}
    if(lose){lose=false;throw new TypeError('lost committed removal');}
    return json({client:{client_id:'app',icon_asset:currentAsset}});
  });
  let intent=iconRemovalIntent(null,{newConfirmation:true,uuid});
  await assert.rejects(removeClientIcon('app',intent),e=>e.uncertain);
  assert.equal(iconRemovalIntent(intent,{uuid}),intent); // Retry inside this confirmation keeps its receipt.
  currentAsset='b'.repeat(64)+'.webp'; // A later explicit refresh installed new artwork after Cancel.
  const next=iconRemovalIntent(intent,{newConfirmation:true,uuid}); assert.notEqual(next,intent);
  assert.equal((await removeClientIcon('app',next)).icon_asset,null);
  assert.deepEqual(calls,[intent,next]); assert.equal(applied.size,2);
});

test('directory review and refresh use same-origin CSRF and reject substituted identities', async t => {
  const {reviewClientDirectory,refreshClientDirectory} = await import('./api.js');
  const calls=[];
  const peer={issuer:'sample',origin:'https://app.invalid',anchorEpoch:'1',state:'active',managed:true,
    fingerprint:'f'.repeat(64),ready:true};
  let current=peer;
  fixture(t, async (path,opts) => {
    if (path.endsWith('/me')) return json({csrf:'fixture',sub:'sample-user'});
    calls.push([path,opts]);
    if (path.endsWith('/review')) {
      const {issuer,origin,anchorEpoch,fingerprint} = current;
      return json({issuer,origin,anchorEpoch,fingerprint,ticket:'z'.repeat(43)});
    }
    return json({peer:current});
  });
  await getMe();
  const input={client_id:'sample',hostname:'app.invalid',directory:{mode:'uri',jwks_uri:'https://app.invalid/root'}};
  assert.equal((await reviewClientDirectory(input)).issuer, 'sample');
  assert.equal((await refreshClientDirectory('sample')).fingerprint,peer.fingerprint);
  assert.deepEqual(calls.map(([p])=>p),['/admin/api/clients/directory/review','/admin/api/clients/sample/directory/refresh']);
  for (const [,opts] of calls) {
    assert.equal(opts.method,'POST');
    assert.equal(opts.credentials,'same-origin');
    assert.equal(opts.headers['x-csrf-token'],'fixture');
  }
  current={...peer,issuer:'different'};
  await assert.rejects(reviewClientDirectory(input),{code:'invalid_response'});
  await assert.rejects(refreshClientDirectory('sample'),{code:'invalid_response'});
});

test('offline paste registers directly without a review ticket or extra request', async t=>{
  const client = {client_id:'sample',hostname:'app.local',name:'Sample'};
  const directory = {mode:'paste', jwks:{keys:[{kty:'AKP',alg:'ML-DSA-87',pub:'A'.repeat(3456)}]}};
  const peer = {issuer:'sample',origin:'https://app.local',anchorEpoch:'1',state:'active',managed:true,
    fingerprint:'f'.repeat(64),ready:false};
  const calls=[];
  fixture(t,async(path,opts)=>{
    if (path.endsWith('/me')) return json({csrf:'fixture',sub:'sample-user'});
    calls.push([path, opts.method,JSON.parse(opts.body)]);
    return json({client, peer},201);
  });
  await getMe();
  const body = {...client,directory};
  assert.deepEqual(await createClient(body),{client,peer});
  assert.deepEqual(calls,[['/admin/api/clients','POST',body]]);
});

test('accept a confirmed pending identity separately from OAuth registration, never reuse a delete for a registered client',async t=>{
  const {deletePendingDirectory} = await import('./api.js');
  const peer={issuer:'sample',origin:'https://app.invalid',anchorEpoch:'1',state:'active',managed:true,
    fingerprint:'f'.repeat(64),ready:false};
  let current=peer,deleted=false;
  fixture(t, async(path,opts)=>{
    if(opts.method==='DELETE'){
      assert.equal(path,'/admin/api/clients/sample');
      assert.deepEqual(JSON.parse(opts.body),{pending:true}); deleted=true;
      return new Response(null,{status:204});
    }
    return json({pending:true,peer:current},202);
  });
  assert.equal((await createClient({client_id:'sample'})).pending,true);
  current={...peer,managed:false};
  await assert.rejects(createClient({client_id:'sample'}),{code:'invalid_response'});
  await deletePendingDirectory('sample');
  assert.equal(deleted,true);
});

test('discarded directory reviews cannot redirect a newer form into verification', async t=>{
  const { reviewClientDirectory } = await import('./api.js');
  let relevant=true, send;
  fixture(t, () => new Promise(resolve => {send=resolve;}));
  const request = reviewClientDirectory({client_id:'sample'}, () => relevant);
  relevant=false;
  send(json({error:'step_up_required'},403));
  await assert.rejects(request,{code:'obsolete_review'});
  assert.equal(location.reload.mock.callCount(),0);
  assert.equal(location.href,'');
});

test('a pinned registration, refresh and enable can outlive the ordinary registration deadline',async t=>{
  const {refreshClientDirectory,enableClient} = await import('./api.js');
  const requests=[];
  fixture(t,(_url,opts)=>new Promise(()=>requests.push(opts.signal)));
  t.mock.timers.enable({apis:['setTimeout']});
  const checks=[createClient({client_id:'sample'},{pinned:true}),createClient({directory:{}}),
    refreshClientDirectory('sample'),enableClient('sample')].map(operation=>assert.rejects(operation,{code:'request_timeout'}));
  t.mock.timers.tick(44_999);
  assert.equal(requests.length,4);
  assert.ok(requests.every(signal=>!signal.aborted));
  t.mock.timers.tick(1);await Promise.all(checks);
  assert.ok(requests.every(signal=>signal.aborted));
});

test('replacing a root sends only the reviewed source, previous fingerprint and exact confirmation',async t=>{
  const {reviewReplacement,replaceClientRoot}=await import('./api.js');
  const peer={issuer:'client',origin:'https://client.local',managed:false,state:'suspended',
    ready:false,fingerprint:'a'.repeat(64),anchorEpoch:'1'};
  const uri=peer.origin+'/key', fingerprint='b'.repeat(64);
  const preview={issuer:peer.issuer,origin:peer.origin,anchorEpoch:'2',ticket:'x'.repeat(43),fingerprint};
  const calls=[];let reply={peer:{...peer,anchorEpoch:'2',fingerprint}};
  fixture(t,async (url,options)=>{
    if(url.endsWith('/me'))return json({csrf:'synchronized',sub:'fixture'});
    assert.equal(options.headers['x-csrf-token'],'synchronized');
    calls.push([url,JSON.parse(options.body)]);
    return json(url.endsWith('/review')?preview:reply);
  });
  await getMe();
  const reviewed=await reviewReplacement(peer,uri);
  const body={mode:'recovery',expectedFingerprint:peer.fingerprint,confirmFingerprint:fingerprint,
    confirmClientId:peer.issuer,directory:{mode:'uri',jwks_uri:uri,ticket:reviewed.ticket}};
  assert.equal((await replaceClientRoot(peer,body)).fingerprint,fingerprint);
  assert.deepEqual(calls,[['/admin/api/clients/client/directory/review',{jwks_uri:uri,expectedFingerprint:peer.fingerprint}],
    ['/admin/api/clients/client/directory/replace',body]]);
  for (const patch of [{state:'removed'},{fingerprint:peer.fingerprint},{issuer:'unrelated'},{origin:'https://changed.local'},{ready:true}]){
    reply={peer:{...peer,fingerprint,...patch}};
    await assert.rejects(replaceClientRoot(peer,body),{code:'invalid_response',uncertain:true});
  }
});

test('emergency revocation requires a matching operation and a retired key to have disappeared from verification',async t=>{
  const {revokeSigningKey}=await import('./api.js');
  const id='approved',kid='x'.repeat(43),replacement='y'.repeat(43);
  const good={profile:'pq',directoryRoot:{issuer:'https://sso.invalid',fingerprint:'a'.repeat(64),
    epoch:'1',algorithm:'ML-DSA-87',jwks_uri:'https://sso.invalid/pq-directory/v2/jwks'},
    keys:[{kid:replacement,status:'active'}],rollout:{operationId:id,emergencyKid:kid,kid:replacement,
      startedAtWallMs:1000,deadlineWallMs:2000,complete:false,peers:[]}};
  let response=good,calls=0;
  fixture(t,async(url,options)=>{
    if(url.endsWith('/me'))return json({csrf:'synchronized',sub:'fixture'});
    assert.equal(url,'/admin/api/keys/revoke');calls++;
    assert.equal(options.method,'POST');
    assert.equal(options.headers['x-csrf-token'],'synchronized');
    assert.deepEqual(JSON.parse(options.body),{operation_id:id,kid,confirm:kid});
    return json(response,202);
  });
  await getMe();
  await revokeSigningKey(id,kid,kid);
  for (const patch of [{rollout:null},{rollout:{...good.rollout,operationId:'other'}},
    {rollout:{...good.rollout,emergencyKid:replacement}},{keys:[{kid,status:'retiring'}]}]){
    response={...good,...patch};
    await assert.rejects(revokeSigningKey(id,kid,kid),{code:'invalid_response',uncertain:true});
  }
  assert.equal(calls,5);
});
