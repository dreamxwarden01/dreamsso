import { createHash, createHmac, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { bootstrapFingerprint } from '../../src/pqc/bootstrap.js';
import { canonicalDigest, canonicalJson } from '../../src/pqc/canonical.js';
import { LocalPublisher } from '../../src/pqc/localPublisher.js';
import { initialFloor, ManagedPeers, type ManagedPeer } from '../../src/pqc/managedPeers.js';
import { advanceReceiverFloor } from '../../src/pqc/policy.js';
import { PreparedRotationStore } from '../../src/pqc/preparedRotation.js';
import { generatePrivateSlot } from '../../src/pqc/privateStore.js';
import { InitialProvisioner, type InitialProvisioningRequest } from '../../src/pqc/provisioning.js';
import { RotationDriver } from '../../src/pqc/rotationDriver.js';
import { runtimeStatePaths } from '../../src/pqc/runtime.js';
import { validateRuntimeTrustConfig, type PeerPin, type RuntimeTrustConfig } from '../../src/pqc/runtimeConfig.js';
import { viewFor } from '../../src/pqc/scopedChallenge.js';
import { requiredSigningPurposes } from '../../src/pqc/serviceProfile.js';
import { publisherFixture, RotationFiles, signedAck } from '../pqc/rotation-fixtures.js';

const issuer = 'https://login.synthetic.invalid';
const peer = { issuer: 'account', origin: 'https://account.synthetic.invalid' };
const write = (file: string, bytes: string | Buffer) => {
  fs.writeFileSync(file, bytes, { flag: 'wx', mode: 0o600 });
  fs.writeFileSync(file + '.lock', '', { flag: 'wx', mode: 0o600 });
};

async function syntheticPin(id: string): Promise<PeerPin> {
  const slot = await generatePrivateSlot('directory');
  slot.privateDer.fill(0);
  return { issuer: id, origin: 'https://' + id + '.synthetic.invalid',
    anchor: { issuer: id, epoch: '1', publicKey: slot.publicJwk } };
}

// Exercise pending, suspended, retired and active states with independent fixture encodings. The production
// registry verifies them below, without invoking a platform-specific flock worker.
async function addRegistrations(directory: string, pins: RuntimeTrustConfig, key: Buffer, at: number, activeKid: string) {
  const mac = createHmac('sha256', key).update(canonicalJson({
    domain: 'scoped-peer/v2', store: pins.storeId, anchor: pins.ownAnchor,
  })).digest();
  const tag = (record: object) => createHmac('sha256', mac).update(canonicalJson(record)).digest('hex');
  try {
    for (const id of ['waiting', 'suspended', 'retired', 'active']) {
      const pin = await syntheticPin(id);
      const hash = createHash('sha256').update(id).digest('hex');
      const value: ManagedPeer = { pin, actor: 'fixture', createdAt: at, retiredBy: null, retiredAt: null,
        suspendedBy: null, floor: initialFloor(pin, issuer), signingKid: null, acceptance: null, staged: null };
      if (id === 'retired') {
        value.retiredBy = 'fixture';
        value.retiredAt = at;
      }
      if (id === 'active') {
        value.signingKid = activeKid;
        value.acceptance = canonicalDigest({ fixture: 'accepted', activeKid });
        value.floor = { ...value.floor, revision: '2', contentDigest: canonicalDigest({ fixture: 'remote', id }) };
      }
      if (id === 'suspended') {
        const prior = await syntheticPin(id);
        value.suspendedBy = 'fixture';
        value.trustGeneration = '2';
        value.accessGeneration = '2';
        value.previousRoots = [prior.anchor.publicKey.kid];
        value.lastRootChange = { at, by: 'fixture', previousFingerprint: bootstrapFingerprint(prior.anchor) };
        const witness = { generation: value.trustGeneration, root: pin.anchor.publicKey.kid };
        write(path.join(directory, 'scoped-root-' + hash + '.json'), canonicalJson({ ...witness,
          tag: tag({ domain: 'scoped-root/v1', issuer: id, origin: pin.origin, ...witness }) }));
      }
      const record = { generation: id === 'suspended' ? '2' : '0', value };
      write(path.join(directory, 'scoped-peer-' + hash + '.json'), canonicalJson({ ...record, tag: tag(record) }));
    }
    const registry = new ManagedPeers(directory, pins, key);
    try {
      if (registry.ids().length !== 4) throw new Error('unexpected_fixture_membership');
    } finally { await registry.close(); }
  } finally { mac.fill(0); }
}

/** Build a synthetic, isolated copy of a completed installation. The caller
 * provides an empty private temporary directory and owns its cleanup. */
export async function createKekFixture(root: string, key: Buffer): Promise<{ file: string; stateDirectory: string; issuer: string }> {
  const stat = fs.lstatSync(root);
  if (!path.isAbsolute(root) || !stat.isDirectory() || stat.uid !== process.getuid?.()
    || (stat.mode & 0o777) !== 0o700 || fs.readdirSync(root).length || key.length !== 32 || !key.some(Boolean))
    throw new Error('invalid_fixture_input');
  root = fs.realpathSync(root);
  const stateDirectory = path.join(root, 'state'), file = path.join(root, 'trust', 'pins.json');
  fs.mkdirSync(stateDirectory, { mode: 0o700 });
  fs.mkdirSync(path.dirname(file), { mode: 0o700 });
  const paths = runtimeStatePaths(stateDirectory, issuer);
  const sso = await publisherFixture(issuer, [peer.issuer]);
  const rp = await publisherFixture(peer.issuer, [issuer]);
  const rotation = new RotationFiles();
  const files = new Map<string, Buffer>();
  const sealing = { mode: 'aes-256-gcm', key } as const;
  const binding = { ...sso.binding, sealing };
  const baseline = { bootId: randomUUID(), monotonicMs: sso.clock.value.monotonicMs,
    wallTimeMs: sso.clock.value.wallTimeMs, rtcTimeMs: sso.clock.value.wallTimeMs };
  const request: InitialProvisioningRequest = { version: 1, issuer, origin: issuer, storeId: binding.storeId,
    operationId: randomUUID(), clockBaseline: baseline, peers: [peer], pqOnly: true, sealingMode: sealing.mode };
  const pins = validateRuntimeTrustConfig({ version: 1, issuer, storeId: binding.storeId,
    ownAnchor: sso.options.anchorPin.anchor, peers: [{ ...peer, anchor: rp.options.anchorPin.anchor }],
    privateSealing: sealing.mode, bootstrapAssurance: 'local-filesystem' });
  const provision = new InitialProvisioner({ directory: stateDirectory, sealing,
    sample: () => baseline, loadPins: () => pins,
    generateRoot: async () => ({ ...sso.root, privateDer: Buffer.from(sso.root.privateDer) }),
    io: {
      read: name => files.has(name) ? Buffer.from(files.get(name)!) : null,
      async compareAndSwap(name, expected, bytes) {
        if (expected !== null || files.has(name)) throw new Error('unexpected_fixture_write');
        files.set(name, Buffer.from(bytes));
      },
    },
  });
  try {
    await provision.prepareInitial(request);
    await provision.publishInitial(request, file, pins.bootstrapAssurance);
    const { storeId, origin, peers, pqOnly } = request;
    const planDigest = canonicalDigest({ issuer, storeId, origin, peers, pqOnly });
    write(path.join(stateDirectory, 'operator-initial-request.json'), canonicalJson({
      version: 1, service: 'sso', operationId: request.operationId, planDigest, request,
    }));
    fs.writeFileSync(file, canonicalJson(pins), { flag: 'wx', mode: 0o400 });

    // Use the actual installed bytes. Advancing this publisher must leave the
    // original prepared ciphertext and bootstrap receipts intact.
    sso.files.bytes?.fill(0);
    sso.files.bytes = Buffer.from(files.get(paths.purpose)!);
    const pub = new LocalPublisher({ ...sso.options, binding, inUsePurposes: () => requiredSigningPurposes('sso') });
    await rp.stage();
    const driver = new RotationDriver({ publisher: pub,
      prepared: new PreparedRotationStore(paths.rotation, binding, rotation),
      performReadiness: (_id, phase) => signedAck({ ...sso, pub }, rp, phase),
    });
    try {
      const purposes = [...requiredSigningPurposes('sso')];
      await driver.start({ operationId: randomUUID(), peers: [peer.issuer], purposes });
      for (let i = 0; i < 20; i++) {
        if ((await driver.advance())?.phase === 'complete') break;
      }
      if ((await driver.status())?.phase !== 'complete' || (await pub.inspectLocal()).reconciliation !== 'serve')
        throw new Error('incomplete_fixture_rotation');
      const { generation, value } = sso.floor.read();
      files.set(paths.publisher, Buffer.from(canonicalJson({ version: 1, ...sso.floor.binding, generation, value })));
      const receiver = paths.receiver(peer.issuer);
      const revokedKid = createHash('sha256').update('previously revoked synthetic key').digest('base64url');
      const snapshot = { ...await rp.pub.readPublic(), revokedKids: [revokedKid] };
      const frame = { version: 1, issuer: peer.issuer, storeId, kind: 'receiver-floor' };
      const original = Buffer.from(canonicalJson({ ...frame, generation: '1', value: advanceReceiverFloor(null, snapshot) }));
      files.set(receiver + '.v1-' + createHash('sha256').update(original).digest('hex'), original);
      const floor = advanceReceiverFloor(null, viewFor(snapshot, issuer));
      files.set(receiver, Buffer.from(canonicalJson({ ...frame, generation: '2', value: floor })));
      files.set(paths.purpose, sso.files.bytes);
      files.set(paths.rotation, rotation.bytes!);
      for (const [name, bytes] of files) write(name, bytes);
      const activeKid = (await pub.readPublic()).keys.find(k => k.state === 'active')!.publicKey.kid;
      await addRegistrations(stateDirectory, pins, key, baseline.wallTimeMs, activeKid);
      return { file, stateDirectory, issuer };
    } finally { await driver.close(); }
  } finally {
    provision.close();
    sso.close();
    rp.close();
    rotation.bytes?.fill(0);
    for (const bytes of files.values()) bytes.fill(0);
  }
}
