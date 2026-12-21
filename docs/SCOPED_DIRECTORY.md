# Scoped signing directories

Use the [administrator flow](ADMIN_DIRECTORY.md) for new applications. Existing
operator installations retain the [static roster](PQ_PEERS.md). Directory
protocol versions and signed back-channel event versions are separate.

## Implementing a client

1. Allocate a unique client ID and a stable HTTPS origin. IDs are lowercase
   alphanumeric with optional internal hyphens or underscores. Avoid reserved
   routes such as `new` and JavaScript prototype names. Keep development and
   production identities separate.
2. Give the application its own persistent directory signing identity. Pin
   the issuer's existing directory root and origin at the RP. Never trust a
   key from an unauthenticated request, token header or arbitrary redirect.
   Use a trusted host clock and follow the deployment’s mTLS setting. Start the isolated directory
   listener before opening business endpoints.
3. Serve the public directory root at `GET /pq-directory/v2/jwks`. Return
   `issuer` (the client ID), `anchor_epoch` (initially the string `1`) and
   `keys` containing one public ML-DSA-87 JWK. The `kid` is the base64url
   SHA-256 thumbprint over the canonical `alg`, `kty` and `pub` fields.
   Never export any private field. The public root is distinct from the
   rotating business JWKS at `GET /pq-directory/v1/jwks`. The latter remains
   the discovery address and exposes only active and retiring ML-DSA-65 keys.
4. Use the original protected POST routes below. The media type and signed
   message type select the protocol. Keep legacy and scoped message types
   separate. In particular, the path segment v1 does not select a weaker
   signing algorithm.
5. Register the RP and pin its root in DreamSSO. Paste works before the
   RP listener starts. Fetch contacts only the HTTPS root resource.
   Complete the RP's staged and active key checks. After the registration
   commits, SSO verifies the pinned directory and active readiness in the
   background. First use can join this check. Queued events wait for success.
   The active responder must support client assertions, event envelopes,
   event receipts and access-state queries. Confirm role synchronization and
   a real login after commissioning. Admin registration does not require
   rotating another application's key. The built-in Account service has a
   separate purpose set.

The shared implementation is under `src/pqc`. Use the codec and signed test
fixtures as the wire reference. Do not reconstruct canonical values with
an ordinary JSON serializer.

## Directory and readiness messages

| Exchange | Path | Scoped profile |
|---|---|---|
| Challenge | POST /pq-directory/v1/challenge | application/jose, ML-DSA-87, `pq-directory-request-v2+jwt` |
| Directory reply | Same transaction | application/jose, ML-DSA-87, `pq-directory-v2+jwt` |
| Readiness | POST /pq-directory/v1/readiness | application/jose, ML-DSA-65, `pq-key-readiness-request-v2+jwt` |
| Readiness reply | Same transaction | application/jose, ML-DSA-65, `pq-key-readiness-reply-v2+jwt` |

The signed challenge binds version 2, requester (`iss`), recipient (`aud`),
a single-use 32-byte random nonce encoded as base64url and issue time in
seconds. The receiver checks the exact trusted requester's root, time window
and nonce. A claimed requester or a certificate from the same CA alone is
insufficient. External self-requests are refused.

The server derives a single-recipient snapshot from the committed signing
ring. Each reply carries exactly one policy for its audience. Its revision
is the source revision plus one, so a strict existing receiver can advance
past the previous full-view revision. The canonical digest is domain-separated
using `dreamsso/pair/v2`. All signed readiness proofs bind the correct
direction, phase, key, serving instance and snapshot digest. A new acceptance
cannot use a staged responder key. A missing, stale or weaker proof fails.
The cap on a single response still applies.

## Signed request accounting

Use the matching HTTP handler, runtime and scoped links from the same release.
The service limits aggregate work before verification. Only an authenticated
request can use a peer's signed request allowance. Challenges and readiness
share the same scoped allowance for that peer.

If a custom adapter wraps `answerScopedChallenge` or `answerReadiness`, forward
the second argument (`admit`) to the runtime. Call it exactly once with the
verified requester after validation and before signing a response. Propagate
any error to the handler. Missing admission prevents a successful response.
The wire format and the legacy JSON challenge remain unchanged.

Legacy JSON challenges are available only for the original active static
peers. All unsigned requests share one anonymous reply allowance, regardless
of the requester name. By default they can use up to 30 of the 120 v1
replies per minute. They never consume a verified peer's allowance or the
v2 reply budget. A custom limit caps the anonymous share at the smaller of
one peer's allowance and half the v1 total, rounded down with a minimum of
one. A single available slot is first come, first served.

## Rollout and storage

The service verifies a scoped response under the existing independent root
before advancing a strict static receiver. The original receiver file is
checkpointed before the durable compare-and-swap. An unsuccessful probe does
not select a different algorithm. Static v1 challenges still work for existing
operator clients while they roll forward. Web-enrolled identities cannot
request or enter that old roster. Never restore an older application image
over a directory that has already advanced to v2 without a reviewed recovery
procedure. Preserve the monotonic receiver state and revocations.

The original eight-entry file remains the bootstrap and compatibility roster.
New web-managed RPs do not consume its slots. Each has an authenticated
`scoped-peer-*.json` record under the SSO private state directory containing
its approved public identity, receiving floor, lifecycle and signing evidence.
Back up the **whole** directory, including legacy checkpoints, alongside its
binding and application database. Keep one authoritative writer per store.
Use a local filesystem supporting the existing lock, atomic rename and fsync
requirements. Never delete a retired record or manually edit peer files.

Include the authenticated root-generation records (`scoped-root-*.json`)
and the original static bindings in the backup. Keep the key-encryption key
recoverable separately. Switching an RP's directory root and rotating SSO's
business signing key are separate operations. A signer rollout cannot change
an RP's pinned identity. See [Admin registration](ADMIN_DIRECTORY.md) for
the root replacement and recovery procedures.

## SSO signing key rotation

For an initialized SSO with strict `pq_only` policies, the server publishes
a new active ML-DSA-65 verification key locally. An active public key can
answer readiness challenges. Each RP still needs a fresh signed proof for
the exact publication, key and peer before SSO uses it to sign business
messages for that RP. Both static and Admin registrations use this rule.
A healthy app can switch while another is unreachable.

- **Current** means SSO has switched signing for this RP.
- **Waiting** means the RP can still use the previous signing key. This
  overlap lasts at most 24 hours from the start of the rollout. A restart
  preserves the deadline. Signing checks enforce it even if the scheduler
  has not yet completed cleanup.
- **Paused** means SSO cannot issue new signatures for this RP. A fresh
  successful check restores signing with the current key. Paused apps
  remain eligible for retry and do not hold up retirement of the old key.
- **Inactive** apps have no pending switch, for example a suspended or
  newly registered RP that has never activated.

The scheduler checks up to four due apps per pass. Retry delays grow from
5 seconds to a maximum of 60 seconds. Network latency and other queued
checks can add to this delay. Retry hints are local to each process.
Issuance decisions and the deadline survive restarts. The current operation
can be retried with its original UUID. Replays of the preceding 64 operations
are refused. Use a new UUID for every new decision. Check the per-app
status even after an operation completes.

As soon as no RP needs an old signing key, or when the overlap ends, SSO
can finish the rollout without waiting for another network call. The old
private slot is removed at retirement. Its public key remains available
for verification for **at least another 24 hours**, measured from retirement.
Up to four keys can be published together. At capacity a normal rotation
must wait for a retiring public key to become eligible for pruning.

### Emergency revocation

Select the exact compromised active or retiring **business** key. The local
commit removes the selected key, records its revocation and immediately
prevents SSO from issuing with it, without waiting for any RP. A compromised
key receives no overlap or retention period. Revocation frees its ring slot,
so even a full four-key ring can accept the replacement. The independent
limit of 32 permanent revocation records still applies. Never erase these
records or reset trust floors to free space.

If an unaffected current key is already available during a rollout, SSO
keeps it. Revoking only a retiring key also preserves the current signer.
Otherwise SSO publishes a fresh key. Another emergency during an overlap
does not extend the original deadline for an older unaffected key. An RP
that depended on the revoked key must prove readiness for the current key
before issuance resumes.

**Remote verification is not instantaneous.** Each RP learns of revocation
through a fresh authenticated directory response. The shared client normally
refreshes on use after two minutes. If that refresh fails it can use the
original lease for at most ten minutes from the original challenge, subject
to the clock and persisted trust floor. An expired lease cannot authorize
verification. Revocation does not forcibly terminate all existing sessions.
Include session handling and confirmation of peer updates in incident recovery.

For in-process consumers, `sessionPolicy(issuer).metadata` on the resolved
policy includes `directoryAgeMs` and `leaseRemainingMs`. Both are sampled
from the runtime's monotonic clock. Age starts when the original challenge
was sent, so it includes network time. Cache hits and failed refreshes do
not restart the lease. A new proof can renew it even at the same revision.

If caching a snapshot, start a suspend-aware monotonic timer **before**
calling `sessionPolicy` and cap its lifetime at the smaller of the local TTL
and `leaseRemainingMs`. Discard expired snapshots and those from another
boot. These fields are point-in-time observations. Keep calling
`assertCurrent()` for admission, as the policy may change earlier.
Only the local API gains these fields. Session evidence and wire messages
keep their existing formats.

### Compatibility

The initial provisioning exchange, RP-owned rotations, and legacy deployment
procedures still use their coordinated staged and active acknowledgements.
Complete any earlier coordinated operation before starting independent SSO
rotation. Keep the authenticated publisher state, root records and receiver
floors together when upgrading. An older build may reject the new state.


### Upgrade checks

1. Confirm a single active SSO signing key, no staged key and no pending
   earlier rotation using the operator's read-only status commands. Resolve
   any earlier coordinated operation before relying on the new controls.
   During initial setup or a legacy coordinated rollout, the console
   withholds revocation and conflicting state changes return HTTP 409.
   If an incident interrupts that older workflow, keep business issuance
   quiesced and reconcile the operator state. Do not discard pending records.
2. Preserve a consistent recovery set of bindings, directory state and
   application data with the existing sealing material held separately.
   Enforce a single writer, and verify backups before state changes. The
   additive session table alone does not convert signing state. An ordinary
   disable, a root replacement or a rotation can persist records an earlier
   image cannot read. After that point use a compatible forward repair.
   Never deploy the old image alone or restore a stale trust floor.
3. After release check service health, the migration receipt, the issuer
   fingerprint and each active application's current direction and policy.
   Do not start a real rotation or replace a root as a deployment smoke test.
