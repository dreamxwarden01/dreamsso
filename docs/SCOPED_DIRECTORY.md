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
   Complete the RP's staged and active key checks. The first business exchange
   verifies the pinned directory and active readiness before allowing use.
   The active responder must support client assertions, event envelopes,
   event receipts and access-state queries. Confirm role synchronization and
   a real login after commissioning. No other application's key must rotate
   to admit the new client.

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

## Rollout and storage

The service verifies a scoped response under the existing independent root
before advancing a strict static receiver. The original receiver file is
checkpointed before the durable compare-and-swap. An unsuccessful probe does
not select a different algorithm. New rotations check compatible active
readiness before staging. Static v1 challenges still work for existing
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

For a normal key rotation the issuer checks new peers in bounded batches.
Inactive and not-yet-activated peers have no signing pointer. A required
active peer that is unreachable holds the barrier, with progress preserved
for retry. Disable a decommissioned client before retirement. The signing
ring retains its four-key bound. Old private material leaves the live store
when issuance has moved. Retiring public keys become eligible for pruning
after 24 hours. Compromise revocations and trust floors survive ordinary
cleanup.
