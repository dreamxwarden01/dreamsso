# Operator-managed directory membership

For normal registration use [Admin → Clients](ADMIN_DIRECTORY.md). Its
[scoped protocol](SCOPED_DIRECTORY.md) keeps new identities in individual
records outside the original static roster. This document describes the
separate offline procedure for the static roster.

Use [PQ installation](PQ_INSTALL.md) for a new issuer and its Account console.
Keep the original deployment's public trust records and private state. A new
client gets its own issuer, store ID, ML-DSA-87 directory root and ML-DSA-65
operational keys. OAuth registration alone cannot establish trust.

## Integration contract

- Give the RP a unique lowercase client ID (letters, numbers, internal hyphens
  and underscores, up to 64 characters). Use its bare HTTPS origin on port 443.
  Use separate names, stores, certificates and admission records per environment.
- Pin the SSO issuer and its existing directory anchor at the RP. Point the
  RP's only peer at SSO. Set protocol 2 in both directions. Do not select keys
  from an untrusted JWKS response or from a request parameter.
- Implement the authenticated challenge and readiness exchanges at
  `/pq-directory/v1/challenge` and `/pq-directory/v1/readiness`. Use the deployment’s
  HTTPS and optional mTLS settings for those exchanges. Keep clock readiness
  and migration admission enforced throughout. The operational RP key needs
  client assertions, event envelopes and receipts, access-state queries and
  readiness. Validate SSO tokens, access-state replies and event receipts
  against the pinned directory. The Account console has its own purpose set.
- In a PQ deployment the discovery JWKS path is `/pq-directory/v1/jwks`.
  Legacy registration keys are separate. The admin page shows the pinned root
  fingerprint and locally observed trust state. A registration snapshot can
  outlive an operational key and cannot override a PQ policy.

## Add a peer

1. Use a maintenance window. Back up the serving stores, floors, root-owned
   trust files, admission records and corresponding database state. Confirm
   there is no prepared or running rotation. Stop business processes before
   changing membership. Use one operator at a time. Keep independent recovery
   access and a verified record of every original pin.
2. In the **new RP only**, run the installation's prepare step with
   `initial.pqOnly=true`. Confirm its returned fingerprint and the existing
   SSO fingerprint on the trusted management channel. Install the RP pins and
   publish the new RP's initial state. Never rerun SSO provisioning.
3. On SSO obtain the current publisher generation and digest with
   `node dist/pqcOperator.js` and the `local-status` command. Append exactly
   one peer record to the original root-controlled trust file. Do not reorder
   existing records. Add its ID to `SSO_BACKCHANNEL_V2_CLIENTS`. An external
   operator installs pins, the application only reads them.
4. Use a new UUID v4 for the held maintenance operation. The root-owned
   admission file must match `PQC_MIGRATION_OPERATION` and be in `attest`.
   From the SSO image, using its service identity, volumes and environment,
   run `node dist/scripts/pqc-peer.js`. Send one canonical JSON object on stdin.
   Use the following fields. Include no password, token or private material.

   | Field | Value |
   |---|---|
   | version | 1 |
   | operationId | UUID of the held operation |
   | change | add |
   | peer | RP client ID |
   | origin | Exact HTTPS origin |
   | fingerprint | Independently verified 64-character lowercase directory fingerprint |
   | expectedGeneration | Current publisher generation as a decimal string |
   | expectedDigest | Current publisher file digest from local-status |
   | businessQuiesced | true |

   A new receiver floor is written before the publisher update. If the response
   is lost, rerun the exact request while still held. A changed generation,
   different pin, missing floor or concurrent rotation needs investigation.
   Never reset the trust files to make a retry succeed.
5. Restart the directory listeners under the held record. Refresh local status.
   The append preserves existing issuance. It gives the new RP no usable
   business signature until activation. For a strict, initialized SSO,
   start the RP's own rotation and the SSO rollout. Existing peers switch
   independently, and the new RP must give an active proof before receiving
   signatures. The [SSO rollout](SCOPED_DIRECTORY.md#sso-signing-key-rotation)
   differs from the initial two-service installation. Do not bypass a held
   operation's final checks. Other RPs do not rotate their own keys.
6. Verify the full active roster, protocol selection and signed canary receipts.
   Release the business gate only after verification. In the SSO admin page
   create the client with the exact ID and hostname. Saving validates the local active
   binding and hostname. Use **Refresh keys** for a signed readiness check.
   Complete the RP installer and confirm its signed role synchronization, access
   state and login. Run full role-catalog comparison only after the RP has
   published a catalog. Held attestation checks the configured roster against
   the pins and requires every active non-Account catalog. A new, still-empty
   RP cannot yet supply a comparison against a registered catalog.

## Suspend, resume or retire

For a static, strict v2 RP you can use the same **Disable**, **Enable** and
[Replace root](ROOT_TRANSITION.md) controls as an Admin registration.
Disabling clears issuance. Re-enabling requires a fresh proof before signing.
The original static file continues to bind deployment membership, and the
authenticated overlay holds the current signing identity. Retain both.
An offline roster operation checks the original deployment fingerprint.
Admin displays the current effective root, which can differ after a replacement.
The built-in Account client remains protected.

### Offline membership changes

Disable the OAuth client first. This blocks application access while retaining
its registration. For a static membership change, use the same offline procedure,
matching identity and admission controls with a fresh operation and current
generation and digest. Keep the trust file unchanged.

- `suspend` blocks the active identity, clears issuance and excludes the peer
  from future rotations. It does not erase existing revocations or floors.
- `resume` reopens the directory exchange for a suspended identity. Complete
  rotation and signed verification before enabling the OAuth client again.
- `remove` permanently retires a suspended identity. After an accepted release
  the disabled OAuth registration can be deleted separately. This last step
  deletes its grants. Retired IDs and anchors cannot be used again.

The original static roster holds at most eight identities including Account and
suspended or retired entries. Retired entries remain as rollback protection.
Once a static identity has a managed overlay (even after an ordinary
disable), its original origin and roster slot stay reserved. The offline
tool checks all overlay bindings before any membership change. Removing
or editing the original trust-file entry prevents startup. For a new root
on the same hostname use **Replace root** with the original client ID.
A retired static origin without an overlay may be reused by the operator
with a new ID and verified root. Preserve
the original pins and v2 inventory, including historical entries. Do not
delete rows manually from the directory to recover capacity.
