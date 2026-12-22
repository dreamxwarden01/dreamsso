# New DreamSSO and Account installation with directory signing

Use this path for a **new** identity provider and a new Account service. It starts with ML-DSA-87 directory roots, ML-DSA-65 application signatures and v2 events. The installation creates no Ed25519 client key or signing row. Existing deployments keep their selected configuration. Do not re-provision an existing store, clear trust floors or point the installer at an existing tenant.

## Prepare the two services

1. Use the Linux production builds with a real build revision. Prepare a dedicated PostgreSQL database using the [role bootstrap and explicit migration job](POSTGRES_ROLES.md) before starting the installer. Use `DREAMSSO_DB_MODE=split` and only the runtime URL in the service. For a legacy single-role installation apply `db/schema.sql` to the empty database and run the explicit legacy migrations first. Supply the normal Redis configuration. Account needs persistent Redis 7.2+ with AOF and the [v2 logout permissions](../account/README.md).
2. Set `PQC_FRESH_INSTALL=1` and `PQC_REQUIRED=1` on **both** services and their operator processes. Give each service its own empty `PQC_STATE_DIRECTORY` (default `/private-pq`, service-owned mode 0700) and `PQC_TRUST_FILE` (default `/pq-trust/anchors.json`, root-owned mode 0444). Never share, mount or copy the other service's private state. Provide the current boot's host clock proof through `PQC_HOST_TIME_READY_FILE` ending in `ready.json`.
3. Use separate root-controlled admission directories for the two services, mounted read-only. Set `PQC_MIGRATION_OPERATION` to the installation UUID v4 and `PQC_MIGRATION_FILE` to the local admission file (default `/pq-migration/admission.json`). Begin with a canonical JSON record containing `version: 1`, the matching `operationId` and `phase: "attest"`. Use root-owned regular files with no write bits and no additional links, under a root-owned directory with no group or other write access. Publish changes by atomic replacement. The admission reader expects sorted keys, no whitespace or trailing newline.
4. Use matching HTTPS origins with no trailing slashes. Keep the two setup surfaces private. Allow authenticated inter-service POSTs to `/pq-directory/v1/challenge` and `/pq-directory/v1/readiness` in both directions, including before business release. Keep the existing mTLS checks at the edge.

| Service | Required configuration for this path |
|---|---|
| SSO | `ISSUER`, `ACCOUNT_PORTAL_URL`, `DATABASE_URL`, `REDIS_URL`, a new stable 32-byte hex `KEY_ENCRYPTION_KEY`, `SSO_BACKCHANNEL_V2_CLIENTS=account`, and a writable private `SETUP_TOKEN_FILE` path. Set normal WebAuthn RP ID and origins for the deployment. |
| Account | `PUBLIC_URL` matching the SSO Account origin, `SSO_ISSUER` matching the SSO issuer, `OIDC_CLIENT_ID=account`, `OIDC_REDIRECT_URI` equal to the Account origin plus `/auth/callback`, `SSO_BACKCHANNEL_PROTOCOL=2`, `REDIS_URL` and a private service-owned directory (0700) for the installation binding. Use an absolute `MTLS_STATE_FILE` path there, or keep the default `.mtls.json` in a private working directory. The seal lives beside that path even on installations without a certificate. Leave `SSO_INTERNAL` unset or equal to the issuer. Leave `OIDC_CLIENT_PRIVATE_STORE_FILE` unset. |

## Optional mTLS setup

If the edge accepts normal HTTPS, skip this section. Each service follows its own outbound mTLS setting. If the edge requires client certificates, configure them before exchanging signed messages. An enabled but unusable identity stops outbound requests. The service still verifies the HTTPS server certificate and directory signatures in both modes.

With the application listeners stopped, run the following commands once in **each** service's own image, using its normal UID, environment and persistent mounts. Run the request and install steps separately. Store only the public CSR and issued certificate in your local staging area.

```sh
node dist/setup/pqTransport.js request > client.csr
```

Have the deployment CA sign the CSR for client authentication. Return the PEM certificate to that same installation.

```sh
node dist/setup/pqTransport.js install < client-chain.pem
```

The P-384 private key stays in SSO's sealed settings or Account's private transport state. Both tools require the held installation and refuse to regenerate an existing identity. A failed certificate validation leaves the pending identity available for the correct certificate. Inspect interrupted writes before retrying. Never delete an existing identity to get past a refusal.

## Pin and activate the two directories

Run `node dist/pqcOperator.js` in the corresponding image. Each invocation reads one canonical JSON object from standard input containing `version` (1), `service` (`sso` or `account`), `operationId` and `command`. Use the same installation UUID throughout this first pairing. Check `ok` and the returned state at every step.

1. Call `provision-prepare` in each service. Add an `initial` object with `pqOnly: true`, `issuer`, `origin`, a unique `storeId` (UUID v4) and `peers` (a single object in an array with the peer's `issuer` and `origin`). SSO's issuer is the SSO HTTPS origin. Account's issuer is the identifier `account`, and its origin is the Account HTTPS origin. Keep both listeners stopped during preparation.
2. Compare both returned public anchor fingerprints through the trusted management channel. This bootstrap assumes integrity of that channel. Install a version-1 trust file on each side with its `issuer`, `storeId`, `ownAnchor`, one reciprocal peer containing `issuer`, `origin` and `anchor`, `privateSealing` (`aes-256-gcm` for SSO, `os-protected` for Account) and `bootstrapAssurance` set to `classical-integrity-at-bootstrap`. Use the exact prepared public anchors. Never infer an anchor from a remote JWKS.
3. Call `provision-publish` on both sides with that same `bootstrapAssurance` and each service's own [approved pins digest](#bind-publication-to-the-approved-trust-configuration) in `expectedPinsDigest`. Check `local-status` for the expected roots and `pq_only` policies. **Before starting either listener**, run `node dist/setup/pqSeal.js` once inside Account with its normal UID, mounts and held environment. This records the initial Account instance, public URL, local store ID and both root fingerprints in `account-directory.binding` beside `MTLS_STATE_FILE`. An identical replay can confirm the same seal. Back up and restore that file with the transport state. Start both services with admission still held. Directory requests can now reach both runtimes.
4. Run the remaining operator commands **inside the serving containers** so the authenticated instance identity matches. Call `rotation-start` on each side. Alternate `rotation-advance` calls, staging both operational keys before waiting for peer acknowledgements. Inspect `rotation-status` and require `complete` with each staged, active and switched acknowledgement. Respect directory refresh cooldowns. Both initial policies are already `pq_only`, so the legacy policy-raise stage is unnecessary.
5. Run `canary` on both sides. Check both signed peer identities, builds, active signing purposes and legacy rejection. Retain the verified deployment receipt with its SHA-256 digest. Stop on a mismatch, a failed check, or an ambiguous result. Resume the original operation using its public inspection commands.

### Bind publication to the approved trust configuration

When approving the anchors in step 2, save a trusted copy of each complete public configuration. In the corresponding image, calculate its digest once from that approved copy. The digest covers the validated canonical JSON in UTF-8 and preserves the order of the peers.

```sh
node --input-type=module -e '
  import {readFileSync} from "node:fs";
  import {validateRuntimeTrustConfig} from "./dist/pqc/runtimeConfig.js";
  import {canonicalDigest} from "./dist/pqc/canonical.js";
  console.log(canonicalDigest(validateRuntimeTrustConfig(JSON.parse(readFileSync(0, "utf8")))));
' < approved-trust.json
```

Pass the resulting 64 lowercase hexadecimal characters as the top-level `expectedPinsDigest` field of every `provision-publish` request for that service, including retries. Keep it with the approved installation plan. Never recompute it from the live mount at publication time. A mismatch returns `provision_pins_invalid` before any publication writes. Stop and compare the installed file to the approved copy.

Older callers can omit this field and retain their existing checks. Only `provision-publish` accepts the field. An existing installation seal continues to block provisioning.

## Complete installation

1. After verification, release **only SSO** using the root-controlled admission record. The released record has the same version and operation ID, `phase: "released"` and a `release` object containing the same `operationId`, the verified `receiptDigest` (lowercase SHA-256 hex), `complete: true` and `hasFailure: false`.
2. Read the one-time SSO setup token locally and use the protected `/setup` wizard. It locks the server configuration and pinned Account origin. Finish performs a fresh signed exchange, then commits the first administrator and directory-only Account registration in one transaction. Allow the directory refresh cooldown before another attempt. No browser session or normal traffic is enabled by this installer process.
3. Remove **only** `PQC_FRESH_INSTALL` from SSO, restart it and confirm healthy directory status. Keep `PQC_REQUIRED=1`, the admission record, pins, clock proof and private state mounted. The installation marker and pair binding commit in the same transaction as the administrator. They block a return to legacy signing or a changed Account origin, directory root or local store ID.
4. Release Account after SSO is ready. Retain `PQC_FRESH_INSTALL=1` on Account as its directory-only profile selector. The Account legacy wizard and JWKS endpoint remain closed. Confirm both health probes, sign in through Account, verify a v2 event and retain the paired backup. Account and SSO keep their independent private state through restarts. Both verify the installed identities locally. Adding another RP or rotating application signing keys does not change these bindings. A root or origin change needs a separate trust migration.

If the wizard response is lost, inspect the committed setup marker and the Account registration before acting. A previously populated database cannot re-enter this fresh installer. Preserve the operation ID, trusted roots, state files and admission evidence for recovery.
