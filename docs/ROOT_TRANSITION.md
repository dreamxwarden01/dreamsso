# Replace an RP directory root without changing the client ID

Use **Admin → Clients → Replace root** for an existing non-system RP, whether
it was registered in Admin or originally pinned by an operator. The built-in
Account client has a separate system identity. This general-purpose flow
cannot disable, delete or transfer it.

A successful replacement preserves the registration, role catalog, and grants, retires the
old public root, and leaves the client disabled. Previously connected sessions must sign
in again. The SSO marks the affected app and session pairs as retired,
revokes refresh tokens for that client, and queues targeted logout messages.
The next interactive sign-in uses a new session ID. Other apps can keep
using the same master session. An offline RP processes its logout queue
after reconnecting. Inspect any local sessions that cannot receive events. An ordinary ML-DSA-65 signing key rotation does not need this
procedure. This procedure changes the RP's ML-DSA-87 root only.

## Choose the procedure

- **Planned rotation** requires proof from both the current and new root.
  Use it only when both keys are under the RP operator's control and trusted.
- **Recovery** is for a lost or potentially compromised root. Keep the client
  disabled. Obtain the new public fingerprint independently from the RP
  operator through a trusted channel. Review the incident, retained access
  and app-side sessions before re-enabling the client. A proof from a suspect
  key does not establish a trustworthy replacement.

Before starting, back up the complete deployment consistently. Retain the
directory files, receiver floors, revocations, and binding metadata under
their existing protections. This includes the SSO's `scoped-peer-*.json` and
`scoped-root-*.json` files. Restoring one older file can change the trust
generation or invalidate the store. Never roll back the SSO to restore a
retired identity.

## Prepare the new RP identity

1. Use the RP's directory provisioning procedure in an independent state
   directory with a fresh store ID and root. Use the same client ID, public
   HTTPS origin and trusted SSO peer. Keep development and production
   separate. Preserve the existing application database and deployment
   secrets. Do not reset the application installer or overwrite live state.
2. Record the old and new directory fingerprints from the respective trusted
   operator status outputs. These are the 64-character lowercase hexadecimal
   bootstrap fingerprints. The business key ID, root key ID and hash of the
   whole JWKS are different values.
3. Disable the client in DreamSSO before replacing the root. Keep the RP's
   business listener unavailable until the new directory is ready. For
   recovery, go directly to the Admin step below.

## Generate a planned transition proof locally

The command ships with the DreamSSO build. Run the code **on the RP's trusted
maintenance machine**, offline, as the owner of both private directories.
Do not run it in the live SSO environment. Do not copy RP private keys,
state or encryption keys to SSO. The helper needs no network, web server,
SSO database, or account session. It reads both offline installations,
checks their deployment and SSO bindings, and leaves all files unchanged.

Use an isolated process with read-only mounts and a trusted clock. Provide
absolute paths through the following environment variables. The same rules
apply to both `OLD` and `NEW`.

| Path setting | Contents |
|---|---|
| `PQC_OLD_TRUST_FILE` and `PQC_NEW_TRUST_FILE` | The corresponding root-owned read-only trust files in protected directories. Each must have exactly one trusted peer, the same SSO issuer and root. |
| `PQC_OLD_STATE_DIRECTORY` and `PQC_NEW_STATE_DIRECTORY` | Distinct service-owned directories, mode 0700, each with its original `provision-intent.json`, `provision-complete.json` and `purpose.bin` at mode 0600. |
| `PQC_OLD_KEK_FILE` and `PQC_NEW_KEK_FILE` | For each AES-256-GCM store, a local regular file at mode 0400 or 0600 containing its existing 32-byte sealing key in hex or its DreamProxy application key bundle (v1 or v2). For OS-protected stores leave the corresponding variable unset. |

The secret path must identify a single file directly. Do not pass a dotenv
file or put a key in the command, stdin, or shell history. The helper does
not read the SSO installation's encryption key. The old and new state
directories can use the same application sealing key.

Provide one JSON object on stdin containing only the public origin and
reviewed fingerprints. For example, with the paths above set and public
values in `OLD_FINGERPRINT` and `NEW_FINGERPRINT`, run the following from
the local tool's build directory.

```sh
umask 077
node dist/scripts/pqc-root-transition.js > transition.json <<EOF_REQUEST
{"version":1,"origin":"https://app.example.org","oldFingerprint":"${OLD_FINGERPRINT}","newFingerprint":"${NEW_FINGERPRINT}"}
EOF_REQUEST
```

On success, stdout is a single signed proof valid for 30 minutes, bound to
both roots, client ID, origin and SSO issuer. Handle the proof as a
short-lived approval artifact and avoid logging it. On failure, the command
exits nonzero with a generic diagnostic and produces no proof. Check local
file ownership, deployment identity and fingerprints before retrying.

## Confirm in Admin

Open the disabled client and select **Replace root**. Choose **Planned
rotation** or **Recovery**. Fetch the new root from the registered HTTPS host
or paste its public JWKS offline. Planned rotation uses the complete proof
JSON. Recovery requires the independently verified fingerprint. Confirm the
client and fingerprint shown before submitting.

After a lost response, reload Admin and verify the current root and local
trust generation before acting. A newly provisioned independent root can
start at wire epoch 1. The local trust generation increases even in that
case. A previously retired root cannot be re-registered under another ID.

Switch the RP's directory service to the verified new state. Keep its business
listener closed. Enable the client in Admin to reopen signed exchanges, then
finish the RP's signing-key activation. SSO checks readiness in the background.
Wait for **ML-DSA-65 · v2** or run **Refresh keys** and verify a signed role
synchronization receipt before admitting normal login.
Check application roles and a fresh sign-in. If verification fails, keep the
client disabled until the new binding has been reconciled.

## Session state during deployment

The additive `011-rp-retired-sessions.sql` migration runs during normal startup.
Retired session IDs are scoped to one client and removed automatically
with their master session or registration. The SSO persists the logout intent
before installing a replacement. Following an interrupted operation, previously
connected browsers may need to authenticate again even if the old root is
still current. An authorization code issued under the previous generation
cannot be redeemed after replacement.

## Recover an interrupted change

The disabled registration is retained while DreamSSO writes its authenticated
peer record and root witness. For a static RP, keep the original read-only
pins in place. The peer record binds its replacement to the original static
identity. A new root has an independent revision history. Revoked business
key IDs are retained.

1. Leave business access disabled. If the SSO reported a storage fault, stop
   the writer, resolve the underlying filesystem fault and verify the last
   consistent backup before restarting. Preserve the private state directory,
   including lock files and any unfinished publication, for reconciliation.
2. Reload the registration and compare the root fingerprint and local trust
   generation with the change record. If the old binding is still current,
   confirm no other operator is working and submit the same planned change
   with an unexpired proof. If the new binding is current, avoid repeating
   the submission. Normal enablement completes an interrupted witness write
   for the verified, suspended record before allowing activation.
3. If a witness is ahead of the peer record, an overlay is missing or the
   state fails authentication, halt the change. Keep the client disabled.
   Restore a consistent, verified generation of the private directory and its
   matching deployment bindings using the recovery procedure. If current
   evidence is unavailable, escalate for operator reconciliation. Do not
   clear locks, edit the records, revert only the trust file or silently
   start from the original root.
