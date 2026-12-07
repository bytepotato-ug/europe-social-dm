# Archive core and earlier recovery experiment for europe.social DMs

The protected-messaging release candidate uses [the separate MLS transport](../dm-mls-lab/)
for delivery and [history.rs](src/history.rs) for optional history backups.
The history backup code opens a read-only copy of verified text. It cannot
install an MLS checkpoint or register a messaging device. The description
below concerns the earlier envelope experiment.

Do not enable this format on production or use it as a migration path. The
server checks the staging configuration before opening the database. Use
synthetic identities in a disposable database. Default clients still speak
the deployed protocol. There is no deletion or data migration in this branch.

## What the experiment protects

Each envelope encrypts the bound inner message with a fresh AES-256-GCM-SIV
key. HPKE wraps that key for every account, including the sender. The hybrid
KEM combines ML-KEM-768 with X25519. An account ML-DSA-65 key certifies the
device signing key. Clients must check the peer identity, signature, topic
and participant list. The relay records spent nonces. The relay sees routing
metadata. A safety number can authenticate first contact if compared over
a trusted channel. Pinning alone cannot authenticate first contact.

## Limits that block release

The same recovery secret derives the archive decryption key and account
signing key. Anyone obtaining the secret and backup can read recorded
messages and authorize new devices. A separate device signature does not
prevent this. Erasing messages on the relay cannot erase captured copies.
There is no forward secrecy against account key compromise, no automated
post-compromise recovery, and no reviewed device revocation protocol.

Separate live delivery, device authorization and history recovery. Use a
reviewed ratcheting protocol with fresh device keys and atomic durable state
updates. Never restore a live ratchet from an archive. A recovered device
must join with fresh keys. Make the risk of retaining readable backup history
explicit. Test device revocation, rollback, concurrent/offline sends, edits,
groups, missing prekeys, loss of all devices and interrupted recovery.

## Checks

Run `cargo test --release --locked` here and `bash build-web.sh` to compare
the rebuilt WebAssembly binary against the pinned browser asset. Run
`node --test test/dm-pq.test.js` at the repository root with Chrome installed.
Check for skipped tests. For the cross-platform run, build the Apple drivers
and install the isolated Android debug and instrumented test apps on a
disposable emulator. Set DM_INTEROP=1, DM_MAC_DRIVER, DM_IOS_DRIVER, DM_SIM,
ANDROID_SERIAL and ANDROID_HOME. Run the same Node test. This checks the
actual runtime crypto adapters, not credential synchronization or store builds.

## Production gates

Require protocol review, real passkey provider tests and complete UI and
history recovery tests across all supported clients. Publish compatible apps
before switching the service. Back up the exact production version, test the
restore in isolation and prevent downgrade. Compare an exact approved list of
legacy messages and participants with the live inventory before any deletion.
Stop on any discrepancy. Preserve accounts, login credentials, unrelated
chats and newly arrived messages. Verify all counts after any migration.

## Optional history prototype

The selected policy is off by default. historyKey and historySeal require
explicit opt-in. The separate random 256-bit key opens a self-contained
AES-256-GCM-SIV snapshot bound to the account. The snapshot accepts message
and chat IDs, participants, sender, time, text and embedded attachment
bytes. Unknown fields, including device state, are refused. The prototype
accepts a single snapshot of at most 2 MiB and rejects oversized input.
The ratchet lab provides a local upload test only. There is no enrollment UI
or production storage. The
four-runtime test uses synthetic records, including attachment bytes.
Do not ship the experimental v4 delivery path as a substitute for ephemeral
delivery. Restoring a snapshot must never authorize a device, import
identity pins or make a record count as a verified incoming live message.
