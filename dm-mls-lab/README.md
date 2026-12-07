# MLS chat core and private interoperability tests

The release clients and the test harness use this pinned MLS core. The production server requires `CS_DM_MLS_RELEASE=1` and the canonical HTTPS origin. Hardware QA uses a separate identity and backend. Keep the synthetic device drivers, test credentials, and application source private.

[Suite identification and independent provider vectors](../docs/pruefungen/2026-12-07-mls-suite.md). The release candidate uses the draft-08 wire ID 0x0020. Group membership changes require verification of the new roster. Protected attachments and disappearing messages are supported by the MLS chat clients. A recovered archive currently contains only eligible permanent text from one direct conversation.

## Earlier test configurations

### Reproduce the original lab checks

Use the dependencies and drivers described in dm-ratchet/README.md.
Set DM_MLS_LAB=1 instead of DM_RATCHET_LAB=1 both for the build and for
the four-runtime test. Use the driver directories under dm-mls-lab/target.
The loopback-only test server temporarily serves the experimental browser
binary. The private QA harness can exchange MLS messages through an isolated HTTP device
directory and delivery service in the actual server. App users cannot enable
this experimental protocol in the normal chat screens.

The device ID binds the account number and signing key. First-contact and
replacement pins are assumed to have been authenticated independently.
The older, low-level QA driver returns both a state checkpoint and its key to the private
test fixture. The device journal adapters retain them inside the device. Never expose them through app APIs, logging or backups.
Production needs atomic device-local storage, rollback protection and
durable delivery across group epochs. Contact confirmation, concurrent
sends, suspended devices and disappearing messages require app-level tests.

The test removes both lost devices before adding an independently verified
replacement. A fresh device cannot replay an old session or restore the
session from a history backup. It reads history only with the unrelated
256-bit snapshot key. A separate interactive QA script tests real passkey
login from a fresh browser profile and history recovery over staging HTTP.
Those checks do not establish native UI integration of this protocol.

## License and security review

Only the existing public DM repository may be published. Ownership of
first-party code does not provide an exception to third-party copyleft.
Do not distribute the connected private clients with libsignal without
separate permission or incompatible changes to the publication policy.
OpenMLS is MIT. The resolved hpke-rs variants are MPL-2.0. Preserve license
notices and make the covered source available to recipients as required.
The private-client license check blocks both lab graphs until reviewed.
It checks lockfile dependency declarations, not rights ownership.

The pinned OpenMLS revision, provider behavior and remaining interoperability limitations are documented in the suite report above. The release dependency locks upgrade crypto-bigint, curve25519-dalek and serde_json for the security advisories identified during qualification.

## App and device-loss checks

The checks below exercise the earlier adapters and the current conversation screens.

1. The regular shared recovery core powers the optional backup UI in the real
   staging apps. Generate its WASM using `bash dm-core/build-web.sh --write`.
   Run `node --test test/dm-pq.test.js`, the Apple checks in
   `ios/DmCoreBridge/README.md`, and the Android checks in
   `android/HISTORY-STAGING.md`. These app flows use v4 for live messages.
   After v4 recovery the old device can still read future replies.
2. Build the private MLS core for WASM, Apple and Android. The release candidate links this manifest. The browser worker uses IndexedDB with
   a nonextractable Web Crypto wrapping key and a strict write transaction.
   Apple uses SQLite and a device-only Keychain key. Android uses SQLite in
   noBackupFilesDir and Android Keystore. Outgoing bytes and the updated
   checkpoint commit together. The local generation check rejects stale
   writers. These checks do not protect a complete compromised disk image.
3. For the cross-platform HTTP integration, pass a JSON object in
   `DM_NATIVE_JOURNALS` with argument arrays named `ios`, `mac` and
   `android` for their synthetic device drivers. Set the private Apple QA
   store and UUID namespace as described in the Apple driver instructions.
   Set `ANDROID_HOME` and use the exact disposable emulator serial.
   Run `DM_MLS_LAB=1 DM_BROWSER_JOURNAL=1 DM_DEVICE_DELIVERY=1 node --test test/dm-pq.test.js`.
   With the drivers configured, the test rotates each of the four platforms
   into the replacement role. Fresh clients recover a synthetic text snapshot
   separately and send and receive over fresh epochs. Archived history cannot
   authorize a new device. Lost clients fail to decrypt captured new traffic.
   The harness supplies verified peer pins, authenticated test sessions and
   the optional backup secret. It drives native test bridges and the real
   browser worker, while the parent test process performs HTTP on their behalf.
   An end-to-end passkey, contact-confirmation and chat-UI journey is a separate
   requirement. This matrix uses macOS, Chrome, an iPhone simulator and an
   Android emulator. It does not certify store releases or physical phones.

4. For direct text conversations in the application, enable all three flags
   `CS_DM_PQ_STAGING=1`, `DM_MLS_LAB=1` and `CS_DM_MLS_CHAT=1` on an isolated
   loopback server. Use the pinned Rust toolchain from the respective build
   scripts. Build the private browser binary and run its UI regression.

   ```sh
   bash dm-mls-lab/build-web.sh
   CS_DM_MLS_CHAT=1 node --test test/dm-chat.test.js
   ```

   The normal Chrome sign-in uses a synthetic platform authenticator. The two
   users exchange text, save a snapshot and lose one profile. The replacement
   reads the snapshot with the separate recovery key. The contact confirms the
   new device before both parties can write again. The test also drops a server
   acknowledgment, reopens the conversation and checks one-way message permissions.
   Android and Apple UI test commands are documented in
   `android/MLS-DEVICE-STORE.md` and `ios/Werkzeuge/MLS-UI-QA/README.md`.
   `node test/dm-chat-android.js <emulator-serial>` exercises an Android-to-Chrome
   replacement through both screens with test accounts.

The independent device code is the first 32 bytes of SHA-384 over the UTF-8
prefix `europe.social/mls/device/1/`, the decimal account ID, a NUL byte,
and the decoded ML-DSA public key. The UI compares all 43 base64url characters.
The first 16 bytes provide the routing ID. A changed code requires an independent
comparison with the contact, for example by phone. Each direct thread in this
build has one device per account. Additional simultaneous devices per account require a separate integration.

The relay compares directory revisions and group epochs, requires fresh
authentication for device changes, and invalidates the other sessions on an
explicit total-loss reset. Only a separate client transaction may activate
an independently verified replacement after removal. Each packet has a stable
delivery receipt derived from its sender and exact bytes. Retrying the same
packet is idempotent. Local state generations and relay epochs are separate.

### Release testing

Run the regular web regression suite and `CS_DM_RELEASE_TEST=1 node --test test/dm-chat.test.js` against the packaged worker. Verify signed native builds, compare received attachment bytes, verify expiry while offline, and test exclusion after removal or replacement. Verify both archive reading and two-way messaging on the replacement device. Earlier adapter results and store signatures by themselves do not establish this flow.

Private QA uses synthetic data. Legacy production data removal is a separate operation authorized only after all four production client tests succeed.
