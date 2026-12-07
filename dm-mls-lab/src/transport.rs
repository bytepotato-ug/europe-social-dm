//! Isolated prototype. Pins and expected event metadata are trusted HOST
//! inputs. A relay's own assertion is never an identity or membership proof.
use aes_gcm_siv::{
    aead::{Aead, Payload},
    Aes256GcmSiv, KeyInit,
};
use openmls::prelude::{
    tls_codec::{Deserialize as _, Serialize as _},
    *,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

pub type Id = [u8; 16];
pub type Pins = BTreeMap<Id, Vec<u8>>;
pub type Secret = Zeroizing<Vec<u8>>;
#[derive(Debug)]
pub struct Refused;
type Result<T> = std::result::Result<T, Refused>;
const MAX: usize = 256 * 1024;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        None,
        None,
        Some(&[CredentialType::Basic]),
    )
}

#[derive(Clone)]
pub struct Event {
    pub thread: [u8; 32],
    pub id: Id,
    pub sender: Id,
    pub action: u8,
    pub target: [u8; 32],
}
impl Event {
    fn aad(&self) -> Result<Vec<u8>> {
        if self.thread == [0; 32]
            || self.id == [0; 16]
            || self.sender == [0; 16]
            || !(1..=6).contains(&self.action)
        {
            return Err(Refused);
        }
        let mut bytes = b"europe.social/mls/prototype/1".to_vec();
        bytes.extend(self.thread);
        bytes.extend(self.id);
        bytes.extend(self.sender);
        bytes.push(self.action);
        bytes.extend(self.target);
        Ok(bytes)
    }
}

fn match_pins(g: &MlsGroup, thread: &[u8; 32], pins: &Pins) -> Result<()> {
    if !g.is_active()
        || g.group_id().as_slice() != thread
        || g.ciphersuite() != SUITE
        || thread == &[0; 32]
        || pins.is_empty()
        || pins.len() > 4096
        || pins.contains_key(&[0; 16])
        || pins.values().collect::<BTreeSet<_>>().len() != pins.len()
    {
        return Err(Refused);
    }
    let mut found = Pins::new();
    for m in g.members() {
        let id: Id = m
            .credential
            .serialized_content()
            .try_into()
            .map_err(|_| Refused)?;
        if found.insert(id, m.signature_key).is_some() {
            return Err(Refused);
        }
    }
    if &found != pins {
        return Err(Refused);
    }
    Ok(())
}

#[derive(Default)]
struct State(OpenMlsRustCrypto);
impl Drop for State {
    fn drop(&mut self) {
        if let Ok(mut values) = self.0.storage().values.write() {
            for value in values.values_mut() {
                value.zeroize();
            }
        }
    }
}

pub struct Device {
    id: Id,
    signer: SignatureKeyPair,
    state: State,
    groups: BTreeMap<[u8; 32], Pins>,
}
impl Device {
    pub fn new(id: Id) -> Result<Self> {
        if id == [0; 16] {
            return Err(Refused);
        }
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(|_| Refused)?;
        Ok(Self {
            id,
            signer,
            state: State::default(),
            groups: BTreeMap::new(),
        })
    }
    pub fn signing_key(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.id.to_vec()).into(),
            signature_key: self.signing_key().into(),
        }
    }
    // Copy-on-write transaction simulator. Production must use crash-safe
    // encrypted device storage and atomic commit with the inbox/outbox.
    fn staged(&self) -> Result<State> {
        let next = State::default();
        *next.0.storage().values.write().map_err(|_| Refused)? = self
            .state
            .0
            .storage()
            .values
            .read()
            .map_err(|_| Refused)?
            .clone();
        Ok(next)
    }
    pub fn package(&mut self) -> Result<Vec<u8>> {
        let package = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(SUITE, &self.state.0, &self.signer, self.credential())
            .map_err(|_| Refused)?;
        package
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| Refused)
    }
    fn check_new(&self, thread: &[u8; 32], pins: &Pins) -> Result<()> {
        if self.groups.contains_key(thread)
            || pins.get(&self.id) != Some(&self.signing_key())
            || pins.len() > 4096
        {
            return Err(Refused);
        }
        Ok(())
    }
    pub fn create(
        &mut self,
        thread: &[u8; 32],
        pins: &Pins,
        packages: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        self.check_new(thread, pins)?;
        if packages.len() + 1 != pins.len() {
            return Err(Refused);
        }
        let state = self.staged()?;
        let p = &state.0;
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(capabilities())
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new_with_group_id(
            p,
            &self.signer,
            &cfg,
            GroupId::from_slice(thread),
            self.credential(),
        )
        .map_err(|_| Refused)?;
        let mut keys = Vec::new();
        for raw in packages {
            if raw.len() > MAX {
                return Err(Refused);
            }
            let key = KeyPackageIn::tls_deserialize_exact(raw)
                .map_err(|_| Refused)?
                .validate(p.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| Refused)?;
            keys.push(key);
        }
        let welcome = if keys.is_empty() {
            Vec::new()
        } else {
            let (_, welcome, _) = group
                .add_members(p, &self.signer, &keys)
                .map_err(|_| Refused)?;
            group.merge_pending_commit(p).map_err(|_| Refused)?;
            welcome.to_bytes().map_err(|_| Refused)?
        };
        match_pins(&group, thread, pins)?;
        self.groups.insert(*thread, pins.clone());
        self.state = state;
        Ok(welcome)
    }
    pub fn join(&mut self, thread: &[u8; 32], pins: &Pins, welcome: &[u8]) -> Result<()> {
        self.check_new(thread, pins)?;
        if welcome.len() > 64 * 1024 * 1024 {
            return Err(Refused);
        }
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|_| Refused)?
            .extract()
        else {
            return Err(Refused);
        };
        let state = self.staged()?;
        let cfg = MlsGroupJoinConfig::builder()
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&state.0, &cfg, w, None)
            .map_err(|_| Refused)?
            .into_group(&state.0)
            .map_err(|_| Refused)?;
        match_pins(&group, thread, pins)?;
        self.groups.insert(*thread, pins.clone());
        self.state = state;
        Ok(())
    }
    fn group(&self, thread: &[u8; 32]) -> Result<(State, MlsGroup)> {
        let pins = self.groups.get(thread).ok_or(Refused)?;
        let state = self.staged()?;
        let g = MlsGroup::load(state.0.storage(), &GroupId::from_slice(thread))
            .map_err(|_| Refused)?
            .ok_or(Refused)?;
        match_pins(&g, thread, pins)?;
        Ok((state, g))
    }
    pub fn send(&mut self, event: &Event, inner: &[u8]) -> Result<Vec<u8>> {
        if event.sender != self.id || inner.len() > MAX {
            return Err(Refused);
        }
        let (state, mut g) = self.group(&event.thread)?;
        g.set_aad(event.aad()?);
        let wire = g
            .create_message(&state.0, &self.signer, inner)
            .map_err(|_| Refused)?
            .to_bytes()
            .map_err(|_| Refused)?;
        self.state = state;
        Ok(wire)
    }
    pub fn receive(&mut self, event: &Event, wire: &[u8]) -> Result<Secret> {
        if wire.len() > 2 * MAX {
            return Err(Refused);
        }
        let (state, mut g) = self.group(&event.thread)?;
        let msg = MlsMessageIn::tls_deserialize_exact(wire)
            .map_err(|_| Refused)?
            .try_into_protocol_message()
            .map_err(|_| Refused)?;
        let received = g.process_message(&state.0, msg).map_err(|_| Refused)?;
        if received.aad() != event.aad()?
            || received.credential().serialized_content() != event.sender
        {
            return Err(Refused);
        }
        let ProcessedMessageContent::ApplicationMessage(app) = received.into_content() else {
            return Err(Refused);
        };
        let clear = Zeroizing::new(app.into_bytes());
        if clear.len() > MAX {
            return Err(Refused);
        }
        self.state = state;
        Ok(clear)
    }
}

impl Device {
    /// Simulates a serialized commit. Production must stage this through a
    /// compare-and-swap on the epoch and drain the old inbox before merging.
    pub fn update(
        &mut self,
        thread: &[u8; 32],
        next: &Pins,
        added: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let (state, mut g) = self.group(thread)?;
        let removed = g
            .members()
            .filter(|m| !next.contains_key(m.credential.serialized_content()))
            .map(|m| m.index)
            .collect::<Vec<_>>();
        let p = &state.0;
        if added.len() > 4096 || next.get(&self.id) != Some(&self.signing_key()) {
            return Err(Refused);
        }
        let (commit, welcome) = if added.is_empty() && removed.is_empty() {
            (
                g.self_update(p, &self.signer, Default::default())
                    .map_err(|_| Refused)?
                    .into_commit(),
                None,
            )
        } else if added.is_empty() {
            let (m, w, _) = g
                .remove_members(p, &self.signer, &removed)
                .map_err(|_| Refused)?;
            (m, w)
        } else if removed.is_empty() {
            let mut keys = Vec::new();
            for raw in added {
                if raw.len() > MAX {
                    return Err(Refused);
                }
                keys.push(
                    KeyPackageIn::tls_deserialize_exact(raw)
                        .map_err(|_| Refused)?
                        .validate(p.crypto(), ProtocolVersion::Mls10)
                        .map_err(|_| Refused)?,
                );
            }
            let (m, w, _) = g.add_members(p, &self.signer, &keys).map_err(|_| Refused)?;
            (m, Some(w))
        } else {
            return Err(Refused);
        };
        let bytes = commit.to_bytes().map_err(|_| Refused)?;
        let welcome = welcome
            .map(|w| w.to_bytes())
            .transpose()
            .map_err(|_| Refused)?;
        g.merge_pending_commit(p).map_err(|_| Refused)?;
        match_pins(&g, thread, next)?;
        self.groups.insert(*thread, next.clone());
        self.state = state;
        Ok((bytes, welcome))
    }

    pub fn accept_update(
        &mut self,
        thread: &[u8; 32],
        author: &Id,
        next: &Pins,
        wire: &[u8],
    ) -> Result<()> {
        let (state, mut g) = self.group(thread)?;
        if !self.groups[thread].contains_key(author) || wire.len() > 64 * 1024 * 1024 {
            return Err(Refused);
        }
        let msg = MlsMessageIn::tls_deserialize_exact(wire)
            .map_err(|_| Refused)?
            .try_into_protocol_message()
            .map_err(|_| Refused)?;
        let received = g.process_message(&state.0, msg).map_err(|_| Refused)?;
        if !matches!(received.sender(), Sender::Member(_))
            || received.credential().serialized_content() != author
        {
            return Err(Refused);
        }
        let ProcessedMessageContent::StagedCommitMessage(commit) = received.into_content() else {
            return Err(Refused);
        };
        g.merge_staged_commit(&state.0, *commit)
            .map_err(|_| Refused)?;
        match_pins(&g, thread, next)?;
        self.groups.insert(*thread, next.clone());
        self.state = state;
        Ok(())
    }
}

pub struct Record {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Refused)?;
    Ok(bytes)
}
// Model of an encrypted, device-local checkpoint. A host must keep the key
// and generation outside the copied database, erase the previous key, and
// prevent cross-process writes and rollback. This is not a backup format.
const MAX_CHECKPOINT_CLEAR: usize = 64 * 1024 * 1024;
pub struct CheckpointKey(Zeroizing<[u8; 32]>);
impl Device {
    fn checkpoint_aad(id: &Id, generation: u64) -> Result<Vec<u8>> {
        if generation == 0 {
            return Err(Refused);
        }
        let mut aad = b"europe.social/mls/checkpoint/1".to_vec();
        aad.extend((SUITE as u16).to_be_bytes());
        aad.extend(id);
        aad.extend(generation.to_be_bytes());
        Ok(aad)
    }
    pub fn checkpoint(&self, generation: u64) -> Result<(Record, CheckpointKey)> {
        let aad = Self::checkpoint_aad(&self.id, generation)?;
        let values = self.state.0.storage().values.read().map_err(|_| Refused)?;
        let contents = values.iter().collect::<Vec<_>>();
        let groups = self
            .groups
            .iter()
            .map(|(t, p)| (t, p.iter().collect::<Vec<_>>()))
            .collect::<Vec<_>>();
        let bytes = Zeroizing::new(
            serde_json::to_vec(&(&self.signer, contents, groups)).map_err(|_| Refused)?,
        );
        // Provider storage contains JSON byte arrays. Large MLS trees used to
        // produce a checkpoint larger than the client could pass back on resume.
        // This encoding stays inside the device's authenticated local checkpoint.
        if bytes.len() > MAX_CHECKPOINT_CLEAR {
            return Err(Refused);
        }
        let compressed = Zeroizing::new(miniz_oxide::deflate::compress_to_vec(&bytes, 1));
        let mut encoded = Zeroizing::new(Vec::with_capacity(compressed.len() + 1));
        encoded.push(1);
        encoded.extend_from_slice(&compressed);
        let key = CheckpointKey(Zeroizing::new(random()?));
        let nonce = random()?;
        let cipher = Aes256GcmSiv::new_from_slice(key.0.as_slice()).map_err(|_| Refused)?;
        let ciphertext = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &encoded,
                    aad: &aad,
                },
            )
            .map_err(|_| Refused)?;
        Ok((Record { nonce, ciphertext }, key))
    }
    pub fn resume(id: Id, generation: u64, record: &Record, key: &CheckpointKey) -> Result<Self> {
        let aad = Self::checkpoint_aad(&id, generation)?;
        let cipher = Aes256GcmSiv::new_from_slice(key.0.as_slice()).map_err(|_| Refused)?;
        let bytes = Zeroizing::new(
            cipher
                .decrypt(
                    &record.nonce.into(),
                    Payload {
                        msg: &record.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| Refused)?,
        );
        let bytes = match bytes.first() {
            Some(1) => Zeroizing::new(
                miniz_oxide::inflate::decompress_to_vec_with_limit(
                    &bytes[1..],
                    MAX_CHECKPOINT_CLEAR,
                )
                .map_err(|_| Refused)?,
            ),
            Some(b'[') if bytes.len() <= MAX_CHECKPOINT_CLEAR => bytes,
            _ => return Err(Refused),
        };
        type Stored = (
            SignatureKeyPair,
            Vec<(Vec<u8>, Vec<u8>)>,
            Vec<([u8; 32], Vec<(Id, Vec<u8>)>)>,
        );
        let (signer, values, pins): Stored = serde_json::from_slice(&bytes).map_err(|_| Refused)?;
        let state = State::default();
        state
            .0
            .storage()
            .values
            .write()
            .map_err(|_| Refused)?
            .extend(values);
        let groups = pins
            .into_iter()
            .map(|(thread, p)| (thread, p.into_iter().collect()))
            .collect();
        Ok(Self {
            id,
            signer,
            state,
            groups,
        })
    }
}

// These fields cross the private QA pipe only. Never serialize this structure
// for delivery or history backup. A durable client needs separate key storage.
use super::{bytes, json, uid, Engine, Value, B64};
fn fixed<const N: usize>(v: &Value) -> Option<[u8; N]> {
    bytes(v)?.try_into().ok()
}
fn device_id(owner: &str, key: &[u8]) -> Id {
    let mut d = Sha384::new();
    d.update(b"europe.social/mls/device/1/");
    d.update(owner.as_bytes());
    d.update([0]);
    d.update(key);
    d.finalize()[..16].try_into().unwrap()
}
fn pins(v: &Value) -> Option<Pins> {
    let mut p = Pins::new();
    let mut keys = BTreeSet::new();
    for entry in v.as_array()? {
        let owner = entry["owner"].as_str()?;
        let key = bytes(&entry["public"])?;
        let id = fixed(&entry["id"])?;
        if !uid(owner)
            || id != device_id(owner, &key)
            || !keys.insert(key.clone())
            || p.insert(id, key).is_some()
        {
            return None;
        }
    }
    Some(p)
}
pub(super) fn run(q: &Value, me: &str, op: &str) -> Option<Value> {
    let state = &q["state"];
    let (mut dev, generation) = if op == "mlsNew" {
        let mut dev = Device::new(random().ok()?).ok()?;
        dev.id = device_id(me, &dev.signing_key());
        (dev, 1)
    } else {
        let gen = state["generation"].as_u64()?;
        let record = Record {
            nonce: fixed(&state["nonce"])?,
            ciphertext: bytes(&state["ciphertext"])?,
        };
        let key = CheckpointKey(Zeroizing::new(fixed(&state["key"])?));
        let dev = Device::resume(fixed(&state["id"])?, gen, &record, &key).ok()?;
        if dev.id != device_id(me, &dev.signing_key()) {
            return None;
        }
        (dev, gen.checked_add(1)?)
    };
    let thread = || fixed::<32>(&q["thread"]);
    let packages = || {
        q["packages"]
            .as_array()?
            .iter()
            .map(bytes)
            .collect::<Option<Vec<_>>>()
    };
    if op == "mlsCheckPins" {
        let thread = thread()?;
        let expected = pins(&q["pins"])?;
        let installed = dev.groups.contains_key(&thread);
        if installed {
            let (_, group) = dev.group(&thread).ok()?;
            match_pins(&group, &thread, &expected).ok()?;
        }
        // Local confirmation only. Do not advance the MLS checkpoint or produce a packet.
        return Some(json!({"installed":installed}));
    }
    let mut out = match op {
        "mlsNew" => {
            json!({"descriptor":{"id":B64.encode(dev.id),"public":B64.encode(dev.signing_key()),"owner":me},
            "package":B64.encode(dev.package().ok()?)})
        }
        "mlsOffer" => json!({"package": B64.encode(dev.package().ok()?)}),
        "mlsStart" => {
            json!({"welcome":B64.encode(dev.create(&thread()?,&pins(&q["pins"])?,&packages()?).ok()?)})
        }
        "mlsJoin" => {
            dev.join(&thread()?, &pins(&q["pins"])?, &bytes(&q["welcome"])?)
                .ok()?;
            json!({})
        }
        "mlsUpdate" => {
            let (commit, w) = dev
                .update(&thread()?, &pins(&q["pins"])?, &packages()?)
                .ok()?;
            json!({"commit":B64.encode(commit),"welcome":w.map(|w|B64.encode(w))})
        }
        "mlsAccept" => {
            dev.accept_update(
                &thread()?,
                &fixed(&q["author"])?,
                &pins(&q["pins"])?,
                &bytes(&q["commit"])?,
            )
            .ok()?;
            json!({})
        }
        "mlsSend" | "mlsRead" => {
            let v = &q["event"];
            let event = Event {
                thread: thread()?,
                sender: fixed(&v["sender"])?,
                action: v["action"].as_u64()?.try_into().ok()?,
                id: fixed(&v["id"])?,
                target: fixed(&v["target"])?,
            };
            if op == "mlsSend" {
                json!({"packet":B64.encode(dev.send(&event,q["text"].as_str()?.as_bytes()).ok()?)})
            } else {
                let clear = dev.receive(&event, &bytes(&q["packet"])?).ok()?;
                json!({"text":std::str::from_utf8(&clear).ok()?})
            }
        }
        _ => return None,
    };
    let (record, key) = dev.checkpoint(generation).ok()?;
    out["state"] = json!({"id":B64.encode(dev.id),"generation":generation,"nonce":B64.encode(record.nonce),
        "ciphertext":B64.encode(record.ciphertext),"key":B64.encode(key.0.as_slice())});
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_size_group_resumes_and_reads_after_restart() {
        let devices = (1..=250)
            .map(|id| run(&json!({}), &id.to_string(), "mlsNew").unwrap())
            .collect::<Vec<_>>();
        let pins = devices.iter().map(|d| &d["descriptor"]).collect::<Vec<_>>();
        let packages = devices[1..]
            .iter()
            .map(|d| &d["package"])
            .collect::<Vec<_>>();
        let thread = B64.encode([93_u8; 32]);
        let create =
            json!({"state":devices[0]["state"],"thread":thread,"pins":pins,"packages":packages});
        assert!(create.to_string().len() < super::super::MAX);
        let group = run(&create, "1", "mlsStart").unwrap();
        let join = json!({"state":devices[249]["state"],"thread":thread,"pins":pins,"welcome":group["welcome"]});
        assert!(join.to_string().len() < super::super::MAX);
        let joined = run(&join, "250", "mlsJoin").unwrap();
        let event =
            json!({"sender":pins[0]["id"],"id":B64.encode([31_u8;16]),"action":1,"target":thread});
        let send =
            json!({"state":group["state"],"thread":thread,"event":event,"text":"group message"});
        assert!(send.to_string().len() < super::super::MAX);
        let message = run(&send, "1", "mlsSend").unwrap();
        let receive = json!({"state":joined["state"],"thread":thread,"event":event,"packet":message["packet"]});
        assert!(receive.to_string().len() < super::super::MAX);
        assert_eq!(
            run(&receive, "250", "mlsRead").unwrap()["text"],
            "group message"
        );
    }

    #[test]
    fn verify_preexisting_group_against_both_confirmed_credentials() {
        let alice = run(&json!({}), "11", "mlsNew").unwrap();
        let bob = run(&json!({}), "22", "mlsNew").unwrap();
        let other_bob = run(&json!({}), "22", "mlsNew").unwrap();
        let thread = B64.encode([17_u8; 32]);
        let pins = json!([alice["descriptor"], bob["descriptor"]]);
        let mut check = json!({"state":alice["state"], "thread":thread, "pins":pins});
        assert_eq!(
            run(&check, "11", "mlsCheckPins"),
            Some(json!({"installed":false}))
        );
        let offer = run(&json!({"state":bob["state"]}), "22", "mlsOffer").unwrap();
        assert_ne!(offer["package"], bob["package"]);
        let group = run(&json!({"state":alice["state"], "thread":thread, "pins":pins, "packages":[offer["package"]]}), "11", "mlsStart").unwrap();
        check["state"] = group["state"].clone();
        assert_eq!(
            run(&check, "11", "mlsCheckPins"),
            Some(json!({"installed":true}))
        );
        check["pins"][1] = other_bob["descriptor"].clone();
        assert!(run(&check, "11", "mlsCheckPins").is_none());
    }
}
