//! Recovery envelopes. No private key material goes to the relay.
use aes_gcm_siv::{
    aead::{Aead, Payload},
    Aes256GcmSiv, KeyInit,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha384, kem::XWingRejectNonContrib as K, Deserializable, Kem,
    OpModeR, OpModeS, Serializable,
};
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::ffi::{c_char, CStr, CString};
use zeroize::{Zeroize, Zeroizing};

mod history;
#[cfg(feature = "mls-lab")]
#[path = "../../dm-mls-lab/src/transport.rs"]
mod mls;
#[cfg(feature = "ratchet-lab")]
#[path = "../../dm-ratchet/src/adapter.rs"]
mod ratchet;

const DOMAIN: &str = "europe.social/pq-archive/4";
#[cfg(feature = "mls-lab")]
const MAX: usize = 16 * 1024 * 1024;
#[cfg(not(feature = "mls-lab"))]
const MAX: usize = 4 * 1024 * 1024;
fn bytes(v: &Value) -> Option<Vec<u8>> {
    B64.decode(v.as_str()?).ok()
}
fn random<const N: usize>() -> Option<[u8; N]> {
    let mut v = [0; N];
    getrandom::fill(&mut v).ok()?;
    Some(v)
}
fn derive(root: &[u8], id: &str, use_for: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha384>::new(None, root)
        .expand(format!("{DOMAIN}/{id}/{use_for}").as_bytes(), &mut *key)
        .ok()?;
    Some(key)
}
fn seal(key: &[u8], context: &[u8], clear: &[u8]) -> Option<String> {
    let nonce = random::<12>()?;
    let cipher = Aes256GcmSiv::new_from_slice(key).ok()?;
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: clear,
                    aad: context,
                },
            )
            .ok()?,
    );
    Some(B64.encode(out))
}
fn open(key: &[u8], context: &[u8], sealed: &Value) -> Option<Zeroizing<Vec<u8>>> {
    let buf = bytes(sealed)?;
    let nonce: [u8; 12] = buf.get(..12)?.try_into().ok()?;
    let cipher = Aes256GcmSiv::new_from_slice(key).ok()?;
    Some(Zeroizing::new(
        cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &buf[12..],
                    aad: context,
                },
            )
            .ok()?,
    ))
}
fn uid(id: &str) -> bool {
    id.parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == id)
}
fn bundle(v: &Value) -> Option<Vec<u8>> {
    let raw = bytes(v)?;
    (raw.len() == 1216 + 1952).then_some(raw)
}
fn checked_inner(text: &str, sender: &str) -> Option<Value> {
    if text.len() > 160000 {
        return None;
    }
    let v: Value = serde_json::from_str(text).ok()?;
    let ids = v["k"].as_object()?;
    if !matches!(v["v"].as_u64()?, 1 | 2)
        || !ids.contains_key(sender)
        || ids.len() > 250
        || ids
            .iter()
            .any(|(i, k)| !uid(i) || bytes(&k["t"]).map(|t| t.len()) != Some(32))
    {
        return None;
    }
    Some(v)
}
fn attachments(inner: &Value) -> Value {
    inner.get("b").cloned().unwrap_or_else(|| json!([]))
}
fn signed(w: &Value) -> Vec<u8> {
    json!([DOMAIN, w]).to_string().into_bytes()
}
// A marker applies only to original plain text in a two-account conversation.
fn history_marker(value: &Value, topic: &str, inner: &Value) -> Option<u64> {
    let n = value.as_u64()?;
    let ids = inner["k"]
        .as_object()?
        .keys()
        .map(|s| s.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if n == 0
        || n > 9_007_199_254_740_991
        || inner["v"] != 1
        || ids.len() != 2
        || topic != format!("p{}-{}/message", ids[0].min(ids[1]), ids[0].max(ids[1]))
    {
        return None;
    }
    Some(n)
}
fn factor(input: &Value, me: &str, public: &str) -> Option<(Zeroizing<[u8; 32]>, String)> {
    let cred = input["cred"].as_str()?;
    if cred.is_empty()
        || cred.len() > 1400
        || !cred
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return None;
    }
    let prf = Zeroizing::new(bytes(&input["prf"])?);
    if prf.len() != 32 {
        return None;
    }
    Some((
        derive(&prf, me, "passkey")?,
        json!([DOMAIN, "prf", me, cred, public]).to_string(),
    ))
}
fn run(input: &Value) -> Option<Value> {
    let me = input["me"].as_str()?;
    if !uid(me) {
        return None;
    }
    let op = input["op"].as_str()?;
    #[cfg(feature = "ratchet-lab")]
    if op.starts_with("ratchet") {
        return ratchet::run(input, me, op);
    }
    #[cfg(feature = "mls-lab")]
    if op.starts_with("mls") {
        return mls::run(input, me, op);
    }
    if op.starts_with("history") {
        return history::run(input, me, op);
    }
    let root = Zeroizing::new(if op == "create" {
        random::<32>()?
    } else if op == "unwrap" {
        let (key, aad) = factor(input, me, input["bundle"].as_str()?)?;
        open(key.as_slice(), aad.as_bytes(), &input["wrapped"])?
            .as_slice()
            .try_into()
            .ok()?
    } else {
        bytes(&input["secret"])?.try_into().ok()?
    });
    let (sk, pk) = K::derive_keypair(derive(root.as_slice(), me, "kem")?.as_slice());
    let signer = SigningKey::<MlDsa65>::from_seed(&(*derive(root.as_slice(), me, "sign")?).into());
    let mut public = pk.to_bytes().to_vec();
    public.extend_from_slice(&signer.verifying_key().encode());
    let public = B64.encode(public);
    if op == "unwrap" {
        if input["bundle"] != public {
            return None;
        }
        return Some(json!({"secret":B64.encode(root.as_slice())}));
    }
    if op == "wrap" {
        let (key, aad) = factor(input, me, &public)?;
        let wrapped = seal(key.as_slice(), aad.as_bytes(), root.as_slice())?;
        let proof: Signature<MlDsa65> = signer
            .try_sign(
                json!([DOMAIN, "prf-sign", me, input["cred"], public, wrapped])
                    .to_string()
                    .as_bytes(),
            )
            .ok()?;
        return Some(json!({"wrapped":wrapped,"proof":B64.encode(proof.encode())}));
    }
    if matches!(op, "create" | "recover") {
        let key = derive(root.as_slice(), me, "backup")?;
        if op == "create" {
            let legacy = Zeroizing::new(bytes(&input["legacy"])?);
            if legacy.is_empty() || legacy.len() > 1024 {
                return None;
            }
            let backup = seal(key.as_slice(), public.as_bytes(), &legacy)?;
            return Some(
                json!({"secret":B64.encode(root.as_slice()),"bundle":public,"backup":backup}),
            );
        }
        if input["bundle"] != public {
            return None;
        }
        let legacy = open(key.as_slice(), public.as_bytes(), &input["backup"])?;
        return Some(json!({"legacy":B64.encode(legacy.as_slice())}));
    }
    let topic = input["topic"].as_str()?;
    if topic.is_empty() || topic.len() > 100 {
        return None;
    }
    if op == "send" {
        let text = input["inner"].as_str()?;
        let inner = checked_inner(text, me)?;
        let recipients = input["bundles"].as_object()?;
        if input["bundles"][me] != public || !inner["k"].as_object()?.keys().eq(recipients.keys()) {
            return None;
        }
        let key = Zeroizing::new(random::<32>()?);
        let c = seal(key.as_slice(), topic.as_bytes(), text.as_bytes())?;
        let hash = Sha384::digest(c.as_bytes());
        let mut w = json!({"v":4,"s":me,"topic":topic,"b":attachments(&inner),"c":c,"k":{}});
        if let Some(time) = input.get("historyTime") {
            w["historyTime"] = json!(history_marker(time, topic, &inner)?);
        }
        for (uid, v) in recipients {
            let raw = bundle(v)?;
            let pk = <K as Kem>::PublicKey::from_bytes(&raw[..1216]).ok()?;
            let info =
                json!([DOMAIN, topic, me, uid, B64.encode(Sha384::digest(&raw))]).to_string();
            let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha384, K>(
                &OpModeS::Base,
                &pk,
                info.as_bytes(),
                key.as_slice(),
                &hash,
            )
            .ok()?;
            let mut enc = enc.to_bytes().to_vec();
            enc.extend(ct);
            w["k"][uid] = json!(B64.encode(enc));
        }
        let seed = Zeroizing::new(bytes(&input["device"])?);
        if seed.len() != 32 {
            return None;
        }
        let device = SigningKey::<MlDsa65>::from_seed(&(*derive(&seed, me, "device")?).into());
        w["device"] = json!(B64.encode(device.verifying_key().encode()));
        let certificate = json!([DOMAIN, "device", me, public, w["device"]]).to_string();
        let proof: Signature<MlDsa65> = signer.try_sign(certificate.as_bytes()).ok()?;
        w["cert"] = json!(B64.encode(proof.encode()));
        let sig: Signature<MlDsa65> = device.try_sign(&signed(&w)).ok()?;
        w["sig"] = json!(B64.encode(sig.encode()));
        return Some(json!({"wire":w.to_string()}));
    }
    if op != "read" {
        return None;
    }
    let sender = input["sender"].as_str()?;
    let mut w: Value = serde_json::from_str(input["wire"].as_str()?).ok()?;
    if w["v"] != 4
        || w["topic"] != topic
        || w["s"] != sender
        || (sender == me && input["bundle"] != public)
    {
        return None;
    }
    let raw = bundle(&input["bundle"])?;
    let sig = bytes(&w.as_object_mut()?.remove("sig")?)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&raw[1216..].try_into().ok()?);
    let certificate = json!([DOMAIN, "device", sender, input["bundle"], w["device"]]).to_string();
    vk.verify(
        certificate.as_bytes(),
        &Signature::try_from(bytes(&w["cert"])?.as_slice()).ok()?,
    )
    .ok()?;
    let device = VerifyingKey::<MlDsa65>::decode(&bytes(&w["device"])?.as_slice().try_into().ok()?);
    device
        .verify(&signed(&w), &Signature::try_from(sig.as_slice()).ok()?)
        .ok()?;
    let slot = bytes(&w["k"][me])?;
    if slot.len() != 1120 + 48 {
        return None;
    }
    let info = json!([
        DOMAIN,
        topic,
        sender,
        me,
        B64.encode(Sha384::digest(B64.decode(public).ok()?))
    ])
    .to_string();
    let key = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha384, K>(
            &OpModeR::Base,
            &sk,
            &<K as Kem>::EncappedKey::from_bytes(&slot[..1120]).ok()?,
            info.as_bytes(),
            &slot[1120..],
            &Sha384::digest(w["c"].as_str()?.as_bytes()),
        )
        .ok()?,
    );
    let clear = open(&key, topic.as_bytes(), &w["c"])?;
    let text = std::str::from_utf8(&clear).ok()?;
    let inner = checked_inner(text, sender)?;
    if attachments(&inner) != w["b"]
        || !inner["k"]
            .as_object()?
            .keys()
            .eq(w["k"].as_object()?.keys())
    {
        return None;
    }
    let mut result = json!({"inner":text});
    if let Some(time) = w.get("historyTime") {
        result["historyTime"] = json!(history_marker(time, topic, &inner)?);
    }
    Some(result)
}

/// # Safety
/// input is a NUL-terminated UTF-8 request, valid for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn es_dm_call(input: *const c_char) -> *mut c_char {
    let output = std::panic::catch_unwind(|| {
        if input.is_null() {
            return None;
        }
        let data = CStr::from_ptr(input).to_bytes();
        if data.len() > MAX {
            return None;
        }
        run(&serde_json::from_slice(data).ok()?)
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| json!({"error":true}));
    CString::new(output.to_string())
        .expect("escaped JSON")
        .into_raw()
}
/// # Safety
/// output must be an unmodified allocation from es_dm_call, released exactly once.
#[no_mangle]
pub unsafe extern "C" fn es_dm_free(output: *mut c_char) {
    if !output.is_null() {
        CString::from_raw(output).into_bytes_with_nul().zeroize();
    }
}
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn es_dm_alloc(size: usize) -> *mut u8 {
    if size > MAX {
        return std::ptr::null_mut();
    }
    // JS fills exactly size nonzero UTF-8 bytes. es_dm_free releases the CString.
    CString::new(vec![32; size]).unwrap().into_raw().cast()
}
