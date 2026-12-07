// Inputs are public IETF/NIST vectors assembled by qualification-vectors.py.
use openmls::prelude::{
    Ciphersuite, HashType, HpkeCiphertext, HpkeConfig, HpkeKdfType, OpenMlsCrypto,
};
use openmls_rust_crypto::RustCrypto;
use serde_json::Value;

fn decode(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hexadecimal vector field");
    assert!(text.is_ascii() && text.len() % 2 == 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal digit"))
        .collect()
}

fn check(crypto: &impl OpenMlsCrypto, v: &Value) {
    let suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    assert_eq!(suite.hash_algorithm(), HashType::Sha2_384);
    let HpkeConfig(kem, kdf, aead) = suite.hpke_config();
    assert_eq!(
        (
            suite as u16,
            kem as u16,
            kdf as u16,
            aead as u16,
            suite.signature_algorithm() as u16
        ),
        (0x0020, 0x647a, 2, 3, 0x0904),
        "draft-08 wire mapping"
    );
    let kp = crypto
        .derive_hpke_keypair(suite.hpke_config(), &decode(&v["ikmR"]))
        .expect("HPKE-PQ deterministic receiver key derivation");
    assert_eq!(kp.public, decode(&v["pkRm"]));
    assert_eq!(&*kp.private, decode(&v["skRm"]));
    for (kdf, sample) in [
        (HpkeKdfType::HkdfSha256, &v["encryptions"][0]),
        (HpkeKdfType::HkdfSha384, &v["sha384"]),
    ] {
        let c = HpkeCiphertext {
            kem_output: decode(&v["enc"]).into(),
            ciphertext: decode(&sample["ct"]).into(),
        };
        let open = |aad: &[u8]| {
            crypto.hpke_open(
                HpkeConfig(kem, kdf, aead),
                &c,
                &kp.private,
                &decode(&v["info"]),
                aad,
            )
        };
        assert_eq!(
            open(&decode(&sample["aad"])).expect("independent HPKE ciphertext"),
            decode(&sample["pt"])
        );
        assert!(open(b"wrong aad").is_err());
    }
    let sig = &v["nist"];
    let mut message = decode(&sig["message"]);
    let public = decode(&sig["pk"]);
    let signature = decode(&sig["signature"]);
    let verify =
        |m: &[u8]| crypto.verify_signature(suite.signature_algorithm(), m, &public, &signature);
    verify(&message).expect("NIST ML-DSA-44 empty context");
    message.push(0);
    assert!(verify(&message).is_err());
    println!("Passed draft-08 mapping, IETF KEM/key schedule, application SHA384 case, NIST ML-DSA-44 and negative controls.");
}

fn main() {
    let filename = std::env::args()
        .nth(1)
        .expect("path to qualification vectors");
    let input = std::fs::read(filename).expect("read vectors");
    check(
        &RustCrypto::default(),
        &serde_json::from_slice(&input).expect("parse vectors"),
    );
}
