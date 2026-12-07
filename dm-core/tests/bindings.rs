use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::{json, Value};
use std::ffi::{CStr, CString};

fn run(request: &Value) -> Option<Value> {
    let input = CString::new(request.to_string()).unwrap();
    // The input stays alive through the call. Decode to an owned value before freeing.
    let reply: Value = unsafe {
        let result = es_dm_core::es_dm_call(input.as_ptr());
        let parsed = serde_json::from_slice(CStr::from_ptr(result).to_bytes());
        es_dm_core::es_dm_free(result);
        parsed.unwrap()
    };
    (reply["error"] != true).then_some(reply)
}

#[test]
fn archive_and_passkey_wraps_bind_the_account_and_credential() {
    let a = run(&json!({"op":"create","me":"7","legacy":"AQ"})).unwrap();
    let mut recover = json!({"op":"recover","me":"7","secret":a["secret"],
            "bundle":a["bundle"],"backup":a["backup"]});
    assert_eq!(run(&recover).unwrap()["legacy"], "AQ");
    recover["me"] = json!("8");
    assert!(run(&recover).is_none());
    let mut wrapped = json!({"op":"wrap","me":"7","secret":a["secret"],
            "prf":B64.encode([9;32]),"cred":"abc","bundle":a["bundle"]});
    wrapped["wrapped"] = run(&wrapped).unwrap()["wrapped"].clone();
    wrapped.as_object_mut().unwrap().remove("secret");
    wrapped["op"] = json!("unwrap");
    assert!(run(&wrapped).unwrap()["secret"] == a["secret"]);
    for (field, wrong) in [
        ("cred", json!("def")),
        ("me", json!("8")),
        ("prf", json!(B64.encode([8; 32]))),
        ("prf", json!(B64.encode([9; 31]))),
        ("bundle", json!("")),
    ] {
        let mut bad = wrapped.clone();
        bad[field] = wrong;
        assert!(run(&bad).is_none(), "{field}");
    }
}

#[test]
fn both_participant_lists_and_the_signed_context_are_required() {
    let a = run(&json!({"op":"create","me":"7","legacy":"AQ"})).unwrap();
    let b = run(&json!({"op":"create","me":"8","legacy":"Ag"})).unwrap();
    let tag = B64.encode([1; 32]);
    let inner = json!({"v":1,"k":{"7":{"t":tag},"8":{"t":tag}}}).to_string();
    let mut send = json!({"op":"send","me":"7","secret":a["secret"],
            "device":B64.encode([3;32]),"topic":"chat","inner":inner,"bundles":{"7":a["bundle"]}});
    assert!(run(&send).is_none());
    send["bundles"]["8"] = b["bundle"].clone();
    let wire = run(&send).unwrap()["wire"].clone();
    let read = json!({"op":"read","me":"8","secret":b["secret"],
            "sender":"7","bundle":a["bundle"],"topic":"chat","wire":wire});
    assert!(run(&read).is_some());
    for (field, wrong) in [
        ("sender", json!("8")),
        ("topic", json!("edit")),
        ("bundle", b["bundle"].clone()),
        ("secret", a["secret"].clone()),
    ] {
        let mut bad = read.clone();
        bad[field] = wrong;
        assert!(run(&bad).is_none(), "{field}");
    }
}

#[test]
fn optional_history_cannot_restore_sessions_or_cross_accounts() {
    let request = json!({"op":"historyKey","me":"7","optIn":true});
    assert!(run(&json!({"op":"historyKey","me":"7"})).is_none());
    let key = run(&request).unwrap()["historyKey"].clone();
    assert_ne!(key, run(&request).unwrap()["historyKey"]);
    let record = json!({"id":"8","chat":"42","participants":["7","8"],"sender":"8",
        "time":1234,"text":"hello","attachments":[{"type":"image/png","data":"AQ"}]});
    let mut send =
        json!({"op":"historySeal","me":"7","historyKey":key,"records":[record],"optIn":false});
    assert!(run(&send).is_none());
    send["optIn"] = json!(true);
    let archive = run(&send).unwrap();
    assert_ne!(run(&send).unwrap(), archive);
    let mut read = json!({"op":"historyOpen","me":"7","historyKey":key,"archive":archive});
    assert_eq!(run(&read).unwrap()["records"], send["records"]);
    read["me"] = json!("8");
    assert!(run(&read).is_none());
    read["me"] = json!("7");
    read["historyKey"] = run(&request).unwrap()["historyKey"].clone();
    assert!(run(&read).is_none());
    send["records"][0]["ratchet"] = json!("do not serialize");
    assert!(run(&send).is_none());
}

#[test]
fn backup_eligibility_is_signed_and_bound_to_original_direct_text() {
    let a = run(&json!({"op":"create","me":"10","legacy":"AQ"})).unwrap();
    let b = run(&json!({"op":"create","me":"2","legacy":"Ag"})).unwrap();
    let tag = B64.encode([2; 32]);
    let inner = json!({"v":1,"k":{"2":{"t":tag},"10":{"t":tag}}});
    let mut send = json!({"op":"send","me":"10","secret":a["secret"],"device":B64.encode([4;32]),
        "topic":"p2-10/message","inner":inner.to_string(),"historyTime":42,"bundles":{"10":a["bundle"],"2":b["bundle"]}});
    let wire = run(&send).unwrap()["wire"].as_str().unwrap().to_owned();
    let mut read = json!({"op":"read","me":"2","secret":b["secret"],"sender":"10","topic":"p2-10/message",
        "bundle":a["bundle"],"wire":wire});
    assert_eq!(run(&read).unwrap()["historyTime"], 42);
    let mut changed: Value = serde_json::from_str(&wire).unwrap();
    changed["historyTime"] = json!(43);
    read["wire"] = json!(changed.to_string());
    assert!(run(&read).is_none());
    changed.as_object_mut().unwrap().remove("historyTime");
    read["wire"] = json!(changed.to_string());
    assert!(run(&read).is_none());
    for (field, bad) in [
        ("topic", json!("g12/message")),
        ("topic", json!("p10-2/message")),
        ("historyTime", json!(0)),
        ("historyTime", json!(9_007_199_254_740_992u64)),
        (
            "inner",
            json!(json!({"v":2,"k":inner["k"],"b":[]}).to_string()),
        ),
    ] {
        let mut bad_send = send.clone();
        bad_send[field] = bad;
        assert!(run(&bad_send).is_none(), "{field}");
    }
    send.as_object_mut().unwrap().remove("historyTime");
    read["wire"] = run(&send).unwrap()["wire"].clone();
    assert!(run(&read).unwrap().get("historyTime").is_none());
}
