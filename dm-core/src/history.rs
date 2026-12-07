//! Opt-in, single-snapshot prototype. Independent of device and login keys.
//! The caller supplies only the current visible revision after local verification.
use super::{bytes, json, open, random, seal, uid, Engine, Value, Zeroizing, B64};
const LIMIT: usize = 2 * 1024 * 1024;

fn fields(v: &Value, expected: &[&str]) -> Option<()> {
    let object = v.as_object()?;
    (object.len() == expected.len() && expected.iter().all(|k| object.contains_key(*k)))
        .then_some(())
}

fn check(records: &Value, me: &str) -> Option<()> {
    let mut seen = std::collections::BTreeSet::new();
    for row in records.as_array()? {
        fields(
            row,
            &[
                "id",
                "chat",
                "participants",
                "sender",
                "time",
                "text",
                "attachments",
            ],
        )?;
        let chat = row["chat"].as_str()?;
        let id = row["id"].as_str()?;
        if chat.is_empty() || id.is_empty() || !seen.insert((chat, id)) {
            return None;
        }
        let mut peers = std::collections::BTreeSet::new();
        for peer in row["participants"].as_array()? {
            let id = peer.as_str()?;
            if !uid(id) || !peers.insert(id) {
                return None;
            }
        }
        if peers.len() > 250
            || !peers.contains(me)
            || !peers.contains(row["sender"].as_str()?)
            || row["time"].as_u64()? > 9_007_199_254_740_991
        {
            return None;
        }
        row["text"].as_str()?;
        for item in row["attachments"].as_array()? {
            fields(item, &["type", "data"])?;
            if !matches!(
                item["type"].as_str()?,
                "image/jpeg"
                    | "image/png"
                    | "image/webp"
                    | "image/gif"
                    | "audio/mp4"
                    | "audio/ogg"
                    | "audio/webm"
            ) || bytes(&item["data"])?.is_empty()
            {
                return None;
            }
        }
    }
    Some(())
}

pub(super) fn run(input: &Value, me: &str, op: &str) -> Option<Value> {
    if op == "historyKey" {
        fields(input, &["op", "me", "optIn"])?;
        if input["optIn"] != true {
            return None;
        }
        return Some(json!({"historyKey": B64.encode(*Zeroizing::new(random::<32>()?))}));
    }
    let key = Zeroizing::new(bytes(&input["historyKey"])?);
    if key.len() != 32 {
        return None;
    }
    let aad = format!("europe.social/optional-history/1/{me}");
    match op {
        "historySeal" => {
            fields(input, &["op", "me", "optIn", "historyKey", "records"])?;
            if input["optIn"] != true {
                return None;
            }
            check(&input["records"], me)?;
            let clear = Zeroizing::new(serde_json::to_vec(&input["records"]).ok()?);
            if clear.len() > LIMIT {
                return None;
            }
            Some(json!({"v":1,"ciphertext":seal(&key,aad.as_bytes(),&clear)?}))
        }
        "historyOpen" => {
            fields(input, &["op", "me", "historyKey", "archive"])?;
            let a = &input["archive"];
            fields(a, &["v", "ciphertext"])?;
            if a["v"] != 1 {
                return None;
            }
            let clear = open(&key, aad.as_bytes(), &a["ciphertext"])?;
            if clear.len() > LIMIT {
                return None;
            }
            let records: Value = serde_json::from_slice(&clear).ok()?;
            check(&records, me)?;
            Some(json!({"records":records}))
        }
        _ => None,
    }
}
