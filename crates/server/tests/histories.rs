//! Random histories of two accounts, against a model written from what apps expect, while server, connections and saves fail.
//!
//! In each step a few devices ask at once. Some order of these requests must explain every answer and what is there after.
//! Request without a clear answer may have happened or not; what any answer showed must have. Some devices do not hear
//! their answer and send the same bytes again, as Chrome does by itself: that must not happen twice.
//!
//! `HISTORY_SEED`: repeats a run. `HISTORIES`: how many, `HISTORY_STEPS`: how long each. `HISTORY_CRASH`: command that
//! crashes PostgreSQL and starts it again.

mod common;

use common::*;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Server chooses these.
const DATE: &str = "*date";
const ID: &str = "*id";
const URL: &str = "*url";

fn is_date(text: &str) -> bool {
    text.len() == 24 && text.starts_with("20") && text.ends_with('Z')
}

/// `told` is what model says, up to what server chooses.
fn fits(told: &Value, seen: &Value) -> bool {
    match (told, seen) {
        (Value::String(told), Value::String(seen)) if told == DATE => is_date(seen),
        (Value::String(told), Value::String(seen)) if told == ID => seen.len() == 36,
        (Value::String(told), Value::String(seen)) if told == URL => seen.starts_with("/api/ciphers/"),
        (Value::Object(told), Value::Object(seen)) => {
            told.len() == seen.len()
                && told.iter().all(|(name, told)| match (told, seen.get(name)) {
                    // in any order
                    (Value::Array(told), Some(Value::Array(seen))) if name == "attachments" => {
                        told.len() == seen.len() && told.iter().all(|told| seen.iter().any(|v| fits(told, v)))
                    }
                    (told, seen) => seen.is_some_and(|seen| fits(told, seen)),
                })
        }
        (Value::Array(told), Value::Array(seen)) => {
            told.len() == seen.len() && told.iter().zip(seen).all(|(told, seen)| fits(told, seen))
        }
        _ => told == seen,
    }
}

type ById = BTreeMap<String, Value>;

#[derive(Clone, Default)]
struct Vault {
    name: Value,
    /// as apps are shown them, by id. Id that only server knows yet begins with `*`.
    ciphers: ById,
    folders: ById,
    /// Attachments by id. None: contents are still to come.
    files: BTreeMap<String, Option<Vec<u8>>>,
    /// requests of this step that made something
    made: BTreeSet<usize>,
}

/// What is there, as one device sees it.
struct Seen {
    sync: Value,
    files: BTreeMap<String, Option<Vec<u8>>>,
}

fn by_id(list: &Value) -> ById {
    list.as_array().unwrap().iter().map(|one| (id(one), one.clone())).collect()
}

fn attachments(item: &Value) -> impl Iterator<Item = &Value> {
    item["attachments"].as_array().into_iter().flatten()
}

fn id(one: &Value) -> String {
    one["id"].as_str().unwrap().to_owned()
}

/// Fills in what server chose, and says which ids it gave. None: something else is there.
fn settle(told: &ById, seen: &Value) -> Option<(ById, Vec<(String, String)>)> {
    let seen = by_id(seen);
    if told.len() != seen.len() {
        return None;
    }
    let mut left: Vec<_> = seen.iter().filter(|(id, _)| !told.contains_key(*id)).collect();
    let mut given = Vec::new();
    for (id, told) in told {
        match seen.get(id) {
            Some(seen) if fits(told, seen) => {}
            None if id.starts_with('*') => {
                let (new, _) = left.remove(left.iter().position(|(_, v)| fits(told, v))?);
                given.push((id.clone(), new.clone()));
            }
            _ => return None,
        }
    }
    Some((seen, given))
}

impl Vault {
    fn settled(&self, sync: &Value) -> Option<Vault> {
        if self.name != sync["profile"]["name"] {
            return None;
        }
        let (folders, given) = settle(&self.folders, &sync["folders"])?;
        let mut ciphers = self.ciphers.clone();
        for (told, id) in given {
            ciphers
                .values_mut()
                .filter(|item| item["folderId"] == told)
                .for_each(|item| item["folderId"] = json!(id));
        }
        let (ciphers, _) = settle(&ciphers, &sync["ciphers"])?;
        // announcement without an answer: file is new here
        let file = |one: &Value| (id(one), self.files.get(&id(one)).cloned().flatten());
        let files = ciphers.values().flat_map(attachments).map(file).collect();
        Some(Vault { name: self.name.clone(), ciphers, folders, files, made: self.made.clone() })
    }

    /// For whoever looks into a failure.
    fn differences(&self, seen: &Seen) -> Vec<String> {
        let mut all = Vec::new();
        for (told, seen) in [(&self.ciphers, &seen.sync["ciphers"]), (&self.folders, &seen.sync["folders"])] {
            let seen = by_id(seen);
            for (id, told) in told.iter().filter(|(id, told)| !seen.get(*id).is_some_and(|s| fits(told, s))) {
                all.push(format!("{id}\n  told: {told}\n  seen: {}", seen.get(id).unwrap_or(&Value::Null)));
            }
            all.extend(
                seen.iter().filter(|(id, _)| !told.contains_key(*id)).map(|(_, one)| format!("new: {one}")),
            );
        }
        let size = |data: &Option<Vec<u8>>| data.as_ref().map(Vec::len);
        for (id, data) in self.files.iter().filter(|(id, data)| seen.files.get(*id) != Some(data)) {
            all.push(format!("file {id}: told {:?}, seen {:?}", size(data), seen.files.get(id).map(size)));
        }
        if self.name != seen.sync["profile"]["name"] {
            all.push(format!("name: told {}, seen {}", self.name, seen.sync["profile"]["name"]));
        }
        all
    }

    /// Item that names a folder which is gone is in none.
    fn placed(&self, mut item: Value) -> Value {
        if item["folderId"].as_str().is_some_and(|id| !self.folders.contains_key(id)) {
            item["folderId"] = Value::Null;
        }
        item
    }

    fn touch(&mut self, id: &str) -> Option<&mut Value> {
        let cipher = self.ciphers.get_mut(id)?;
        cipher["revisionDate"] = json!(DATE);
        Some(cipher)
    }

    fn erase(&mut self, id: &str) {
        let item = self.ciphers.remove(id).unwrap_or_default();
        attachments(&item).for_each(|file| drop(self.files.remove(&self::id(file))));
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mark {
    Trash,
    Restore,
    Archive,
    Unarchive,
}

#[derive(Clone, Debug)]
enum Op {
    Sync,
    Name(String),
    Create(Value),
    Edit(String, Value),
    Mark(Mark, Vec<String>, bool),
    Move(Vec<String>, Value),
    Partial(String, Value, bool),
    Erase(Vec<String>, bool),
    Folder(String),
    Rename(String, String),
    EraseFolder(String),
    /// folders by name, and those that user chose also by id
    Import(Vec<Value>, Vec<(Value, String)>, Vec<(usize, usize)>),
    /// bytes, and what tells it from others: apps never announce twice in same words
    Announce(String, usize, usize),
    /// bytes, first one
    Upload(String, String, usize, usize),
    Detach(String, String),
}

/// Part that is lost, doubled or out of place shows.
fn contents(size: usize, first: usize) -> Vec<u8> {
    (first..first + size).map(|i| (i % 251) as u8).collect()
}

/// What came back, if anything did.
enum Reply {
    Done(Value),
    /// surely nothing happened
    Refused(u16),
    Unknown,
}

/// What apps are shown of a new item.
fn shown(sent: &Value) -> Value {
    let mut all = json!({
        "object": "cipherDetails", "id": ID, "revisionDate": DATE, "creationDate": DATE, "deletedDate": null,
        "archivedDate": sent["archivedDate"], "folderId": sent["folderId"], "favorite": sent["favorite"] == true, "attachments": null,
        "organizationId": null, "organizationUseTotp": true, "collectionIds": [], "edit": true, "viewPassword": true,
        "permissions": {"delete": true, "restore": true},
    });
    let owned = ["lastKnownRevisionDate", "encryptedFor", "encryptedByKeyId", "attachments2"];
    for (name, value) in sent.as_object().unwrap() {
        if all.get(name).is_none() && !owned.contains(&&**name) && !value.is_null() {
            all[name] = value.clone();
        }
    }
    all
}

fn size_name(size: usize) -> String {
    match size {
        0..1024 => format!("{size} Bytes"),
        _ => {
            let n = format!("{:.2}", size as f64 / 1024.0);
            format!("{} KB", n.trim_end_matches('0').trim_end_matches('.'))
        }
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Reply::Done(said) => write!(f, "{said}"),
            Reply::Refused(status) => write!(f, "refused, {status}"),
            Reply::Unknown => f.write_str("unknown"),
        }
    }
}

impl Op {
    fn send(&self, app: &mut App) -> std::io::Result<Answer> {
        let null = Value::Null;
        let cipher = |id: &str| format!("/api/ciphers/{id}");
        match self {
            Op::Sync => app.try_call("GET", "/api/sync?excludeDomains=true", null),
            Op::Name(name) => app.try_call("PUT", "/api/accounts/profile", json!({ "name": name })),
            Op::Create(item) => app.try_call("POST", "/api/ciphers", item.clone()),
            Op::Edit(id, item) => app.try_call("PUT", &cipher(id), item.clone()),
            Op::Mark(mark, ids, many) => {
                let verb = match mark {
                    Mark::Trash => "delete",
                    Mark::Restore => "restore",
                    Mark::Archive => "archive",
                    Mark::Unarchive => "unarchive",
                };
                match many {
                    true => app.try_call("PUT", &cipher(verb), json!({ "ids": ids })),
                    false => app.try_call("PUT", &format!("{}/{verb}", cipher(&ids[0])), null),
                }
            }
            Op::Move(ids, to) => app.try_call("PUT", &cipher("move"), json!({"ids": ids, "folderId": to})),
            Op::Partial(id, folder, favorite) => app.try_call(
                "PUT",
                &format!("{}/partial", cipher(id)),
                json!({"folderId": folder, "favorite": favorite}),
            ),
            Op::Erase(ids, true) => app.try_call("DELETE", "/api/ciphers", json!({ "ids": ids })),
            Op::Erase(ids, false) => app.try_call("DELETE", &cipher(&ids[0]), null),
            Op::Folder(name) => app.try_call("POST", "/api/folders", json!({ "name": name })),
            Op::Rename(id, name) => {
                app.try_call("PUT", &format!("/api/folders/{id}"), json!({ "name": name }))
            }
            Op::EraseFolder(id) => app.try_call("DELETE", &format!("/api/folders/{id}"), null),
            Op::Import(ciphers, folders, links) => {
                let folders: Vec<_> =
                    folders.iter().map(|(id, name)| json!({"id": id, "name": name})).collect();
                let links: Vec<_> =
                    links.iter().map(|(key, value)| json!({"key": key, "value": value})).collect();
                let all = json!({"ciphers": ciphers, "folders": folders, "folderRelationships": links});
                app.try_call("POST", "/api/ciphers/import", all)
            }
            Op::Announce(id, size, name) => {
                let about = json!({"key": "2.k|e|y", "fileName": format!("2.{name}|n|m"), "fileSize": size});
                app.try_call("POST", &format!("{}/attachment/v2", cipher(id)), about)
            }
            Op::Upload(id, file, size, first) => {
                let bearer = format!("Bearer {}", app.token);
                let head = [("authorization", &*bearer), ("content-type", "multipart/form-data; boundary=b")];
                let about = b"--b\r\nContent-Disposition: form-data; name=\"data\"; filename=\"f\"\r\n\r\n";
                let body = [&about[..], &contents(*size, *first), b"\r\n--b--\r\n"].concat();
                app.http.send("POST", &format!("{}/attachment/{file}", cipher(id)), &head, &body)?;
                app.http.read()
            }
            Op::Detach(id, file) => {
                app.try_call("DELETE", &format!("{}/attachment/{file}", cipher(id)), null)
            }
        }
    }

    fn reply(&self, app: &mut App) -> Reply {
        let Ok(answer) = self.send(app) else { return Reply::Unknown };
        let said = if answer.body.is_empty() { Value::Null } else { answer.json() };
        let sorry = |what: &str| said["message"].as_str().is_some_and(|text| text.contains(what));
        match answer.status {
            200 => Reply::Done(said),
            503 if sorry("may not have been saved") => Reply::Unknown,
            503 if sorry("could not save this change") || sorry("cannot reach its database") => {
                Reply::Refused(503)
            }
            500 if sorry("could not save this file") => Reply::Refused(500),
            status @ (400 | 404) => Reply::Refused(status),
            status => panic!("{self:?}: {status} {said}"),
        }
    }

    /// `n`: tells new things of a step apart; same one again changes nothing. Error: server must refuse.
    fn act(&self, v: &Vault, n: usize) -> Result<Vault, u16> {
        let mut v = v.clone();
        // of many, those that are gone are passed over
        let some = |v: &Vault, ids: &[String]| match ids {
            [one] if !v.ciphers.contains_key(one) => Err(404_u16),
            _ => Ok(ids.iter().filter(|id| v.ciphers.contains_key(*id)).cloned().collect::<Vec<_>>()),
        };
        let makes = matches!(self, Op::Create(_) | Op::Folder(_) | Op::Import(..) | Op::Announce(..));
        let again = makes && !v.made.insert(n);
        match self {
            Op::Sync => {}
            Op::Create(_) | Op::Folder(_) | Op::Import(..) if again => {}
            Op::Name(name) if name.len() > 256 => return Err(400),
            Op::Name(name) => v.name = json!(name),
            Op::Create(item) => drop(v.ciphers.insert(format!("*{n}"), v.placed(shown(item)))),
            Op::Edit(id, item) => {
                let old = v.ciphers.get(id).ok_or(404_u16)?;
                let mut new = v.placed(shown(item));
                for kept in ["id", "creationDate", "deletedDate", "archivedDate", "attachments"] {
                    new[kept] = old[kept].clone();
                }
                if old["revisionDate"] != item["lastKnownRevisionDate"] {
                    new["revisionDate"] = old["revisionDate"].clone();
                    return if new == *old { Ok(v) } else { Err(400) };
                }
                v.ciphers.insert(id.clone(), new);
            }
            Op::Mark(mark, ids, _) => {
                for id in some(&v, ids)? {
                    let item = v.touch(&id).unwrap();
                    match mark {
                        Mark::Trash => item["deletedDate"] = json!(DATE),
                        Mark::Restore => item["deletedDate"] = Value::Null,
                        Mark::Archive => item["archivedDate"] = json!(DATE),
                        Mark::Unarchive => item["archivedDate"] = Value::Null,
                    }
                }
            }
            Op::Move(_, to) if to.as_str().is_some_and(|to| !v.folders.contains_key(to)) => return Err(404),
            Op::Move(ids, to) => {
                // no answer names a new revision, and app's next edit starts from the one it has: here and below
                for id in some(&v, ids)? {
                    v.ciphers.get_mut(&id).unwrap()["folderId"] = to.clone();
                }
            }
            Op::Partial(id, folder, favorite) => {
                let folder = v.placed(json!({ "folderId": folder }))["folderId"].take();
                let item = v.touch(id).ok_or(404_u16)?;
                (item["folderId"], item["favorite"]) = (folder, json!(favorite));
            }
            Op::Erase(ids, _) => ids.iter().for_each(|id| v.erase(id)),
            Op::Folder(name) => {
                let new = json!({"object": "folder", "id": ID, "revisionDate": DATE, "name": name});
                v.folders.insert(format!("*{n}"), new);
            }
            Op::Rename(id, name) => {
                let folder = v.folders.get_mut(id).ok_or(404_u16)?;
                (folder["name"], folder["revisionDate"]) = (json!(name), json!(DATE));
            }
            Op::EraseFolder(id) => {
                if v.folders.remove(id).is_none() {
                    return Ok(v);
                }
                for item in v.ciphers.values_mut().filter(|item| item["folderId"] == json!(id)) {
                    item["folderId"] = Value::Null;
                }
            }
            Op::Import(ciphers, folders, links) => {
                let mut into = Vec::new();
                for (i, (id, name)) in folders.iter().enumerate() {
                    if let Some(id) = id.as_str().filter(|id| v.folders.contains_key(*id)) {
                        into.push(id.to_owned());
                        continue;
                    }
                    let new = json!({"object": "folder", "id": ID, "revisionDate": DATE, "name": name});
                    into.push(format!("*{n} {i}"));
                    v.folders.insert(into[i].clone(), new);
                }
                for (i, item) in ciphers.iter().enumerate() {
                    let mut new = shown(item);
                    let folder = links.iter().find(|(key, _)| *key == i);
                    new["folderId"] = folder.map_or(Value::Null, |(_, folder)| json!(into[*folder]));
                    v.ciphers.insert(format!("*{n} {i}"), new);
                }
            }
            Op::Announce(id, size, name) => {
                let item = v.touch(id).ok_or(404_u16)?;
                let file = json!({
                    "object": "attachment", "id": ID, "url": URL, "size": size.to_string(), "sizeName": size_name(*size),
                    "fileName": format!("2.{name}|n|m"), "key": "2.k|e|y",
                });
                match &mut item["attachments"] {
                    _ if again => {}
                    Value::Array(all) => all.push(file),
                    none => *none = json!([file]),
                }
            }
            Op::Upload(id, file, size, first) => {
                let item = v.ciphers.get_mut(id).ok_or(404_u16)?;
                match v.files.get_mut(file) {
                    Some(there @ None) => *there = Some(contents(*size, *first)),
                    // only answer was lost
                    Some(Some(_)) => return Ok(v),
                    None => return Err(404),
                }
                for one in item["attachments"].as_array_mut().into_iter().flatten() {
                    if one["id"] == json!(file) {
                        (one["size"], one["sizeName"]) = (json!(size.to_string()), json!(size_name(*size)));
                    }
                }
            }
            Op::Detach(id, file) => {
                if v.files.remove(file).is_none() {
                    return if v.ciphers.contains_key(id) { Ok(v) } else { Err(404) };
                }
                let item = v.touch(id).ok_or(404_u16)?;
                let left = item["attachments"].as_array_mut().unwrap();
                left.retain(|one| one["id"] != json!(file));
                if left.is_empty() {
                    item["attachments"] = Value::Null;
                }
            }
        }
        Ok(v)
    }

    /// What answer says of vault. None: it says something else.
    fn learn(&self, mut v: Vault, n: usize, said: &Value) -> Option<Vault> {
        let new = format!("*{n}");
        let name = |told: &mut ById, old: &str, seen: &Value| {
            // sync may have named it already
            let one = told.remove(old).or_else(|| told.remove(&id(seen)))?;
            fits(&one, seen).then(|| drop(told.insert(id(seen), seen.clone())))
        };
        match self {
            Op::Sync => return v.settled(&ordered(said.clone())),
            Op::Create(_) => name(&mut v.ciphers, &new, said)?,
            Op::Folder(_) => name(&mut v.folders, &new, said)?,
            Op::Edit(id, _) | Op::Partial(id, ..) => name(&mut v.ciphers, id, said)?,
            Op::Rename(id, _) => name(&mut v.folders, id, said)?,
            Op::Announce(id, ..) => {
                let file = said["attachmentId"].as_str()?.to_owned();
                name(&mut v.ciphers, id, &said["cipherResponse"])?;
                v.files.insert(file, None);
            }
            Op::Detach(id, _) => name(&mut v.ciphers, id, &said["cipher"])?,
            Op::Name(text) => assert_eq!(said["name"], json!(text)),
            _ => {}
        }
        Some(v)
    }
}

fn random_text(d: &mut Dice) -> String {
    const ODD: [&str; 8] = ["\"", "\\", "\n", "\u{1f426}", "é", "\u{2028}", "/", "\u{7f}"];
    let mut text = format!("2.{}", d.roll(1 << 30));
    for _ in 0..d.roll(4) {
        text += d.one(&ODD).unwrap();
    }
    if d.roll(20) == 0 {
        text += &"x".repeat(d.roll(20_000));
    }
    text
}

fn random_value(d: &mut Dice, deep: usize) -> Value {
    match d.roll(if deep == 0 { 7 } else { 10 }) {
        0 => Value::Null,
        1 => json!(d.roll(2) == 0),
        2 => json!(d.roll(1 << 20)),
        3 => json!([-1.5, 1e300, 0.1, -7.0][d.roll(4)]),
        4..7 => json!(random_text(d)),
        7 => (0..d.roll(4)).map(|_| random_value(d, deep - 1)).collect(),
        _ => {
            (0..d.roll(4)).map(|i| (format!("m{i}"), random_value(d, deep - 1))).collect::<Map<_, _>>().into()
        }
    }
}

fn random_item(d: &mut Dice, folder: Value) -> Value {
    let mut item = json!({
        "type": 1 + d.roll(9), "folderId": folder, "favorite": d.roll(3) == 0, "reprompt": d.roll(2),
        "key": random_text(d), "data": random_text(d),
    });
    // later release of an app sends what this server never heard of
    let later = d.roll(2) * d.roll(6);
    for _ in 0..later {
        item[format!("later{}", d.roll(9))] = random_value(d, 3);
    }
    // server answers for these itself
    for (name, value) in [
        ("id", json!(device_id(5))),
        ("edit", json!(false)),
        ("archivedDate", json!("2026-01-02T03:04:05.678Z")),
        ("revisionDate", json!("1999-01-01T00:00:00.000Z")),
        ("attachments2", json!({"x": {"key": "k"}})),
        ("encryptedFor", json!("me")),
        ("collectionIds", json!(["a"])),
    ] {
        if d.roll(6) == 0 {
            item[name] = value;
        }
    }
    item
}

fn random_op(d: &mut Dice, v: &Vault, old: &[(String, Value)]) -> Op {
    let (ids, folders): (Vec<_>, Vec<_>) = (v.ciphers.keys().collect(), v.folders.keys().collect());
    let gone = device_id(77);
    let some = |d: &mut Dice| match d.one(&ids) {
        Some(id) if d.roll(12) > 0 => (*id).clone(),
        _ => gone.clone(),
    };
    let folder = |d: &mut Dice| match (d.one(&folders), d.roll(20)) {
        (Some(id), 0..10) => json!(id),
        (_, 19) => json!(gone),
        _ => Value::Null,
    };
    let any_folder = |d: &mut Dice| d.one(&folders).map_or(gone.clone(), |id| (*id).clone());
    let files: Vec<(&String, &Value)> =
        v.ciphers.iter().flat_map(|(id, item)| attachments(item).map(move |file| (id, file))).collect();
    let mark = [Mark::Trash, Mark::Restore, Mark::Archive, Mark::Unarchive][d.roll(4)];
    match d.roll(if ids.len() < 12 { 34 } else { 30 }) {
        0..3 => Op::Sync,
        3 => Op::Name(random_text(d)),
        4..9 => {
            let never = json!("2026-01-01T00:00:00.000Z");
            let (id, from) = match d.one(old) {
                // not newest any more
                Some(old) if d.roll(5) == 0 => old.clone(),
                _ => {
                    let id = some(d);
                    let from = v.ciphers.get(&id).map_or(never, |item| item["revisionDate"].clone());
                    (id, from)
                }
            };
            let into = folder(d);
            let mut item = random_item(d, into);
            item["lastKnownRevisionDate"] = from;
            Op::Edit(id, item)
        }
        9..11 => Op::Mark(mark, vec![some(d)], false),
        11..13 => Op::Mark(mark, (0..1 + d.roll(4)).map(|_| some(d)).collect(), true),
        13 => Op::Move((0..1 + d.roll(4)).map(|_| some(d)).collect(), folder(d)),
        14 => Op::Partial(some(d), folder(d), d.roll(2) == 0),
        15 => Op::Erase(vec![some(d)], false),
        16 => Op::Erase((0..1 + d.roll(4)).map(|_| some(d)).collect(), true),
        17 => Op::Folder(random_text(d)),
        18 => Op::Rename(any_folder(d), random_text(d)),
        19 => Op::EraseFolder(any_folder(d)),
        20 => {
            let ciphers: Vec<_> = (0..1 + d.roll(3)).map(|_| random_item(d, Value::Null)).collect();
            let folders: Vec<_> = (0..1 + d.roll(2)).map(|_| (folder(d), random_text(d))).collect();
            let links =
                (0..ciphers.len()).filter(|i| i % 2 == 0).map(|i| (i, d.roll(folders.len()))).collect();
            Op::Import(ciphers, folders, links)
        }
        21..24 => {
            let size = [0, 5, 8088, 9000, 300_000][d.roll(5)];
            Op::Announce(some(d), size, d.roll(1 << 30))
        }
        24..29 => match d.one(&files) {
            Some((id, file)) if d.roll(4) == 0 => Op::Detach((*id).clone(), self::id(file)),
            Some((id, file)) => {
                let size: usize = file["size"].as_str().unwrap().parse().unwrap();
                let size = if d.roll(6) == 0 { size + 1 } else { size };
                Op::Upload((*id).clone(), self::id(file), size, d.roll(251))
            }
            None => Op::Sync,
        },
        _ => {
            let into = folder(d);
            Op::Create(random_item(d, into))
        }
    }
}

/// All orders of so many.
fn orders(n: usize) -> Vec<Vec<usize>> {
    match n {
        0 => vec![vec![]],
        _ => orders(n - 1)
            .into_iter()
            .flat_map(|order| {
                (0..n).map(move |at| {
                    let mut order = order.clone();
                    order.insert(at, n - 1);
                    order
                })
            })
            .collect(),
    }
}

/// What request `n` and its reply leave of a vault. `twice`: other upload of same file is under way.
fn after(v: Vault, n: usize, (op, reply): &(Op, Reply), twice: bool) -> Vec<Vault> {
    match (op.act(&v, n), reply) {
        (Ok(new), Reply::Done(said)) => op.learn(new, n, said).into_iter().collect(),
        (Err(told), Reply::Refused(status)) if told == *status => vec![v],
        (_, Reply::Refused(500 | 503)) => vec![v],
        (Ok(_), Reply::Refused(400)) if twice => vec![v],
        (Ok(new), Reply::Unknown) => vec![new, v],
        (Err(_), Reply::Unknown) => vec![v],
        _ => vec![],
    }
}

/// Every vault that this step may have left.
fn explain(before: &Vault, asked: &[(Op, Reply)]) -> Vec<Vault> {
    let mut all = Vec::new();
    for order in orders(asked.len()) {
        let mut now = vec![before.clone()];
        for n in order {
            let twice = matches!(&asked[n].0, Op::Upload(_, file, ..) if asked.iter().enumerate().any(
                |(other, (op, _))| other != n && matches!(op, Op::Upload(_, same, ..) if same == file),
            ));
            now = now.into_iter().flat_map(|v| after(v, n, &asked[n], twice)).collect();
        }
        all.extend(now);
    }
    all
}

/// None: server hung up in the middle of a file, because it lost its database.
fn look(app: &mut App) -> Option<Seen> {
    let sync = app.sync();
    let mut files = BTreeMap::new();
    for item in sync["ciphers"].as_array().unwrap() {
        for file in attachments(item) {
            let path = format!("/api/ciphers/{}/attachment/{}", id(item), id(file));
            let told = app.call("GET", &path, Value::Null);
            let data = match told.status {
                200 => {
                    let url = told.json()["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap().to_owned();
                    app.http.send("GET", &url, &[], b"").ok()?;
                    Some(app.http.read().ok()?.ok().body)
                }
                _ => None,
            };
            files.insert(id(file), data);
        }
    }
    Some(Seen { sync, files })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Trouble {
    None,
    /// all requests in one turn
    Together,
    /// server is killed, after so many microseconds
    Kill(u64),
    /// its sessions with PostgreSQL end
    Cut(u64),
    /// in same turn as requests
    CutTogether,
    /// PostgreSQL refuses every save
    Refuse,
    Crash(u64),
}

fn random_trouble(d: &mut Dice) -> Trouble {
    let soon = d.roll(4000) as u64;
    match d.roll(100) {
        ..8 if std::env::var("HISTORY_CRASH").is_ok() => Trouble::Crash(soon),
        0..45 => Trouble::None,
        45..60 => Trouble::Together,
        60..70 => Trouble::Kill(soon),
        70..80 => Trouble::Cut(soon),
        80..90 => Trouble::CutTogether,
        _ => Trouble::Refuse,
    }
}

const DEVICES: usize = 3;

struct Account {
    key: Passkey,
    apps: Vec<App>,
    vault: Vault,
    /// versions that are not newest any more
    old: Vec<(String, Value)>,
}

fn history(seed: u64, steps: usize) {
    let mut d = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut s = Server::start().may_say(&LOST).may_say(&[
        "the disk is full",
        "waiting for",
        "another server is using",
        "could not be folded",
    ]);
    s.sql("CREATE TABLE trouble (now boolean)");
    s.sql("INSERT INTO trouble VALUES (false)");
    s.sql(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
         'BEGIN IF (SELECT now FROM trouble) THEN RAISE EXCEPTION ''the disk is full''; END IF; RETURN NEW; END'",
    );
    s.sql("CREATE TRIGGER refuse BEFORE INSERT ON nuthatch_log FOR EACH ROW EXECUTE FUNCTION refuse()");
    let mut accounts: Vec<Account> = ["a@example.org", "b@example.org"]
        .iter()
        .map(|email| {
            let key = join(&s, email);
            let apps = (1..=DEVICES as u32).map(|n| App::login(&s, &key, n)).collect();
            Account { key, apps, vault: Vault::default(), old: Vec::new() }
        })
        .collect();

    for step in 0..steps {
        let trouble = random_trouble(&mut d);
        let mut asked: [Vec<Op>; 2] = [Vec::new(), Vec::new()];
        for (account, asked) in accounts.iter().zip(&mut asked) {
            let many = d.roll(DEVICES + 1);
            asked.extend((0..many).map(|_| random_op(&mut d, &account.vault, &account.old)));
        }
        if trouble == Trouble::Refuse {
            s.sql("UPDATE trouble SET now = true");
        }
        let go = AtomicBool::new(false);
        let mut replies: Vec<Vec<Reply>> = Vec::new();
        std::thread::scope(|scope| {
            let threads: Vec<Vec<_>> = accounts
                .iter_mut()
                .zip(&asked)
                .map(|(account, asked)| {
                    let ask = |(app, op): (&'_ mut App, &'_ Op)| {
                        while !go.load(Ordering::Acquire) {
                            std::thread::yield_now();
                        }
                        op.reply(app)
                    };
                    account.apps.iter_mut().zip(asked).map(|one| scope.spawn(move || ask(one))).collect()
                })
                .collect();
            let start = |after: u64| {
                go.store(true, Ordering::Release);
                std::thread::sleep(Duration::from_micros(after));
            };
            match trouble {
                Trouble::None | Trouble::Refuse => start(0),
                Trouble::Together => s.asleep(|| start(3000)),
                Trouble::CutTogether => s.asleep(|| {
                    start(3000);
                    disconnect(&s, IDLE);
                    eventually(|| connections(&s).is_empty());
                }),
                Trouble::Cut(soon) => {
                    start(soon);
                    disconnect(&s, "true");
                }
                Trouble::Kill(soon) => {
                    start(soon);
                    s.kill();
                }
                Trouble::Crash(soon) => {
                    start(soon);
                    let crash = std::env::var("HISTORY_CRASH").unwrap();
                    assert!(Command::new("sh").args(["-c", &crash]).status().unwrap().success());
                }
            }
            replies =
                threads.into_iter().map(|t| t.into_iter().map(|t| t.join().unwrap()).collect()).collect();
        });
        match trouble {
            Trouble::Refuse => drop(s.sql("UPDATE trouble SET now = false")),
            Trouble::Kill(_) => s.boot(),
            _ => {}
        }
        for ((account, asked), replies) in accounts.iter_mut().zip(asked).zip(replies) {
            let mut asked: Vec<(Op, Reply)> = asked.into_iter().zip(replies).collect();
            let mut again = Vec::new();
            for (n, ((op, reply), app)) in asked.iter_mut().zip(&mut account.apps).enumerate() {
                let deaf = matches!(reply, Reply::Unknown) || d.roll(4) == 0;
                if deaf {
                    app.reconnect(&s);
                    *reply = Reply::Unknown;
                    again.push((n, (op.clone(), op.reply(app))));
                }
            }
            let app = d.roll(DEVICES);
            let seen = loop {
                account.apps.iter_mut().for_each(|app| app.reconnect(&s));
                if let Some(seen) = look(&mut account.apps[app]) {
                    break seen;
                }
            };
            let mut may = explain(&account.vault, &asked);
            for (n, one) in &again {
                // server may not know yet that first connection is gone
                let twice = matches!(one.0, Op::Upload(..));
                may = may.into_iter().flat_map(|v| after(v, *n, one, twice)).collect();
            }
            let Some(now) = may.iter().find_map(|v| {
                let v = v.settled(&seen.sync)?;
                (v.files == seen.files).then_some(v)
            }) else {
                let least = may.iter().map(|v| v.differences(&seen)).min_by_key(Vec::len).unwrap_or_default();
                panic!(
                    "HISTORY_SEED={seed}, step {step}, {trouble:?}: nothing explains {asked:#?}\nthen {again:#?}\nBest try:\n{}",
                    least.join("\n")
                );
            };
            for (id, item) in &account.vault.ciphers {
                let Some(new) = now.ciphers.get(id) else { continue };
                if new["revisionDate"] != item["revisionDate"] {
                    // apps cut dates to seconds
                    let second = |v: &Value| v["revisionDate"].as_str().unwrap()[..19].to_owned();
                    assert!(second(new) > second(item), "HISTORY_SEED={seed}, step {step}: {id}");
                    account.old.push((id.clone(), item["revisionDate"].clone()));
                }
            }
            account.vault = Vault { made: BTreeSet::new(), ..now };
        }
    }
    // what is there is there for good, and nothing else
    s.kill();
    s.boot();
    let mut parts = 0;
    for account in &mut accounts {
        let mut app = App::login(&s, &account.key, 9);
        let seen = look(&mut app).unwrap();
        assert!(account.vault.settled(&seen.sync).is_some(), "HISTORY_SEED={seed}: after a restart");
        assert!(account.vault.files == seen.files, "HISTORY_SEED={seed}: after a restart");
        parts += seen.files.values().flatten().map(|data| data.len().div_ceil(8088)).sum::<usize>();
    }
    println!("HISTORY_SEED={seed}: {parts} parts have a name, {} are there", s.parts());
    eventually(|| s.parts() == parts);
}

#[test]
fn every_history_has_an_explanation() {
    let number = |name: &str, usual: u64| std::env::var(name).map_or(usual, |n| n.parse().unwrap());
    let (many, steps) = (number("HISTORIES", 4), number("HISTORY_STEPS", 60) as usize);
    let first = number("HISTORY_SEED", u64::from(std::process::id()) << 16);
    // crash hits every server there is
    let at_once = if std::env::var("HISTORY_CRASH").is_ok() { 1 } else { 2 };
    std::thread::scope(|scope| {
        for lane in 0..at_once {
            scope.spawn(move || {
                (first..first + many).filter(|n| n % at_once == lane).for_each(|n| history(n, steps))
            });
        }
    });
}
