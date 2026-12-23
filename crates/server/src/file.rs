//! Attachments: the log's entry for each, and what the apps are told. Their contents are in `parts.rs`.
//!
//! An app first says what it will send, and keeps the answer as its copy of the item. So that is when the item
//! changes; that the contents have come changes only the file's own entry.

use crate::app::{Answer, App, NOT_FOUND, Refusal, UNREADABLE};
use crate::hub::Topic;
use crate::json::Put;
use crate::parts::Name;
use crate::text::{b64, unb64_exact, uuid_text};
use crate::transfer::ROOM;
use crate::vault::{self, CIPHER, FILE, change, find, string, told};
use nuthatch_core::state::{Claims, Item, Op, User};
use nuthatch_core::token::{SEALED, link, open_link};
use serde::Deserialize;
use serde_json::value::RawValue;

/// What the phone apps allow, and what encryption adds.
pub const LARGEST: usize = (100 << 20) + (64 << 10);
/// Of one account, as Bitwarden Premium has it.
const STORAGE: u64 = 5 << 30;
/// Milliseconds a link opens a file. Apps follow it at once.
const LINK_LIFE: u64 = 5 * 60 * 1000;
/// Milliseconds after which an upload that did not finish is dropped.
const UPLOAD_LIFE: u64 = 24 * 60 * 60 * 1000;

pub const TOO_LARGE: Refusal = Refusal(400, "This file is too large. An attachment can have up to 100 MB.");
const NO_STORAGE: Refusal = Refusal(
    400,
    "Your attachments can have up to 5 GB together. Delete some that you no longer need, then try again.",
);
const UNFINISHED: Refusal = Refusal(
    400,
    "The upload of this file has not finished. If it was interrupted, delete the file and add it again.",
);

/// Stored little-endian in this order after the kind. `"fileName":…,"key":…` follow.
#[derive(Clone, Copy)]
struct Entry {
    /// the item it is attached to
    cipher: u128,
    /// announced, then counted
    size: u64,
    /// all of it is saved
    whole: bool,
}

const HEAD: usize = 1 + 16 + 8 + 1;

impl Entry {
    fn of(item: &Item) -> Option<Entry> {
        let b: &[u8; HEAD] = item.blob.first_chunk()?;
        (b[0] == FILE).then(|| Entry {
            cipher: u128::from_le_bytes(b[1..17].try_into().expect("sixteen bytes")),
            size: u64::from_le_bytes(b[17..25].try_into().expect("eight bytes")),
            whole: b[25] == 1,
        })
    }

    fn bytes(&self) -> [u8; HEAD] {
        let mut b = [0; HEAD];
        b[0] = FILE;
        b[1..17].copy_from_slice(&self.cipher.to_le_bytes());
        b[17..25].copy_from_slice(&self.size.to_le_bytes());
        b[25] = u8::from(self.whole);
        b
    }
}

fn size_name(size: u64) -> String {
    let (unit, n) = match size {
        0..1024 => return format!("{size} Bytes"),
        1024..1_048_576 => ("KB", size as f64 / 1024.0),
        _ => ("MB", size as f64 / 1_048_576.0),
    };
    format!("{} {unit}", format!("{n:.2}").trim_end_matches('0').trim_end_matches('.'))
}

fn put(out: &mut Vec<u8>, id: u128, item: &Item, url: &str) {
    let Some(entry) = Entry::of(item) else { return };
    out.raw(r#"{"object":"attachment","id":"#).id(id).raw(r#","url":"#).text(url);
    out.raw(r#","size":""#).number(entry.size).raw(r#"","sizeName":"#).text(&size_name(entry.size)).raw(",");
    out.extend_from_slice(&item.blob[HEAD..]);
    out.push(b'}');
}

/// A user's files, by item.
pub struct Files<'a>(Vec<(u128, u64, u128, &'a Item)>);

impl<'a> Files<'a> {
    pub fn of(u: &'a User) -> Files<'a> {
        let entry = |(id, item): (u128, &'a Item)| Some((Entry::of(item)?.cipher, item.rev, id, item));
        let mut files: Vec<_> = u.items.pairs().into_iter().filter_map(entry).collect();
        files.sort_unstable_by_key(|(cipher, rev, id, _)| (*cipher, *rev, *id));
        Files(files)
    }

    fn on(&self, cipher: u128) -> &[(u128, u64, u128, &'a Item)] {
        let at = self.0.partition_point(|f| f.0 < cipher);
        &self.0[at..at + self.0[at..].partition_point(|f| f.0 == cipher)]
    }

    pub fn put(&self, out: &mut Vec<u8>, cipher: u128) {
        out.list(self.on(cipher), |out, (_, _, id, item)| {
            // where apps ask for the link. None follows this one, but Android hides an attachment without
            let url = format!("/api/ciphers/{}/attachment/{}", uuid_text(cipher), uuid_text(*id));
            put(out, *id, item, &url);
        });
    }
}

/// Whether the contents of this file are to stay.
pub fn is_whole(u: &User, file: u128) -> bool {
    u.items.get(file).and_then(Entry::of).is_some_and(|entry| entry.whole)
}

fn entry(app: &App, c: &Claims, cipher: u128, file: u128) -> Answer<Entry> {
    Entry::of(find(app, c, file, FILE)?).filter(|e| e.cipher == cipher).ok_or(NOT_FOUND)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sent<'a> {
    #[serde(borrow)]
    file_name: &'a RawValue,
    #[serde(borrow)]
    key: Option<&'a RawValue>,
    /// a number, or on Android one in quotes
    #[serde(borrow)]
    file_size: &'a RawValue,
}

/// Enters a file whose contents are still to come.
pub fn add(app: &mut App, c: &Claims, cipher: u128, raw: &[u8]) -> Answer<u128> {
    let sent: Sent = serde_json::from_slice(raw).map_err(|_| UNREADABLE)?;
    let size = sent.file_size.get().trim_matches('"').parse().map_err(|_| UNREADABLE)?;
    if size > LARGEST as u64 {
        return Err(TOO_LARGE);
    }
    string(sent.file_name).ok_or(UNREADABLE)?;
    find(app, c, cipher, CIPHER)?;
    let all = app.user(c)?.items.pairs().into_iter().filter_map(|(_, item)| Entry::of(item));
    if all.map(|entry| entry.size).sum::<u64>() + size > STORAGE {
        return Err(NO_STORAGE);
    }
    let id = App::id();
    let mut blob = Entry { cipher, size, whole: false }.bytes().to_vec();
    blob.raw(r#""fileName":"#).raw(sent.file_name.get());
    blob.raw(r#","key":"#).raw(sent.key.map_or("null", RawValue::get));
    app.act(c, Op::Put { id, base: None, blob })?;
    change(app, c, cipher, |head| head.files = true)?;
    Ok(id)
}

/// What an app needs to send the contents.
pub fn show_new(app: &App, c: &Claims, cipher: u128, file: u128, out: &mut Vec<u8>) -> Answer {
    out.raw(r#"{"object":"attachment-fileUpload","attachmentId":"#).id(file);
    // straight to this server: the apps then ignore the address
    out.raw(r#","fileUploadType":0,"url":"#).text(&app.site.origin);
    out.raw(r#","cipherMiniResponse":null,"cipherResponse":"#);
    vault::show(app, c, cipher, out)?;
    out.raw("}");
    Ok(())
}

/// Whether contents for this file are awaited.
pub fn awaited(app: &App, c: &Claims, cipher: u128, file: u128) -> Answer {
    if entry(app, c, cipher, file)?.whole { Err(UNREADABLE) } else { Ok(()) }
}

/// All of it has come.
pub fn finish(app: &mut App, c: &Claims, cipher: u128, file: u128, size: u64) -> Answer {
    let whole = Entry { size, whole: true, ..entry(app, c, cipher, file)? };
    let item = find(app, c, file, FILE)?;
    let (base, mut blob) = (item.rev, item.blob.clone());
    blob[..HEAD].copy_from_slice(&whole.bytes());
    app.act(c, Op::Put { id: file, base: Some(base), blob })?;
    let rev = find(app, c, cipher, CIPHER)?.rev;
    told(app, c, Topic::CipherUpdated, cipher, rev);
    Ok(())
}

pub fn show(app: &App, c: &Claims, cipher: u128, file: u128, out: &mut Vec<u8>) -> Answer {
    if !entry(app, c, cipher, file)?.whole {
        return Err(UNFINISHED);
    }
    let link = link(&app.keys.link, c.uid, file, app.now + LINK_LIFE);
    put(out, file, find(app, c, file, FILE)?, &format!("{}/files/{}", app.site.origin, b64(&link)));
    Ok(())
}

/// The file a link opens, and its size.
pub fn follow(app: &App, text: &str) -> Answer<(Name, u64)> {
    let (owner, file, _) = unb64_exact::<SEALED>(text.as_bytes())
        .and_then(|bytes| open_link(&app.keys.link, &bytes))
        .filter(|(_, _, until)| app.now < *until)
        .ok_or(NOT_FOUND)?;
    let item = app.here(owner)?.user(owner).and_then(|u| u.items.get(file));
    let entry = item.and_then(Entry::of).filter(|e| e.whole).ok_or(NOT_FOUND)?;
    app.allow(ROOM)?;
    Ok((Name { owner, file }, entry.size))
}

fn cut(app: &mut App, c: &Claims, file: u128) -> Answer {
    app.act(c, Op::Cut { id: file })?;
    app.erased.push((c.uid, Some(file)));
    Ok(())
}

pub fn remove(app: &mut App, c: &Claims, cipher: u128, file: u128) -> Answer {
    entry(app, c, cipher, file)?;
    cut(app, c, file)?;
    let more = !Files::of(app.user(c)?).on(cipher).is_empty();
    let rev = change(app, c, cipher, |head| head.files = more)?;
    told(app, c, Topic::CipherUpdated, cipher, rev);
    Ok(())
}

/// Before an item goes.
pub fn cut_all(app: &mut App, c: &Claims, cipher: u128) -> Answer {
    let files: Vec<u128> = Files::of(app.user(c)?).on(cipher).iter().map(|f| f.2).collect();
    files.into_iter().try_for_each(|file| cut(app, c, file))
}

/// The item of a file that will not come any more.
pub fn abandoned(item: &Item, now: u64) -> Option<u128> {
    Entry::of(item).filter(|e| !e.whole && item.rev + UPLOAD_LIFE < now).map(|e| e.cipher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_as_the_apps_show_them() {
        let names = [
            (0, "0 Bytes"),
            (1023, "1023 Bytes"),
            (1024, "1 KB"),
            (1587, "1.55 KB"),
            (104_857_600, "100 MB"),
        ];
        for (size, name) in names {
            assert_eq!(size_name(size), name);
        }
    }
}
