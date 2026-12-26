//! Ciphers and folders. Files are items too, in `file.rs`.
//!
//! Core stores bytes it never reads. Cipher = head that server owns, then app's members untouched: unknown kinds work.

use crate::app::{Answer, App, NOT_FOUND, Refusal, STALE, UNREADABLE};
use crate::file::{self, Files};
use crate::hub::{Push, Topic};
use crate::json::{Members, Put};
use crate::memory::BODY;
use crate::text::{date, parse_date, parse_uuid, uuid};
use nuthatch_core::state::{Claims, Item, Op, User, cost};
use serde::Deserialize;
use serde_json::value::RawValue;

/// first byte of stored item: never change
pub const CIPHER: u8 = 1;
const FOLDER: u8 = 2;
pub const FILE: u8 = 3;

/// Apps expect these even when absent. Order = stored bit: add at end, never change.
const KNOWN: [&str; 16] = [
    "type",
    "name",
    "notes",
    "login",
    "secureNote",
    "card",
    "identity",
    "sshKey",
    "bankAccount",
    "driversLicense",
    "passport",
    "fields",
    "passwordHistory",
    "reprompt",
    "key",
    "data",
];

/// Server answers for these, whatever app sends.
const OWNED: [&str; 19] = [
    "id",
    "object",
    "organizationId",
    "folderId",
    "favorite",
    "lastKnownRevisionDate",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "archivedDate",
    "attachments",
    "attachments2",
    "encryptedFor",
    "encryptedByKeyId",
    "collectionIds",
    "edit",
    "viewPassword",
    "permissions",
    "organizationUseTotp",
];

/// Little-endian in this order after kind: never change.
#[derive(Clone, Copy, Default)]
pub struct Head {
    created: u64,
    /// zero: not in trash
    deleted: u64,
    archived: u64,
    /// zero: none
    folder: u128,
    /// first bit of its byte
    favorite: bool,
    /// second bit: some are attached
    pub files: bool,
    /// members of `KNOWN` present
    known: u32,
}

const HEAD: usize = 1 + 8 * 3 + 16 + 1 + 4;

impl Head {
    fn of(blob: &[u8]) -> Option<Head> {
        let b: &[u8; HEAD] = blob.first_chunk()?;
        let word = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"));
        (b[0] == CIPHER).then(|| Head {
            created: word(1),
            deleted: word(9),
            archived: word(17),
            folder: u128::from_le_bytes(b[25..41].try_into().expect("sixteen bytes")),
            favorite: b[41] & 1 != 0,
            files: b[41] & 2 != 0,
            known: u32::from_le_bytes(b[42..46].try_into().expect("four bytes")),
        })
    }

    /// Decides length and text of cipher's front, but for ids and dates of fixed length.
    fn shape(&self) -> (u64, u64, bool, bool, bool, u32) {
        (self.deleted, self.archived, self.folder == 0, self.favorite, self.files, self.known)
    }

    fn bytes(&self) -> [u8; HEAD] {
        let mut b = [0; HEAD];
        b[0] = CIPHER;
        b[1..9].copy_from_slice(&self.created.to_le_bytes());
        b[9..17].copy_from_slice(&self.deleted.to_le_bytes());
        b[17..25].copy_from_slice(&self.archived.to_le_bytes());
        b[25..41].copy_from_slice(&self.folder.to_le_bytes());
        b[41] = u8::from(self.favorite) | u8::from(self.files) << 1;
        b[42..46].copy_from_slice(&self.known.to_le_bytes());
        b
    }
}

pub struct Sent {
    head: Head,
    members: Vec<u8>,
    /// revision that edit started from
    base: Option<u64>,
}

/// Of what is never escaped.
fn string(v: &RawValue) -> Option<&str> {
    serde_json::from_str(v.get()).ok()
}

/// Stored as sent: iOS writes `/` as `\/`.
pub fn is_text(v: &RawValue) -> bool {
    v.get().starts_with('"')
}

impl Sent {
    pub fn read(raw: &[u8]) -> Answer<Sent> {
        // checked once: from bytes, parser checks each member by itself
        let text = str::from_utf8(raw).map_err(|_| UNREADABLE)?;
        let Members(members) = serde_json::from_str(text).map_err(|_| UNREADABLE)?;
        let mut sent = Sent { head: Head::default(), members: Vec::with_capacity(raw.len()), base: None };
        for (name, value) in members {
            let null = value.get() == "null";
            if OWNED.contains(&name) {
                match name {
                    _ if null => {}
                    "organizationId" => {
                        return Err(Refusal(400, "This server does not support organizations."));
                    }
                    "folderId" => sent.head.folder = string(value).and_then(parse_uuid).ok_or(UNREADABLE)?,
                    "favorite" => sent.head.favorite = value.get() == "true",
                    "lastKnownRevisionDate" => sent.base = string(value).and_then(parse_date),
                    "archivedDate" => sent.head.archived = string(value).and_then(parse_date).unwrap_or(0),
                    _ => {}
                }
                continue;
            }
            if let Some(bit) = KNOWN.iter().position(|k| *k == name) {
                if null {
                    continue;
                }
                sent.head.known |= 1 << bit;
            }
            if !sent.members.is_empty() {
                sent.members.push(b',');
            }
            sent.members.text(name).raw(":").raw(value.get());
        }
        if sent.head.known & 1 == 0 {
            return Err(UNREADABLE);
        }
        Ok(sent)
    }

    fn blob(&self) -> Vec<u8> {
        [&self.head.bytes()[..], &self.members].concat()
    }
}

/// Most that `Front::put` adds to stored cipher.
const AROUND: usize = 768;

/// Where they start in `Front::text`.
const ID: usize = r#"{"object":"cipherDetails","id":""#.len();
const REVISION: usize = ID + 36 + r#"","revisionDate":""#.len();
const CREATION: usize = REVISION + 24 + r#"","creationDate":""#.len();
const FOLDER_ID: usize = CREATION + 24 + r#"","folderId":""#.len();

/// What goes before app's members. Most items share all but ids and dates: last one is kept, those are written over.
struct Front<'a> {
    user: &'a User,
    /// gathered for first item that has some
    files: Option<Files<'a>>,
    head: Head,
    text: Vec<u8>,
}

impl<'a> Front<'a> {
    fn new(user: &'a User) -> Front<'a> {
        Front { user, files: None, head: Head::default(), text: Vec::new() }
    }

    fn put(&mut self, out: &mut Vec<u8>, id: u128, item: &Item) {
        let Some(head) = Head::of(&item.blob) else { return };
        if self.text.is_empty() || head.shape() != self.head.shape() {
            self.render(head);
        }
        let mut over = |at: usize, with: &[u8]| self.text[at..at + with.len()].copy_from_slice(with);
        over(ID, &uuid(id));
        over(REVISION, &date(item.rev));
        over(CREATION, &date(head.created));
        if head.folder != 0 {
            over(FOLDER_ID, &uuid(head.folder));
        }
        out.extend_from_slice(&self.text);
        if head.files {
            out.raw(r#""attachments":"#);
            self.files.get_or_insert_with(|| Files::of(self.user)).put(out, id);
            out.push(b',');
        }
        out.extend_from_slice(&item.blob[HEAD..]);
        out.push(b'}');
    }

    fn render(&mut self, head: Head) {
        self.head = head;
        self.text.clear();
        self.text.reserve(AROUND);
        let out = &mut self.text;
        out.raw(r#"{"object":"cipherDetails","id":"#).id(0);
        out.raw(r#","revisionDate":"#).date(0);
        out.raw(r#","creationDate":"#).date(0);
        out.raw(r#","folderId":"#).maybe_id(head.folder);
        out.raw(r#","deletedDate":"#).maybe_date(head.deleted);
        out.raw(r#","archivedDate":"#).maybe_date(head.archived);
        out.raw(if head.favorite { r#","favorite":true"# } else { r#","favorite":false"# });
        out.raw(r#","organizationId":null,"organizationUseTotp":true,"collectionIds":[],"edit":true,"viewPassword":true,"permissions":{"delete":true,"restore":true},"#);
        if !head.files {
            out.raw(r#""attachments":null,"#);
        }
        for (bit, name) in KNOWN.iter().enumerate() {
            if head.known & 1 << bit == 0 {
                let none = if *name == "reprompt" { "\":0," } else { "\":null," };
                out.raw("\"").raw(name).raw(none);
            }
        }
    }
}

pub fn put_ciphers<'a>(out: &mut Vec<u8>, u: &User, items: impl IntoIterator<Item = (u128, &'a Item)>) {
    let mut front = Front::new(u);
    out.list(items, |out, (id, item)| front.put(out, id, item));
}

pub fn put_folder(out: &mut Vec<u8>, id: u128, item: &Item) {
    out.raw(r#"{"object":"folder","id":"#).id(id);
    out.raw(r#","revisionDate":"#).date(item.rev).raw(r#","name":"#);
    out.extend_from_slice(&item.blob[1..]);
    out.push(b'}');
}

fn of_kind(u: &User, kind: u8) -> impl Iterator<Item = (u128, &Item)> {
    u.items.pairs().into_iter().filter(move |(_, item)| item.blob.first() == Some(&kind))
}

pub fn ciphers(u: &User) -> impl Iterator<Item = (u128, &Item)> {
    of_kind(u, CIPHER)
}

pub fn folders(u: &User) -> impl Iterator<Item = (u128, &Item)> {
    of_kind(u, FOLDER)
}

/// Both lists of a sync in one pass.
pub fn put_all(u: &User, out: &mut Vec<u8>) {
    let items = u.items.pairs();
    out.reserve(items.iter().map(|(_, item)| item.blob.len() + AROUND).sum());
    let mut folders = Vec::new();
    let ciphers = items.into_iter().filter(|(id, item)| {
        let kind = item.blob.first();
        if kind == Some(&FOLDER) {
            folders.push((*id, *item));
        }
        kind == Some(&CIPHER)
    });
    put_ciphers(out.raw(r#""ciphers":"#), u, ciphers);
    out.raw(r#","folders":"#).list(folders, |out, (id, item)| put_folder(out, id, item));
}

pub fn find<'a>(app: &'a App, c: &Claims, id: u128, kind: u8) -> Answer<&'a Item> {
    app.user(c)?.items.get(id).filter(|i| i.blob.first() == Some(&kind)).ok_or(NOT_FOUND)
}

pub fn change(app: &mut App, c: &Claims, id: u128, f: impl FnOnce(&mut Head)) -> Answer<u64> {
    let item = find(app, c, id, CIPHER)?;
    let (base, mut blob) = (item.rev, item.blob.clone());
    let mut head = Head::of(&blob).ok_or(NOT_FOUND)?;
    f(&mut head);
    blob[..HEAD].copy_from_slice(&head.bytes());
    app.act(c, Op::Put { id, base: Some(base), blob })
}

pub fn show(app: &App, c: &Claims, id: u128, out: &mut Vec<u8>) -> Answer {
    let item = find(app, c, id, CIPHER)?;
    Front::new(app.user(c)?).put(out, id, item);
    Ok(())
}

pub fn show_folder(app: &App, c: &Claims, id: u128, out: &mut Vec<u8>) -> Answer {
    put_folder(out, id, find(app, c, id, FOLDER)?);
    Ok(())
}

/// `rev`: what change got. Apps skip news no newer than their own copy.
pub fn told(app: &mut App, c: &Claims, topic: Topic, id: u128, rev: u64) {
    app.announce(Push::vault(c, topic, id, rev));
}

pub fn create(app: &mut App, c: &Claims, raw: &[u8]) -> Answer<u128> {
    let mut sent = Sent::read(raw)?;
    let id = App::named(c, 0, raw);
    sent.head.created = app.now;
    let rev = app.act(c, Op::Put { id, base: None, blob: sent.blob() })?;
    told(app, c, Topic::CipherCreated, id, rev);
    Ok(id)
}

pub fn update(app: &mut App, c: &Claims, id: u128, raw: &[u8]) -> Answer {
    let mut sent = Sent::read(raw)?;
    let old = Head::of(&find(app, c, id, CIPHER)?.blob).ok_or(NOT_FOUND)?;
    sent.head =
        Head { folder: sent.head.folder, favorite: sent.head.favorite, known: sent.head.known, ..old };
    // edit that does not say what it started from cannot be checked
    let base = Some(sent.base.ok_or(STALE)?);
    let done = app.act(c, Op::Put { id, base, blob: sent.blob() });
    match done {
        Ok(rev) => told(app, c, Topic::CipherUpdated, id, rev),
        // app does not know what is there: without this it shows old copy until its next sync
        Err(STALE) => {
            let at = find(app, c, id, CIPHER)?.rev;
            app.announce(Push { only: c.device(), by: None, ..Push::vault(c, Topic::CipherUpdated, id, at) });
        }
        Err(_) => {}
    }
    done.map(drop)
}

#[derive(Clone, Copy)]
pub enum Mark {
    Trash,
    Restore,
    Archive,
    Unarchive,
    Move(u128),
    Partial(u128, bool),
}

/// To write all of these again.
fn room_for(app: &App, c: &Claims, ids: &[u128]) -> Answer {
    let u = app.user(c)?;
    let all: usize = ids.iter().filter_map(|id| u.items.get(*id)).map(|item| item.blob.len()).sum();
    app.allow(u.bytes as usize + BODY * all)
}

/// Another device deleted it meanwhile, or this one did, and its answer was lost.
pub fn unless_gone<T>(found: Answer<T>) -> Answer<Option<T>> {
    match found {
        Err(Refusal(404, _)) => Ok(None),
        found => found.map(Some),
    }
}

pub fn mark(app: &mut App, c: &Claims, ids: &[u128], mark: Mark) -> Answer {
    room_for(app, c, ids)?;
    let now = app.now;
    let mut rev = now;
    for id in ids {
        let new = change(app, c, *id, |head| match mark {
            Mark::Trash => head.deleted = now,
            Mark::Restore => head.deleted = 0,
            Mark::Archive => head.archived = now,
            Mark::Unarchive => head.archived = 0,
            Mark::Move(folder) => head.folder = folder,
            Mark::Partial(folder, favorite) => (head.folder, head.favorite) = (folder, favorite),
        });
        rev = match ids {
            [_] => new?,
            _ => unless_gone(new)?.unwrap_or(rev),
        };
    }
    match ids {
        [id] => told(app, c, Topic::CipherUpdated, *id, rev),
        _ => told(app, c, Topic::Vault, 0, rev),
    }
    Ok(())
}

pub fn erase(app: &mut App, c: &Claims, ids: &[u128]) -> Answer {
    let mut rev = app.now;
    for id in ids {
        let Some(item) = unless_gone(find(app, c, *id, CIPHER))? else { continue };
        if Head::of(&item.blob).is_some_and(|h| h.files) {
            file::cut_all(app, c, *id)?;
        }
        rev = app.act(c, Op::Cut { id: *id })?;
    }
    match ids {
        [id] => told(app, c, Topic::CipherErased, *id, rev),
        _ => told(app, c, Topic::Vault, 0, rev),
    }
    Ok(())
}

/// ms: 30 days, as every app tells its user.
const TRASH_LIFE: u64 = 30 * 24 * 60 * 60 * 1000;

/// Too long in trash, and files that never came.
pub fn tidy(app: &mut App, c: &Claims) -> Answer {
    let (mut old, mut never) = (Vec::new(), Vec::new());
    for (id, item) in app.user(c)?.items.pairs() {
        if Head::of(&item.blob).is_some_and(|h| h.deleted != 0 && h.deleted + TRASH_LIFE < app.now) {
            old.push(id);
        } else if let Some(cipher) = file::abandoned(item, app.now) {
            never.push((cipher, id));
        }
    }
    for (cipher, id) in never {
        file::remove(app, c, cipher, id)?;
    }
    if old.is_empty() { Ok(()) } else { erase(app, c, &old) }
}

#[derive(Deserialize)]
pub struct FolderSent<'a> {
    #[serde(borrow)]
    pub name: &'a RawValue,
}

pub fn folder_blob(sent: &FolderSent) -> Answer<Vec<u8>> {
    if is_text(sent.name) { Ok([&[FOLDER], sent.name.get().as_bytes()].concat()) } else { Err(UNREADABLE) }
}

pub fn put_folder_name(app: &mut App, c: &Claims, id: Option<u128>, raw: &[u8]) -> Answer<u128> {
    let blob = folder_blob(&serde_json::from_slice(raw).map_err(|_| UNREADABLE)?)?;
    let base = match id {
        Some(id) => Some(find(app, c, id, FOLDER)?.rev),
        None => None,
    };
    let topic = if id.is_some() { Topic::FolderUpdated } else { Topic::FolderCreated };
    let id = id.unwrap_or_else(|| App::named(c, 0, raw));
    let rev = app.act(c, Op::Put { id, base, blob })?;
    told(app, c, topic, id, rev);
    Ok(id)
}

pub fn erase_folder(app: &mut App, c: &Claims, id: u128) -> Answer {
    if unless_gone(find(app, c, id, FOLDER))?.is_none() {
        return Ok(());
    }
    let inside: Vec<u128> = ciphers(app.user(c)?)
        .filter(|(_, item)| Head::of(&item.blob).is_some_and(|h| h.folder == id))
        .map(|(id, _)| id)
        .collect();
    room_for(app, c, &inside)?;
    for cipher in inside {
        change(app, c, cipher, |head| head.folder = 0)?;
    }
    let rev = app.act(c, Op::Cut { id })?;
    told(app, c, Topic::FolderErased, id, rev);
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Import<'a> {
    #[serde(borrow)]
    ciphers: Vec<&'a RawValue>,
    #[serde(borrow)]
    folders: Vec<FolderSent<'a>>,
    folder_relationships: Vec<Link>,
}

/// cipher at `key` goes in folder at `value`
#[derive(Deserialize)]
struct Link {
    key: usize,
    value: usize,
}

/// All is read before anything is stored.
pub fn import(app: &mut App, c: &Claims, raw: &[u8]) -> Answer {
    let sent: Import = serde_json::from_slice(raw).map_err(|_| UNREADABLE)?;
    let request = App::named(c, 0, raw);
    let mut ids = (0_u64..).map(|n| App::named(c, request, &n.to_be_bytes()));
    let folders = sent
        .folders
        .iter()
        .zip(&mut ids)
        .map(|(f, id)| Ok((id, folder_blob(f)?)))
        .collect::<Answer<Vec<_>>>()?;
    let mut ciphers =
        sent.ciphers.iter().map(|c| Sent::read(c.get().as_bytes())).collect::<Answer<Vec<_>>>()?;
    for cipher in &mut ciphers {
        cipher.head.created = app.now;
        cipher.head.folder = 0;
    }
    for link in sent.folder_relationships {
        let (cipher, folder) = (ciphers.get_mut(link.key), folders.get(link.value));
        cipher.ok_or(UNREADABLE)?.head.folder = folder.ok_or(UNREADABLE)?.0;
    }
    let all =
        folders.iter().map(|(_, blob)| blob.len()).chain(ciphers.iter().map(|c| HEAD + c.members.len()));
    app.may_grow(c.uid, all.map(|n| cost(n) as usize).sum(), 0)?;
    for (id, blob) in folders {
        app.act(c, Op::Put { id, base: None, blob })?;
    }
    for (cipher, id) in ciphers.iter().zip(ids) {
        app.act(c, Op::Put { id, base: None, blob: cipher.blob() })?;
    }
    told(app, c, Topic::Vault, 0, app.user(c)?.rev);
    Ok(())
}
