//! Items: ciphers and folders.
//!
//! The core stores each as bytes it never reads. A cipher is a fixed head the server owns, then the
//! members the app sent, untouched: kinds of cipher this server has never heard of work.

use crate::app::{Answer, App, NOT_FOUND, Refusal, STALE, UNREADABLE};
use crate::hub::{Push, Topic};
use crate::json::{Members, Put};
use crate::text::{date, parse_date, parse_uuid, uuid};
use nuthatch_core::state::{Claims, Item, Op, User};
use serde::Deserialize;
use serde_json::value::RawValue;

/// first byte of a stored item: never change
const CIPHER: u8 = 1;
const FOLDER: u8 = 2;

/// Members apps expect even when absent. Order is the stored bit: add at the end, never change.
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

/// Members the server answers for, whatever an app sends.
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

/// What the server knows about a cipher. Stored little-endian in this order after the kind.
#[derive(Clone, Copy, Default)]
struct Head {
    created: u64,
    /// zero: not in the trash
    deleted: u64,
    archived: u64,
    /// zero: none
    folder: u128,
    favorite: bool,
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
            favorite: b[41] == 1,
            known: u32::from_le_bytes(b[42..46].try_into().expect("four bytes")),
        })
    }

    fn bytes(&self) -> [u8; HEAD] {
        let mut b = [0; HEAD];
        b[0] = CIPHER;
        b[1..9].copy_from_slice(&self.created.to_le_bytes());
        b[9..17].copy_from_slice(&self.deleted.to_le_bytes());
        b[17..25].copy_from_slice(&self.archived.to_le_bytes());
        b[25..41].copy_from_slice(&self.folder.to_le_bytes());
        b[41] = u8::from(self.favorite);
        b[42..46].copy_from_slice(&self.known.to_le_bytes());
        b
    }
}

/// A cipher as an app sent it.
pub struct Sent {
    head: Head,
    members: Vec<u8>,
    /// revision the edit started from
    base: Option<u64>,
}

fn string(v: &RawValue) -> Option<&str> {
    serde_json::from_str(v.get()).ok()
}

impl Sent {
    pub fn read(raw: &[u8]) -> Answer<Sent> {
        let Members(members) = serde_json::from_slice(raw).map_err(|_| UNREADABLE)?;
        let mut sent = Sent { head: Head::default(), members: Vec::with_capacity(raw.len()), base: None };
        for (name, value) in members {
            let null = value.get() == "null";
            if OWNED.contains(&name) {
                match name {
                    _ if null => {}
                    "organizationId" => {
                        return Err(Refusal(400, "Organizations are not supported."));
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

/// Most bytes `Ciphers::put` adds to a stored cipher.
const AROUND: usize = 768;

/// What every cipher begins with, copied whole; id and dates go over the zeros.
const TO_ID: &str = r#"{"object":"cipherDetails","id":""#;
const TO_REVISION: &str = r#"00000000-0000-0000-0000-000000000000","revisionDate":""#;
const TO_CREATION: &str = r#"0000-00-00T00:00:00.000Z","creationDate":""#;
const REST: &str = r#"0000-00-00T00:00:00.000Z","organizationId":null,"organizationUseTotp":true,"attachments":null,"collectionIds":[],"edit":true,"viewPassword":true,"permissions":{"delete":true,"restore":true},"deletedDate":"#;
const REVISION: usize = TO_ID.len() + TO_REVISION.len();
const CREATION: usize = REVISION + TO_CREATION.len();
const FRONT: usize = CREATION + REST.len();
const TEMPLATE: [u8; FRONT] = {
    let parts = [TO_ID.as_bytes(), TO_REVISION.as_bytes(), TO_CREATION.as_bytes(), REST.as_bytes()];
    let mut all = [0; FRONT];
    let (mut n, mut at) = (0, 0);
    while n < parts.len() {
        let mut i = 0;
        while i < parts[n].len() {
            all[at] = parts[n][i];
            (i, at) = (i + 1, at + 1);
        }
        n += 1;
    }
    all
};

/// Writes ciphers, remembering the absent members of the last one: most items of a vault lack the same.
#[derive(Default)]
struct Ciphers {
    known: u32,
    absent: Vec<u8>,
}

impl Ciphers {
    fn put(&mut self, out: &mut Vec<u8>, id: u128, item: &Item) {
        let Some(head) = Head::of(&item.blob) else { return };
        let mut front = TEMPLATE;
        front[TO_ID.len()..][..36].copy_from_slice(&uuid(id));
        front[REVISION..][..24].copy_from_slice(&date(item.rev));
        front[CREATION..][..24].copy_from_slice(&date(head.created));
        out.extend_from_slice(&front);
        out.maybe_date(head.deleted).raw(r#","archivedDate":"#).maybe_date(head.archived);
        out.raw(r#","folderId":"#).maybe_id(head.folder);
        out.raw(if head.favorite { r#","favorite":true"# } else { r#","favorite":false"# });
        if self.known != head.known {
            self.known = head.known;
            self.absent.clear();
            for (bit, name) in KNOWN.iter().enumerate() {
                if head.known & 1 << bit == 0 {
                    let none = if *name == "reprompt" { "\":0" } else { "\":null" };
                    self.absent.raw(",\"").raw(name).raw(none);
                }
            }
            self.absent.push(b',');
        }
        out.extend_from_slice(&self.absent);
        out.extend_from_slice(&item.blob[HEAD..]);
        out.push(b'}');
    }
}

/// A list of ciphers.
pub fn put_ciphers<'a>(out: &mut Vec<u8>, items: impl IntoIterator<Item = (u128, &'a Item)>) {
    let mut ciphers = Ciphers::default();
    out.list(items, |out, (id, item)| ciphers.put(out, id, item));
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

/// Both lists of a sync, in one pass over the items.
pub fn put_all(u: &User, out: &mut Vec<u8>) {
    let items = u.items.pairs();
    out.reserve(items.iter().map(|(_, item)| item.blob.len() + AROUND).sum());
    let mut folders = Vec::new();
    let ciphers = items.into_iter().filter(|(id, item)| {
        let cipher = item.blob.first() == Some(&CIPHER);
        if !cipher {
            folders.push((*id, *item));
        }
        cipher
    });
    put_ciphers(out.raw(r#""ciphers":"#), ciphers);
    out.raw(r#","folders":"#).list(folders, |out, (id, item)| put_folder(out, id, item));
}

fn find<'a>(app: &'a App, c: &Claims, id: u128, kind: u8) -> Answer<&'a Item> {
    app.user(c)?.items.get(id).filter(|i| i.blob.first() == Some(&kind)).ok_or(NOT_FOUND)
}

/// Rewrites what the server owns about a cipher, on whatever revision it has now.
fn change(app: &mut App, c: &Claims, id: u128, f: impl FnOnce(&mut Head)) -> Answer<u64> {
    let item = find(app, c, id, CIPHER)?;
    let (base, mut blob) = (item.rev, item.blob.clone());
    let mut head = Head::of(&blob).ok_or(NOT_FOUND)?;
    f(&mut head);
    blob[..HEAD].copy_from_slice(&head.bytes());
    app.act(c, Op::Put { id, base: Some(base), blob })
}

pub fn show(app: &App, c: &Claims, id: u128, out: &mut Vec<u8>) -> Answer {
    let item = find(app, c, id, CIPHER)?;
    Ciphers::default().put(out, id, item);
    Ok(())
}

pub fn show_folder(app: &App, c: &Claims, id: u128, out: &mut Vec<u8>) -> Answer {
    put_folder(out, id, find(app, c, id, FOLDER)?);
    Ok(())
}

/// rev: what the change got. Apps skip news no newer than their own copy.
fn told(app: &mut App, c: &Claims, topic: Topic, id: u128, rev: u64) {
    app.pushes.push(Push::vault(c, topic, id, rev));
}

pub fn create(app: &mut App, c: &Claims, raw: &[u8]) -> Answer<u128> {
    let mut sent = Sent::read(raw)?;
    let id = App::id();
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
    // an edit that does not say what it started from cannot be checked
    let base = Some(sent.base.ok_or(STALE)?);
    let rev = app.act(c, Op::Put { id, base, blob: sent.blob() })?;
    told(app, c, Topic::CipherUpdated, id, rev);
    Ok(())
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

pub fn mark(app: &mut App, c: &Claims, ids: &[u128], mark: Mark) -> Answer {
    let now = app.now;
    let mut rev = now;
    for id in ids {
        rev = change(app, c, *id, |head| match mark {
            Mark::Trash => head.deleted = now,
            Mark::Restore => head.deleted = 0,
            Mark::Archive => head.archived = now,
            Mark::Unarchive => head.archived = 0,
            Mark::Move(folder) => head.folder = folder,
            Mark::Partial(folder, favorite) => (head.folder, head.favorite) = (folder, favorite),
        })?;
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
        find(app, c, *id, CIPHER)?;
        rev = app.act(c, Op::Cut { id: *id })?;
    }
    match ids {
        [id] => told(app, c, Topic::CipherErased, *id, rev),
        _ => told(app, c, Topic::Vault, 0, rev),
    }
    Ok(())
}

/// Milliseconds an item stays in the trash: 30 days, as every app tells its user.
const TRASH_LIFE: u64 = 30 * 24 * 60 * 60 * 1000;

pub fn empty_trash(app: &mut App, c: &Claims) -> Answer {
    let old: Vec<u128> = ciphers(app.user(c)?)
        .filter(|(_, item)| {
            Head::of(&item.blob).is_some_and(|h| h.deleted != 0 && h.deleted + TRASH_LIFE < app.now)
        })
        .map(|(id, _)| id)
        .collect();
    if old.is_empty() { Ok(()) } else { erase(app, c, &old) }
}

#[derive(Deserialize)]
pub struct FolderSent<'a> {
    #[serde(borrow)]
    pub name: &'a RawValue,
}

pub fn folder_blob(sent: &FolderSent) -> Answer<Vec<u8>> {
    string(sent.name).ok_or(UNREADABLE)?;
    Ok([&[FOLDER], sent.name.get().as_bytes()].concat())
}

pub fn put_folder_name(app: &mut App, c: &Claims, id: Option<u128>, raw: &[u8]) -> Answer<u128> {
    let blob = folder_blob(&serde_json::from_slice(raw).map_err(|_| UNREADABLE)?)?;
    let base = match id {
        Some(id) => Some(find(app, c, id, FOLDER)?.rev),
        None => None,
    };
    let topic = if id.is_some() { Topic::FolderUpdated } else { Topic::FolderCreated };
    let id = id.unwrap_or_else(App::id);
    let rev = app.act(c, Op::Put { id, base, blob })?;
    told(app, c, topic, id, rev);
    Ok(id)
}

pub fn erase_folder(app: &mut App, c: &Claims, id: u128) -> Answer {
    find(app, c, id, FOLDER)?;
    let inside: Vec<u128> = ciphers(app.user(c)?)
        .filter(|(_, item)| Head::of(&item.blob).is_some_and(|h| h.folder == id))
        .map(|(id, _)| id)
        .collect();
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

/// Everything is read before anything is stored.
pub fn import(app: &mut App, c: &Claims, raw: &[u8]) -> Answer {
    let sent: Import = serde_json::from_slice(raw).map_err(|_| UNREADABLE)?;
    let folders =
        sent.folders.iter().map(|f| Ok((App::id(), folder_blob(f)?))).collect::<Answer<Vec<_>>>()?;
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
    for (id, blob) in folders {
        app.act(c, Op::Put { id, base: None, blob })?;
    }
    for cipher in ciphers {
        app.act(c, Op::Put { id: App::id(), base: None, blob: cipher.blob() })?;
    }
    told(app, c, Topic::Vault, 0, app.user(c)?.rev);
    Ok(())
}
