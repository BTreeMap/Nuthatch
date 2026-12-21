//! JSON without trees: raw members in, bytes out.

use crate::text::{date, uuid};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

/// Members of an object in order, values untouched.
pub struct Members<'a>(pub Vec<(&'a str, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Members<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut all = Vec::with_capacity(24);
                while let Some(member) = map.next_entry()? {
                    all.push(member);
                }
                Ok(Members(all))
            }
        }
        d.deserialize_map(V)
    }
}

pub trait Put {
    fn raw(&mut self, s: &str) -> &mut Self;
    /// a string, escaped
    fn text(&mut self, s: &str) -> &mut Self;
    fn id(&mut self, id: u128) -> &mut Self;
    fn date(&mut self, ms: u64) -> &mut Self;
    /// zero is null
    fn maybe_id(&mut self, id: u128) -> &mut Self;
    fn maybe_date(&mut self, ms: u64) -> &mut Self;
    fn maybe_text(&mut self, s: Option<&str>) -> &mut Self;
    fn number(&mut self, n: u64) -> &mut Self;
    /// comma-separated
    fn list<T>(&mut self, items: impl IntoIterator<Item = T>, each: impl FnMut(&mut Self, T)) -> &mut Self;
}

impl Put for Vec<u8> {
    fn raw(&mut self, s: &str) -> &mut Self {
        self.extend_from_slice(s.as_bytes());
        self
    }

    fn text(&mut self, s: &str) -> &mut Self {
        serde_json::to_writer(&mut *self, s).expect("writing to memory");
        self
    }

    fn id(&mut self, id: u128) -> &mut Self {
        self.push(b'"');
        self.extend_from_slice(&uuid(id));
        self.push(b'"');
        self
    }

    fn date(&mut self, ms: u64) -> &mut Self {
        self.push(b'"');
        self.extend_from_slice(&date(ms));
        self.push(b'"');
        self
    }

    fn maybe_id(&mut self, id: u128) -> &mut Self {
        if id == 0 { self.raw("null") } else { self.id(id) }
    }

    fn maybe_date(&mut self, ms: u64) -> &mut Self {
        if ms == 0 { self.raw("null") } else { self.date(ms) }
    }

    fn maybe_text(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            Some(s) => self.text(s),
            None => self.raw("null"),
        }
    }

    fn number(&mut self, n: u64) -> &mut Self {
        self.raw(&n.to_string())
    }

    fn list<T>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        mut each: impl FnMut(&mut Self, T),
    ) -> &mut Self {
        self.push(b'[');
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                self.push(b',');
            }
            each(self, item);
        }
        self.push(b']');
        self
    }
}
