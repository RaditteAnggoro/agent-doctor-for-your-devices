use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A Go slice: either nil (`null` in JSON) or a list, possibly empty (`[]`).
///
/// Reports distinguish "not collected" (nil) from "collected, nothing found"
/// (empty), so the difference must survive a load and save. Reading treats nil as
/// empty, like Go; [`List::push`] on nil starts a list, like Go's `append`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List<T>(Option<Vec<T>>);

impl<T> List<T> {
    /// Go's nil slice.
    pub const fn nil() -> Self {
        Self(None)
    }

    /// A non-nil empty slice (`[]T{}` in Go).
    pub const fn empty() -> Self {
        Self(Some(Vec::new()))
    }

    pub const fn is_nil(&self) -> bool {
        self.0.is_none()
    }

    pub fn push(&mut self, value: T) {
        self.0.get_or_insert_with(Vec::new).push(value);
    }

    pub fn as_slice(&self) -> &[T] {
        self.0.as_deref().unwrap_or(&[])
    }
}

impl<T: PartialEq> List<T> {
    /// Appends `value` unless an equal item is already present.
    pub fn push_unique(&mut self, value: T) {
        if !self.contains(&value) {
            self.push(value);
        }
    }
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self::nil()
    }
}

impl<T> Deref for List<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> DerefMut for List<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0.as_deref_mut().unwrap_or_default()
    }
}

impl<T> From<Vec<T>> for List<T> {
    fn from(items: Vec<T>) -> Self {
        Self(Some(items))
    }
}

impl<T> FromIterator<T> for List<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self(Some(iter.into_iter().collect()))
    }
}

impl<'a, T> IntoIterator for &'a List<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<T: Serialize> Serialize for List<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for List<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<Vec<T>>::deserialize(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::List;

    #[test]
    fn nil_and_empty_stay_distinct_in_json() -> Result<(), serde_json::Error> {
        let nil: List<String> = serde_json::from_str("null")?;
        let empty: List<String> = serde_json::from_str("[]")?;
        assert!(nil.is_nil() && nil.is_empty());
        assert!(!empty.is_nil() && empty.is_empty());
        assert_eq!(serde_json::to_string(&nil)?, "null");
        assert_eq!(serde_json::to_string(&empty)?, "[]");
        Ok(())
    }

    #[test]
    fn push_on_nil_starts_a_list_like_go_append() {
        let mut list = List::nil();
        list.push("a");
        list.push_unique("a");
        list.push_unique("b");
        assert_eq!(list.as_slice(), ["a", "b"]);
    }
}
