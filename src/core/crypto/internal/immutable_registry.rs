//! Private implementation of immutable, deterministic handler registries.

use std::collections::BTreeMap;
use std::fmt::Display;

use crate::core::error::{MajikFileError, Result};

/// Read-only lookup table used by the public crypto registries.
///
/// The backing map is private. Callers can look up and enumerate handlers but
/// cannot mutate a registry after construction.
pub struct ImmutableHandlerRegistry<K, V> {
    entries: BTreeMap<K, V>,
}

impl<K, V> ImmutableHandlerRegistry<K, V>
where
    K: Ord + Display,
{
    pub fn new<I>(entries: I, label: &str) -> Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
    {
        let mut values = BTreeMap::new();
        for (id, value) in entries {
            if values.contains_key(&id) {
                return Err(MajikFileError::invalid_input(format!(
                    "Duplicate {label} handler: {id}"
                )));
            }
            values.insert(id, value);
        }
        Ok(Self { entries: values })
    }

    pub fn get(&self, id: &K) -> Option<&V> {
        self.entries.get(id)
    }

    pub fn has(&self, id: &K) -> bool {
        self.entries.contains_key(id)
    }

    pub fn list(&self) -> Vec<&V> {
        self.entries.values().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
