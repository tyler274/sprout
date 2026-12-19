use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Declarative read-only OpenZFS boot-pool source loaded behind the Stage-1 FAT32 ESP.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ZfsBootConfiguration {
    /// Name of the OpenZFS pool to open read-only after drivers load.
    pub pool: String,
    /// Optional dataset path to boot from (relative to `pool`, or full `pool/...`).
    /// When unset, Sprout uses the pool's `bootfs` property, falling back to the pool root.
    #[serde(default)]
    pub dataset: Option<String>,
    /// Optional read-only snapshot name on the selected dataset (`@<snapshot>`).
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Optional fallback BLS directory path on the Stage-1 ESP (for example `"\\loader"`),
    /// used when the configured ZFS pool, dataset, or snapshot cannot be opened.
    #[serde(default)]
    pub fallback: Option<String>,
    /// Whether to register a BLS generator automatically for the resolved ZFS root when no
    /// generator already targets a `zfs:` URI or `$zfs-root`.
    #[serde(default = "default_auto_entries", rename = "auto-entries")]
    pub auto_entries: bool,
}

fn default_auto_entries() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, MapDeserializer};
    use serde::de::{Deserializer, IntoDeserializer, Visitor};

    #[derive(Clone, Copy)]
    enum TestValue<'a> {
        Str(&'a str),
        Bool(bool),
    }

    impl<'de> Deserializer<'de> for TestValue<'de> {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Str(s) => visitor.visit_borrowed_str(s),
                Self::Bool(b) => visitor.visit_bool(b),
            }
        }

        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            visitor.visit_some(self)
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
            map struct enum identifier ignored_any
        }
    }

    impl<'de> IntoDeserializer<'de, Error> for TestValue<'de> {
        type Deserializer = Self;

        fn into_deserializer(self) -> Self::Deserializer {
            self
        }
    }

    #[test]
    fn zfs_defaults_auto_entries_on_and_optional_fields_unset() {
        let map = MapDeserializer::<_, Error>::new(core::iter::once(("pool", "rpool")));
        let cfg = ZfsBootConfiguration::deserialize(map).expect("zfs config should deserialize");
        assert_eq!(cfg.pool, "rpool");
        assert_eq!(cfg.dataset, None);
        assert_eq!(cfg.snapshot, None);
        assert_eq!(cfg.fallback, None);
        assert!(cfg.auto_entries);
    }

    #[test]
    fn zfs_accepts_dataset_snapshot_fallback_and_auto_entries() {
        let items: &[(&str, TestValue<'_>)] = &[
            ("pool", TestValue::Str("rpool")),
            ("dataset", TestValue::Str("ROOT/default")),
            ("snapshot", TestValue::Str("pre-upgrade")),
            ("fallback", TestValue::Str("\\loader")),
            ("auto-entries", TestValue::Bool(false)),
        ];
        let map = MapDeserializer::<_, Error>::new(items.iter().copied());
        let cfg = ZfsBootConfiguration::deserialize(map).expect("zfs config should deserialize");
        assert_eq!(cfg.pool, "rpool");
        assert_eq!(cfg.dataset.as_deref(), Some("ROOT/default"));
        assert_eq!(cfg.snapshot.as_deref(), Some("pre-upgrade"));
        assert_eq!(cfg.fallback.as_deref(), Some("\\loader"));
        assert!(!cfg.auto_entries);
    }
}
