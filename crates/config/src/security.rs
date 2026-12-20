use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Declarative pre-boot security settings controlling signed driver blocklist loading.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfiguration {
    /// Optional ESP path to an Authenticode-signed PE container carrying a `.vdb` section
    /// (for example `"\\EFI\\sprout\\vdb.efi"`).
    #[serde(default, rename = "driver-blocklist")]
    pub driver_blocklist: Option<String>,
    /// When `true`, abort boot if the driver blocklist path is unset, missing, unsigned,
    /// fails verification, or violates `driver-blocklist-min-epoch`.
    #[serde(default, rename = "driver-blocklist-required")]
    pub driver_blocklist_required: bool,
    /// Minimum accepted anti-rollback blocklist epoch (`>= 1`).
    #[serde(default = "default_min_epoch", rename = "driver-blocklist-min-epoch")]
    pub driver_blocklist_min_epoch: u32,
}

fn default_min_epoch() -> u32 {
    1
}

impl Default for SecurityConfiguration {
    fn default() -> Self {
        Self {
            driver_blocklist: None,
            driver_blocklist_required: false,
            driver_blocklist_min_epoch: default_min_epoch(),
        }
    }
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
        U32(u32),
    }

    impl<'de> Deserializer<'de> for TestValue<'de> {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Str(s) => visitor.visit_borrowed_str(s),
                Self::Bool(b) => visitor.visit_bool(b),
                Self::U32(n) => visitor.visit_u32(n),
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
    fn security_defaults_are_optional_and_epoch_one() {
        let map = MapDeserializer::<_, Error>::new(core::iter::empty::<(&str, TestValue<'_>)>());
        let cfg =
            SecurityConfiguration::deserialize(map).expect("empty security config deserializes");
        assert_eq!(cfg, SecurityConfiguration::default());
        assert_eq!(cfg.driver_blocklist, None);
        assert!(!cfg.driver_blocklist_required);
        assert_eq!(cfg.driver_blocklist_min_epoch, 1);
    }

    #[test]
    fn security_accepts_blocklist_fields() {
        let items: &[(&str, TestValue<'_>)] = &[
            ("driver-blocklist", TestValue::Str("\\EFI\\sprout\\vdb.efi")),
            ("driver-blocklist-required", TestValue::Bool(true)),
            ("driver-blocklist-min-epoch", TestValue::U32(7)),
        ];
        let map = MapDeserializer::<_, Error>::new(items.iter().copied());
        let cfg = SecurityConfiguration::deserialize(map).expect("security config deserializes");
        assert_eq!(
            cfg.driver_blocklist.as_deref(),
            Some("\\EFI\\sprout\\vdb.efi")
        );
        assert!(cfg.driver_blocklist_required);
        assert_eq!(cfg.driver_blocklist_min_epoch, 7);
    }
}
