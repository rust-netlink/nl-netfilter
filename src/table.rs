// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::{
    NfNlaList, NfProtoFamily,
    nftables::{NfTableAttribute, NfTableFlags, NfTableMessage},
};

use crate::{
    NftablesError,
    util::{validate_family, validate_name, validate_user_data},
};

/// Configuration and selector for an nftables table.
///
/// The table family and name identify the table. For create and replace
/// operations, `flags` and `user_data` are sent as well. For delete, destroy,
/// and lookup operations only the name is used.
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftTable,
///     packet_netfilter::{NfProtoFamily, nftables::NfTableFlags},
/// };
///
/// let table = NftTable::new(NfProtoFamily::Inet, "example")
///     .flags(NfTableFlags::Persistent)
///     .user_data(vec![1, 2, 3]);
///
/// assert_eq!(table.name, "example");
/// assert!(table.build_message().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftTable {
    /// Protocol family of the table.
    pub family: NfProtoFamily,
    /// Table name. Must be non-empty and at most 255 bytes.
    pub name: String,
    /// Table flags (`NFT_TABLE_F_*`).
    pub flags: NfTableFlags,
    /// Optional user data, at most 256 bytes.
    pub user_data: Option<Vec<u8>>,
}

impl NftTable {
    /// Create a table configuration for `name` in `family`.
    pub fn new(family: NfProtoFamily, name: impl Into<String>) -> Self {
        Self {
            family,
            name: name.into(),
            flags: NfTableFlags::default(),
            user_data: None,
        }
    }

    /// Set the table flags.
    pub fn flags(mut self, flags: NfTableFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Attach user data to the table.
    pub fn user_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.user_data = Some(data.into());
        self
    }

    /// Validate the configuration and build a `NEWTABLE` message body.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the family is not a
    /// supported nftables family, the name is empty or too long, or the user
    /// data exceeds 256 bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftTable, packet_netfilter::NfProtoFamily};
    ///
    /// let message = NftTable::new(NfProtoFamily::Inet, "example")
    ///     .build_message()
    ///     .unwrap();
    /// assert!(!message.attributes.is_empty());
    /// ```
    pub fn build_message(&self) -> Result<NfTableMessage, NftablesError> {
        validate_family(self.family)?;
        validate_name("table name", &self.name)?;
        if let Some(data) = &self.user_data {
            validate_user_data("table user data", data)?;
        }
        let mut attributes = vec![
            NfTableAttribute::Name(self.name.clone()),
            NfTableAttribute::Flags(self.flags),
        ];
        if let Some(data) = &self.user_data {
            attributes.push(NfTableAttribute::UserData(data.clone()));
        }
        let mut message = NfTableMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    /// Validate the selector and build a message body containing only the
    /// table name.
    ///
    /// Used by DELETE, DESTROY, and GET table requests.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftTable, packet_netfilter::NfProtoFamily};
    ///
    /// let selector = NftTable::new(NfProtoFamily::Ipv4, "example")
    ///     .user_data(vec![9])
    ///     .build_selector()
    ///     .unwrap();
    /// assert_eq!(selector.attributes.len(), 1);
    /// ```
    pub fn build_selector(&self) -> Result<NfTableMessage, NftablesError> {
        validate_family(self.family)?;
        validate_name("table name", &self.name)?;
        let mut message = NfTableMessage::default();
        message.attributes =
            NfNlaList::from(vec![NfTableAttribute::Name(self.name.clone())]);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;
    use netlink_packet_netfilter::NfHeader;

    use super::*;

    // nlmon capture of an `nft -f` NEWTABLE request for table ip6 foo_table.
    const CAPTURE_NEW_TABLE_PAYLOAD: &[u8] = &[
        0x0a, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x66, 0x6f, 0x6f, 0x5f,
        0x74, 0x61, 0x62, 0x6c, 0x65, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x06, 0x00, 0x01, 0x04, 0x01, 0x01,
        0x06, 0x00, 0x02, 0x08, 0x00, 0x00, 0x00, 0x00, 0x69, 0xa4, 0x96, 0x94,
    ];

    #[test]
    fn table_payload_matches_nlmon_capture() {
        let table =
            NftTable::new(NfProtoFamily::Ipv6, "foo_table").user_data(vec![
                0x1, 0x4, 0x1, 0x1, 0x6, 0x0, 0x2, 0x8, 0x0, 0x0, 0x0, 0x0,
                0x69, 0xa4, 0x96, 0x94,
            ]);
        let body = table.build_message().unwrap();
        let mut buf = Vec::new();
        NfHeader::new(NfProtoFamily::Ipv6, 0, 0)
            .emit(&mut buf)
            .unwrap();
        body.attributes.emit(&mut buf).unwrap();
        assert_eq!(buf, CAPTURE_NEW_TABLE_PAYLOAD);
    }

    #[test]
    fn selector_contains_only_name() {
        let body = NftTable::new(NfProtoFamily::Inet, "foo")
            .flags(NfTableFlags::Dormant)
            .user_data(vec![1])
            .build_selector()
            .unwrap();
        assert_eq!(body.attributes.len(), 1);
        assert_eq!(
            body.attributes[0],
            NfTableAttribute::Name("foo".to_string())
        );
    }

    #[test]
    fn validates_name_and_user_data() {
        for name in ["", "a\0b", &"x".repeat(256)] {
            let err = NftTable::new(NfProtoFamily::Inet, name)
                .build_message()
                .expect_err("invalid name must fail");
            assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        }
        let err = NftTable::new(NfProtoFamily::Inet, "foo")
            .user_data(vec![0; 257])
            .build_message()
            .expect_err("long user data must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn validates_family() {
        for family in [NfProtoFamily::Unspec, NfProtoFamily::Other(99)] {
            let err = NftTable::new(family, "foo")
                .build_message()
                .expect_err("unsupported family must fail");
            assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        }
    }
}
