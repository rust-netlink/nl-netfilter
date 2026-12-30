// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::{
    NfNlaList, NfProtoFamily,
    nftables::{
        NfDataType, NfExpression, NfExpressionAttribute, NfExpressions,
        NfListAttribute, NfObjectType, NfSetAttribute, NfSetDescription,
        NfSetFlags, NfSetMessage, NfSetPolicy,
    },
};

use crate::{
    NftablesError,
    rule::NFTA_LIST_ELEM,
    util::{
        NFT_DATA_VALUE_MAXLEN, validate_family, validate_name,
        validate_user_data,
    },
};

/// Configuration and selector for an nftables set.
///
/// A new set requires a key length between 1 and 64 bytes. Maps require
/// [`NfSetFlags::Map`] together with a data type; verdict maps use
/// [`NfDataType::Verdict`]. Stateful object sets require
/// [`NfSetFlags::Object`] and an object type.
///
/// The kernel requires a transaction-local set ID on creation. When
/// [`NftSet::id`] is not set, batch operations assign a unique ID
/// automatically and [`NftSet::build_message`] uses `1`.
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftSet,
///     packet_netfilter::{
///         NfProtoFamily,
///         nftables::{NfDataType, NfSetFlags},
///     },
/// };
///
/// let set = NftSet::new(NfProtoFamily::Ipv4, "example", "blocked")
///     .flags(NfSetFlags::Timeout)
///     .key(NfDataType::Value(7), 4)
///     .timeout(60_000);
///
/// assert!(set.build_message().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftSet {
    /// Protocol family of the table containing the set.
    pub family: NfProtoFamily,
    /// Name of the table containing the set.
    pub table: String,
    /// Set name.
    pub name: String,
    /// Set flags.
    pub flags: NfSetFlags,
    /// Key data type. Informational for the kernel.
    pub key_type: NfDataType,
    /// Key length in bytes.
    pub key_len: Option<u32>,
    /// Map data type.
    pub data_type: Option<NfDataType>,
    /// Map data length in bytes.
    pub data_len: Option<u32>,
    /// Set selection policy.
    pub policy: Option<NfSetPolicy>,
    /// Set description attributes.
    pub description: Vec<NfSetDescription>,
    /// Transaction-local set ID.
    pub id: Option<u32>,
    /// Default element timeout in milliseconds.
    pub timeout: Option<u64>,
    /// Garbage collection interval.
    pub gc_interval: Option<u32>,
    /// Optional user data, at most 256 bytes.
    pub user_data: Option<Vec<u8>>,
    /// Stateful object type for object sets.
    pub object_type: Option<NfObjectType>,
    /// Numeric set handle.
    pub handle: Option<u64>,
    /// Single set expression.
    pub expression: Option<NfExpression>,
    /// Ordered list of set expressions.
    pub expressions: Vec<NfListAttribute<NfExpressionAttribute>>,
}

impl NftSet {
    /// Create a set configuration.
    pub fn new(
        family: NfProtoFamily,
        table: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            family,
            table: table.into(),
            name: name.into(),
            flags: NfSetFlags::default(),
            key_type: NfDataType::Value(0),
            key_len: None,
            data_type: None,
            data_len: None,
            policy: None,
            description: Vec::new(),
            id: None,
            timeout: None,
            gc_interval: None,
            user_data: None,
            object_type: None,
            handle: None,
            expression: None,
            expressions: Vec::new(),
        }
    }

    /// Set the set flags.
    pub fn flags(mut self, flags: NfSetFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the key data type.
    pub fn key_type(mut self, key_type: NfDataType) -> Self {
        self.key_type = key_type;
        self
    }

    /// Set the key length in bytes.
    pub fn key_len(mut self, key_len: u32) -> Self {
        self.key_len = Some(key_len);
        self
    }

    /// Set both the key data type and key length.
    pub fn key(mut self, key_type: NfDataType, key_len: u32) -> Self {
        self.key_type = key_type;
        self.key_len = Some(key_len);
        self
    }

    /// Set the map data type.
    pub fn data_type(mut self, data_type: NfDataType) -> Self {
        self.data_type = Some(data_type);
        self
    }

    /// Set the map data length in bytes.
    pub fn data_len(mut self, data_len: u32) -> Self {
        self.data_len = Some(data_len);
        self
    }

    /// Set both the map data type and data length.
    pub fn data(mut self, data_type: NfDataType, data_len: u32) -> Self {
        self.data_type = Some(data_type);
        self.data_len = Some(data_len);
        self
    }

    /// Set the set selection policy.
    pub fn policy(mut self, policy: NfSetPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Append a set description attribute.
    pub fn description(mut self, description: NfSetDescription) -> Self {
        self.description.push(description);
        self
    }

    /// Set the set description size (`NFTA_SET_DESC_SIZE`).
    pub fn size(mut self, size: u32) -> Self {
        self.description.push(NfSetDescription::Size(size));
        self
    }

    /// Set the transaction-local set ID.
    pub fn id(mut self, id: u32) -> Self {
        self.id = Some(id);
        self
    }

    /// Set the default element timeout in milliseconds.
    pub fn timeout(mut self, timeout: u64) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set the garbage collection interval.
    pub fn gc_interval(mut self, gc_interval: u32) -> Self {
        self.gc_interval = Some(gc_interval);
        self
    }

    /// Attach user data to the set.
    pub fn user_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.user_data = Some(data.into());
        self
    }

    /// Set the stateful object type for an object set.
    pub fn object_type(mut self, object_type: NfObjectType) -> Self {
        self.object_type = Some(object_type);
        self
    }

    /// Set the numeric set handle.
    pub fn handle(mut self, handle: u64) -> Self {
        self.handle = Some(handle);
        self
    }

    /// Set a single set expression.
    pub fn expression(mut self, expression: NfExpressions) -> Self {
        self.expression = Some(NfExpression::from(expression));
        self
    }

    /// Set a raw single set expression.
    pub fn raw_expression(mut self, expression: NfExpression) -> Self {
        self.expression = Some(expression);
        self
    }

    /// Append a set list expression.
    pub fn list_expression(mut self, expression: NfExpressions) -> Self {
        self.expressions.push(NfListAttribute::Element {
            kind: NFTA_LIST_ELEM,
            attributes: NfExpression::from(expression).attributes,
        });
        self
    }

    fn validate_common(&self) -> Result<(), NftablesError> {
        validate_family(self.family)?;
        validate_name("set table name", &self.table)?;
        validate_name("set name", &self.name)?;
        if let Some(data) = &self.user_data {
            validate_user_data("set user data", data)?;
        }
        Ok(())
    }

    fn validate_new(&self) -> Result<(), NftablesError> {
        self.validate_common()?;
        let key_len = self
            .key_len
            .ok_or_else(|| invalid_input("set key length is required"))?;
        if key_len == 0 || key_len as usize > NFT_DATA_VALUE_MAXLEN {
            return Err(invalid_input(format!(
                "set key length must be between 1 and {NFT_DATA_VALUE_MAXLEN} \
                 bytes, got {key_len}"
            )));
        }
        match self.key_type {
            NfDataType::Value(_) => (),
            NfDataType::Verdict => {
                return Err(invalid_input(
                    "a set key type can not be a verdict",
                ));
            }
            NfDataType::Other(value) => {
                return Err(invalid_input(format!(
                    "reserved set key type {value:#x} is not supported"
                )));
            }
            _ => {
                return Err(invalid_input("unsupported set key type"));
            }
        }

        let flags = self.flags;
        if flags.contains(NfSetFlags::Map) && flags.contains(NfSetFlags::Object)
        {
            return Err(invalid_input(
                "NFT_SET_MAP and NFT_SET_OBJECT are mutually exclusive",
            ));
        }
        if flags.contains(NfSetFlags::Eval)
            && flags.contains(NfSetFlags::Object)
        {
            return Err(invalid_input(
                "NFT_SET_EVAL and NFT_SET_OBJECT are mutually exclusive",
            ));
        }
        if flags.contains(NfSetFlags::Anonymous)
            && flags.contains(NfSetFlags::Timeout)
        {
            return Err(invalid_input(
                "NFT_SET_ANONYMOUS and NFT_SET_TIMEOUT can not be combined",
            ));
        }
        if flags.contains(NfSetFlags::Constant)
            && flags.contains(NfSetFlags::Timeout)
        {
            return Err(invalid_input(
                "NFT_SET_CONSTANT and NFT_SET_TIMEOUT can not be combined",
            ));
        }

        match (&self.data_type, &self.data_len) {
            (None, None) => {
                if flags.contains(NfSetFlags::Map) {
                    return Err(invalid_input(
                        "a map set requires a data type",
                    ));
                }
            }
            (Some(data_type), data_len) => {
                if !flags.contains(NfSetFlags::Map) {
                    return Err(invalid_input(
                        "a set data type requires NFT_SET_MAP",
                    ));
                }
                match data_type {
                    NfDataType::Value(_) => {
                        let data_len = data_len.ok_or_else(|| {
                            invalid_input(
                                "a map value data type requires a data length",
                            )
                        })?;
                        if data_len == 0
                            || data_len as usize > NFT_DATA_VALUE_MAXLEN
                        {
                            return Err(invalid_input(format!(
                                "set data length must be between 1 and \
                                 {NFT_DATA_VALUE_MAXLEN} bytes, got {data_len}"
                            )));
                        }
                    }
                    NfDataType::Verdict => {
                        if data_len.is_some() {
                            return Err(invalid_input(
                                "a verdict map must not specify a data length",
                            ));
                        }
                    }
                    NfDataType::Other(value) => {
                        return Err(invalid_input(format!(
                            "reserved set data type {value:#x} is not \
                             supported"
                        )));
                    }
                    _ => {
                        return Err(invalid_input("unsupported set data type"));
                    }
                }
            }
            (None, Some(_)) => {
                return Err(invalid_input(
                    "set data length requires a data type",
                ));
            }
        }

        match (&self.object_type, flags.contains(NfSetFlags::Object)) {
            (Some(NfObjectType::Unspecified), _) => {
                return Err(invalid_input(
                    "set object type must not be unspecified",
                ));
            }
            (Some(_), false) => {
                return Err(invalid_input(
                    "set object type requires NFT_SET_OBJECT",
                ));
            }
            (None, true) => {
                return Err(invalid_input(
                    "NFT_SET_OBJECT requires an object type",
                ));
            }
            _ => (),
        }

        if self.timeout.is_some() && !flags.contains(NfSetFlags::Timeout) {
            return Err(invalid_input("set timeout requires NFT_SET_TIMEOUT"));
        }
        if self.gc_interval.is_some() && !flags.contains(NfSetFlags::Timeout) {
            return Err(invalid_input(
                "set garbage collection interval requires NFT_SET_TIMEOUT",
            ));
        }
        if self.expression.is_some() && !self.expressions.is_empty() {
            return Err(invalid_input(
                "a set can not specify both expression and expressions",
            ));
        }
        Ok(())
    }

    /// Validate the configuration and build a `NEWSET` message body.
    ///
    /// Uses [`NftSet::id`] when set, otherwise ID `1`. Batch operations
    /// assign unique automatic IDs instead.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for missing or invalid key
    /// parameters, inconsistent flags/data types, or invalid names.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     NftSet,
    ///     packet_netfilter::{
    ///         NfProtoFamily,
    ///         nftables::NfDataType,
    ///     },
    /// };
    ///
    /// let body = NftSet::new(NfProtoFamily::Ipv4, "example", "set")
    ///     .key(NfDataType::Value(7), 4)
    ///     .build_message()
    ///     .unwrap();
    /// assert!(!body.attributes.is_empty());
    /// ```
    pub fn build_message(&self) -> Result<NfSetMessage, NftablesError> {
        let id = self.id.unwrap_or(1);
        self.build_message_with_id(id)
    }

    pub(crate) fn build_message_with_id(
        &self,
        default_id: u32,
    ) -> Result<NfSetMessage, NftablesError> {
        self.validate_new()?;
        let id = self.id.unwrap_or(default_id);
        let mut attributes = vec![
            NfSetAttribute::Table(self.table.clone()),
            NfSetAttribute::Name(self.name.clone()),
        ];
        if !self.flags.is_empty() {
            attributes.push(NfSetAttribute::Flags(self.flags));
        }
        attributes.push(NfSetAttribute::KeyType(self.key_type));
        attributes.push(NfSetAttribute::KeyLen(self.key_len.unwrap_or(0)));
        if let Some(data_type) = self.data_type {
            attributes.push(NfSetAttribute::DataType(data_type));
            if let Some(data_len) = self.data_len {
                attributes.push(NfSetAttribute::DataLen(data_len));
            }
        }
        if let Some(policy) = self.policy {
            attributes.push(NfSetAttribute::Policy(policy));
        }
        if !self.description.is_empty() {
            attributes.push(NfSetAttribute::Description(NfNlaList::from(
                self.description.clone(),
            )));
        }
        attributes.push(NfSetAttribute::Id(id));
        if let Some(timeout) = self.timeout {
            attributes.push(NfSetAttribute::Timeout(timeout));
        }
        if let Some(gc_interval) = self.gc_interval {
            attributes
                .push(NfSetAttribute::GarbageCollectionInterval(gc_interval));
        }
        if let Some(data) = &self.user_data {
            attributes.push(NfSetAttribute::UserData(data.clone()));
        }
        if let Some(object_type) = self.object_type {
            attributes.push(NfSetAttribute::ObjectType(object_type));
        }
        if let Some(expression) = &self.expression {
            attributes.push(NfSetAttribute::Expression(expression.clone()));
        }
        if !self.expressions.is_empty() {
            attributes.push(NfSetAttribute::ListExpressions(NfNlaList::from(
                self.expressions.clone(),
            )));
        }
        let mut message = NfSetMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    /// Validate the selector and build a message body for GET or DELETE set
    /// requests.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftSet, packet_netfilter::NfProtoFamily};
    ///
    /// let body = NftSet::new(NfProtoFamily::Inet, "example", "set")
    ///     .build_selector()
    ///     .unwrap();
    /// assert_eq!(body.attributes.len(), 2);
    /// ```
    pub fn build_selector(&self) -> Result<NfSetMessage, NftablesError> {
        self.validate_common()?;
        let mut attributes = vec![
            NfSetAttribute::Table(self.table.clone()),
            NfSetAttribute::Name(self.name.clone()),
        ];
        if let Some(handle) = self.handle {
            attributes.push(NfSetAttribute::Handle(handle));
        }
        let mut message = NfSetMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }
}

fn invalid_input(msg: impl Into<String>) -> NftablesError {
    NftablesError::invalid_input(msg)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;

    use super::*;

    fn basic_set() -> NftSet {
        NftSet::new(NfProtoFamily::Ipv4, "table", "set")
            .key(NfDataType::Value(7), 4)
    }

    #[test]
    fn build_basic_set_and_assign_id() {
        let body = basic_set().build_message().unwrap();
        assert!(
            body.attributes
                .iter()
                .any(|attr| matches!(attr, NfSetAttribute::Id(1)))
        );
        let explicit = basic_set().id(42).build_message().unwrap();
        assert!(
            explicit
                .attributes
                .iter()
                .any(|attr| matches!(attr, NfSetAttribute::Id(42)))
        );
    }

    #[test]
    fn set_payload_matches_nlmon_capture_suffix() {
        // Attributes of the nlmon capture for:
        // `map bar_map { type ipv6_addr : ipv6_addr }`
        let expected = [
            0x0e, 0x00, 0x01, 0x00, 0x66, 0x6f, 0x6f, 0x5f, 0x74, 0x61, 0x62,
            0x6c, 0x65, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x62, 0x61,
            0x72, 0x5f, 0x6d, 0x61, 0x70, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00,
            0x00, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x08,
            0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x10, 0x08, 0x00, 0x06,
            0x00, 0x00, 0x00, 0x00, 0x08, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00,
            0x00, 0x10, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        let set = NftSet::new(NfProtoFamily::Ipv6, "foo_table", "bar_map")
            .flags(NfSetFlags::Map)
            .key(NfDataType::Value(8), 16)
            .data(NfDataType::Value(8), 16)
            .id(1);
        let body = set.build_message().unwrap();
        let mut bytes = Vec::new();
        body.attributes.emit(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn map_and_data_validation() {
        assert!(
            basic_set()
                .data_type(NfDataType::Value(7))
                .data_len(4)
                .build_message()
                .is_err()
        );
        assert!(basic_set().flags(NfSetFlags::Map).build_message().is_err());
        assert!(
            basic_set()
                .flags(NfSetFlags::Map)
                .data(NfDataType::Value(7), 4)
                .build_message()
                .is_ok()
        );
        assert!(
            basic_set()
                .flags(NfSetFlags::Map)
                .data_type(NfDataType::Verdict)
                .build_message()
                .is_ok()
        );
        assert!(
            basic_set()
                .flags(NfSetFlags::Map)
                .data_type(NfDataType::Verdict)
                .data_len(4)
                .build_message()
                .is_err()
        );
    }

    #[test]
    fn key_and_object_validation() {
        assert!(
            NftSet::new(NfProtoFamily::Inet, "t", "s")
                .build_message()
                .is_err()
        );
        for len in [0, 65] {
            assert!(
                NftSet::new(NfProtoFamily::Inet, "t", "s")
                    .key(NfDataType::Value(7), len)
                    .build_message()
                    .is_err()
            );
        }
        assert!(
            NftSet::new(NfProtoFamily::Inet, "t", "s")
                .key(NfDataType::Verdict, 4)
                .build_message()
                .is_err()
        );
        assert!(
            basic_set()
                .flags(NfSetFlags::Object)
                .build_message()
                .is_err()
        );
        assert!(
            basic_set()
                .object_type(NfObjectType::Counter)
                .build_message()
                .is_err()
        );
        assert!(
            basic_set()
                .flags(NfSetFlags::Object)
                .object_type(NfObjectType::Counter)
                .build_message()
                .is_ok()
        );
    }

    #[test]
    fn timeout_and_expression_validation() {
        assert!(basic_set().timeout(1000).build_message().is_err());
        assert!(
            basic_set()
                .flags(NfSetFlags::Timeout)
                .timeout(1000)
                .gc_interval(10)
                .build_message()
                .is_ok()
        );
        assert!(
            basic_set()
                .expression(NfExpressions::Counter(vec![].into()))
                .list_expression(NfExpressions::Counter(vec![].into()))
                .build_message()
                .is_err()
        );
    }

    #[test]
    fn names_and_selector() {
        for name in ["", "a\0b", &"x".repeat(256)] {
            assert!(
                NftSet::new(NfProtoFamily::Inet, "t", name)
                    .key(NfDataType::Value(7), 4)
                    .build_message()
                    .is_err()
            );
        }
        let selector = basic_set()
            .flags(NfSetFlags::Timeout)
            .handle(9)
            .build_selector()
            .unwrap();
        assert_eq!(selector.attributes.len(), 3);
    }
}
