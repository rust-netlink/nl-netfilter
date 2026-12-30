// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::{
    NfNla, NfNlaList, NfProtoFamily,
    nftables::{
        NfDataAttribute, NfExpression, NfExpressionAttribute, NfExpressions,
        NfListAttribute, NfSetElementAttribute, NfSetElementFlags,
        NfSetElementList, NfSetElementMessage, NfVerdict, NfVerdictAttribute,
    },
};

use crate::{
    NftablesError,
    rule::NFTA_LIST_ELEM,
    util::{
        validate_data_bytes, validate_family, validate_name, validate_user_data,
    },
};

/// One set element key with optional mapping data and metadata.
///
/// # Example
///
/// ```
/// use nl_netfilter::NftSetElement;
///
/// let element = NftSetElement::new(vec![10, 0, 0, 1]);
/// assert!(element.build_attributes().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftSetElement {
    /// Key data. Required unless the catch-all flag is set.
    pub key: Option<NfDataAttribute>,
    /// Mapping data value or verdict.
    pub data: Option<NfDataAttribute>,
    /// Closing key for interval elements.
    pub key_end: Option<NfDataAttribute>,
    /// Set element flags.
    pub flags: NfSetElementFlags,
    /// Timeout in milliseconds.
    pub timeout: Option<u64>,
    /// Expiration time in milliseconds.
    pub expiration: Option<u64>,
    /// Custom user data, at most 256 bytes.
    pub user_data: Option<Vec<u8>>,
    /// Single element expression.
    pub expression: Option<NfExpression>,
    /// Ordered list of element expressions.
    pub expressions: Vec<NfListAttribute<NfExpressionAttribute>>,
    /// Stateful object reference.
    pub object_reference: Option<String>,
}

impl NftSetElement {
    /// Create an element with a raw value key.
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self {
            key: Some(NfDataAttribute::Value(key.into())),
            data: None,
            key_end: None,
            flags: NfSetElementFlags::default(),
            timeout: None,
            expiration: None,
            user_data: None,
            expression: None,
            expressions: Vec::new(),
            object_reference: None,
        }
    }

    /// Create a catch-all element without a key.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::NftSetElement;
    ///
    /// let element = NftSetElement::catchall();
    /// assert!(element.build_attributes().is_ok());
    /// ```
    pub fn catchall() -> Self {
        Self {
            key: None,
            data: None,
            key_end: None,
            flags: NfSetElementFlags::CatchAll,
            timeout: None,
            expiration: None,
            user_data: None,
            expression: None,
            expressions: Vec::new(),
            object_reference: None,
        }
    }

    /// Set the key attribute directly.
    pub fn key(mut self, key: NfDataAttribute) -> Self {
        self.key = Some(key);
        self
    }

    /// Set a raw value key.
    pub fn key_value(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.key = Some(NfDataAttribute::Value(key.into()));
        self
    }

    /// Set the mapping data attribute directly.
    pub fn data(mut self, data: NfDataAttribute) -> Self {
        self.data = Some(data);
        self
    }

    /// Set raw mapping value data.
    pub fn data_value(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.data = Some(NfDataAttribute::Value(data.into()));
        self
    }

    /// Set a mapping verdict.
    ///
    /// [`NfVerdict::Jump`] and [`NfVerdict::Goto`] require a chain; use
    /// [`NftSetElement::data_jump`] or [`NftSetElement::data_goto`] instead.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     NftSetElement,
    ///     packet_netfilter::nftables::NfVerdict,
    /// };
    ///
    /// let element = NftSetElement::new(vec![1])
    ///     .data_verdict(NfVerdict::Drop)
    ///     .unwrap();
    /// assert!(element.build_attributes().is_ok());
    /// ```
    pub fn data_verdict(
        mut self,
        verdict: NfVerdict,
    ) -> Result<Self, NftablesError> {
        if matches!(verdict, NfVerdict::Jump | NfVerdict::Goto) {
            return Err(invalid_input(
                "jump and goto verdicts require a chain",
            ));
        }
        self.data = Some(verdict_data(verdict, None));
        Ok(self)
    }

    /// Set a mapping verdict that jumps to `chain`.
    pub fn data_jump(mut self, chain: &str) -> Result<Self, NftablesError> {
        validate_name("verdict chain name", chain)?;
        self.data = Some(verdict_data(NfVerdict::Jump, Some(chain)));
        Ok(self)
    }

    /// Set a mapping verdict that goes to `chain`.
    pub fn data_goto(mut self, chain: &str) -> Result<Self, NftablesError> {
        validate_name("verdict chain name", chain)?;
        self.data = Some(verdict_data(NfVerdict::Goto, Some(chain)));
        Ok(self)
    }

    /// Set the closing interval key attribute directly.
    pub fn key_end(mut self, key_end: NfDataAttribute) -> Self {
        self.key_end = Some(key_end);
        self
    }

    /// Set a raw closing interval key value.
    pub fn key_end_value(mut self, key_end: impl Into<Vec<u8>>) -> Self {
        self.key_end = Some(NfDataAttribute::Value(key_end.into()));
        self
    }

    /// Set the set element flags.
    pub fn flags(mut self, flags: NfSetElementFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the element timeout in milliseconds.
    pub fn timeout(mut self, timeout: u64) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set the element expiration time in milliseconds.
    pub fn expiration(mut self, expiration: u64) -> Self {
        self.expiration = Some(expiration);
        self
    }

    /// Attach user data to the element.
    pub fn user_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.user_data = Some(data.into());
        self
    }

    /// Set a single element expression.
    pub fn expression(mut self, expression: NfExpressions) -> Self {
        self.expression = Some(NfExpression::from(expression));
        self
    }

    /// Set a raw single element expression.
    pub fn raw_expression(mut self, expression: NfExpression) -> Self {
        self.expression = Some(expression);
        self
    }

    /// Append an element list expression.
    pub fn list_expression(mut self, expression: NfExpressions) -> Self {
        self.expressions.push(NfListAttribute::Element {
            kind: NFTA_LIST_ELEM,
            attributes: NfExpression::from(expression).attributes,
        });
        self
    }

    /// Set the stateful object reference.
    pub fn object_reference(mut self, reference: impl Into<String>) -> Self {
        self.object_reference = Some(reference.into());
        self
    }

    /// Validate and build the attributes of this set element.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for missing keys without
    /// the catch-all flag, conflicting flags, invalid data lengths, or
    /// invalid object references.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::NftSetElement;
    ///
    /// let attributes =
    ///     NftSetElement::new(vec![10, 0, 0, 1]).build_attributes().unwrap();
    /// assert_eq!(attributes.len(), 1);
    /// ```
    pub fn build_attributes(
        &self,
    ) -> Result<NfNlaList<NfSetElementAttribute>, NftablesError> {
        let catchall = self.flags.contains(NfSetElementFlags::CatchAll);
        let interval_end = self.flags.contains(NfSetElementFlags::IntervalEnd);
        if catchall && interval_end {
            return Err(invalid_input(
                "catch-all and interval-end flags are mutually exclusive",
            ));
        }
        if self.key.is_none() && !catchall {
            return Err(invalid_input(
                "set element key is required unless the catch-all flag is set",
            ));
        }
        if let Some(key) = &self.key {
            validate_key("set element key", key)?;
        }
        if let Some(key_end) = &self.key_end {
            validate_key("set element key end", key_end)?;
        }
        if let Some(data) = &self.data {
            match data {
                NfDataAttribute::Value(bytes) => {
                    validate_data_bytes("set element data", bytes)?;
                }
                NfDataAttribute::Verdict(_) => (),
                NfDataAttribute::Unspecified => {
                    return Err(invalid_input(
                        "set element data must not be unspecified",
                    ));
                }
                NfDataAttribute::Other(_) => (),
                _ => (),
            }
        }
        if let Some(data) = &self.user_data {
            validate_user_data("set element user data", data)?;
        }
        if let Some(reference) = &self.object_reference {
            validate_name("set element object reference", reference)?;
        }
        if self.expression.is_some() && !self.expressions.is_empty() {
            return Err(invalid_input(
                "a set element can not specify both expression and expressions",
            ));
        }

        let mut attributes = Vec::new();
        if let Some(key) = &self.key {
            attributes
                .push(NfSetElementAttribute::Key(NfNla::new(key.clone())));
        }
        if let Some(key_end) = &self.key_end {
            attributes.push(NfSetElementAttribute::KeyEnd(NfNla::new(
                key_end.clone(),
            )));
        }
        if let Some(data) = &self.data {
            attributes
                .push(NfSetElementAttribute::Data(NfNla::new(data.clone())));
        }
        if !self.flags.is_empty() {
            attributes.push(NfSetElementAttribute::Flags(self.flags));
        }
        if let Some(timeout) = self.timeout {
            attributes.push(NfSetElementAttribute::Timeout(timeout));
        }
        if let Some(expiration) = self.expiration {
            attributes.push(NfSetElementAttribute::Expiration(expiration));
        }
        if let Some(data) = &self.user_data {
            attributes.push(NfSetElementAttribute::UserData(data.clone()));
        }
        if let Some(expression) = &self.expression {
            attributes
                .push(NfSetElementAttribute::Expression(expression.clone()));
        }
        if !self.expressions.is_empty() {
            attributes.push(NfSetElementAttribute::ListExpressions(
                NfNlaList::from(self.expressions.clone()),
            ));
        }
        if let Some(reference) = &self.object_reference {
            attributes.push(NfSetElementAttribute::ObjectReference(
                reference.clone(),
            ));
        }
        Ok(NfNlaList::from(attributes))
    }
}

/// A set element message selecting a set and containing an ordered element
/// list.
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftSetElement, NftSetElements,
///     packet_netfilter::NfProtoFamily,
/// };
///
/// let request = NftSetElements::new(NfProtoFamily::Ipv4, "example", "set")
///     .element(NftSetElement::new(vec![10, 0, 0, 1]));
///
/// assert_eq!(request.elements.len(), 1);
/// assert!(request.build_message().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftSetElements {
    /// Protocol family of the table containing the set.
    pub family: NfProtoFamily,
    /// Name of the table containing the set.
    pub table: String,
    /// Name of the set.
    pub set: String,
    /// Transaction-local set ID.
    pub set_id: Option<u32>,
    /// Ordered set elements.
    pub elements: Vec<NftSetElement>,
}

impl NftSetElements {
    /// Create an empty set element message for `table` and `set`.
    pub fn new(
        family: NfProtoFamily,
        table: impl Into<String>,
        set: impl Into<String>,
    ) -> Self {
        Self {
            family,
            table: table.into(),
            set: set.into(),
            set_id: None,
            elements: Vec::new(),
        }
    }

    /// Set the transaction-local set ID.
    pub fn set_id(mut self, set_id: u32) -> Self {
        self.set_id = Some(set_id);
        self
    }

    /// Append one element.
    pub fn element(mut self, element: NftSetElement) -> Self {
        self.elements.push(element);
        self
    }

    /// Append several elements.
    pub fn elements(
        mut self,
        elements: impl IntoIterator<Item = NftSetElement>,
    ) -> Self {
        self.elements.extend(elements);
        self
    }

    fn validate_common(&self) -> Result<(), NftablesError> {
        validate_family(self.family)?;
        validate_name("set element table name", &self.table)?;
        validate_name("set element set name", &self.set)?;
        Ok(())
    }

    /// Validate and build a set element message body.
    ///
    /// When `elements` is empty, the `NFTA_SET_ELEM_LIST_ELEMENTS` attribute
    /// is omitted, which deletes all elements of the selected set for
    /// DELETE/DESTROY requests.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for invalid names or
    /// invalid elements.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     NftSetElement, NftSetElements,
    ///     packet_netfilter::NfProtoFamily,
    /// };
    ///
    /// let body = NftSetElements::new(NfProtoFamily::Ipv4, "example", "set")
    ///     .element(NftSetElement::new(vec![10, 0, 0, 1]))
    ///     .build_message()
    ///     .unwrap();
    /// assert!(!body.attributes.is_empty());
    /// ```
    pub fn build_message(&self) -> Result<NfSetElementMessage, NftablesError> {
        self.validate_common()?;
        let mut attributes = vec![
            NfSetElementList::Table(self.table.clone()),
            NfSetElementList::Set(self.set.clone()),
        ];
        if let Some(set_id) = self.set_id {
            attributes.push(NfSetElementList::SetId(set_id));
        }
        if !self.elements.is_empty() {
            let elements = self
                .elements
                .iter()
                .map(|element| {
                    element.build_attributes().map(|attributes| {
                        NfListAttribute::Element {
                            kind: NFTA_LIST_ELEM,
                            attributes,
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            attributes
                .push(NfSetElementList::Elements(NfNlaList::from(elements)));
        }
        let mut message = NfSetElementMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    /// Validate and build a selector body without elements for a dump
    /// request.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     NftSetElements,
    ///     packet_netfilter::NfProtoFamily,
    /// };
    ///
    /// let body = NftSetElements::new(NfProtoFamily::Ipv4, "example", "set")
    ///     .build_selector()
    ///     .unwrap();
    /// assert_eq!(body.attributes.len(), 2);
    /// ```
    pub fn build_selector(&self) -> Result<NfSetElementMessage, NftablesError> {
        self.validate_common()?;
        let mut attributes = vec![
            NfSetElementList::Table(self.table.clone()),
            NfSetElementList::Set(self.set.clone()),
        ];
        if let Some(set_id) = self.set_id {
            attributes.push(NfSetElementList::SetId(set_id));
        }
        let mut message = NfSetElementMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }
}

fn validate_key(
    field: &str,
    key: &NfDataAttribute,
) -> Result<(), NftablesError> {
    match key {
        NfDataAttribute::Value(bytes) => validate_data_bytes(field, bytes),
        NfDataAttribute::Verdict(_) => Err(invalid_input(format!(
            "{field} must be a value, not a verdict"
        ))),
        NfDataAttribute::Unspecified => {
            Err(invalid_input(format!("{field} must not be unspecified")))
        }
        NfDataAttribute::Other(_) => Ok(()),
        _ => Ok(()),
    }
}

fn verdict_data(verdict: NfVerdict, chain: Option<&str>) -> NfDataAttribute {
    let mut attributes = vec![NfVerdictAttribute::Code(verdict)];
    if let Some(chain) = chain {
        attributes.push(NfVerdictAttribute::Chain(chain.to_string()));
    }
    NfDataAttribute::Verdict(attributes.into())
}

fn invalid_input(msg: impl Into<String>) -> NftablesError {
    NftablesError::invalid_input(msg)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;

    use super::*;

    #[test]
    fn key_and_data_attributes_are_ordered() {
        let element =
            NftSetElement::new(vec![10, 0, 0, 1]).data_value(vec![10, 0, 0, 2]);
        let attributes = element.build_attributes().unwrap();
        assert_eq!(attributes.len(), 2);
        assert!(matches!(attributes[0], NfSetElementAttribute::Key(_)));
        assert!(matches!(attributes[1], NfSetElementAttribute::Data(_)));
    }

    #[test]
    fn validate_missing_and_bad_keys() {
        let mut element = NftSetElement::new(vec![1]);
        element.key = None;
        assert_eq!(
            element
                .build_attributes()
                .expect_err("missing key must fail")
                .kind(),
            crate::ErrorKind::InvalidInput
        );
        assert!(NftSetElement::new(vec![]).build_attributes().is_err());
        assert!(NftSetElement::new(vec![0; 65]).build_attributes().is_err());
        let mut verdict_key = NftSetElement::new(vec![1]);
        verdict_key.key = Some(NfDataAttribute::Verdict(vec![].into()));
        assert!(verdict_key.build_attributes().is_err());
    }

    #[test]
    fn catchall_and_flags_are_validated() {
        assert!(NftSetElement::catchall().build_attributes().is_ok());
        let element = NftSetElement::catchall().flags(
            NfSetElementFlags::CatchAll | NfSetElementFlags::IntervalEnd,
        );
        assert!(element.build_attributes().is_err());
    }

    #[test]
    fn verdict_data_helpers() {
        let drop = NftSetElement::new(vec![1])
            .data_verdict(NfVerdict::Drop)
            .unwrap();
        let data = drop.data.as_ref().unwrap();
        let NfDataAttribute::Verdict(attrs) = data else {
            panic!("expected verdict");
        };
        assert!(attrs.contains(&NfVerdictAttribute::Code(NfVerdict::Drop)));

        let jump = NftSetElement::new(vec![1]).data_jump("chain").unwrap();
        let NfDataAttribute::Verdict(attrs) = jump.data.as_ref().unwrap()
        else {
            panic!("expected verdict");
        };
        assert!(
            attrs.contains(&NfVerdictAttribute::Chain("chain".to_string()))
        );

        assert!(
            NftSetElement::new(vec![1])
                .data_verdict(NfVerdict::Jump)
                .is_err()
        );
        assert!(NftSetElement::new(vec![1]).data_goto("").is_err());
    }

    #[test]
    fn message_attributes_and_selector() {
        let request = NftSetElements::new(NfProtoFamily::Ipv4, "table", "set")
            .set_id(7)
            .element(NftSetElement::new(vec![1, 2, 3, 4]));
        let body = request.build_message().unwrap();
        let kinds: Vec<&NfSetElementList> = body.attributes.iter().collect();
        assert!(matches!(kinds[0], NfSetElementList::Table(_)));
        assert!(matches!(kinds[1], NfSetElementList::Set(_)));
        assert!(matches!(kinds[2], NfSetElementList::SetId(7)));
        assert!(matches!(kinds[3], NfSetElementList::Elements(_)));

        let selector = request.build_selector().unwrap();
        assert_eq!(selector.attributes.len(), 3);
    }

    #[test]
    fn empty_elements_omit_elements_attribute() {
        let request = NftSetElements::new(NfProtoFamily::Ipv4, "table", "set");
        let body = request.build_message().unwrap();
        assert_eq!(body.attributes.len(), 2);
        let mut bytes = Vec::new();
        body.attributes.emit(&mut bytes).unwrap();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn names_and_expressions_are_validated() {
        assert!(
            NftSetElements::new(NfProtoFamily::Ipv4, "", "set")
                .build_selector()
                .is_err()
        );
        assert!(
            NftSetElements::new(NfProtoFamily::Ipv4, "table", "")
                .build_selector()
                .is_err()
        );
        assert!(
            NftSetElement::new(vec![1])
                .expression(NfExpressions::Counter(vec![].into()))
                .list_expression(NfExpressions::Counter(vec![].into()))
                .build_attributes()
                .is_err()
        );
        assert!(
            NftSetElement::new(vec![1])
                .object_reference("")
                .build_attributes()
                .is_err()
        );
        assert!(
            NftSetElement::new(vec![1])
                .user_data(vec![0; 257])
                .build_attributes()
                .is_err()
        );
    }
}
