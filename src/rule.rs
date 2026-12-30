// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::{
    NfNlaList, NfProtoFamily,
    nftables::{
        NfExpression, NfExpressions, NfListAttribute, NfRuleAttribute,
        NfRuleCompatAttribute, NfRuleMessage,
    },
};

use crate::{
    ExpressionList, NftablesError,
    util::{validate_family, validate_name, validate_user_data},
};

pub(crate) const NFTA_LIST_ELEM: u16 = 1;

/// Configuration and selector for an nftables rule.
///
/// Rules carry an ordered expression list built with [`ExpressionList`].
/// The same type selects rules for delete and destroy operations and carries
/// handles for replacement.
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     ExpressionList, NftRule,
///     packet_netfilter::NfProtoFamily,
/// };
///
/// let rule = NftRule::new(NfProtoFamily::Inet, "example", "forward")
///     .expressions(ExpressionList::new().counter().accept());
///
/// assert_eq!(rule.expressions.len(), 2);
/// assert!(rule.build_message().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftRule {
    /// Protocol family of the table containing the rule.
    pub family: NfProtoFamily,
    /// Name of the table containing the rule.
    pub table: String,
    /// Name of the chain containing the rule.
    pub chain: Option<String>,
    /// Transaction-local chain ID alternative to [`NftRule::chain`].
    pub chain_id: Option<u32>,
    /// Numeric rule handle.
    pub handle: Option<u64>,
    /// Position after the rule with this numeric handle.
    pub position: Option<u64>,
    /// Position after the rule with this transaction-local ID.
    pub position_id: Option<u32>,
    /// Transaction-local rule ID.
    pub id: Option<u32>,
    /// Custom user data, at most 256 bytes.
    pub user_data: Option<Vec<u8>>,
    /// Compatibility attributes.
    pub compat: Option<NfNlaList<NfRuleCompatAttribute>>,
    /// Ordered rule expressions.
    pub expressions: Vec<NfExpression>,
}

impl NftRule {
    /// Create a rule configuration for `name` in `table` and `chain`.
    pub fn new(
        family: NfProtoFamily,
        table: impl Into<String>,
        chain: impl Into<String>,
    ) -> Self {
        Self {
            family,
            table: table.into(),
            chain: Some(chain.into()),
            chain_id: None,
            handle: None,
            position: None,
            position_id: None,
            id: None,
            user_data: None,
            compat: None,
            expressions: Vec::new(),
        }
    }

    /// Create a rule configuration referencing the chain by transaction ID
    /// instead of name.
    pub fn new_by_chain_id(
        family: NfProtoFamily,
        table: impl Into<String>,
        chain_id: u32,
    ) -> Self {
        Self {
            family,
            table: table.into(),
            chain: None,
            chain_id: Some(chain_id),
            handle: None,
            position: None,
            position_id: None,
            id: None,
            user_data: None,
            compat: None,
            expressions: Vec::new(),
        }
    }

    /// Set the chain name.
    pub fn chain(mut self, chain: impl Into<String>) -> Self {
        self.chain = Some(chain.into());
        self.chain_id = None;
        self
    }

    /// Set the transaction-local chain ID.
    pub fn chain_id(mut self, chain_id: u32) -> Self {
        self.chain_id = Some(chain_id);
        self.chain = None;
        self
    }

    /// Set the numeric rule handle.
    pub fn handle(mut self, handle: u64) -> Self {
        self.handle = Some(handle);
        self
    }

    /// Insert or replace after the rule with handle `position`.
    pub fn position(mut self, position: u64) -> Self {
        self.position = Some(position);
        self
    }

    /// Insert or replace after the rule with transaction ID `position_id`.
    pub fn position_id(mut self, position_id: u32) -> Self {
        self.position_id = Some(position_id);
        self
    }

    /// Set the transaction-local rule ID.
    pub fn id(mut self, id: u32) -> Self {
        self.id = Some(id);
        self
    }

    /// Attach user data to the rule.
    pub fn user_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.user_data = Some(data.into());
        self
    }

    /// Set compatibility attributes.
    pub fn compat(mut self, compat: NfNlaList<NfRuleCompatAttribute>) -> Self {
        self.compat = Some(compat);
        self
    }

    /// Append a typed expression, preserving call order.
    pub fn expression(mut self, expression: NfExpressions) -> Self {
        self.expressions.push(NfExpression::from(expression));
        self
    }

    /// Append a raw expression, preserving its attributes.
    pub fn raw_expression(mut self, expression: NfExpression) -> Self {
        self.expressions.push(expression);
        self
    }

    /// Append all expressions of an [`ExpressionList`] in order.
    pub fn expressions(mut self, expressions: ExpressionList) -> Self {
        self.expressions.extend(expressions.into_expressions());
        self
    }

    fn validate_common(&self) -> Result<(), NftablesError> {
        validate_family(self.family)?;
        validate_name("rule table name", &self.table)?;
        if let Some(chain) = &self.chain {
            validate_name("rule chain name", chain)?;
        }
        if self.chain.is_none() && self.chain_id.is_none() {
            return Err(invalid_input(
                "rule requires a chain name or a chain ID",
            ));
        }
        if let Some(data) = &self.user_data {
            validate_user_data("rule user data", data)?;
        }
        Ok(())
    }

    fn expression_list(
        &self,
    ) -> NfNlaList<
        NfListAttribute<
            crate::packet_netfilter::nftables::NfExpressionAttribute,
        >,
    > {
        self.expressions
            .iter()
            .cloned()
            .map(|expression| NfListAttribute::Element {
                kind: NFTA_LIST_ELEM,
                attributes: expression.attributes,
            })
            .collect()
    }

    /// Validate the configuration and build a `NEWRULE` message body for
    /// add, insert, and append operations.
    ///
    /// The handle attribute must not be set for these operations.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for invalid names, user
    /// data, missing or ambiguous chain references, or a handle set on a new
    /// rule.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList, NftRule,
    ///     packet_netfilter::NfProtoFamily,
    /// };
    ///
    /// let body = NftRule::new(NfProtoFamily::Inet, "example", "forward")
    ///     .expressions(ExpressionList::new().accept())
    ///     .build_message()
    ///     .unwrap();
    /// assert!(!body.attributes.is_empty());
    /// ```
    pub fn build_message(&self) -> Result<NfRuleMessage, NftablesError> {
        self.validate_common()?;
        if self.handle.is_some() {
            return Err(invalid_input("a new rule must not specify a handle"));
        }
        let mut attributes = vec![NfRuleAttribute::Table(self.table.clone())];
        if let Some(chain) = &self.chain {
            attributes.push(NfRuleAttribute::Chain(chain.clone()));
        }
        if let Some(chain_id) = self.chain_id {
            attributes.push(NfRuleAttribute::ChainId(chain_id));
        }
        attributes.push(NfRuleAttribute::Expressions(self.expression_list()));
        if let Some(compat) = &self.compat {
            attributes.push(NfRuleAttribute::Compat(compat.clone()));
        }
        if let Some(position) = self.position {
            attributes.push(NfRuleAttribute::Position(position));
        }
        if let Some(position_id) = self.position_id {
            attributes.push(NfRuleAttribute::PositionId(position_id));
        }
        if let Some(id) = self.id {
            attributes.push(NfRuleAttribute::Id(id));
        }
        if let Some(data) = &self.user_data {
            attributes.push(NfRuleAttribute::UserData(data.clone()));
        }
        let mut message = NfRuleMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    /// Validate the configuration and build a replacement `NEWRULE` message
    /// body.
    ///
    /// Replacement requires the numeric handle of the rule being replaced.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList, NftRule,
    ///     packet_netfilter::NfProtoFamily,
    /// };
    ///
    /// let body = NftRule::new(NfProtoFamily::Inet, "example", "forward")
    ///     .handle(3)
    ///     .expressions(ExpressionList::new().drop())
    ///     .build_replace_message()
    ///     .unwrap();
    /// assert!(!body.attributes.is_empty());
    /// ```
    pub fn build_replace_message(
        &self,
    ) -> Result<NfRuleMessage, NftablesError> {
        self.validate_common()?;
        if self.handle.is_none() {
            return Err(invalid_input("replacing a rule requires a handle"));
        }
        if self.chain.is_none() {
            return Err(invalid_input(
                "replacing a rule requires a chain name",
            ));
        }
        let mut attributes = vec![NfRuleAttribute::Table(self.table.clone())];
        if let Some(chain) = &self.chain {
            attributes.push(NfRuleAttribute::Chain(chain.clone()));
        }
        if let Some(handle) = self.handle {
            attributes.push(NfRuleAttribute::Handle(handle));
        }
        attributes.push(NfRuleAttribute::Expressions(self.expression_list()));
        if let Some(compat) = &self.compat {
            attributes.push(NfRuleAttribute::Compat(compat.clone()));
        }
        if let Some(id) = self.id {
            attributes.push(NfRuleAttribute::Id(id));
        }
        if let Some(data) = &self.user_data {
            attributes.push(NfRuleAttribute::UserData(data.clone()));
        }
        let mut message = NfRuleMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    /// Validate the selector and build a message body for DELETE or DESTROY
    /// rule requests.
    ///
    /// When no handle and no rule ID are set, the kernel deletes all rules
    /// of the selected chain.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftRule, packet_netfilter::NfProtoFamily};
    ///
    /// let selector = NftRule::new(NfProtoFamily::Inet, "example", "forward")
    ///     .handle(2)
    ///     .build_selector()
    ///     .unwrap();
    /// assert!(selector.attributes.len() >= 3);
    /// ```
    pub fn build_selector(&self) -> Result<NfRuleMessage, NftablesError> {
        validate_family(self.family)?;
        validate_name("rule table name", &self.table)?;
        if let Some(chain) = &self.chain {
            validate_name("rule chain name", chain)?;
        }
        if self.chain.is_none() && self.chain_id.is_none() {
            return Err(invalid_input(
                "rule requires a chain name or a chain ID",
            ));
        }
        if self.handle.is_some() && self.chain.is_none() {
            return Err(invalid_input(
                "deleting a rule by handle requires a chain name",
            ));
        }
        let mut attributes = vec![NfRuleAttribute::Table(self.table.clone())];
        if let Some(chain) = &self.chain {
            attributes.push(NfRuleAttribute::Chain(chain.clone()));
        }
        if let Some(chain_id) = self.chain_id {
            attributes.push(NfRuleAttribute::ChainId(chain_id));
        }
        if let Some(handle) = self.handle {
            attributes.push(NfRuleAttribute::Handle(handle));
        }
        if let Some(id) = self.id {
            attributes.push(NfRuleAttribute::Id(id));
        }
        let mut message = NfRuleMessage::default();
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
    use netlink_packet_netfilter::{
        NfNla,
        nftables::{
            NfDataAttribute, NfExpressions, NfImmediate, NfOperator,
            NfRegister, NfVerdict, NfVerdictAttribute,
        },
    };
    use pretty_assertions::assert_eq;

    use super::*;

    fn rule_with_expressions() -> NftRule {
        NftRule::new(NfProtoFamily::Inet, "table", "chain").expressions(
            ExpressionList::new()
                .cmp(
                    NfRegister::Reg1,
                    NfOperator::Equal,
                    NfDataAttribute::Value(vec![1]),
                )
                .accept(),
        )
    }

    #[test]
    fn rule_attributes_keep_expression_order() {
        let body = rule_with_expressions().build_message().unwrap();
        let expressions = body
            .attributes
            .iter()
            .find_map(|attr| match attr {
                NfRuleAttribute::Expressions(expressions) => Some(expressions),
                _ => None,
            })
            .expect("expressions attribute");
        assert_eq!(expressions.len(), 2);
        let NfListAttribute::Element { attributes, .. } = &expressions[0]
        else {
            panic!("expected list element");
        };
        assert!(attributes.iter().any(|attr| matches!(
            attr,
            crate::packet_netfilter::nftables::NfExpressionAttribute::Name(name)
                if name == "cmp"
        )));
        let NfListAttribute::Element { attributes, .. } = &expressions[1]
        else {
            panic!("expected list element");
        };
        assert!(attributes.iter().any(|attr| matches!(
            attr,
            crate::packet_netfilter::nftables::NfExpressionAttribute::Name(name)
                if name == "immediate"
        )));
    }

    #[test]
    fn expression_payload_emits_in_order() {
        let body = rule_with_expressions().build_message().unwrap();
        let mut buf = Vec::new();
        body.attributes.emit(&mut buf).unwrap();
        let first_cmp = buf
            .windows(4)
            .position(|window| window == b"cmp\0")
            .expect("cmp expression");
        let first_immediate = buf
            .windows(10)
            .position(|window| window == b"immediate\0")
            .expect("immediate expression");
        assert!(first_cmp < first_immediate);
    }

    #[test]
    fn add_rule_rejects_handle_and_replace_requires_handle() {
        let rule = NftRule::new(NfProtoFamily::Inet, "t", "c").handle(1);
        assert_eq!(
            rule.build_message()
                .expect_err("add rule with handle must fail")
                .kind(),
            crate::ErrorKind::InvalidInput
        );
        assert!(rule.build_replace_message().is_ok());
        let replacement = NftRule::new(NfProtoFamily::Inet, "t", "c")
            .handle(1)
            .expressions(ExpressionList::new().accept());
        assert!(replacement.build_replace_message().is_ok());
    }

    #[test]
    fn chain_selector_validation() {
        let mut rule = NftRule::new(NfProtoFamily::Inet, "t", "c");
        rule.chain = None;
        rule.chain_id = None;
        assert_eq!(
            rule.build_message()
                .expect_err("missing chain must fail")
                .kind(),
            crate::ErrorKind::InvalidInput
        );
        let by_id = NftRule::new_by_chain_id(NfProtoFamily::Inet, "t", 4)
            .expressions(ExpressionList::new().accept());
        assert!(by_id.build_message().is_ok());

        let mut bad = NftRule::new(NfProtoFamily::Inet, "t", "c");
        bad.chain = None;
        bad.handle = Some(2);
        assert!(bad.build_selector().is_err());
    }

    #[test]
    fn names_and_userdata_are_validated() {
        assert!(
            NftRule::new(NfProtoFamily::Inet, "", "c")
                .build_message()
                .is_err()
        );
        assert!(
            NftRule::new(NfProtoFamily::Inet, "t", "")
                .build_message()
                .is_err()
        );
        assert!(
            NftRule::new(NfProtoFamily::Inet, "t", "c")
                .user_data(vec![0; 257])
                .build_message()
                .is_err()
        );
    }

    #[test]
    fn verdict_expression_encoding_uses_verdict_register() {
        let rule = NftRule::new(NfProtoFamily::Inet, "t", "c").expression(
            NfExpressions::Immediate(
                vec![
                    NfImmediate::DestinationRegister(NfRegister::Verdict),
                    NfImmediate::Data(NfNla::new(NfDataAttribute::Verdict(
                        vec![NfVerdictAttribute::Code(NfVerdict::Accept)]
                            .into(),
                    ))),
                ]
                .into(),
            ),
        );
        let body = rule.build_message().unwrap();
        let mut bytes = Vec::new();
        body.attributes.emit(&mut bytes).unwrap();
        assert!(bytes.windows(10).any(|w| w == b"immediate\0"));
    }
}
