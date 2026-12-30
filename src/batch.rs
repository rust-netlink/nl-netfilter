// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE,
    NLM_F_REQUEST, NetlinkMessage,
};
use netlink_packet_netfilter::{
    NfHeader, NfMessage, NfNlaList, NfProtoFamily,
    control::{NfBatchAttribute, NfControlMessage},
    nftables::{NfSetElementMessage, NfSetMessage, NftablesMessage},
};
use netlink_proto::ReplyExpectation;

use crate::{
    NftChain, NftRule, NftSet, NftSetElements, NftTable, NftablesError,
    NftablesHandle, util::invalid_input,
};

const NFNL_SUBSYS_NFTABLES: u16 = 10;

#[derive(Clone, Debug)]
struct QueuedOperation {
    family: NfProtoFamily,
    message: NftablesMessage,
    flags: u16,
}

/// Atomic nftables batch transaction builder.
///
/// Operations are queued in call order and sent as one NfNetlink batch:
/// `BATCH_BEGIN`, the queued operations, then `BATCH_END`. Each operation
/// carries `NLM_F_REQUEST | NLM_F_ACK` plus the operation-specific flags.
/// The kernel aborts the whole batch if any operation fails, so callers never
/// observe a partially applied transaction.
///
/// The batch is consumed by [`NftablesBatch::commit`] or
/// [`NftablesHandle::commit`](crate::NftablesHandle::commit); a committed
/// batch can not be reused. Empty batches are rejected with
/// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
///
/// The kernel does not send replies for `BATCH_BEGIN`/`BATCH_END` on kernels
/// older than 6.10. The commit path expects replies only for the operations,
/// and also accepts an error reported on the batch header (for example
/// `ERESTART` from a generation ID mismatch or a commit-time failure).
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftChain, NftRule, NftTable, NftablesBatch, ExpressionList,
///     packet_netfilter::NfProtoFamily,
/// };
///
/// let table = NftTable::new(NfProtoFamily::Inet, "example");
/// let chain = NftChain::new(NfProtoFamily::Inet, "example", "forward");
/// let rule = NftRule::new(NfProtoFamily::Inet, "example", "forward")
///     .expressions(ExpressionList::new().accept());
///
/// let mut batch = NftablesBatch::new();
/// batch
///     .create_table(&table)
///     .unwrap()
///     .create_chain(&chain)
///     .unwrap()
///     .add_rule(&rule)
///     .unwrap();
/// assert_eq!(batch.len(), 3);
/// assert!(batch.build_messages().is_ok());
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NftablesBatch {
    operations: Vec<QueuedOperation>,
    generation: Option<u32>,
    next_set_id: u32,
}

impl Default for NftablesBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl NftablesBatch {
    /// Create an empty transaction.
    pub fn new() -> Self {
        Self {
            operations: Vec::new(),
            generation: None,
            next_set_id: 1,
        }
    }

    /// Lock the transaction to ruleset generation `generation`.
    ///
    /// The kernel rejects the batch with `ERESTART` if the current ruleset
    /// generation differs. A generation ID of zero is invalid because zero
    /// disables the kernel generation check.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::NftablesBatch;
    ///
    /// let batch = NftablesBatch::new().with_generation(12);
    /// assert_eq!(batch.generation(), Some(12));
    /// ```
    pub fn with_generation(mut self, generation: u32) -> Self {
        self.generation = Some(generation);
        self
    }

    /// Return the configured generation ID, if any.
    pub fn generation(&self) -> Option<u32> {
        self.generation
    }

    /// Return the number of queued operations.
    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Return whether no operation is queued.
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    fn push(
        &mut self,
        family: NfProtoFamily,
        message: NftablesMessage,
        flags: u16,
    ) -> &mut Self {
        self.operations.push(QueuedOperation {
            family,
            message,
            flags,
        });
        self
    }

    /// Queue `NEWTABLE` with `NLM_F_CREATE | NLM_F_EXCL`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the table is invalid.
    pub fn create_table(
        &mut self,
        table: &NftTable,
    ) -> Result<&mut Self, NftablesError> {
        let body = table.build_message()?;
        Ok(self.push(
            table.family,
            NftablesMessage::NewTable(body),
            NLM_F_CREATE | NLM_F_EXCL,
        ))
    }

    /// Queue `NEWTABLE` with `NLM_F_CREATE` to create or update a table.
    ///
    /// The kernel rejects `NLM_F_REPLACE` on an existing table with
    /// `EOPNOTSUPP`; omitting `NLM_F_EXCL` and `NLM_F_REPLACE` makes the
    /// kernel update the existing table flags or create the table.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the table is invalid.
    pub fn replace_table(
        &mut self,
        table: &NftTable,
    ) -> Result<&mut Self, NftablesError> {
        let body = table.build_message()?;
        Ok(self.push(
            table.family,
            NftablesMessage::NewTable(body),
            NLM_F_CREATE,
        ))
    }

    /// Alias for [`NftablesBatch::replace_table`], matching `nft add table`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the table is invalid.
    pub fn add_table(
        &mut self,
        table: &NftTable,
    ) -> Result<&mut Self, NftablesError> {
        self.replace_table(table)
    }

    /// Queue `DELTABLE`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn delete_table(
        &mut self,
        table: &NftTable,
    ) -> Result<&mut Self, NftablesError> {
        let body = table.build_selector()?;
        Ok(self.push(table.family, NftablesMessage::DeleteTable(body), 0))
    }

    /// Queue `DESTROYTABLE`, which ignores a missing table.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn destroy_table(
        &mut self,
        table: &NftTable,
    ) -> Result<&mut Self, NftablesError> {
        let body = table.build_selector()?;
        Ok(self.push(table.family, NftablesMessage::DestroyTable(body), 0))
    }

    /// Queue `NEWCHAIN` with `NLM_F_CREATE | NLM_F_EXCL`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the chain is invalid.
    pub fn create_chain(
        &mut self,
        chain: &NftChain,
    ) -> Result<&mut Self, NftablesError> {
        let body = chain.build_message()?;
        Ok(self.push(
            chain.family,
            NftablesMessage::NewChain(body),
            NLM_F_CREATE | NLM_F_EXCL,
        ))
    }

    /// Queue `NEWCHAIN` with `NLM_F_CREATE` to create or update a chain.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the chain is invalid.
    pub fn add_chain(
        &mut self,
        chain: &NftChain,
    ) -> Result<&mut Self, NftablesError> {
        let body = chain.build_message()?;
        Ok(self.push(
            chain.family,
            NftablesMessage::NewChain(body),
            NLM_F_CREATE,
        ))
    }

    /// Queue `DELCHAIN`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn delete_chain(
        &mut self,
        chain: &NftChain,
    ) -> Result<&mut Self, NftablesError> {
        let body = chain.build_selector()?;
        Ok(self.push(chain.family, NftablesMessage::DeleteChain(body), 0))
    }

    /// Queue `DESTROYCHAIN`, which ignores a missing chain.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn destroy_chain(
        &mut self,
        chain: &NftChain,
    ) -> Result<&mut Self, NftablesError> {
        let body = chain.build_selector()?;
        Ok(self.push(chain.family, NftablesMessage::DestroyChain(body), 0))
    }

    /// Queue `NEWRULE` with `NLM_F_CREATE | NLM_F_APPEND`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the rule is invalid.
    pub fn add_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_new_rule(rule, NLM_F_CREATE | NLM_F_APPEND)
    }

    /// Queue `NEWRULE` with `NLM_F_CREATE` to insert at the chain head or
    /// after the configured position.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the rule is invalid.
    pub fn insert_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_new_rule(rule, NLM_F_CREATE)
    }

    /// Queue `NEWRULE` with `NLM_F_CREATE | NLM_F_APPEND`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the rule is invalid.
    pub fn append_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        self.add_rule(rule)
    }

    fn queue_new_rule(
        &mut self,
        rule: &NftRule,
        flags: u16,
    ) -> Result<&mut Self, NftablesError> {
        let body = rule.build_message()?;
        Ok(self.push(rule.family, NftablesMessage::NewRule(body), flags))
    }

    /// Queue `NEWRULE` with `NLM_F_REPLACE` for an existing rule handle.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the rule has no
    /// handle or is otherwise invalid.
    pub fn replace_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        let body = rule.build_replace_message()?;
        Ok(self.push(
            rule.family,
            NftablesMessage::NewRule(body),
            NLM_F_REPLACE,
        ))
    }

    /// Queue `DELRULE`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn delete_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        let body = rule.build_selector()?;
        Ok(self.push(rule.family, NftablesMessage::DeleteRule(body), 0))
    }

    /// Queue `DESTROYRULE`, which ignores missing chains or rules.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn destroy_rule(
        &mut self,
        rule: &NftRule,
    ) -> Result<&mut Self, NftablesError> {
        let body = rule.build_selector()?;
        Ok(self.push(rule.family, NftablesMessage::DestroyRule(body), 0))
    }

    fn allocate_set_id(&mut self) -> u32 {
        let id = self.next_set_id;
        self.next_set_id = self.next_set_id.wrapping_add(1);
        if self.next_set_id == 0 {
            self.next_set_id = 1;
        }
        id
    }

    fn set_message(
        &mut self,
        set: &NftSet,
    ) -> Result<NfSetMessage, NftablesError> {
        match set.id {
            Some(id) => {
                if self.next_set_id <= id {
                    let next = id.wrapping_add(1);
                    self.next_set_id = if next == 0 { 1 } else { next };
                }
                set.build_message_with_id(id)
            }
            None => {
                let id = self.allocate_set_id();
                set.build_message_with_id(id)
            }
        }
    }

    /// Queue `NEWSET` with `NLM_F_CREATE | NLM_F_EXCL`.
    ///
    /// When the set has no explicit ID, a unique transaction-local ID is
    /// assigned automatically.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the set is invalid.
    pub fn create_set(
        &mut self,
        set: &NftSet,
    ) -> Result<&mut Self, NftablesError> {
        let body = self.set_message(set)?;
        Ok(self.push(
            set.family,
            NftablesMessage::NewSet(body),
            NLM_F_CREATE | NLM_F_EXCL,
        ))
    }

    /// Queue `NEWSET` with `NLM_F_CREATE` to create or update a set.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the set is invalid.
    pub fn add_set(
        &mut self,
        set: &NftSet,
    ) -> Result<&mut Self, NftablesError> {
        let body = self.set_message(set)?;
        Ok(self.push(set.family, NftablesMessage::NewSet(body), NLM_F_CREATE))
    }

    /// Queue `DELSET`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn delete_set(
        &mut self,
        set: &NftSet,
    ) -> Result<&mut Self, NftablesError> {
        let body = set.build_selector()?;
        Ok(self.push(set.family, NftablesMessage::DeleteSet(body), 0))
    }

    /// Queue `DESTROYSET`, which ignores a missing set.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the selector is
    /// invalid.
    pub fn destroy_set(
        &mut self,
        set: &NftSet,
    ) -> Result<&mut Self, NftablesError> {
        let body = set.build_selector()?;
        Ok(self.push(set.family, NftablesMessage::DestroySet(body), 0))
    }

    fn queue_set_elements(
        &mut self,
        elements: &NftSetElements,
        message: fn(NfSetElementMessage) -> NftablesMessage,
        flags: u16,
        require_elements: bool,
    ) -> Result<&mut Self, NftablesError> {
        if require_elements && elements.elements.is_empty() {
            return Err(invalid_input(
                "set element operation requires at least one element",
            ));
        }
        let body = elements.build_message()?;
        Ok(self.push(elements.family, message(body), flags))
    }

    /// Queue `NEWSETELEM` with `NLM_F_CREATE`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the request is empty
    /// or an element is invalid.
    pub fn add_set_elements(
        &mut self,
        elements: &NftSetElements,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_set_elements(
            elements,
            NftablesMessage::NewSetElement,
            NLM_F_CREATE,
            true,
        )
    }

    /// Queue `NEWSETELEM` with `NLM_F_CREATE | NLM_F_REPLACE` to add or
    /// replace elements.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the request is empty
    /// or an element is invalid.
    pub fn replace_set_elements(
        &mut self,
        elements: &NftSetElements,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_set_elements(
            elements,
            NftablesMessage::NewSetElement,
            NLM_F_CREATE | NLM_F_REPLACE,
            true,
        )
    }

    /// Queue `DELSETELEM`.
    ///
    /// An empty element list flushes the selected set.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the request is
    /// invalid.
    pub fn delete_set_elements(
        &mut self,
        elements: &NftSetElements,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_set_elements(
            elements,
            NftablesMessage::DeleteSetElement,
            0,
            false,
        )
    }

    /// Queue `DESTROYSETELEM`, which ignores missing elements.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] when the request is
    /// invalid.
    pub fn destroy_set_elements(
        &mut self,
        elements: &NftSetElements,
    ) -> Result<&mut Self, NftablesError> {
        self.queue_set_elements(
            elements,
            NftablesMessage::DestroySetElement,
            0,
            false,
        )
    }

    /// Atomically commit this batch through `handle`.
    ///
    /// The batch is consumed by this call. See
    /// [`NftablesHandle::commit`] for failure and reply behavior.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or empty batch, a failed operation,
    /// a commit-time error reported on the batch header, an overrun, or a
    /// broken connection.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{
    ///     NftTable, NftablesBatch, NftablesSession,
    ///     packet_netfilter::NfProtoFamily,
    /// };
    ///
    /// let session = NftablesSession::new()?;
    /// let mut batch = NftablesBatch::new();
    /// batch.create_table(&NftTable::new(NfProtoFamily::Inet, "example"))?;
    /// batch.commit(session.handle()).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(
        self,
        handle: &NftablesHandle,
    ) -> Result<(), NftablesError> {
        handle.commit(self).await
    }

    fn batch_begin(&self) -> NetlinkMessage<NfMessage> {
        let attributes = match self.generation {
            Some(generation) => vec![NfBatchAttribute::GenId(generation)],
            None => Vec::new(),
        };
        let mut message = NetlinkMessage::from(NfMessage::new(
            NfHeader::new(NfProtoFamily::Unspec, 0, NFNL_SUBSYS_NFTABLES),
            NfControlMessage::BatchBegin(NfNlaList::from(attributes)),
        ));
        message.header.flags = NLM_F_REQUEST;
        message
    }

    fn batch_end() -> NetlinkMessage<NfMessage> {
        let mut message = NetlinkMessage::from(NfMessage::new(
            NfHeader::new(NfProtoFamily::Unspec, 0, NFNL_SUBSYS_NFTABLES),
            NfControlMessage::BatchEnd,
        ));
        message.header.flags = NLM_F_REQUEST;
        message
    }

    fn operation_message(
        &self,
        operation: &QueuedOperation,
    ) -> NetlinkMessage<NfMessage> {
        let mut message = NetlinkMessage::from(NfMessage::new(
            NfHeader::new(operation.family, 0, 0),
            operation.message.clone(),
        ));
        message.header.flags = NLM_F_REQUEST | NLM_F_ACK | operation.flags;
        message
    }

    /// Build the complete batch as ordered netlink messages.
    ///
    /// The returned vector starts with `BATCH_BEGIN`, contains every queued
    /// operation in order, and ends with `BATCH_END`. Sequence numbers are
    /// assigned by `netlink-proto` when the batch is sent, so these messages
    /// have sequence number zero.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for an empty batch or a
    /// zero generation ID.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftTable, NftablesBatch, packet_netfilter::NfProtoFamily};
    ///
    /// let mut batch = NftablesBatch::new();
    /// batch
    ///     .create_table(&NftTable::new(NfProtoFamily::Inet, "example"))
    ///     .unwrap();
    /// let messages = batch.build_messages().unwrap();
    /// assert_eq!(messages.len(), 3);
    /// ```
    pub fn build_messages(
        &self,
    ) -> Result<Vec<NetlinkMessage<NfMessage>>, NftablesError> {
        if self.operations.is_empty() {
            return Err(invalid_input("cannot commit an empty nftables batch"));
        }
        if self.generation == Some(0) {
            return Err(invalid_input("batch generation ID must not be zero"));
        }
        let mut messages = Vec::with_capacity(self.operations.len() + 2);
        messages.push(self.batch_begin());
        for operation in &self.operations {
            messages.push(self.operation_message(operation));
        }
        messages.push(Self::batch_end());
        Ok(messages)
    }

    pub(crate) fn messages_with_expectations(
        &self,
    ) -> Result<Vec<(NetlinkMessage<NfMessage>, ReplyExpectation)>, NftablesError>
    {
        let messages = self.build_messages()?;
        let last = messages.len().saturating_sub(1);
        Ok(messages
            .into_iter()
            .enumerate()
            .map(|(index, message)| {
                let expectation = if index == last {
                    ReplyExpectation::NotExpected
                } else {
                    ReplyExpectation::Expected
                };
                (message, expectation)
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        Emitable, NLM_F_DUMP, NetlinkHeader, NetlinkPayload,
    };
    use netlink_packet_netfilter::{
        NfMessageInner,
        nftables::{NfChainAttribute, NfRuleAttribute, NfTableAttribute},
    };
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::{
        ExpressionList, NftChain, NftChainHook, NftSetElement,
        packet_netfilter::nftables::{
            NfDataType, NfInetHookNumber, NfSetFlags, NfVerdict,
        },
    };

    fn sample_batch() -> NftablesBatch {
        let table = NftTable::new(NfProtoFamily::Inet, "zyri_hotspot");
        let chain =
            NftChain::new(NfProtoFamily::Inet, "zyri_hotspot", "forward")
                .chain_type("filter")
                .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
                .policy(NfVerdict::Accept);
        let rule = NftRule::new(NfProtoFamily::Inet, "zyri_hotspot", "forward")
            .expressions(
                ExpressionList::new()
                    .match_oifname("eth0")
                    .unwrap()
                    .accept(),
            );
        let set = NftSet::new(NfProtoFamily::Inet, "zyri_hotspot", "hosts")
            .flags(NfSetFlags::Timeout)
            .key(NfDataType::Value(7), 4)
            .timeout(60_000);
        let elements =
            NftSetElements::new(NfProtoFamily::Inet, "zyri_hotspot", "hosts")
                .element(NftSetElement::new(vec![10, 42, 0, 1]));

        let mut batch = NftablesBatch::new();
        batch
            .create_table(&table)
            .unwrap()
            .create_chain(&chain)
            .unwrap()
            .add_rule(&rule)
            .unwrap()
            .create_set(&set)
            .unwrap()
            .add_set_elements(&elements)
            .unwrap();
        batch
    }

    #[test]
    fn empty_batch_is_rejected() {
        let batch = NftablesBatch::new();
        assert!(batch.is_empty());
        assert_eq!(batch.len(), 0);
        let err = batch.build_messages().expect_err("empty batch must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        let err = batch
            .messages_with_expectations()
            .expect_err("empty batch must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn zero_generation_id_is_rejected() {
        let mut batch = NftablesBatch::new();
        batch
            .create_table(&NftTable::new(NfProtoFamily::Inet, "t"))
            .unwrap();
        let batch = batch.with_generation(0);
        let err = batch
            .build_messages()
            .expect_err("zero generation must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn messages_are_ordered_and_headers_match_abi() {
        let batch = sample_batch().with_generation(0x1234);
        let messages = batch.build_messages().unwrap();
        assert_eq!(messages.len(), 7);

        let begin = &messages[0];
        assert_eq!(begin.header.flags, NLM_F_REQUEST);
        let NetlinkPayload::InnerMessage(begin_inner) = &begin.payload else {
            panic!("expected inner message");
        };
        assert_eq!(
            begin_inner.header,
            NfHeader::new(NfProtoFamily::Unspec, 0, 10)
        );
        assert!(matches!(
            &begin_inner.inner,
            NfMessageInner::Control(NfControlMessage::BatchBegin(attrs))
                if attrs.len() == 1
                    && matches!(&attrs[0], NfBatchAttribute::GenId(0x1234))
        ));

        let expected_types = [
            0x0a00, // NEWTABLE
            0x0a03, // NEWCHAIN
            0x0a06, // NEWRULE
            0x0a09, // NEWSET
            0x0a0c, // NEWSETELEM
        ];
        for (message, expected_type) in
            messages[1..6].iter().zip(expected_types)
        {
            assert_eq!(
                message.header.flags,
                NLM_F_REQUEST | NLM_F_ACK | {
                    match expected_type {
                        0x0a00 | 0x0a03 | 0x0a09 => NLM_F_CREATE | NLM_F_EXCL,
                        0x0a06 => NLM_F_CREATE | NLM_F_APPEND,
                        0x0a0c => NLM_F_CREATE,
                        _ => 0,
                    }
                }
            );
            let NetlinkPayload::InnerMessage(inner) = &message.payload else {
                panic!("expected inner message");
            };
            assert_eq!(inner.header, NfHeader::new(NfProtoFamily::Inet, 0, 0));
            assert_eq!(inner.message_type(), expected_type);
        }

        let end = &messages[6];
        assert_eq!(end.header.flags, NLM_F_REQUEST);
        let NetlinkPayload::InnerMessage(end_inner) = &end.payload else {
            panic!("expected inner message");
        };
        assert_eq!(
            end_inner.header,
            NfHeader::new(NfProtoFamily::Unspec, 0, 10)
        );
        assert!(matches!(
            end_inner.inner,
            NfMessageInner::Control(NfControlMessage::BatchEnd)
        ));
    }

    #[test]
    fn begin_and_end_bytes_match_nlmon_capture() {
        let batch = sample_batch();
        let messages = batch.build_messages().unwrap();

        let mut begin_bytes = Vec::new();
        messages[0].emit(&mut begin_bytes).unwrap();
        assert_eq!(
            begin_bytes,
            [
                0x14, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a,
            ]
        );

        let mut end_bytes = Vec::new();
        messages.last().unwrap().emit(&mut end_bytes).unwrap();
        assert_eq!(
            end_bytes,
            [
                0x14, 0x00, 0x00, 0x00, 0x11, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a,
            ]
        );
    }

    #[test]
    fn begin_bytes_include_genid_attribute() {
        let mut batch = NftablesBatch::new();
        batch
            .create_table(&NftTable::new(NfProtoFamily::Inet, "t"))
            .unwrap();
        let batch = batch.with_generation(0x12345678);
        let messages = batch.build_messages().unwrap();
        let mut bytes = Vec::new();
        messages[0].emit(&mut bytes).unwrap();
        assert_eq!(
            bytes,
            [
                0x1c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a,
                0x08, 0x00, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78,
            ]
        );
    }

    #[test]
    fn reply_expectations_expect_begin_and_operations_only() {
        let batch = sample_batch();
        let pairs = batch.messages_with_expectations().unwrap();
        assert_eq!(pairs.len(), 7);
        assert_eq!(pairs[0].1, ReplyExpectation::Expected);
        for (_, expectation) in &pairs[1..6] {
            assert_eq!(*expectation, ReplyExpectation::Expected);
        }
        assert_eq!(pairs[6].1, ReplyExpectation::NotExpected);
    }

    #[test]
    fn operation_encoding_matches_packet_crate_expected_bytes() {
        let table = NftTable::new(NfProtoFamily::Inet, "example")
            .user_data(vec![1, 2, 3]);
        let mut batch = NftablesBatch::new();
        batch.create_table(&table).unwrap();
        let messages = batch.build_messages().unwrap();
        let operation = &messages[1];
        let NetlinkPayload::InnerMessage(inner) = &operation.payload else {
            panic!("expected inner message");
        };
        let NfMessageInner::Nftables(NftablesMessage::NewTable(body)) =
            &inner.inner
        else {
            panic!("expected new table");
        };
        let mut emitted = Vec::new();
        NetlinkMessage::from(NfMessage::new(
            NfHeader::new(NfProtoFamily::Inet, 0, 0),
            NftablesMessage::NewTable(body.clone()),
        ))
        .emit(&mut emitted)
        .unwrap();

        let mut operation_bytes = Vec::new();
        operation.emit(&mut operation_bytes).unwrap();
        assert_eq!(emitted.len(), operation_bytes.len());
        assert_eq!(emitted[16..], operation_bytes[16..]);
        assert_eq!(&operation_bytes[4..6], &[0x00, 0x0a]);
        assert_eq!(&operation_bytes[16], &1);
        assert!(
            body.attributes
                .iter()
                .any(|attr| matches!(attr, NfTableAttribute::Name(name) if name == "example"))
        );
        let _ = (
            NfChainAttribute::Table(String::new()),
            NfRuleAttribute::Table(String::new()),
            NLM_F_DUMP,
            NetlinkHeader::default(),
        );
    }

    #[test]
    fn explicit_set_ids_are_preserved_and_automatic_ids_are_unique() {
        let mut batch = NftablesBatch::new();
        let first = NftSet::new(NfProtoFamily::Inet, "t", "a")
            .key(NfDataType::Value(7), 4);
        let explicit = NftSet::new(NfProtoFamily::Inet, "t", "b")
            .key(NfDataType::Value(7), 4)
            .id(10);
        let third = NftSet::new(NfProtoFamily::Inet, "t", "c")
            .key(NfDataType::Value(7), 4);
        batch.create_set(&first).unwrap();
        batch.create_set(&explicit).unwrap();
        batch.create_set(&third).unwrap();
        let messages = batch.build_messages().unwrap();
        let ids: Vec<u32> = messages[1..4]
            .iter()
            .map(|message| {
                let NetlinkPayload::InnerMessage(inner) = &message.payload
                else {
                    panic!("expected inner message");
                };
                let NfMessageInner::Nftables(NftablesMessage::NewSet(body)) =
                    &inner.inner
                else {
                    panic!("expected new set");
                };
                body.attributes
                    .iter()
                    .find_map(|attr| {
                        match attr {
                        crate::packet_netfilter::nftables::NfSetAttribute::Id(
                            id,
                        ) => Some(*id),
                        _ => None,
                    }
                    })
                    .unwrap()
            })
            .collect();
        assert_eq!(ids[0], 1);
        assert_eq!(ids[1], 10);
        assert_eq!(ids[2], 11);
    }
}
