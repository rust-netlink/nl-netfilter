// SPDX-License-Identifier: MIT

use std::{future::Future, sync::Arc};

use futures_util::{Stream, StreamExt, future::ready};
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_netfilter::{
    NfHeader, NfMessage, NfMessageInner, NfNlaList, NfProtoFamily,
    nftables::{
        NfChainMessage, NfGenAttribute, NfGenMessage, NfRuleAttribute,
        NfRuleMessage, NfSetElementMessage, NfSetMessage, NfTableMessage,
        NftablesMessage,
    },
};
use netlink_proto::{ConnectionHandle, NetlinkProtoError, sys::SocketAddr};

use crate::{
    ErrorKind, NftChain, NftRule, NftSet, NftSetElement, NftSetElements,
    NftTable, NftablesBatch, NftablesError,
    util::{
        invalid_input, validate_family, validate_family_or_unspec,
        validate_name,
    },
};

/// A handle for issuing nftables netlink requests.
///
/// Cloning the handle is cheap and shares the underlying
/// [`ConnectionHandle`]. The handle is stateless: it does not cache the
/// ruleset, so every get or dump reads the current kernel state.
///
/// Use [`NftablesHandle::request`] for lossless access to every
/// `netlink-packet-netfilter` message and attribute, including unknown
/// `Other` variants. The high-level mutation methods create a single-operation
/// [`NftablesBatch`] and call [`NftablesHandle::commit`].
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tokio_socket")]
/// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
/// use nl_netfilter::{NftTable, NftablesSession, packet_netfilter::NfProtoFamily};
///
/// let session = NftablesSession::new()?;
/// let handle = session.handle();
/// let tables = handle.dump_tables(NfProtoFamily::Unspec).await?;
/// println!("{} tables", tables.len());
/// # let _ = NftTable::new(NfProtoFamily::Inet, "unused");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NftablesHandle {
    handle: ConnectionHandle<NfMessage>,
}

impl From<ConnectionHandle<NfMessage>> for NftablesHandle {
    /// Wrap an existing netlink connection handle.
    ///
    /// Connections created by this crate enable forwarding of successful
    /// ACKs and dump terminators. If the connection was created elsewhere,
    /// enable both on the connection for the batch commit path to observe
    /// every reply on kernels where `BATCH_BEGIN` is acknowledged.
    fn from(handle: ConnectionHandle<NfMessage>) -> Self {
        Self { handle }
    }
}

impl NftablesHandle {
    pub(crate) fn new(handle: ConnectionHandle<NfMessage>) -> Self {
        Self { handle }
    }

    /// Resolves once the underlying connection has terminated.
    ///
    /// Yields `Ok(())` after a clean shutdown, or the terminal error that
    /// stopped the connection.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let handle = session.handle();
    /// let _ = handle.closed().await;
    /// # Ok(())
    /// # }
    /// ```
    pub fn closed(
        &self,
    ) -> impl Future<Output = Result<(), Arc<NetlinkProtoError>>> + Send + use<>
    {
        self.handle.closed()
    }

    /// Send a complete netlink message without expecting a response.
    ///
    /// Any reply, including an error, is forwarded to the unsolicited message
    /// stream instead of a response stream.
    ///
    /// # Errors
    ///
    /// Returns an error when the message can not be sent on the connection.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{
    ///     NfHeader, NfMessage, NfProtoFamily,
    ///     packet_core::{NetlinkMessage, NLM_F_REQUEST},
    ///     packet_netfilter::nftables::{NfGenMessage, NftablesMessage},
    /// };
    ///
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let mut message = NetlinkMessage::from(NfMessage::new(
    ///     NfHeader::new(NfProtoFamily::Unspec, 0, 0),
    ///     NftablesMessage::GetGen(NfGenMessage::default()),
    /// ));
    /// message.header.flags = NLM_F_REQUEST;
    /// session.handle().notify(message)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn notify(
        &self,
        message: NetlinkMessage<NfMessage>,
    ) -> Result<(), NftablesError> {
        let request = message.clone();
        self.handle
            .notify(message, SocketAddr::new(0, 0))
            .map_err(|err| NftablesError::from_proto_error(err, Some(request)))
    }

    /// Send a complete netlink message and return the raw reply stream.
    ///
    /// This is the lossless low-level API. It preserves the outer netlink
    /// headers and every `netlink-packet-netfilter` message type and
    /// attribute. Connections created by this crate forward successful ACKs
    /// and `NLMSG_DONE` terminators, so callers can inspect every reply.
    ///
    /// For high-level operations use the typed methods; they ignore
    /// successful ACKs and convert failed ACKs, dump errors, overruns, and
    /// unexpected replies to [`NftablesError`].
    ///
    /// # Errors
    ///
    /// Returns an error if the message can not be encoded or sent.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use futures_util::StreamExt;
    /// use nl_netfilter::{
    ///     NfHeader, NfMessage, NfProtoFamily,
    ///     packet_core::{NetlinkMessage, NLM_F_REQUEST},
    ///     packet_netfilter::nftables::{NfGenMessage, NftablesMessage},
    /// };
    ///
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let mut message = NetlinkMessage::from(NfMessage::new(
    ///     NfHeader::new(NfProtoFamily::Unspec, 0, 0),
    ///     NftablesMessage::GetGen(NfGenMessage::default()),
    /// ));
    /// message.header.flags = NLM_F_REQUEST;
    /// let mut replies = session.handle().request(message)?;
    /// while let Some(reply) = replies.next().await {
    ///     let _ = reply?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn request(
        &self,
        message: NetlinkMessage<NfMessage>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<NfMessage>, NftablesError>>
        + Send
        + use<>,
        NftablesError,
    > {
        let request_for_error = message.clone();
        let request_for_stream = message.clone();
        let stream = self
            .handle
            .request(message, SocketAddr::new(0, 0))
            .map_err(|err| {
                NftablesError::from_proto_error(err, Some(request_for_error))
            })?;
        Ok(stream.map(move |item| {
            item.map_err(|err| {
                NftablesError::from_proto_error(
                    err,
                    Some(request_for_stream.clone()),
                )
            })
        }))
    }

    /// Create a new empty atomic batch transaction.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftablesHandle, NftablesBatch};
    /// # fn marker(_: &NftablesHandle) {}
    /// let batch = NftablesBatch::new();
    /// assert!(batch.is_empty());
    /// ```
    pub fn batch(&self) -> NftablesBatch {
        NftablesBatch::new()
    }

    /// Atomically commit a batch transaction.
    ///
    /// The batch is consumed by this call; a new batch must be built for a
    /// later transaction. All operations are sent as one NfNetlink batch
    /// request and the call waits for every operation reply. If any operation
    /// fails, the kernel aborts the whole transaction and the first error is
    /// returned with its errno, extended ACK details, and echoed request.
    ///
    /// Empty batches are rejected with
    /// [`ErrorKind::InvalidInput`].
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
    /// use nl_netfilter::{NftTable, NftablesBatch, NftablesSession, packet_netfilter::NfProtoFamily};
    ///
    /// let session = NftablesSession::new()?;
    /// let mut batch = NftablesBatch::new();
    /// batch.create_table(&NftTable::new(NfProtoFamily::Inet, "example"))?;
    /// session.handle().commit(batch).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(
        &self,
        batch: NftablesBatch,
    ) -> Result<(), NftablesError> {
        let op_count = batch.len();
        let pairs = batch.messages_with_expectations()?;
        let begin = pairs
            .first()
            .map(|(message, _)| message.clone())
            .ok_or_else(|| {
                NftablesError::new(
                    ErrorKind::Bug,
                    "batch validation returned no messages",
                )
            })?;
        let stream = self
            .handle
            .request_batch_with_expectation(pairs, SocketAddr::new(0, 0))
            .map_err(|err| {
                NftablesError::from_proto_error(err, Some(begin.clone()))
            })?;
        let begin_for_stream = begin.clone();
        let stream = stream.map(move |item| {
            item.map_err(|err| {
                NftablesError::from_proto_error(
                    err,
                    Some(begin_for_stream.clone()),
                )
            })
        });
        collect_batch_replies(stream, op_count, begin).await
    }

    fn execute(
        &self,
        request: NetlinkMessage<NfMessage>,
    ) -> Result<
        impl Stream<Item = Result<NftablesMessage, NftablesError>> + Send + use<>,
        NftablesError,
    > {
        let request_for_stream = request.clone();
        let stream = self.request(request)?;
        Ok(parse_nl_msg_stream(request_for_stream, stream))
    }

    async fn get_single<M, F>(
        &self,
        request: NetlinkMessage<NfMessage>,
        mut extract: F,
    ) -> Result<M, NftablesError>
    where
        F: FnMut(NftablesMessage) -> Result<M, NftablesMessage>,
    {
        let request_for_error = request.clone();
        let mut stream = self.execute(request)?;
        let mut result = None;
        while let Some(reply) = stream.next().await {
            let message = reply?;
            if result.is_some() {
                return Err(NftablesError::unexpected_nftables_reply(
                    request_for_error,
                    message,
                ));
            }
            result = Some(extract(message).map_err(|other| {
                NftablesError::unexpected_nftables_reply(
                    request_for_error.clone(),
                    other,
                )
            })?);
        }
        result.ok_or_else(|| {
            NftablesError::request_failed(
                "received no reply for a targeted nftables request",
                Some(request_for_error),
            )
        })
    }

    async fn dump_many<M, F>(
        &self,
        request: NetlinkMessage<NfMessage>,
        mut extract: F,
    ) -> Result<Vec<M>, NftablesError>
    where
        F: FnMut(NftablesMessage) -> Result<M, NftablesMessage>,
    {
        let request_for_error = request.clone();
        let mut stream = self.execute(request)?;
        let mut results = Vec::new();
        while let Some(reply) = stream.next().await {
            let message = reply?;
            results.push(extract(message).map_err(|other| {
                NftablesError::unexpected_nftables_reply(
                    request_for_error.clone(),
                    other,
                )
            })?);
        }
        Ok(results)
    }

    /// Return the current nftables ruleset generation ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the reply does not contain
    /// `NFTA_GEN_ID`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let generation = session.handle().get_generation().await?;
    /// println!("generation {generation}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_generation(&self) -> Result<u32, NftablesError> {
        let request = nft_request(
            NfProtoFamily::Unspec,
            NftablesMessage::GetGen(NfGenMessage::default()),
            NLM_F_REQUEST,
        );
        let request_for_error = request.clone();
        let message = self
            .get_single(request, |message| match message {
                NftablesMessage::NewGen(body)
                | NftablesMessage::GetGen(body) => {
                    Ok(NftablesMessage::NewGen(body))
                }
                other => Err(other),
            })
            .await?;
        let NftablesMessage::NewGen(body) = message else {
            return Err(NftablesError::new(
                ErrorKind::Bug,
                "generation reply had an unexpected message variant",
            ));
        };
        body.attributes
            .iter()
            .find_map(|attr| match attr {
                NfGenAttribute::Id(id) => Some(*id),
                _ => None,
            })
            .ok_or_else(|| {
                NftablesError::unexpected_nftables_reply(
                    request_for_error,
                    body,
                )
            })
    }

    /// Query one table by family and name.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the table does not exist.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let table = session
    ///     .handle()
    ///     .get_table(nl_netfilter::NfProtoFamily::Inet, "example")
    ///     .await?;
    /// println!("{table:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_table(
        &self,
        family: NfProtoFamily,
        name: &str,
    ) -> Result<NfTableMessage, NftablesError> {
        let selector = NftTable::new(family, name).build_selector()?;
        let request = nft_request(
            family,
            NftablesMessage::GetTable(selector),
            NLM_F_REQUEST,
        );
        self.get_single(request, as_table_message).await
    }

    /// Dump tables in `family`, or all tables with
    /// [`NfProtoFamily::Unspec`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let tables = session
    ///     .handle()
    ///     .dump_tables(nl_netfilter::NfProtoFamily::Unspec)
    ///     .await?;
    /// # let _ = tables;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dump_tables(
        &self,
        family: NfProtoFamily,
    ) -> Result<Vec<NfTableMessage>, NftablesError> {
        validate_family_or_unspec(family)?;
        let request = nft_request(
            family,
            NftablesMessage::GetTable(NfTableMessage::default()),
            NLM_F_REQUEST | NLM_F_DUMP,
        );
        self.dump_many(request, as_table_message).await
    }

    /// Query one chain by table and chain name.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the chain does not exist.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let chain = session
    ///     .handle()
    ///     .get_chain(nl_netfilter::NfProtoFamily::Inet, "example", "forward")
    ///     .await?;
    /// println!("{chain:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_chain(
        &self,
        family: NfProtoFamily,
        table: &str,
        chain: &str,
    ) -> Result<NfChainMessage, NftablesError> {
        let selector = NftChain::new(family, table, chain).build_selector()?;
        let request = nft_request(
            family,
            NftablesMessage::GetChain(selector),
            NLM_F_REQUEST,
        );
        self.get_single(request, as_chain_message).await
    }

    /// Dump chains in `family`, or all chains with
    /// [`NfProtoFamily::Unspec`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let chains = session
    ///     .handle()
    ///     .dump_chains(nl_netfilter::NfProtoFamily::Unspec)
    ///     .await?;
    /// # let _ = chains;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dump_chains(
        &self,
        family: NfProtoFamily,
    ) -> Result<Vec<NfChainMessage>, NftablesError> {
        validate_family_or_unspec(family)?;
        let request = nft_request(
            family,
            NftablesMessage::GetChain(NfChainMessage::default()),
            NLM_F_REQUEST | NLM_F_DUMP,
        );
        self.dump_many(request, as_chain_message).await
    }

    /// Query one rule by table, chain, and numeric handle.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the rule does not exist.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let rule = session
    ///     .handle()
    ///     .get_rule(nl_netfilter::NfProtoFamily::Inet, "example", "forward", 1)
    ///     .await?;
    /// println!("{rule:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_rule(
        &self,
        family: NfProtoFamily,
        table: &str,
        chain: &str,
        handle: u64,
    ) -> Result<NfRuleMessage, NftablesError> {
        validate_family(family)?;
        validate_name("rule table name", table)?;
        validate_name("rule chain name", chain)?;
        let mut body = NfRuleMessage::default();
        body.attributes = NfNlaList::from(vec![
            NfRuleAttribute::Table(table.to_string()),
            NfRuleAttribute::Chain(chain.to_string()),
            NfRuleAttribute::Handle(handle),
        ]);
        let request =
            nft_request(family, NftablesMessage::GetRule(body), NLM_F_REQUEST);
        self.get_single(request, as_rule_message).await
    }

    /// Dump rules, optionally filtered by table and chain.
    ///
    /// The kernel only applies the chain filter together with a table
    /// filter. A chain filter without a table is rejected with
    /// [`ErrorKind::InvalidInput`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let rules = session
    ///     .handle()
    ///     .dump_rules(
    ///         nl_netfilter::NfProtoFamily::Inet,
    ///         Some("example"),
    ///         Some("forward"),
    ///     )
    ///     .await?;
    /// # let _ = rules;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dump_rules(
        &self,
        family: NfProtoFamily,
        table: Option<&str>,
        chain: Option<&str>,
    ) -> Result<Vec<NfRuleMessage>, NftablesError> {
        validate_family_or_unspec(family)?;
        if chain.is_some() && table.is_none() {
            return Err(invalid_input(
                "rule chain filter requires a table filter",
            ));
        }
        let mut attributes = Vec::new();
        if let Some(table) = table {
            validate_name("rule table filter", table)?;
            attributes.push(NfRuleAttribute::Table(table.to_string()));
        }
        if let Some(chain) = chain {
            validate_name("rule chain filter", chain)?;
            attributes.push(NfRuleAttribute::Chain(chain.to_string()));
        }
        let mut body = NfRuleMessage::default();
        body.attributes = NfNlaList::from(attributes);
        let request = nft_request(
            family,
            NftablesMessage::GetRule(body),
            NLM_F_REQUEST | NLM_F_DUMP,
        );
        self.dump_many(request, as_rule_message).await
    }

    /// Query one set by table and set name.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the set does not exist.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let set = session
    ///     .handle()
    ///     .get_set(nl_netfilter::NfProtoFamily::Inet, "example", "hosts")
    ///     .await?;
    /// println!("{set:?}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_set(
        &self,
        family: NfProtoFamily,
        table: &str,
        set: &str,
    ) -> Result<NfSetMessage, NftablesError> {
        let selector = NftSet::new(family, table, set).build_selector()?;
        let request = nft_request(
            family,
            NftablesMessage::GetSet(selector),
            NLM_F_REQUEST,
        );
        self.get_single(request, as_set_message).await
    }

    /// Dump sets in `family`, or all sets with
    /// [`NfProtoFamily::Unspec`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let sets = session
    ///     .handle()
    ///     .dump_sets(nl_netfilter::NfProtoFamily::Unspec)
    ///     .await?;
    /// # let _ = sets;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dump_sets(
        &self,
        family: NfProtoFamily,
    ) -> Result<Vec<NfSetMessage>, NftablesError> {
        validate_family_or_unspec(family)?;
        let request = nft_request(
            family,
            NftablesMessage::GetSet(NfSetMessage::default()),
            NLM_F_REQUEST | NLM_F_DUMP,
        );
        self.dump_many(request, as_set_message).await
    }

    /// Query specific set elements by table, set, and element keys.
    ///
    /// Each requested element is sent as its own targeted GETSETELEM request
    /// because the kernel sends one unicast reply per element without the
    /// multipart flag.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when a requested element is missing,
    /// or [`ErrorKind::InvalidInput`] for empty input or invalid elements.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{NftSetElement, NfProtoFamily};
    ///
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let elements = session
    ///     .handle()
    ///     .get_set_elements(
    ///         NfProtoFamily::Ipv4,
    ///         "example",
    ///         "hosts",
    ///         &[NftSetElement::new(vec![10, 0, 0, 1])],
    ///     )
    ///     .await?;
    /// # let _ = elements;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_set_elements(
        &self,
        family: NfProtoFamily,
        table: &str,
        set: &str,
        elements: &[NftSetElement],
    ) -> Result<Vec<NfSetElementMessage>, NftablesError> {
        validate_family(family)?;
        if elements.is_empty() {
            return Err(invalid_input(
                "get_set_elements requires at least one element",
            ));
        }
        let mut results = Vec::with_capacity(elements.len());
        for element in elements {
            let body = NftSetElements::new(family, table, set)
                .element(element.clone())
                .build_message()?;
            let request = nft_request(
                family,
                NftablesMessage::GetSetElement(body),
                NLM_F_REQUEST,
            );
            results
                .push(self.get_single(request, as_set_element_message).await?);
        }
        Ok(results)
    }

    /// Dump all elements of a set.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// let session = nl_netfilter::NftablesSession::new()?;
    /// let elements = session
    ///     .handle()
    ///     .dump_set_elements(
    ///         nl_netfilter::NfProtoFamily::Inet,
    ///         "example",
    ///         "hosts",
    ///     )
    ///     .await?;
    /// # let _ = elements;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dump_set_elements(
        &self,
        family: NfProtoFamily,
        table: &str,
        set: &str,
    ) -> Result<Vec<NfSetElementMessage>, NftablesError> {
        let selector =
            NftSetElements::new(family, table, set).build_selector()?;
        let request = nft_request(
            family,
            NftablesMessage::GetSetElement(selector),
            NLM_F_REQUEST | NLM_F_DUMP,
        );
        self.dump_many(request, as_set_element_message).await
    }

    async fn commit_single<F>(&self, build: F) -> Result<(), NftablesError>
    where
        F: FnOnce(
            &mut NftablesBatch,
        ) -> Result<&mut NftablesBatch, NftablesError>,
    {
        let mut batch = self.batch();
        build(&mut batch)?;
        self.commit(batch).await
    }

    /// Atomically create a table (`NLM_F_CREATE | NLM_F_EXCL`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] when the table already exists or
    /// [`ErrorKind::InvalidInput`] for invalid configuration.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{NftTable, NftablesSession, NfProtoFamily};
    ///
    /// let session = NftablesSession::new()?;
    /// session
    ///     .handle()
    ///     .create_table(&NftTable::new(NfProtoFamily::Inet, "example"))
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create_table(
        &self,
        table: &NftTable,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.create_table(table)).await
    }

    /// Atomically create or update a table.
    ///
    /// The kernel rejects `NLM_F_REPLACE` on tables, so this uses
    /// `NLM_F_CREATE` without `NLM_F_EXCL` to create the table or update its
    /// flags.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration or kernel failure.
    pub async fn replace_table(
        &self,
        table: &NftTable,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.replace_table(table)).await
    }

    /// Alias for [`NftablesHandle::replace_table`].
    pub async fn add_table(
        &self,
        table: &NftTable,
    ) -> Result<(), NftablesError> {
        self.replace_table(table).await
    }

    /// Atomically delete a table and all its contents.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the table does not exist.
    pub async fn delete_table(
        &self,
        table: &NftTable,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.delete_table(table)).await
    }

    /// Atomically destroy a table, ignoring a missing table.
    pub async fn destroy_table(
        &self,
        table: &NftTable,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.destroy_table(table)).await
    }

    /// Atomically create a chain (`NLM_F_CREATE | NLM_F_EXCL`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] when the chain exists or
    /// [`ErrorKind::InvalidInput`] for invalid configuration.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{NftChain, NftablesSession, NfProtoFamily};
    ///
    /// let session = NftablesSession::new()?;
    /// session
    ///     .handle()
    ///     .create_chain(&NftChain::new(NfProtoFamily::Inet, "example", "forward"))
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create_chain(
        &self,
        chain: &NftChain,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.create_chain(chain)).await
    }

    /// Atomically create or update a chain.
    pub async fn add_chain(
        &self,
        chain: &NftChain,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.add_chain(chain)).await
    }

    /// Atomically delete a chain.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the chain does not exist.
    pub async fn delete_chain(
        &self,
        chain: &NftChain,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.delete_chain(chain)).await
    }

    /// Atomically destroy a chain, ignoring a missing chain.
    pub async fn destroy_chain(
        &self,
        chain: &NftChain,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.destroy_chain(chain)).await
    }

    /// Atomically append a rule (`NLM_F_CREATE | NLM_F_APPEND`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] when the table or chain is missing, or
    /// [`ErrorKind::InvalidInput`] for invalid configuration.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{ExpressionList, NftRule, NftablesSession, NfProtoFamily};
    ///
    /// let session = NftablesSession::new()?;
    /// let rule = NftRule::new(NfProtoFamily::Inet, "example", "forward")
    ///     .expressions(ExpressionList::new().counter().accept());
    /// session.handle().add_rule(&rule).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn add_rule(&self, rule: &NftRule) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.add_rule(rule)).await
    }

    /// Atomically insert a rule at the chain head or configured position.
    pub async fn insert_rule(
        &self,
        rule: &NftRule,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.insert_rule(rule)).await
    }

    /// Atomically append a rule.
    pub async fn append_rule(
        &self,
        rule: &NftRule,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.append_rule(rule)).await
    }

    /// Atomically replace a rule by handle (`NLM_F_REPLACE`).
    pub async fn replace_rule(
        &self,
        rule: &NftRule,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.replace_rule(rule)).await
    }

    /// Atomically delete a rule or all rules of the selected chain.
    pub async fn delete_rule(
        &self,
        rule: &NftRule,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.delete_rule(rule)).await
    }

    /// Atomically destroy a rule, ignoring missing chains or rules.
    pub async fn destroy_rule(
        &self,
        rule: &NftRule,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.destroy_rule(rule)).await
    }

    /// Atomically create a set (`NLM_F_CREATE | NLM_F_EXCL`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyExists`] when the set exists or
    /// [`ErrorKind::InvalidInput`] for invalid configuration.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{
    ///     NftSet, NftablesSession, NfProtoFamily,
    ///     packet_netfilter::nftables::NfDataType,
    /// };
    ///
    /// let session = NftablesSession::new()?;
    /// let set = NftSet::new(NfProtoFamily::Ipv4, "example", "blocked")
    ///     .key(NfDataType::Value(7), 4);
    /// session.handle().create_set(&set).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create_set(&self, set: &NftSet) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.create_set(set)).await
    }

    /// Atomically create or update a set.
    pub async fn add_set(&self, set: &NftSet) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.add_set(set)).await
    }

    /// Atomically delete a set.
    pub async fn delete_set(&self, set: &NftSet) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.delete_set(set)).await
    }

    /// Atomically destroy a set, ignoring a missing set.
    pub async fn destroy_set(&self, set: &NftSet) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.destroy_set(set)).await
    }

    /// Atomically add set elements.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(feature = "tokio_socket")]
    /// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
    /// use nl_netfilter::{
    ///     NftSetElement, NftSetElements, NftablesSession, NfProtoFamily,
    /// };
    ///
    /// let session = NftablesSession::new()?;
    /// let elements =
    ///     NftSetElements::new(NfProtoFamily::Ipv4, "example", "blocked")
    ///         .element(NftSetElement::new(vec![10, 0, 0, 1]));
    /// session.handle().add_set_elements(&elements).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn add_set_elements(
        &self,
        elements: &NftSetElements,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.add_set_elements(elements))
            .await
    }

    /// Atomically add or replace set elements.
    pub async fn replace_set_elements(
        &self,
        elements: &NftSetElements,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.replace_set_elements(elements))
            .await
    }

    /// Atomically delete set elements, or flush the set when the list is
    /// empty.
    pub async fn delete_set_elements(
        &self,
        elements: &NftSetElements,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.delete_set_elements(elements))
            .await
    }

    /// Atomically destroy set elements, ignoring missing elements.
    pub async fn destroy_set_elements(
        &self,
        elements: &NftSetElements,
    ) -> Result<(), NftablesError> {
        self.commit_single(|batch| batch.destroy_set_elements(elements))
            .await
    }
}

fn nft_request(
    family: NfProtoFamily,
    message: NftablesMessage,
    flags: u16,
) -> NetlinkMessage<NfMessage> {
    let mut request = NetlinkMessage::from(NfMessage::new(
        NfHeader::new(family, 0, 0),
        message,
    ));
    request.header.flags = flags;
    request
}

fn parse_nl_msg_stream<S>(
    request: NetlinkMessage<NfMessage>,
    stream: S,
) -> impl Stream<Item = Result<NftablesMessage, NftablesError>> + Send
where
    S: Stream<Item = Result<NetlinkMessage<NfMessage>, NftablesError>> + Send,
{
    let request = Arc::new(request);
    stream.filter_map(move |reply| {
        let request = Arc::clone(&request);
        ready(match reply {
            Err(err) => Some(Err(err)),
            Ok(message) => {
                let (header, payload) = message.into_parts();
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    Some(Err(NftablesError::request_failed(
                        "Netlink dump was interrupted or inconsistent",
                        Some((*request).clone()),
                    )))
                } else {
                    match payload {
                        NetlinkPayload::InnerMessage(nf) => {
                            let nf_header = nf.header.clone();
                            match nf.inner {
                                NfMessageInner::Nftables(message) => {
                                    Some(Ok(message))
                                }
                                other => Some(Err(
                                    NftablesError::unexpected_message(
                                        NetlinkMessage::new(
                                            header,
                                            NetlinkPayload::InnerMessage(
                                                NfMessage::new(
                                                    nf_header, other,
                                                ),
                                            ),
                                        ),
                                    ),
                                )),
                            }
                        }
                        NetlinkPayload::Error(err) if err.code == 0 => None,
                        NetlinkPayload::Error(err) => {
                            Some(Err(NftablesError::from_netlink_error(
                                err,
                                Some((*request).clone()),
                            )))
                        }
                        NetlinkPayload::Done(done) => match done.code {
                            None | Some(0) => None,
                            Some(code) => {
                                Some(Err(NftablesError::netlink_dump_error(
                                    code,
                                    Some((*request).clone()),
                                )))
                            }
                        },
                        NetlinkPayload::Noop => None,
                        NetlinkPayload::Overrun(_) => Some(Err(
                            NftablesError::overrun(Some((*request).clone())),
                        )),
                        payload => {
                            Some(Err(NftablesError::unexpected_message(
                                NetlinkMessage::new(header, payload),
                            )))
                        }
                    }
                }
            }
        })
    })
}

fn as_table_message(
    message: NftablesMessage,
) -> Result<NfTableMessage, NftablesMessage> {
    match message {
        NftablesMessage::NewTable(body) | NftablesMessage::GetTable(body) => {
            Ok(body)
        }
        other => Err(other),
    }
}

fn as_chain_message(
    message: NftablesMessage,
) -> Result<NfChainMessage, NftablesMessage> {
    match message {
        NftablesMessage::NewChain(body) | NftablesMessage::GetChain(body) => {
            Ok(body)
        }
        other => Err(other),
    }
}

fn as_rule_message(
    message: NftablesMessage,
) -> Result<NfRuleMessage, NftablesMessage> {
    match message {
        NftablesMessage::NewRule(body) | NftablesMessage::GetRule(body) => {
            Ok(body)
        }
        other => Err(other),
    }
}

fn as_set_message(
    message: NftablesMessage,
) -> Result<NfSetMessage, NftablesMessage> {
    match message {
        NftablesMessage::NewSet(body) | NftablesMessage::GetSet(body) => {
            Ok(body)
        }
        other => Err(other),
    }
}

fn as_set_element_message(
    message: NftablesMessage,
) -> Result<NfSetElementMessage, NftablesMessage> {
    match message {
        NftablesMessage::NewSetElement(body)
        | NftablesMessage::GetSetElement(body) => Ok(body),
        other => Err(other),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyTarget {
    Begin,
    End,
    Operation,
    Unknown,
}

fn classify_reply_target(original_request: &[u8]) -> ReplyTarget {
    let Some(bytes) = original_request.get(4..6) else {
        return ReplyTarget::Unknown;
    };
    let message_type = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if message_type == 0x0010 {
        ReplyTarget::Begin
    } else if message_type == 0x0011 {
        ReplyTarget::End
    } else if message_type >> 8 == 10 {
        ReplyTarget::Operation
    } else {
        ReplyTarget::Unknown
    }
}

async fn collect_batch_replies<S>(
    stream: S,
    op_count: usize,
    begin: NetlinkMessage<NfMessage>,
) -> Result<(), NftablesError>
where
    S: Stream<Item = Result<NetlinkMessage<NfMessage>, NftablesError>>,
{
    let mut stream = Box::pin(stream);
    let mut op_replies = 0usize;
    let mut first_error: Option<NftablesError> = None;

    while let Some(item) = stream.next().await {
        let message = item?;
        let (header, payload) = message.into_parts();
        if header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(NftablesError::request_failed(
                "Netlink dump was interrupted or inconsistent",
                Some(begin),
            ));
        }
        match payload {
            NetlinkPayload::Error(err_message) => {
                let target =
                    classify_reply_target(&err_message.original_request);
                if err_message.code != 0 {
                    let fallback = if matches!(
                        target,
                        ReplyTarget::Begin
                            | ReplyTarget::End
                            | ReplyTarget::Unknown
                    ) {
                        Some(begin.clone())
                    } else {
                        None
                    };
                    let err = NftablesError::from_netlink_error(
                        err_message,
                        fallback,
                    );
                    if target == ReplyTarget::Operation {
                        op_replies += 1;
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                        if op_replies >= op_count {
                            if let Some(err) = first_error.take() {
                                return Err(err);
                            }
                            return Ok(());
                        }
                    } else {
                        return Err(err);
                    }
                } else {
                    match target {
                        ReplyTarget::Operation => {
                            op_replies += 1;
                            if op_replies >= op_count {
                                if let Some(err) = first_error.take() {
                                    return Err(err);
                                }
                                return Ok(());
                            }
                        }
                        ReplyTarget::Begin
                        | ReplyTarget::End
                        | ReplyTarget::Unknown => (),
                    }
                }
            }
            NetlinkPayload::Done(done) => match done.code {
                None | Some(0) => (),
                Some(code) => {
                    return Err(NftablesError::netlink_dump_error(
                        code,
                        Some(begin),
                    ));
                }
            },
            NetlinkPayload::Noop => (),
            NetlinkPayload::Overrun(_) => {
                return Err(NftablesError::overrun(Some(begin)));
            }
            NetlinkPayload::InnerMessage(inner) => {
                return Err(NftablesError::unexpected_message(
                    NetlinkMessage::new(
                        header,
                        NetlinkPayload::InnerMessage(inner),
                    ),
                ));
            }
            payload => {
                return Err(NftablesError::unexpected_message(
                    NetlinkMessage::new(header, payload),
                ));
            }
        }
    }

    if let Some(err) = first_error {
        Err(err)
    } else {
        Err(NftablesError::new(
            ErrorKind::Bug,
            format!(
                "batch response stream ended after {op_replies} of {op_count} \
                 operation replies"
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use futures_util::stream;
    use netlink_packet_core::{
        DoneMessage, Emitable, ErrorMessage, ExtendedAckAttribute, NLM_F_ACK,
        NLM_F_CREATE, NetlinkHeader,
    };
    use netlink_packet_netfilter::nftables::{
        NfGenMessage, NfTableAttribute, NfTableMessage, NftablesMessage,
    };
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::{
        ErrorKind, ExpressionList, NftChain, NftChainHook, NftRule, NftSet,
        NftSetElement, NftSetElements, NftTable, NftablesBatch,
        packet_netfilter::{
            NfProtoFamily,
            nftables::{NfDataType, NfInetHookNumber, NfVerdict},
        },
    };

    fn request() -> NetlinkMessage<NfMessage> {
        nft_request(
            NfProtoFamily::Unspec,
            NftablesMessage::GetGen(NfGenMessage::default()),
            NLM_F_REQUEST,
        )
    }

    fn inner_gen() -> NetlinkMessage<NfMessage> {
        let mut gen_message = NfGenMessage::default();
        gen_message.attributes = vec![NfGenAttribute::Id(7)].into();
        nft_request(
            NfProtoFamily::Unspec,
            NftablesMessage::NewGen(gen_message),
            NLM_F_REQUEST,
        )
    }

    fn error_message(
        message: &NetlinkMessage<NfMessage>,
        code: i32,
        extack: Vec<ExtendedAckAttribute>,
    ) -> NetlinkMessage<NfMessage> {
        let mut bytes = Vec::new();
        message.emit(&mut bytes).unwrap();
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::new(code, bytes, extack)),
        )
    }

    fn ack(message: &NetlinkMessage<NfMessage>) -> NetlinkMessage<NfMessage> {
        error_message(message, 0, Vec::new())
    }

    async fn parse_replies(
        replies: Vec<NetlinkMessage<NfMessage>>,
    ) -> Vec<Result<NftablesMessage, NftablesError>> {
        let replies: Vec<Result<NetlinkMessage<NfMessage>, NftablesError>> =
            replies.into_iter().map(Ok).collect();
        parse_nl_msg_stream(request(), stream::iter(replies))
            .collect()
            .await
    }

    #[tokio::test]
    async fn ack_and_done_are_not_errors() {
        let replies = parse_replies(vec![
            inner_gen(),
            ack(&request()),
            NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Done(DoneMessage::new(0)),
            ),
            NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Done(DoneMessage::empty()),
            ),
            NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Noop),
        ])
        .await;
        assert_eq!(replies.len(), 1);
        assert!(replies[0].is_ok());
    }

    #[tokio::test]
    async fn netlink_error_maps_to_typed_error() {
        let req = request();
        let replies =
            parse_replies(vec![error_message(&req, -libc::ENOENT, Vec::new())])
                .await;
        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        assert!(err.netlink_message().is_some());
        assert!(std::error::Error::source(err).is_some());
    }

    #[tokio::test]
    async fn extended_ack_is_surfaced() {
        let req = request();
        let replies = parse_replies(vec![error_message(
            &req,
            -libc::EINVAL,
            vec![ExtendedAckAttribute::Msg("bad attribute".to_string())],
        )])
        .await;
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::NetlinkError);
        assert!(err.to_string().contains("bad attribute"));
    }

    #[tokio::test]
    async fn done_error_is_reported() {
        let replies = parse_replies(vec![NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::new(-libc::ENOENT)),
        )])
        .await;
        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        assert!(err.msg.contains("Netlink dump failed"));
    }

    #[tokio::test]
    async fn overrun_is_reported() {
        let replies = parse_replies(vec![NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(vec![1, 2]),
        )])
        .await;
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::RequestFailed);
        assert!(err.msg.contains("overrun"));
    }

    #[tokio::test]
    async fn interrupted_dump_is_reported() {
        let mut message = inner_gen();
        message.header.flags |= NLM_F_DUMP_INTR;
        let replies = parse_replies(vec![message]).await;
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::RequestFailed);
        assert!(err.msg.contains("interrupted"));
    }

    #[tokio::test]
    async fn unexpected_inner_message_is_bug() {
        let mut message = NetlinkMessage::from(NfMessage::new(
            NfHeader::new(NfProtoFamily::Unspec, 0, 0),
            netlink_packet_netfilter::control::NfControlMessage::BatchEnd,
        ));
        message.header.flags = NLM_F_REQUEST;
        let replies = parse_replies(vec![message]).await;
        let err = replies[0].as_ref().expect_err("expected error");
        assert_eq!(err.kind(), ErrorKind::Bug);
    }

    fn begin_message() -> NetlinkMessage<NfMessage> {
        let mut batch = NftablesBatch::new();
        batch
            .create_table(&NftTable::new(NfProtoFamily::Inet, "t"))
            .unwrap();
        batch.build_messages().unwrap().remove(0)
    }

    fn operation_message() -> NetlinkMessage<NfMessage> {
        let mut batch = NftablesBatch::new();
        batch
            .create_table(&NftTable::new(NfProtoFamily::Inet, "t"))
            .unwrap();
        batch.build_messages().unwrap().remove(1)
    }

    fn batch_stream(
        replies: Vec<NetlinkMessage<NfMessage>>,
    ) -> impl Stream<Item = Result<NetlinkMessage<NfMessage>, NftablesError>>
    {
        stream::iter(replies.into_iter().map(Ok).collect::<Vec<_>>())
    }

    #[tokio::test]
    async fn batch_success_accepts_operation_acks_and_optional_begin_ack() {
        let begin = begin_message();
        let op = operation_message();
        // Old kernels: only operation ACK.
        let result = collect_batch_replies(
            batch_stream(vec![ack(&op)]),
            1,
            begin.clone(),
        )
        .await;
        assert!(result.is_ok());
        // New kernels: begin ACK plus operation ACK.
        let result = collect_batch_replies(
            batch_stream(vec![ack(&begin), ack(&op)]),
            1,
            begin,
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn batch_collects_all_operation_errors() {
        let begin = begin_message();
        let op = operation_message();
        let replies =
            vec![error_message(&op, -libc::ENOENT, Vec::new()), ack(&op)];
        let result =
            collect_batch_replies(batch_stream(replies), 2, begin).await;
        let err = result.expect_err("batch should fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        assert!(err.netlink_message().is_some());
    }

    #[tokio::test]
    async fn batch_begin_error_returns_without_waiting_for_operations() {
        let begin = begin_message();
        let replies = vec![error_message(&begin, -libc::ERESTART, Vec::new())];
        let result =
            collect_batch_replies(batch_stream(replies), 2, begin).await;
        let err = result.expect_err("commit error should fail");
        assert_eq!(err.kind(), ErrorKind::NetlinkError);
        assert_eq!(err.raw_os_error(), Some(libc::ERESTART));
        assert!(err.netlink_message().is_some());
    }

    #[tokio::test]
    async fn batch_stream_ending_early_does_not_hang() {
        let begin = begin_message();
        let result =
            collect_batch_replies(batch_stream(vec![]), 2, begin).await;
        let err = result.expect_err("early close should fail");
        assert_eq!(err.kind(), ErrorKind::Bug);
        assert!(err.msg.contains("ended after 0 of 2"));
    }

    #[tokio::test]
    async fn batch_overrun_and_unexpected_done_error_are_reported() {
        let begin = begin_message();
        let result = collect_batch_replies(
            batch_stream(vec![NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Overrun(vec![]),
            )]),
            1,
            begin.clone(),
        )
        .await;
        assert_eq!(
            result.expect_err("overrun should fail").kind(),
            ErrorKind::RequestFailed
        );

        let result = collect_batch_replies(
            batch_stream(vec![NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Done(DoneMessage::new(-libc::ENOENT)),
            )]),
            1,
            begin,
        )
        .await;
        assert_eq!(
            result.expect_err("dump error should fail").kind(),
            ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn batch_message_bytes_include_expected_flags() {
        let table = NftTable::new(NfProtoFamily::Inet, "t");
        let chain = NftChain::new(NfProtoFamily::Inet, "t", "c")
            .chain_type("filter")
            .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
            .policy(NfVerdict::Accept);
        let rule = NftRule::new(NfProtoFamily::Inet, "t", "c")
            .expressions(ExpressionList::new().accept());
        let set = NftSet::new(NfProtoFamily::Inet, "t", "s")
            .key(NfDataType::Value(7), 4);
        let elements = NftSetElements::new(NfProtoFamily::Inet, "t", "s")
            .element(NftSetElement::new(vec![1, 2, 3, 4]));
        let mut batch = NftablesBatch::new();
        batch
            .create_table(&table)
            .unwrap()
            .insert_rule(&rule)
            .unwrap()
            .add_chain(&chain)
            .unwrap()
            .create_set(&set)
            .unwrap()
            .replace_set_elements(&elements)
            .unwrap();
        let messages = batch.build_messages().unwrap();
        let types: Vec<u16> = messages
            .iter()
            .map(|message| match &message.payload {
                NetlinkPayload::InnerMessage(inner) => inner.message_type(),
                _ => panic!("expected inner message"),
            })
            .collect();
        assert_eq!(
            types,
            vec![0x0010, 0x0a00, 0x0a06, 0x0a03, 0x0a09, 0x0a0c, 0x0011]
        );
        // Insert rule uses CREATE without APPEND; replace set elements uses
        // CREATE | REPLACE.
        assert_eq!(
            messages[2].header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE
        );
        assert_eq!(
            messages[5].header.flags,
            NLM_F_REQUEST
                | NLM_F_ACK
                | NLM_F_CREATE
                | crate::packet_core::NLM_F_REPLACE
        );
        // Ensure table message payload is a valid NEWTABLE message.
        let NetlinkPayload::InnerMessage(inner) = &messages[1].payload else {
            panic!("expected inner message");
        };
        let NfMessageInner::Nftables(NftablesMessage::NewTable(
            NfTableMessage { attributes, .. },
        )) = &inner.inner
        else {
            panic!("expected new table");
        };
        assert!(attributes.iter().any(|attr| matches!(
            attr,
            NfTableAttribute::Name(name) if name == "t"
        )));
        let _ = NetlinkMessage::<NfMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Noop,
        );
    }

    struct FakeSocket {
        socket: netlink_proto::sys::Socket,
        state: Arc<std::sync::Mutex<FakeState>>,
    }

    #[derive(Default)]
    struct FakeState {
        incoming: std::collections::VecDeque<Vec<u8>>,
        sent_sequences: Vec<u32>,
        operation_sequences: Vec<u32>,
        waker: Option<std::task::Waker>,
    }

    impl FakeSocket {
        fn new(
            protocol: i32,
            state: Arc<std::sync::Mutex<FakeState>>,
        ) -> std::io::Result<Self> {
            Ok(Self {
                socket: netlink_proto::sys::Socket::new(protocol)?,
                state,
            })
        }
    }

    impl netlink_proto::sys::AsyncSocket for FakeSocket {
        fn socket_ref(&self) -> &netlink_proto::sys::Socket {
            &self.socket
        }

        fn from_socket(
            socket: netlink_proto::sys::Socket,
        ) -> std::io::Result<Self> {
            Ok(Self {
                socket,
                state: Arc::new(std::sync::Mutex::new(FakeState::default())),
            })
        }

        fn poll_send(
            &self,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.poll_send_to(
                cx,
                buf,
                &netlink_proto::sys::SocketAddr::new(0, 0),
            )
        }

        fn poll_send_to(
            &self,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
            _addr: &netlink_proto::sys::SocketAddr,
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut messages = Vec::new();
            let mut offset = 0usize;
            while offset + 16 <= buf.len() {
                let len = u32::from_ne_bytes([
                    buf[offset],
                    buf[offset + 1],
                    buf[offset + 2],
                    buf[offset + 3],
                ]) as usize;
                if len < 16 || offset + len > buf.len() {
                    break;
                }
                let message_type =
                    u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                let sequence = u32::from_ne_bytes([
                    buf[offset + 8],
                    buf[offset + 9],
                    buf[offset + 10],
                    buf[offset + 11],
                ]);
                messages.push((
                    sequence,
                    message_type,
                    buf[offset..offset + len].to_vec(),
                ));
                offset += (len + 3) & !3;
            }

            let mut acks = Vec::new();
            {
                let mut state = self.state.lock().unwrap();
                for (sequence, message_type, bytes) in messages {
                    state.sent_sequences.push(sequence);
                    if message_type >> 8 == 10 {
                        state.operation_sequences.push(sequence);
                        let error = ErrorMessage::new(0, bytes, Vec::new());
                        let ack = NetlinkMessage::<NfMessage>::new(
                            NetlinkHeader::new(0, sequence, 0),
                            NetlinkPayload::Error(error),
                        );
                        ack.emit(&mut acks).unwrap();
                        while acks.len() % 4 != 0 {
                            acks.push(0);
                        }
                    }
                }
                if !acks.is_empty() {
                    state.incoming.push_back(acks);
                }
            }
            let waker = self.state.lock().unwrap().waker.take();
            if let Some(waker) = waker {
                waker.wake();
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.poll_recv_from(cx, buf).map_ok(|(size, _)| size)
        }

        fn poll_recv_from(
            &self,
            cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<
            std::io::Result<(usize, netlink_proto::sys::SocketAddr)>,
        > {
            let datagram = self.state.lock().unwrap().incoming.pop_front();
            match datagram {
                Some(datagram) => {
                    let size = datagram.len().min(buf.len());
                    buf[..size].copy_from_slice(&datagram[..size]);
                    std::task::Poll::Ready(Ok((
                        size,
                        netlink_proto::sys::SocketAddr::new(0, 0),
                    )))
                }
                None => {
                    self.state.lock().unwrap().waker = Some(cx.waker().clone());
                    std::task::Poll::Pending
                }
            }
        }

        fn poll_recv_from_full(
            &self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<
            std::io::Result<(Vec<u8>, netlink_proto::sys::SocketAddr)>,
        > {
            let datagram = self.state.lock().unwrap().incoming.pop_front();
            match datagram {
                Some(datagram) => std::task::Poll::Ready(Ok((
                    datagram,
                    netlink_proto::sys::SocketAddr::new(0, 0),
                ))),
                None => {
                    self.state.lock().unwrap().waker = Some(cx.waker().clone());
                    std::task::Poll::Pending
                }
            }
        }
    }

    #[tokio::test]
    async fn batch_commit_assigns_consecutive_sequences_and_accepts_acks() {
        let state = Arc::new(std::sync::Mutex::new(FakeState::default()));
        let socket =
            FakeSocket::new(libc::NETLINK_NETFILTER, state.clone()).unwrap();
        let (connection, handle, messages) = crate::from_socket(socket);
        let task = tokio::spawn(connection);

        let mut batch = NftablesBatch::new();
        batch
            .create_table(&NftTable::new(NfProtoFamily::Inet, "one"))
            .unwrap()
            .create_table(&NftTable::new(NfProtoFamily::Inet, "two"))
            .unwrap();
        handle
            .commit(batch)
            .await
            .expect("commit with fake ACKs should succeed");

        {
            let state = state.lock().unwrap();
            assert_eq!(state.sent_sequences.len(), 4);
            let begin = state.sent_sequences[0];
            assert!(begin > 0);
            for (index, sequence) in state.sent_sequences.iter().enumerate() {
                assert_eq!(*sequence, begin.wrapping_add(index as u32));
            }
            assert_eq!(state.operation_sequences.len(), 2);
            assert_eq!(state.operation_sequences[0], begin.wrapping_add(1));
            assert_eq!(state.operation_sequences[1], begin.wrapping_add(2));
        }

        drop(handle);
        drop(messages);
        let _ = task.await;
    }

    #[tokio::test]
    async fn batch_errors_for_empty_and_invalid_operations() {
        let mut batch = NftablesBatch::new();
        assert_eq!(
            batch
                .create_table(&NftTable::new(NfProtoFamily::Inet, ""))
                .expect_err("invalid table must fail")
                .kind(),
            ErrorKind::InvalidInput
        );
        assert!(batch.is_empty());
    }
}
