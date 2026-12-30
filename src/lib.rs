// SPDX-License-Identifier: MIT

//! This crate provides a safe, async, high-level netlink client for Linux
//! nftables (`NFNL_SUBSYS_NFTABLES`).
//!
//! It communicates directly with the kernel over a `NETLINK_NETFILTER`
//! socket using the wire types and attributes of the
//! `netlink-packet-netfilter` crate. It does not spawn the `nft` command or
//! link against libnftables/libnftnl.
//!
//! Operations are stateless: the handle never caches the kernel ruleset. Each
//! mutation method sends a single atomic batch, and reads query the kernel
//! directly. Use [`NftablesBatch`] to group many changes in one atomic
//! transaction, and [`NftablesHandle::request`] for lossless low-level access
//! to every netfilter message and attribute.
//!
//! # Managing a ruleset atomically
//!
//! ```no_run
//! # #[cfg(feature = "tokio_socket")]
//! # async fn apply_example() {
//! use std::net::Ipv4Addr;
//!
//! use nl_netfilter::{
//!     CtState, ExpressionList, NfProtoFamily, NftChain, NftChainHook, NftRule,
//!     NftTable, NftablesBatch, NftablesSession,
//!     packet_netfilter::nftables::{NfInetHookNumber, NfVerdict},
//! };
//!
//! async fn apply() -> Result<(), Box<dyn std::error::Error>> {
//!     let session = NftablesSession::new()?;
//!     let handle = session.handle();
//!
//!     let table = NftTable::new(NfProtoFamily::Inet, "example");
//!     let filter = NftChain::new(NfProtoFamily::Inet, "example", "forward")
//!         .chain_type("filter")
//!         .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
//!         .policy(NfVerdict::Accept);
//!     let nat = NftChain::new(NfProtoFamily::Inet, "example", "postrouting")
//!         .chain_type("nat")
//!         .hook(NftChainHook::new(NfInetHookNumber::PostRouting, 100))
//!         .policy(NfVerdict::Accept);
//!     let filter_rule = NftRule::new(NfProtoFamily::Inet, "example", "forward")
//!         .expressions(
//!             ExpressionList::new()
//!                 .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)?
//!                 .accept(),
//!         );
//!     let nat_rule = NftRule::new(NfProtoFamily::Inet, "example", "postrouting")
//!         .expressions(
//!             ExpressionList::new()
//!                 .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)?
//!                 .match_oifname("eth0")?
//!                 .masquerade(),
//!         );
//!
//!     let mut batch = NftablesBatch::new();
//!     batch
//!         .create_table(&table)?
//!         .create_chain(&filter)?
//!         .create_chain(&nat)?
//!         .add_rule(&filter_rule)?
//!         .add_rule(&nat_rule)?;
//!     handle.commit(batch).await?;
//!     Ok(())
//! }
//! # }
//! ```
//!
//! # Reading the ruleset
//!
//! ```no_run
//! # #[cfg(feature = "tokio_socket")]
//! # async fn show_example() {
//! use nl_netfilter::{NfProtoFamily, NftablesSession};
//!
//! async fn show() -> Result<(), Box<dyn std::error::Error>> {
//!     let session = NftablesSession::new()?;
//!     let handle = session.handle();
//!
//!     let generation = handle.get_generation().await?;
//!     println!("generation {generation}");
//!     for table in handle.dump_tables(NfProtoFamily::Unspec).await? {
//!         println!("{table:?}");
//!     }
//!     for chain in handle.dump_chains(NfProtoFamily::Unspec).await? {
//!         println!("{chain:?}");
//!     }
//!     for rule in handle.dump_rules(NfProtoFamily::Unspec, None, None).await? {
//!         println!("{rule:?}");
//!     }
//!     Ok(())
//! }
//! # }
//! ```

mod batch;
mod chain;
mod connection;
mod error;
mod expressions;
mod handle;
mod rule;
mod set;
mod set_element;
mod table;
mod util;

// Re-export crates whose types are part of this crate's public API.
pub use netlink_packet_core as packet_core;
pub use netlink_packet_netfilter as packet_netfilter;
// Re-export the netfilter and nftables packet types used by this crate.
#[doc(no_inline)]
pub use netlink_packet_netfilter::{
    NfHeader, NfMessage, NfMessageInner, NfNla, NfNlaList, NfNlaParseMode,
    NfProtoFamily, NfSubsystem,
    control::{NfBatchAttribute, NfControlMessage, NfControlMessageType},
    nftables::{
        NfArpHookNumber, NfBitwise, NfBitwiseOp, NfBridgeHookNumber,
        NfChainAttribute, NfChainFlags, NfChainMessage, NfChecksumFlags,
        NfChecksumType, NfCmp, NfCounterAttribute, NfCtAttribute,
        NfCtDirection, NfCtKey, NfDataAttribute, NfDataType, NfDevHookNumber,
        NfDeviceAttribute, NfExpression, NfExpressionAttribute, NfExpressions,
        NfGenAttribute, NfGenMessage, NfHook, NfHookNumber, NfImmediate,
        NfInetHookNumber, NfListAttribute, NfLogAttribute, NfLogFlags,
        NfLogLevel, NfMasqAttribute, NfMeta, NfMetaKey, NfNatAttribute,
        NfNatFlags, NfNatType, NfObjectType, NfOperator, NfPayload,
        NfPayloadBase, NfRegister, NfRuleAttribute, NfRuleCompatAttribute,
        NfRuleMessage, NfSetAttribute, NfSetConcat, NfSetDescription,
        NfSetElementAttribute, NfSetElementFlags, NfSetElementList,
        NfSetElementMessage, NfSetField, NfSetFlags, NfSetMessage, NfSetPolicy,
        NfTableAttribute, NfTableFlags, NfTableMessage, NfVerdict,
        NfVerdictAttribute, NftablesMessage, NftablesMessageType,
    },
};
pub use netlink_proto as proto;
pub use netlink_proto::sys;

#[cfg(feature = "tokio_socket")]
pub use self::connection::NftablesSession;
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
pub use self::connection::new_connection;
pub use self::{
    batch::NftablesBatch,
    chain::{NftChain, NftChainCounters, NftChainHook},
    connection::{from_socket, new_connection_with_socket},
    error::{ErrorKind, NftablesError},
    expressions::{CtState, ExpressionList},
    handle::NftablesHandle,
    rule::NftRule,
    set::NftSet,
    set_element::{NftSetElement, NftSetElements},
    table::NftTable,
};

// Compile the examples of the README as doc tests.
#[cfg(all(doctest, feature = "tokio_socket"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
