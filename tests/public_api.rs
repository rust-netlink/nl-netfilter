// SPDX-License-Identifier: MIT

use std::{
    any::type_name,
    fmt::Debug,
    net::{Ipv4Addr, Ipv6Addr},
};

use nl_netfilter::{
    CtState, ErrorKind, ExpressionList, NfHeader, NfMessage, NfProtoFamily,
    NftChain, NftChainCounters, NftChainHook, NftRule, NftSet, NftSetElement,
    NftSetElements, NftTable, NftablesBatch, NftablesError, NftablesHandle,
    packet_core, packet_netfilter, proto, sys,
};

async fn shared_handle_operations_compile(
    handle: &NftablesHandle,
    table: &NftTable,
    chain: &NftChain,
    rule: &NftRule,
    set: &NftSet,
    elements: &NftSetElements,
) {
    let _ = handle.get_generation().await;
    let _ = handle.get_table(NfProtoFamily::Inet, "table").await;
    let _ = handle.dump_tables(NfProtoFamily::Unspec).await;
    let _ = handle
        .get_chain(NfProtoFamily::Inet, "table", "chain")
        .await;
    let _ = handle.dump_chains(NfProtoFamily::Unspec).await;
    let _ = handle
        .get_rule(NfProtoFamily::Inet, "table", "chain", 1)
        .await;
    let _ = handle.dump_rules(NfProtoFamily::Unspec, None, None).await;
    let _ = handle.get_set(NfProtoFamily::Inet, "table", "set").await;
    let _ = handle.dump_sets(NfProtoFamily::Unspec).await;
    let _ = handle
        .get_set_elements(
            NfProtoFamily::Ipv4,
            "table",
            "set",
            &[NftSetElement::new(vec![10, 0, 0, 1])],
        )
        .await;
    let _ = handle
        .dump_set_elements(NfProtoFamily::Inet, "table", "set")
        .await;
    let _ = handle.create_table(table).await;
    let _ = handle.replace_table(table).await;
    let _ = handle.add_table(table).await;
    let _ = handle.delete_table(table).await;
    let _ = handle.destroy_table(table).await;
    let _ = handle.create_chain(chain).await;
    let _ = handle.add_chain(chain).await;
    let _ = handle.delete_chain(chain).await;
    let _ = handle.destroy_chain(chain).await;
    let _ = handle.add_rule(rule).await;
    let _ = handle.insert_rule(rule).await;
    let _ = handle.append_rule(rule).await;
    let _ = handle.replace_rule(rule).await;
    let _ = handle.delete_rule(rule).await;
    let _ = handle.destroy_rule(rule).await;
    let _ = handle.create_set(set).await;
    let _ = handle.add_set(set).await;
    let _ = handle.delete_set(set).await;
    let _ = handle.destroy_set(set).await;
    let _ = handle.add_set_elements(elements).await;
    let _ = handle.replace_set_elements(elements).await;
    let _ = handle.delete_set_elements(elements).await;
    let _ = handle.destroy_set_elements(elements).await;
    let _ = handle.closed().await;
    let _ = handle.batch();
    let _ = handle.commit(NftablesBatch::new()).await;

    let message = packet_core::NetlinkMessage::from(NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 0),
        packet_netfilter::nftables::NftablesMessage::GetGen(Default::default()),
    ));
    let _ = handle.notify(message.clone());
    let _ = handle.request(message);
}

#[test]
fn handles_are_clone_and_debug() {
    fn assert_traits<T: Clone + Debug>() {}

    assert_traits::<NftablesHandle>();
    assert_traits::<NftablesBatch>();
}

#[test]
fn handle_wraps_existing_connection() {
    let _: fn(proto::ConnectionHandle<NfMessage>) -> NftablesHandle =
        NftablesHandle::from;
}

#[test]
fn shared_handle_signatures_are_usable() {
    let _ = shared_handle_operations_compile;
}

#[test]
fn public_dependency_paths_are_reexported() {
    let _ = type_name::<packet_core::NetlinkMessage<NfMessage>>();
    let _ = type_name::<packet_netfilter::NfHeader>();
    let _ = type_name::<proto::Connection<NfMessage>>();
    let _ = type_name::<sys::SocketAddr>();
}

#[test]
fn reachable_public_types_are_nameable() {
    let _ = type_name::<Option<CtState>>();
    let _ = type_name::<Option<ErrorKind>>();
    let _ = type_name::<Option<ExpressionList>>();
    let _ = type_name::<Option<NfProtoFamily>>();
    let _ = type_name::<Option<NftChain>>();
    let _ = type_name::<Option<NftChainCounters>>();
    let _ = type_name::<Option<NftChainHook>>();
    let _ = type_name::<Option<NftRule>>();
    let _ = type_name::<Option<NftSet>>();
    let _ = type_name::<Option<NftSetElement>>();
    let _ = type_name::<Option<NftSetElements>>();
    let _ = type_name::<Option<NftTable>>();
    let _ = type_name::<Option<NftablesBatch>>();
    let _ = type_name::<Option<NftablesError>>();
    let _ = type_name::<Option<NftablesHandle>>();
}

#[test]
fn error_exposes_kind_message_and_accessors() {
    let err = NftablesError::new(ErrorKind::InvalidInput, "bad input");
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.msg, "bad input");
    assert_eq!(err.message(), "bad input");
    assert_eq!(err.to_string(), "invalid_input: bad input");
    assert!(err.raw_os_error().is_none());
    assert!(err.netlink_message().is_none());
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn config_properties_are_public_and_mutable() {
    let mut table = NftTable::new(NfProtoFamily::Inet, "table");
    table.name = "other".to_string();
    table.user_data = Some(vec![1, 2]);
    assert_eq!(table.name, "other");
    assert_eq!(table.build_message().unwrap().attributes.len(), 3);

    let mut chain = NftChain::new(NfProtoFamily::Inet, "table", "chain");
    chain.chain_type = Some("filter".to_string());
    chain.device = None;
    chain.counters = Some(NftChainCounters::new(10, 2));
    assert!(chain.hook.is_none());

    let mut rule = NftRule::new(NfProtoFamily::Inet, "table", "chain");
    rule.id = Some(4);
    rule.chain = Some("chain".to_string());
    assert_eq!(rule.id, Some(4));
    assert!(rule.build_message().is_ok());

    let mut set = NftSet::new(NfProtoFamily::Ipv4, "table", "set");
    set.key_len = Some(4);
    set.flags = packet_netfilter::nftables::NfSetFlags::Timeout;
    set.timeout = Some(1000);
    assert!(set.build_message().is_ok());

    let mut element = NftSetElement::new(vec![1, 2, 3, 4]);
    element.timeout = Some(10);
    assert!(element.build_attributes().is_ok());

    let mut list = NftSetElements::new(NfProtoFamily::Ipv4, "table", "set");
    list.set_id = Some(3);
    list.elements.push(element);
    assert!(list.build_message().is_ok());
}

#[test]
fn expression_builders_are_public() {
    let list = ExpressionList::new()
        .match_ipv4_source(Ipv4Addr::new(10, 0, 0, 0), 8)
        .unwrap()
        .match_ipv4_destination(Ipv4Addr::LOCALHOST, 32)
        .unwrap()
        .match_ipv6_source(Ipv6Addr::LOCALHOST, 128)
        .unwrap()
        .match_ipv6_destination("2001:db8::".parse().unwrap(), 32)
        .unwrap()
        .match_iifname("eth0")
        .unwrap()
        .match_oifname("eth0")
        .unwrap()
        .match_iif(1)
        .unwrap()
        .match_oif(2)
        .unwrap()
        .match_l4_proto(6)
        .match_tcp()
        .match_udp()
        .match_source_port(80)
        .unwrap()
        .match_destination_port(443)
        .unwrap()
        .match_ct_state(CtState::NEW | CtState::ESTABLISHED)
        .unwrap()
        .match_ct_established_related()
        .counter()
        .counter_values(1, 2)
        .log()
        .log_prefix("prefix")
        .unwrap()
        .accept()
        .drop()
        .return_()
        .continue_()
        .break_()
        .jump("chain")
        .unwrap()
        .goto("chain")
        .unwrap()
        .masquerade()
        .masquerade_with_flags(packet_netfilter::nftables::NfNatFlags::Random)
        .snat(Ipv4Addr::new(203, 0, 113, 1))
        .dnat(Ipv6Addr::LOCALHOST);
    assert!(!list.is_empty());
    let _ = list.as_slice();
    let _ = list.into_expressions();
}

#[test]
fn batch_builders_are_public() {
    let table = NftTable::new(NfProtoFamily::Inet, "table");
    let chain = NftChain::new(NfProtoFamily::Inet, "table", "chain");
    let rule = NftRule::new(NfProtoFamily::Inet, "table", "chain")
        .expressions(ExpressionList::new().accept());
    let set = NftSet::new(NfProtoFamily::Inet, "table", "set")
        .key(packet_netfilter::nftables::NfDataType::Value(7), 4);
    let elements = NftSetElements::new(NfProtoFamily::Inet, "table", "set")
        .element(NftSetElement::new(vec![1, 2, 3, 4]));

    let mut batch = NftablesBatch::new().with_generation(3);
    assert_eq!(batch.generation(), Some(3));
    batch.create_table(&table).unwrap();
    batch.replace_table(&table).unwrap();
    batch.add_table(&table).unwrap();
    batch.create_chain(&chain).unwrap();
    batch.add_chain(&chain).unwrap();
    batch.add_rule(&rule).unwrap();
    batch.insert_rule(&rule).unwrap();
    batch.append_rule(&rule).unwrap();
    batch.create_set(&set).unwrap();
    batch.add_set(&set).unwrap();
    batch.add_set_elements(&elements).unwrap();
    batch.replace_set_elements(&elements).unwrap();
    batch.delete_set_elements(&elements).unwrap();
    batch.destroy_set_elements(&elements).unwrap();
    assert!(batch.len() >= 14);
    assert!(batch.build_messages().is_ok());

    let mut selection =
        NftRule::new(NfProtoFamily::Inet, "table", "chain").handle(2);
    let mut batch = NftablesBatch::new();
    batch.replace_rule(&selection).unwrap();
    batch.delete_rule(&selection).unwrap();
    batch.destroy_rule(&selection).unwrap();
    selection.handle = None;
    batch.delete_rule(&selection).unwrap();
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[test]
fn connection_constructor_uses_nftables_error() {
    let _: fn() -> Result<_, NftablesError> = nl_netfilter::new_connection;
}

#[cfg(feature = "tokio_socket")]
#[test]
fn socket_constructors_are_public() {
    fn from_socket_signature(
        socket: sys::TokioSocket,
    ) -> (
        proto::Connection<NfMessage, sys::TokioSocket>,
        NftablesHandle,
        proto::NetlinkUnsolicitedStream<NfMessage>,
    ) {
        nl_netfilter::from_socket(socket)
    }

    let _ = from_socket_signature;
    let _ = nl_netfilter::new_connection_with_socket::<sys::TokioSocket>;
}

#[cfg(feature = "tokio_socket")]
#[test]
fn tokio_session_is_public() {
    fn session_operations(session: &nl_netfilter::NftablesSession) {
        let _: &NftablesHandle = session.handle();
        let _: NftablesHandle = session.handle().clone();
    }

    let _ = session_operations;
    let _: fn() -> Result<nl_netfilter::NftablesSession, NftablesError> =
        nl_netfilter::NftablesSession::new;
    let _ = type_name::<Option<nl_netfilter::NftablesSession>>();
}

#[cfg(feature = "tokio_socket")]
#[tokio::test]
async fn tokio_session_spawns_connection() {
    let session = nl_netfilter::NftablesSession::new()
        .expect("failed to create Tokio nftables session");
    let handle = session.handle().clone();
    drop(session);
    drop(handle);
}

#[cfg(feature = "tokio_socket")]
#[test]
fn tokio_session_is_debug() {
    fn assert_traits<T: Debug>() {}

    assert_traits::<nl_netfilter::NftablesSession>();
}

async fn batch_commit_method_compiles(
    batch: NftablesBatch,
    handle: &NftablesHandle,
) {
    let _ = batch.commit(handle).await;
}

#[test]
fn batch_commit_signature_is_usable() {
    let _ = batch_commit_method_compiles;
}
