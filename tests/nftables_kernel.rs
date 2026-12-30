// SPDX-License-Identifier: MIT

#![cfg(feature = "tokio_socket")]

//! Integration tests exercising the kernel nftables netlink API.
//!
//! These tests need `CAP_NET_ADMIN` and the nftables kernel modules. They
//! create and remove uniquely named tables in the current network namespace,
//! therefore they are `#[ignore]`d by default. Build the test binary as an
//! unprivileged user and run it as root, for example:
//!
//! ```bash
//! cargo test --test nftables_kernel --no-run
//! sudo ./target/debug/deps/nftables_kernel-* --ignored --nocapture
//! ```

use std::{net::Ipv4Addr, process};

use nl_netfilter::{
    ErrorKind, ExpressionList, NfProtoFamily, NftChain, NftChainHook, NftRule,
    NftSet, NftSetElement, NftSetElements, NftTable, NftablesBatch,
    NftablesHandle, NftablesSession,
    packet_netfilter::nftables::{
        NfChainAttribute, NfDataAttribute, NfDataType, NfExpressionAttribute,
        NfInetHookNumber, NfListAttribute, NfRuleAttribute, NfSetAttribute,
        NfSetElementAttribute, NfSetElementList, NfSetFlags, NfTableAttribute,
        NfVerdict, NfVerdictAttribute,
    },
};

async fn connect() -> NftablesHandle {
    let (connection, handle, _) =
        nl_netfilter::new_connection().expect("failed to open netlink socket");
    tokio::spawn(connection);
    handle
}

fn unique_table(suffix: &str) -> String {
    format!("nl_netfilter_{}_{}", process::id(), suffix)
}

async fn cleanup(handle: &NftablesHandle, table: &NftTable) {
    let _ = handle.destroy_table(table).await;
}

fn table_names(tables: &[nl_netfilter::NfTableMessage]) -> Vec<String> {
    tables
        .iter()
        .filter_map(|message| {
            message.attributes.iter().find_map(|attr| match attr {
                NfTableAttribute::Name(name) => Some(name.clone()),
                _ => None,
            })
        })
        .collect()
}

fn chain_names(chains: &[nl_netfilter::NfChainMessage]) -> Vec<String> {
    chains
        .iter()
        .filter_map(|message| {
            message.attributes.iter().find_map(|attr| match attr {
                NfChainAttribute::Name(name) => Some(name.clone()),
                _ => None,
            })
        })
        .collect()
}

fn rule_expression_names(message: &nl_netfilter::NfRuleMessage) -> Vec<String> {
    message
        .attributes
        .iter()
        .find_map(|attr| match attr {
            NfRuleAttribute::Expressions(expressions) => Some(expressions),
            _ => None,
        })
        .map(|expressions| {
            expressions
                .iter()
                .filter_map(|expression| {
                    let NfListAttribute::Element { attributes, .. } =
                        expression
                    else {
                        return None;
                    };
                    attributes.iter().find_map(|attr| match attr {
                        NfExpressionAttribute::Name(name) => Some(name.clone()),
                        _ => None,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn rule_handles(rules: &[nl_netfilter::NfRuleMessage]) -> Vec<u64> {
    rules
        .iter()
        .filter_map(|message| {
            message.attributes.iter().find_map(|attr| match attr {
                NfRuleAttribute::Handle(handle) => Some(*handle),
                _ => None,
            })
        })
        .collect()
}

fn set_element_keys(
    messages: &[nl_netfilter::NfSetElementMessage],
) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    for message in messages {
        for attr in &message.attributes {
            let NfSetElementList::Elements(elements) = attr else {
                continue;
            };
            for element in elements {
                let NfListAttribute::Element { attributes, .. } = element
                else {
                    continue;
                };
                for attr in attributes {
                    let NfSetElementAttribute::Key(data) = attr else {
                        continue;
                    };
                    if let nl_netfilter::NfDataAttribute::Value(bytes) =
                        data.value()
                    {
                        keys.push(bytes.clone());
                    }
                }
            }
        }
    }
    keys
}

fn set_name(message: &nl_netfilter::NfSetMessage) -> Option<String> {
    message.attributes.iter().find_map(|attr| match attr {
        NfSetAttribute::Name(name) => Some(name.clone()),
        _ => None,
    })
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn batch_apply_dump_and_delete() {
    let handle = connect().await;
    let name = unique_table("apply");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let filter = NftChain::new(NfProtoFamily::Inet, &name, "forward")
        .chain_type("filter")
        .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
        .policy(NfVerdict::Accept);
    let regular = NftChain::new(NfProtoFamily::Inet, &name, "extra");
    let rule = NftRule::new(NfProtoFamily::Inet, &name, "forward")
        .user_data(vec![1, 2, 3])
        .expressions(
            ExpressionList::new().match_oifname("lo").unwrap().accept(),
        );

    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)
        .unwrap()
        .create_chain(&filter)
        .unwrap()
        .create_chain(&regular)
        .unwrap()
        .add_rule(&rule)
        .unwrap();
    handle.commit(batch).await.expect("failed to apply batch");

    let tables = handle.dump_tables(NfProtoFamily::Inet).await.unwrap();
    assert!(table_names(&tables).contains(&name));
    let table_msg = handle
        .get_table(NfProtoFamily::Inet, &name)
        .await
        .expect("table should exist");
    assert!(table_msg.attributes.iter().any(|attr| matches!(
        attr,
        NfTableAttribute::Name(found) if found == &name
    )));

    let chains = handle.dump_chains(NfProtoFamily::Inet).await.unwrap();
    let chain_names = chain_names(&chains);
    assert!(chain_names.iter().any(|name| name == "forward"));
    assert!(chain_names.iter().any(|name| name == "extra"));
    let chain_msg = handle
        .get_chain(NfProtoFamily::Inet, &name, "forward")
        .await
        .expect("chain should exist");
    assert!(chain_msg.attributes.iter().any(|attr| matches!(
        attr,
        NfChainAttribute::Type(kind) if kind == "filter"
    )));

    let rules = handle
        .dump_rules(NfProtoFamily::Inet, Some(&name), Some("forward"))
        .await
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(
        rule_expression_names(&rules[0]),
        vec![
            "meta".to_string(),
            "cmp".to_string(),
            "immediate".to_string()
        ]
    );
    let handles = rule_handles(&rules);
    assert_eq!(handles.len(), 1);
    let fetched = handle
        .get_rule(NfProtoFamily::Inet, &name, "forward", handles[0])
        .await
        .expect("rule should exist");
    assert_eq!(rule_expression_names(&fetched).len(), 3);

    handle
        .delete_table(&table)
        .await
        .expect("failed to delete table");
    let err = handle
        .get_table(NfProtoFamily::Inet, &name)
        .await
        .expect_err("deleted table must be missing");
    assert_eq!(err.kind(), ErrorKind::NotFound);
    let tables = handle.dump_tables(NfProtoFamily::Inet).await.unwrap();
    assert!(!table_names(&tables).contains(&name));
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn atomic_batch_rolls_back_on_failure() {
    let handle = connect().await;
    let name = unique_table("rollback");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let chain = NftChain::new(NfProtoFamily::Inet, &name, "real");
    let bad_rule = NftRule::new(NfProtoFamily::Inet, &name, "missing-chain")
        .expressions(ExpressionList::new().accept());
    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)
        .unwrap()
        .create_chain(&chain)
        .unwrap()
        .add_rule(&bad_rule)
        .unwrap();

    let err = handle
        .commit(batch)
        .await
        .expect_err("batch with invalid chain must fail");
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    assert!(err.netlink_message().is_some());

    let err = handle
        .get_table(NfProtoFamily::Inet, &name)
        .await
        .expect_err("failed batch must not leave a table behind");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn set_elements_add_list_delete() {
    let handle = connect().await;
    let name = unique_table("set");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let set = NftSet::new(NfProtoFamily::Inet, &name, "hosts")
        .key(NfDataType::Value(7), 4);
    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)
        .unwrap()
        .create_set(&set)
        .unwrap();
    handle.commit(batch).await.expect("failed to create set");

    let first = NftSetElement::new(Ipv4Addr::new(10, 42, 0, 1).octets());
    let second = NftSetElement::new(Ipv4Addr::new(10, 42, 0, 2).octets());
    let elements = NftSetElements::new(NfProtoFamily::Inet, &name, "hosts")
        .element(first.clone())
        .element(second.clone());
    handle
        .add_set_elements(&elements)
        .await
        .expect("failed to add set elements");

    let set_msg = handle
        .get_set(NfProtoFamily::Inet, &name, "hosts")
        .await
        .expect("set should exist");
    assert_eq!(set_name(&set_msg).as_deref(), Some("hosts"));
    let sets = handle.dump_sets(NfProtoFamily::Inet).await.unwrap();
    assert!(
        sets.iter()
            .any(|message| set_name(message).as_deref() == Some("hosts"))
    );

    let dumped = handle
        .dump_set_elements(NfProtoFamily::Inet, &name, "hosts")
        .await
        .expect("failed to dump set elements");
    let keys = set_element_keys(&dumped);
    assert!(keys.contains(&Ipv4Addr::new(10, 42, 0, 1).octets().to_vec()));
    assert!(keys.contains(&Ipv4Addr::new(10, 42, 0, 2).octets().to_vec()));

    let single = handle
        .get_set_elements(
            NfProtoFamily::Inet,
            &name,
            "hosts",
            std::slice::from_ref(&first),
        )
        .await
        .expect("failed to get set element");
    assert_eq!(single.len(), 1);
    assert!(
        set_element_keys(&single)
            .contains(&Ipv4Addr::new(10, 42, 0, 1).octets().to_vec())
    );

    handle
        .delete_set_elements(
            &NftSetElements::new(NfProtoFamily::Inet, &name, "hosts")
                .element(first),
        )
        .await
        .expect("failed to delete set element");
    let dumped = handle
        .dump_set_elements(NfProtoFamily::Inet, &name, "hosts")
        .await
        .unwrap();
    let keys = set_element_keys(&dumped);
    assert!(!keys.contains(&Ipv4Addr::new(10, 42, 0, 1).octets().to_vec()));
    assert!(keys.contains(&Ipv4Addr::new(10, 42, 0, 2).octets().to_vec()));

    handle
        .delete_table(&table)
        .await
        .expect("failed to delete table");
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn masquerade_and_nat_rules_are_accepted() {
    let handle = connect().await;
    let name = unique_table("nat");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let nat_chain = NftChain::new(NfProtoFamily::Inet, &name, "postrouting")
        .chain_type("nat")
        .hook(NftChainHook::new(NfInetHookNumber::PostRouting, 100))
        .policy(NfVerdict::Accept);
    let masq_rule = NftRule::new(NfProtoFamily::Inet, &name, "postrouting")
        .expressions(
            ExpressionList::new()
                .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)
                .unwrap()
                .match_oifname("lo")
                .unwrap()
                .masquerade(),
        );
    let snat_rule = NftRule::new(NfProtoFamily::Inet, &name, "postrouting")
        .expressions(
            ExpressionList::new()
                .match_ipv4_source(Ipv4Addr::new(10, 43, 0, 0), 24)
                .unwrap()
                .snat(Ipv4Addr::new(203, 0, 113, 5)),
        );

    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)
        .unwrap()
        .create_chain(&nat_chain)
        .unwrap()
        .add_rule(&masq_rule)
        .unwrap()
        .add_rule(&snat_rule)
        .unwrap();
    handle
        .commit(batch)
        .await
        .expect("failed to apply NAT rules");

    let rules = handle
        .dump_rules(NfProtoFamily::Inet, Some(&name), Some("postrouting"))
        .await
        .unwrap();
    assert_eq!(rules.len(), 2);
    let names: Vec<Vec<String>> =
        rules.iter().map(rule_expression_names).collect();
    assert!(names.iter().any(|names| {
        names.iter().any(|name| name == "masq")
            && names
                .windows(3)
                .any(|window| window == ["payload", "bitwise", "cmp"])
            && names.iter().any(|name| name == "meta")
    }));
    assert!(names.iter().any(|names| {
        names.iter().any(|name| name == "nat")
            && names.iter().any(|name| name == "immediate")
    }));

    handle
        .delete_table(&table)
        .await
        .expect("failed to delete table");
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn delete_missing_table_is_not_found() {
    let handle = connect().await;
    let name = unique_table("missing");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let err = handle
        .delete_table(&table)
        .await
        .expect_err("deleting a missing table must fail");
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    assert!(err.netlink_message().is_some());
    assert!(err.message().contains("Netlink error"));

    let err = handle
        .get_table(NfProtoFamily::Inet, &name)
        .await
        .expect_err("missing table lookup must fail");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn stale_generation_batch_is_rejected() {
    let handle = connect().await;
    let name = unique_table("genlock");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let current = handle
        .get_generation()
        .await
        .expect("failed to get generation");
    let mut stale = current.wrapping_add(0x4000_0000);
    if stale == 0 || stale == current {
        stale = current.wrapping_add(1);
    }
    let mut batch = NftablesBatch::new().with_generation(stale);
    batch.create_table(&table).unwrap();
    let err = handle
        .commit(batch)
        .await
        .expect_err("stale generation batch must fail");
    assert_eq!(err.raw_os_error(), Some(libc::ERESTART));
    assert_eq!(err.kind(), ErrorKind::NetlinkError);
    assert!(err.netlink_message().is_some());

    let err = handle
        .get_table(NfProtoFamily::Inet, &name)
        .await
        .expect_err("stale batch must not create a table");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[tokio::test]
#[ignore = "needs root and CAP_NET_ADMIN"]
async fn verdict_map_set_element_is_accepted() {
    let handle = connect().await;
    let name = unique_table("verdict");
    let table = NftTable::new(NfProtoFamily::Inet, &name);
    cleanup(&handle, &table).await;

    let set = NftSet::new(NfProtoFamily::Inet, &name, "verdicts")
        .flags(NfSetFlags::Map)
        .key(NfDataType::Value(7), 4)
        .data_type(NfDataType::Verdict);
    let elements = NftSetElements::new(NfProtoFamily::Inet, &name, "verdicts")
        .element(
            NftSetElement::new(Ipv4Addr::new(10, 42, 0, 1).octets())
                .data_verdict(NfVerdict::Drop)
                .unwrap(),
        );
    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)
        .unwrap()
        .create_set(&set)
        .unwrap()
        .add_set_elements(&elements)
        .unwrap();
    handle
        .commit(batch)
        .await
        .expect("verdict map and element should be accepted");

    let dumped = handle
        .dump_set_elements(NfProtoFamily::Inet, &name, "verdicts")
        .await
        .expect("failed to dump verdict map elements");
    let mut saw_drop = false;
    for message in &dumped {
        for attr in &message.attributes {
            let NfSetElementList::Elements(list) = attr else {
                continue;
            };
            for element in list {
                let NfListAttribute::Element { attributes, .. } = element
                else {
                    continue;
                };
                for attr in attributes {
                    let NfSetElementAttribute::Data(data) = attr else {
                        continue;
                    };
                    if let NfDataAttribute::Verdict(verdict_attributes) =
                        data.value()
                    {
                        saw_drop = verdict_attributes.contains(
                            &NfVerdictAttribute::Code(NfVerdict::Drop),
                        );
                    }
                }
            }
        }
    }
    assert!(saw_drop, "verdict element data should be visible in dump");

    handle
        .delete_table(&table)
        .await
        .expect("failed to delete table");
}

#[allow(dead_code)]
fn _session_type_is_available(_: Option<NftablesSession>) {}
