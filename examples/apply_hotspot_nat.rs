// SPDX-License-Identifier: MIT

use std::net::Ipv4Addr;

use nl_netfilter::{
    ExpressionList, NfProtoFamily, NftChain, NftChainHook, NftRule, NftTable,
    NftablesBatch, NftablesSession,
    packet_netfilter::nftables::{NfInetHookNumber, NfVerdict},
};

const TABLE: &str = "zyri_hotspot";
const LAN_INTERFACE: &str = "wlan0_ap";
const WAN_INTERFACE: &str = "eth0";
const LAN_CIDR: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 0);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("debug"),
    )
    .init();

    let session = NftablesSession::new()?;
    let handle = session.handle();
    let table = NftTable::new(NfProtoFamily::Inet, TABLE);

    // Start from a clean table. This is only the example setup; the
    // requested ruleset below is applied as one atomic batch.
    match handle.delete_table(&table).await {
        Ok(()) => (),
        Err(err) if err.kind() == nl_netfilter::ErrorKind::NotFound => (),
        Err(err) => return Err(err.into()),
    }

    let filter = NftChain::new(NfProtoFamily::Inet, TABLE, "forward")
        .chain_type("filter")
        .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
        .policy(NfVerdict::Accept);
    let nat = NftChain::new(NfProtoFamily::Inet, TABLE, "postrouting")
        .chain_type("nat")
        .hook(NftChainHook::new(NfInetHookNumber::PostRouting, 100))
        .policy(NfVerdict::Accept);

    let established = NftRule::new(NfProtoFamily::Inet, TABLE, "forward")
        .expressions(
            ExpressionList::new()
                .match_iifname(LAN_INTERFACE)?
                .match_oifname(WAN_INTERFACE)?
                .match_ct_established_related()
                .accept(),
        );
    let forward = NftRule::new(NfProtoFamily::Inet, TABLE, "forward")
        .expressions(
            ExpressionList::new()
                .match_iifname(LAN_INTERFACE)?
                .match_oifname(WAN_INTERFACE)?
                .counter()
                .accept(),
        );
    let masquerade = NftRule::new(NfProtoFamily::Inet, TABLE, "postrouting")
        .expressions(
            ExpressionList::new()
                .match_ipv4_source(LAN_CIDR, 24)?
                .match_oifname(WAN_INTERFACE)?
                .masquerade(),
        );

    let mut batch = NftablesBatch::new();
    batch
        .create_table(&table)?
        .create_chain(&filter)?
        .create_chain(&nat)?
        .add_rule(&established)?
        .add_rule(&forward)?
        .add_rule(&masquerade)?;
    handle.commit(batch).await?;

    println!("Applied hotspot NAT ruleset in table {TABLE}:");
    for rule in handle
        .dump_rules(NfProtoFamily::Inet, Some(TABLE), None)
        .await?
    {
        println!("{rule:?}");
    }

    Ok(())
}
