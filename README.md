# Rust crate for Linux nftables netlink management

## Features

- Default `tokio_socket` feature provides `NftablesSession`, which spawns the
  connection on the current Tokio runtime and hides the unsolicited message
  stream, as well as `new_connection()` for the connection, handle, and
  stream tuple.
- Disable default features and enable `async_io_socket` to provide
  `new_connection()` using the `async-io` socket. Use
  `new_connection_with_socket()` for a custom socket or runtime, see
  `examples/show_ruleset_async_io.rs` for selecting `async-io` and
  `AsyncIoSocket` explicitly.
- First-class atomic batches via `NftablesBatch`: one NfNetlink batch request
  containing `BATCH_BEGIN`, ordered operations, and `BATCH_END`. The whole
  transaction is aborted by the kernel if any operation fails.
- Safe, validated builders for tables, chains, rules, sets, set elements,
  and common expressions (IP/CIDR matches, interface names and indexes,
  transport ports, conntrack state, verdicts, counters, logging, NAT and
  masquerade).
- Stateless handle: no ruleset cache. Every get or dump queries the kernel,
  and every mutation is sent explicitly.
- Direct `NETLINK_NETFILTER` communication using the wire types from
  `netlink-packet-netfilter`. It does not spawn `nft` and does not link to
  libnftables or libnftnl.
- Lossless `NftablesHandle::request()` for every `netlink-packet-netfilter`
  message and attribute, including unknown `Other` variants.

All operations require `CAP_NET_ADMIN` in the current network namespace.

## Show the ruleset

```rust
use nl_netfilter::{NfProtoFamily, NftablesSession};

async fn show_ruleset() -> Result<(), Box<dyn std::error::Error>> {
    let session = NftablesSession::new()?;
    let handle = session.handle();

    println!("generation {}", handle.get_generation().await?);
    for table in handle.dump_tables(NfProtoFamily::Unspec).await? {
        println!("{table:?}");
    }
    for chain in handle.dump_chains(NfProtoFamily::Unspec).await? {
        println!("{chain:?}");
    }
    for rule in handle.dump_rules(NfProtoFamily::Unspec, None, None).await? {
        println!("{rule:?}");
    }
    for set in handle.dump_sets(NfProtoFamily::Unspec).await? {
        println!("{set:?}");
    }
    Ok(())
}
```

## Atomically apply a NAT ruleset

`NftablesBatch` queues validated operations and sends them as one atomic
NfNetlink batch. The kernel commits all operations together or aborts the
whole batch on the first failure.

```rust
use std::net::Ipv4Addr;

use nl_netfilter::{
    CtState, ExpressionList, NfProtoFamily, NftChain, NftChainHook, NftRule,
    NftTable, NftablesBatch, NftablesSession,
    packet_netfilter::nftables::{NfInetHookNumber, NfVerdict},
};

async fn apply_hotspot_nat() -> Result<(), Box<dyn std::error::Error>> {
    let session = NftablesSession::new()?;
    let handle = session.handle();
    let table = NftTable::new(NfProtoFamily::Inet, "zyri_hotspot");

    let filter = NftChain::new(NfProtoFamily::Inet, "zyri_hotspot", "forward")
        .chain_type("filter")
        .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
        .policy(NfVerdict::Accept);
    let nat = NftChain::new(NfProtoFamily::Inet, "zyri_hotspot", "postrouting")
        .chain_type("nat")
        .hook(NftChainHook::new(NfInetHookNumber::PostRouting, 100))
        .policy(NfVerdict::Accept);

    let established = NftRule::new(NfProtoFamily::Inet, "zyri_hotspot", "forward")
        .expressions(
            ExpressionList::new()
                .match_iifname("wlan0_ap")?
                .match_oifname("eth0")?
                .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)?
                .accept(),
        );
    let forward = NftRule::new(NfProtoFamily::Inet, "zyri_hotspot", "forward")
        .expressions(
            ExpressionList::new()
                .match_iifname("wlan0_ap")?
                .match_oifname("eth0")?
                .counter()
                .accept(),
        );
    let masquerade = NftRule::new(NfProtoFamily::Inet, "zyri_hotspot", "postrouting")
        .expressions(
            ExpressionList::new()
                .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)?
                .match_oifname("eth0")?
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

    for rule in handle
        .dump_rules(NfProtoFamily::Inet, Some("zyri_hotspot"), None)
        .await?
    {
        println!("{rule:?}");
    }
    Ok(())
}
```

## Delete a table or set elements

Deleting a missing table returns `ErrorKind::NotFound` with `ENOENT` and the
echoed netlink request. `destroy_table()` ignores a missing table.

```rust
use nl_netfilter::{NftTable, NftablesSession, NfProtoFamily};

async fn delete_table() -> Result<(), Box<dyn std::error::Error>> {
    let session = NftablesSession::new()?;
    let table = NftTable::new(NfProtoFamily::Inet, "zyri_hotspot");
    session.handle().delete_table(&table).await?;
    Ok(())
}
```

Set elements can be added, queried, dumped, replaced, and deleted:

```rust
use std::net::Ipv4Addr;

use nl_netfilter::{
    NfProtoFamily, NftSet, NftSetElement, NftSetElements, NftablesBatch,
    NftablesSession,
    packet_netfilter::nftables::NfDataType,
};

async fn add_and_delete_set_element() -> Result<(), Box<dyn std::error::Error>> {
    let session = NftablesSession::new()?;
    let handle = session.handle();

    let set = NftSet::new(NfProtoFamily::Ipv4, "example", "blocked")
        .key(NfDataType::Value(7), 4);
    let elements = NftSetElements::new(NfProtoFamily::Ipv4, "example", "blocked")
        .element(NftSetElement::new(Ipv4Addr::new(10, 42, 0, 1).octets()));

    let mut batch = NftablesBatch::new();
    batch.create_set(&set)?.add_set_elements(&elements)?;
    handle.commit(batch).await?;

    let dumped = handle
        .dump_set_elements(NfProtoFamily::Ipv4, "example", "blocked")
        .await?;
    println!("{} set element replies", dumped.len());

    handle.delete_set_elements(&elements).await?;
    Ok(())
}
```

## Use the low-level netlink API

`NftablesHandle::request()` sends a complete `NetlinkMessage<NfMessage>` and
returns the raw reply stream. Every message type and unknown attribute
preserved by `netlink-packet-netfilter` reaches the caller unchanged. This is
the escape hatch for stateful objects, flowtables, trace, and attributes not
modeled by the high-level builders.

```rust
use futures_util::StreamExt;
use nl_netfilter::{
    NfHeader, NfMessage, NfProtoFamily, NftablesSession,
    packet_core::{NLM_F_REQUEST, NetlinkMessage},
    packet_netfilter::nftables::{NfGenMessage, NftablesMessage},
};

async fn raw_get_generation() -> Result<(), Box<dyn std::error::Error>> {
    let session = NftablesSession::new()?;
    let mut message = NetlinkMessage::from(NfMessage::new(
        NfHeader::new(NfProtoFamily::Unspec, 0, 0),
        NftablesMessage::GetGen(NfGenMessage::default()),
    ));
    message.header.flags = NLM_F_REQUEST;

    let mut replies = session.handle().request(message)?;
    while let Some(reply) = replies.next().await {
        let reply = reply?;
        println!("{reply:?}");
    }
    Ok(())
}
```

## Notes

- All mutating operations require `CAP_NET_ADMIN`. `new_connection()` and
  `NftablesSession::new()` only open a `NETLINK_NETFILTER` socket and enable
  `NETLINK_EXT_ACK` on a best-effort basis.
- The crate does not shell out to `nft` and does not bind to libnftables or
  libnftnl. Every operation is a direct netlink request.
- The handle keeps no cached ruleset state. Use `get_*` and `dump_*` to read
  the current kernel state; returned values are the packet crate message
  structs so all attributes, including unknown `Other` variants, are
  preserved.
- `NftablesBatch::commit()` consumes the batch, sends `BATCH_BEGIN`,
  operations, and `BATCH_END` in one netlink request, and waits for every
  operation reply. The kernel aborts the whole transaction if any operation
  fails. Errors reported on the batch header (for example `ERESTART` from a
  generation ID mismatch or a commit-time failure) are returned too; an empty
  batch is rejected with `ErrorKind::InvalidInput`.
- `NftablesBatch::with_generation(id)` sets `NFNL_BATCH_GENID` to reject the
  transaction if the ruleset changed. `NftablesHandle::get_generation()`
  returns the current generation ID.
- High-level builders validate names, family/hook combinations, prefix
  lengths, data lengths, and attribute consistency, returning
  `ErrorKind::InvalidInput` instead of panicking. They model tables, chains,
  rules, sets, set elements, generations, and the common expressions used by
  firewall and NAT rulesets. Stateful objects, flowtables, and trace are
  reachable through `request()`.
- Base chain hooks must match the table family (`inet`/`ip`/`ip6` use inet
  hooks, `netdev` uses netdev hooks, `bridge` uses bridge hooks, `arp` uses
  ARP hooks). Masquerade and `nat` expressions require a `nat` type base chain
  at a supported NAT hook.
- Successful ACKs and dump terminators are forwarded on
  `NftablesHandle::request()` streams; the high-level methods consume them
  and report failed ACKs, dump errors, overruns, and unexpected replies as
  `NftablesError` with errno, extended ACK text, and request context.
- Dropping `NftablesSession` drops its handle. Cloned handles keep the
  connection running until the last clone is dropped. Use `new_connection()`
  or `new_connection_with_socket()` when you need a custom runtime or socket,
  or access to the unsolicited message stream.
- Runnable examples are in `examples/` (run as root):

  ```console
  cargo run --example show_ruleset
  cargo run --example apply_hotspot_nat
  cargo run --example show_ruleset_async_io
  ```

License: MIT
