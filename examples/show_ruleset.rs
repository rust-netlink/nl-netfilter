// SPDX-License-Identifier: MIT

use nl_netfilter::{
    NfChainAttribute, NfProtoFamily, NfRuleAttribute, NfSetAttribute,
    NfTableAttribute, NftablesSession,
};

fn table_name(message: &nl_netfilter::NfTableMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfTableAttribute::Name(name) => Some(name.as_str()),
        _ => None,
    })
}

fn chain_name(message: &nl_netfilter::NfChainMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfChainAttribute::Name(name) => Some(name.as_str()),
        _ => None,
    })
}

fn chain_table(message: &nl_netfilter::NfChainMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfChainAttribute::Table(table) => Some(table.as_str()),
        _ => None,
    })
}

fn rule_table(message: &nl_netfilter::NfRuleMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfRuleAttribute::Table(table) => Some(table.as_str()),
        _ => None,
    })
}

fn rule_chain(message: &nl_netfilter::NfRuleMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfRuleAttribute::Chain(chain) => Some(chain.as_str()),
        _ => None,
    })
}

fn set_name(message: &nl_netfilter::NfSetMessage) -> Option<&str> {
    message.attributes.iter().find_map(|attr| match attr {
        NfSetAttribute::Name(name) => Some(name.as_str()),
        _ => None,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("debug"),
    )
    .init();

    let session = NftablesSession::new()?;
    let handle = session.handle();

    println!("generation {}", handle.get_generation().await?);

    for table in handle.dump_tables(NfProtoFamily::Unspec).await? {
        println!("table {:?}", table_name(&table));
    }
    for chain in handle.dump_chains(NfProtoFamily::Unspec).await? {
        println!(
            "chain {} {}",
            chain_table(&chain).unwrap_or("?"),
            chain_name(&chain).unwrap_or("?")
        );
    }
    for rule in handle.dump_rules(NfProtoFamily::Unspec, None, None).await? {
        println!(
            "rule {} {}: {rule:?}",
            rule_table(&rule).unwrap_or("?"),
            rule_chain(&rule).unwrap_or("?")
        );
    }
    for set in handle.dump_sets(NfProtoFamily::Unspec).await? {
        println!("set {:?}", set_name(&set));
    }

    Ok(())
}
