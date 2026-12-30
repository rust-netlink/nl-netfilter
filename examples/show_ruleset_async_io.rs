// SPDX-License-Identifier: MIT

use std::error::Error;

use futures_util::future::join;
use nl_netfilter::{
    NfProtoFamily, NftablesError, proto::NetlinkProtoError, sys::AsyncIoSocket,
};

async fn run() -> Result<(), Box<dyn Error>> {
    // Select the async-io socket explicitly instead of relying on the
    // default socket type.
    let (conn, handle, messages) =
        nl_netfilter::new_connection_with_socket::<AsyncIoSocket>()?;
    // nftables notifications are not consumed by this crate.
    drop(messages);

    let connection = async move {
        conn.await?;
        Ok::<(), NetlinkProtoError>(())
    };
    let show = async move {
        println!("generation {}", handle.get_generation().await?);
        for table in handle.dump_tables(NfProtoFamily::Unspec).await? {
            println!("{table:?}");
        }
        for chain in handle.dump_chains(NfProtoFamily::Unspec).await? {
            println!("{chain:?}");
        }
        for rule in handle.dump_rules(NfProtoFamily::Unspec, None, None).await?
        {
            println!("{rule:?}");
        }
        Ok::<(), NftablesError>(())
    };

    let (connection_result, show_result) = join(connection, show).await;
    show_result?;
    connection_result?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("debug"),
    )
    .init();

    async_io::block_on(run())
}
