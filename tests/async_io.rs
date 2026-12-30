// SPDX-License-Identifier: MIT

#![cfg(feature = "async_io_socket")]

use futures_util::future::join;
use nl_netfilter::{
    NftablesError, proto::NetlinkProtoError, sys::AsyncIoSocket,
};

async fn connection_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let (conn, handle, messages) =
        nl_netfilter::new_connection_with_socket::<AsyncIoSocket>()?;
    drop(messages);

    let connection = async move {
        conn.await?;
        Ok::<(), NetlinkProtoError>(())
    };
    let operation = async move {
        // Opening a NETLINK_NETFILTER socket works without privileges.
        // Sending get_generation may return EPERM for an unprivileged user;
        // either way the request must complete cleanly on the connection.
        if let Err(err) = handle.get_generation().await {
            assert_ne!(err.kind(), nl_netfilter::ErrorKind::IoError);
        }
        Ok::<(), NftablesError>(())
    };

    let (connection_result, operation_result) =
        join(connection, operation).await;
    operation_result?;
    connection_result?;
    Ok(())
}

#[test]
fn async_io_runtime_drives_connection() {
    async_io::block_on(connection_round_trip())
        .expect("async-io nftables connection failed");
}
