// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::NfMessage;
use netlink_proto::{Connection, NetlinkUnsolicitedStream, sys::AsyncSocket};

use crate::{NftablesError, NftablesHandle};

const NETLINK_NETFILTER: i32 = libc::NETLINK_NETFILTER;

/// Create a new nftables connection using the default socket.
///
/// With the default `tokio_socket` feature this uses Tokio; with
/// `async_io_socket` enabled and `tokio_socket` disabled it uses async-io.
///
/// Returns the connection future, an [`NftablesHandle`] for sending
/// requests, and the stream of unsolicited messages. Spawn or await the
/// connection future for requests to be processed. For the common Tokio case,
/// [`NftablesSession`] spawns the connection and hides the unused unsolicited
/// stream.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on a best-effort
/// basis; connection creation still succeeds on kernels without extended ACK
/// support.
///
/// # Errors
///
/// Returns an error when opening or configuring the netlink socket fails.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tokio_socket")]
/// # async fn example() -> Result<(), nl_netfilter::NftablesError> {
/// let (conn, handle, _messages) = nl_netfilter::new_connection()?;
/// tokio::spawn(conn);
/// let generation = handle.get_generation().await?;
/// println!("generation {generation}");
/// # Ok(())
/// # }
/// ```
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> Result<
    (
        Connection<NfMessage>,
        NftablesHandle,
        NetlinkUnsolicitedStream<NfMessage>,
    ),
    NftablesError,
> {
    new_connection_with_socket()
}

/// Create a new nftables connection using the specified async socket type.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on a best-effort
/// basis. Successful ACKs and dump terminators are forwarded by the
/// connection so raw request streams are lossless and batch commits can
/// observe every reply.
///
/// # Errors
///
/// Returns an error when opening or configuring the netlink socket fails.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tokio_socket")]
/// # fn example() -> Result<(), nl_netfilter::NftablesError> {
/// use nl_netfilter::sys::TokioSocket;
///
/// let (conn, handle, messages) =
///     nl_netfilter::new_connection_with_socket::<TokioSocket>()?;
/// # drop((conn, handle, messages));
/// # Ok(())
/// # }
/// ```
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> Result<
    (
        Connection<NfMessage, S>,
        NftablesHandle,
        NetlinkUnsolicitedStream<NfMessage>,
    ),
    NftablesError,
>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        netlink_proto::new_connection_with_socket::<NfMessage, S>(
            NETLINK_NETFILTER,
        )
        .map_err(NftablesError::from)?;
    configure_connection(&mut conn)?;
    Ok((conn, NftablesHandle::new(handle), messages))
}

/// Create an nftables connection from an existing socket.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on the supplied
/// socket on a best-effort basis. Successful ACKs and dump terminators are
/// forwarded by the connection.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tokio_socket")]
/// # fn example() -> Result<(), nl_netfilter::NftablesError> {
/// use nl_netfilter::sys::{AsyncSocket, TokioSocket};
///
/// let socket = TokioSocket::new(libc::NETLINK_NETFILTER)?;
/// let (conn, handle, messages) = nl_netfilter::from_socket(socket);
/// # drop((conn, handle, messages));
/// # Ok(())
/// # }
/// ```
#[allow(clippy::type_complexity)]
pub fn from_socket<S>(
    socket: S,
) -> (
    Connection<NfMessage, S>,
    NftablesHandle,
    NetlinkUnsolicitedStream<NfMessage>,
)
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        netlink_proto::from_socket::<NfMessage, S>(socket);
    if let Err(err) = configure_connection(&mut conn) {
        log::debug!("failed to configure nftables netlink connection: {err}");
    }
    (conn, NftablesHandle::new(handle), messages)
}

fn configure_connection<S>(
    conn: &mut Connection<NfMessage, S>,
) -> Result<(), NftablesError>
where
    S: AsyncSocket,
{
    conn.set_forward_done(true);
    conn.set_forward_ack(true);
    if let Err(err) = conn.set_ext_ack(true) {
        log::debug!("failed to enable NETLINK_EXT_ACK: {err}");
    }
    Ok(())
}

/// An owned nftables connection running on the Tokio runtime.
///
/// [`NftablesSession::new`] opens a connection, spawns its event loop on the
/// current Tokio runtime, and keeps the handle. The unsolicited message
/// stream is dropped because nftables notifications are not consumed by this
/// crate; use [`new_connection`] when the stream, a custom socket, or another
/// runtime is needed.
///
/// Dropping the session drops its handle. The connection keeps running while
/// cloned handles exist and shuts down after the last one is dropped.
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
#[cfg(feature = "tokio_socket")]
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "dropping the session closes its connection"]
pub struct NftablesSession {
    handle: NftablesHandle,
    _task: tokio::task::JoinHandle<()>,
}

#[cfg(feature = "tokio_socket")]
impl NftablesSession {
    /// Open an nftables connection and spawn it on the current Tokio runtime.
    ///
    /// The session owns the connection task and its [`NftablesHandle`].
    ///
    /// # Errors
    ///
    /// Returns an error when opening the netlink socket fails.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime, like [`tokio::spawn`].
    pub fn new() -> Result<Self, NftablesError> {
        let (conn, handle, messages) = new_connection()?;
        drop(messages);
        let task = tokio::spawn(async move {
            if let Err(err) = conn.await {
                log::debug!("nftables netlink connection stopped: {err}");
            }
        });
        Ok(Self {
            handle,
            _task: task,
        })
    }

    /// Return the handle used to send nftables requests.
    pub fn handle(&self) -> &NftablesHandle {
        &self.handle
    }
}

#[cfg(all(test, feature = "tokio_socket"))]
mod tests {
    use netlink_proto::sys::AsyncSocket;

    use super::{NETLINK_NETFILTER, new_connection};

    #[tokio::test]
    async fn connection_constructor_enables_ext_ack_when_supported() {
        let probe = <netlink_proto::sys::TokioSocket as AsyncSocket>::new(
            NETLINK_NETFILTER,
        );
        let Ok(probe) = probe else {
            return;
        };
        if probe.socket_ref().set_ext_ack(true).is_err() {
            return;
        }
        let (connection, _handle, _messages) = new_connection().unwrap();
        assert!(connection.get_ext_ack().unwrap());
    }
}
