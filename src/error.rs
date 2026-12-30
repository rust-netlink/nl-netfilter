// SPDX-License-Identifier: MIT

use std::{
    fmt::{self, Display},
    io,
};

use netlink_packet_core::{
    DecodeError, EncodeError, ErrorMessage, NetlinkMessage,
};
use netlink_packet_netfilter::NfMessage;
use netlink_proto::NetlinkProtoError;

/// Kind of an [`NftablesError`].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    Bug,
    NetlinkError,
    RequestFailed,
    DecodeError,
    EncodeError,
    IoError,
    /// Invalid input from the caller, for example an empty name or an
    /// invalid prefix length.
    InvalidInput,
    /// The requested object does not exist.
    NotFound,
    /// The object already exists.
    AlreadyExists,
}

impl Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bug => "bug",
            Self::NetlinkError => "netlink_error",
            Self::RequestFailed => "request_failed",
            Self::DecodeError => "decode_error",
            Self::EncodeError => "encode_error",
            Self::IoError => "io_error",
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
        })
    }
}

/// Error returned by nftables connection, batch, and request operations.
///
/// `kind` and `msg` are the stable public view of the error. Other details,
/// such as the errno and the netlink message, are available through
/// [`NftablesError::raw_os_error`] and [`NftablesError::netlink_message`].
///
/// This struct is `#[non_exhaustive]`, it can not be built with a struct
/// literal outside of this crate. Use [`NftablesError::new`] or
/// [`NftablesError::invalid_input`] instead.
///
/// # Example
///
/// ```
/// use nl_netfilter::{ErrorKind, NftablesError};
///
/// let err = NftablesError::invalid_input("empty table name");
/// assert_eq!(err.kind(), ErrorKind::InvalidInput);
/// assert_eq!(err.message(), "empty table name");
/// assert_eq!(err.to_string(), "invalid_input: empty table name");
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct NftablesError {
    /// The kind of this error.
    pub kind: ErrorKind,
    /// Human-readable error message.
    pub msg: String,
    errno: Option<i32>,
    netlink_msg: Option<Box<NetlinkMessage<NfMessage>>>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Display for NftablesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for NftablesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl From<DecodeError> for NftablesError {
    fn from(err: DecodeError) -> Self {
        Self::from_decode_error(err, None)
    }
}

impl From<EncodeError> for NftablesError {
    fn from(err: EncodeError) -> Self {
        Self::from_encode_error(err, None)
    }
}

impl From<io::Error> for NftablesError {
    fn from(err: io::Error) -> Self {
        Self::from_io_error(err, None)
    }
}

impl From<NetlinkProtoError> for NftablesError {
    fn from(err: NetlinkProtoError) -> Self {
        Self::from_proto_error(err, None)
    }
}

impl NftablesError {
    /// Create an error with the given kind and message.
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: None,
            source: None,
        }
    }

    /// Create an invalid-input error from the given message.
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, msg)
    }

    /// Return the kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the human-readable message of this error.
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// Return the original OS error number when this error wraps one.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.errno
    }

    /// Return the attached netlink request or unexpected reply, when present.
    pub fn netlink_message(&self) -> Option<&NetlinkMessage<NfMessage>> {
        self.netlink_msg.as_deref()
    }

    pub(crate) fn from_netlink_error(
        mut err: ErrorMessage,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        let errno = (err.code != 0).then(|| err.code.saturating_abs());
        let attached = if err.original_request.is_empty() {
            request
        } else {
            NetlinkMessage::<NfMessage>::deserialize(&err.original_request)
                .ok()
                .or(request)
        };
        let msg = format!("Netlink error: {err}");
        err.original_request.clear();
        Self {
            kind: Self::kind_for_errno(errno),
            msg,
            errno,
            netlink_msg: attached.map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn netlink_dump_error(
        code: i32,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        let errno = (code != 0).then(|| code.saturating_abs());
        let raw_os_error = errno.unwrap_or(0);
        let err = io::Error::from_raw_os_error(raw_os_error);
        let msg = format!("Netlink dump failed: {err}");
        Self {
            kind: Self::kind_for_errno(errno),
            msg,
            errno,
            netlink_msg: request.map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn unexpected_message(
        message: NetlinkMessage<NfMessage>,
    ) -> Self {
        let msg = format!("Received an unexpected message {message:?}");
        Self {
            kind: ErrorKind::Bug,
            msg,
            errno: None,
            netlink_msg: Some(Box::new(message)),
            source: None,
        }
    }

    pub(crate) fn request_failed(
        msg: impl Into<String>,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        Self {
            kind: ErrorKind::RequestFailed,
            msg: msg.into(),
            errno: None,
            netlink_msg: request.map(Box::new),
            source: None,
        }
    }

    pub(crate) fn unexpected_nftables_reply(
        request: NetlinkMessage<NfMessage>,
        reply: impl std::fmt::Debug,
    ) -> Self {
        Self {
            kind: ErrorKind::Bug,
            msg: format!("Received an unexpected nftables reply {reply:?}"),
            errno: None,
            netlink_msg: Some(Box::new(request)),
            source: None,
        }
    }

    pub(crate) fn overrun(request: Option<NetlinkMessage<NfMessage>>) -> Self {
        Self::request_failed(
            "Netlink message overrun, messages were lost",
            request,
        )
    }

    pub(crate) fn from_proto_error(
        err: NetlinkProtoError,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        match err {
            NetlinkProtoError::SocketIo(err) => {
                Self::from_io_error(err, request)
            }
            NetlinkProtoError::Decode(err) => {
                Self::from_decode_error(err, request)
            }
            NetlinkProtoError::Encode(err) => {
                Self::from_encode_error(err, request)
            }
            err => {
                let msg = format!("Netlink request failed: {err}");
                Self {
                    kind: ErrorKind::RequestFailed,
                    msg,
                    errno: None,
                    netlink_msg: request.map(Box::new),
                    source: Some(Box::new(err)),
                }
            }
        }
    }

    fn from_io_error(
        err: io::Error,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        let msg = format!("Netlink I/O failed: {err}");
        Self {
            kind: ErrorKind::IoError,
            msg,
            errno: err.raw_os_error(),
            netlink_msg: request.map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    fn from_decode_error(
        err: DecodeError,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        let msg = format!("Failed to decode netlink packet: {err}");
        Self {
            kind: ErrorKind::DecodeError,
            msg,
            errno: None,
            netlink_msg: request.map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    fn from_encode_error(
        err: EncodeError,
        request: Option<NetlinkMessage<NfMessage>>,
    ) -> Self {
        let msg = format!("Failed to encode netlink packet: {err}");
        Self {
            kind: ErrorKind::EncodeError,
            msg,
            errno: None,
            netlink_msg: request.map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    fn kind_for_errno(errno: Option<i32>) -> ErrorKind {
        match errno {
            Some(libc::ENOENT) | Some(libc::ESRCH) => ErrorKind::NotFound,
            Some(libc::EEXIST) => ErrorKind::AlreadyExists,
            _ => ErrorKind::NetlinkError,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use netlink_packet_core::{
        DecodeError, DecodeErrorKind, EncodeError, ErrorMessage,
        ExtendedAckAttribute, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_netfilter::{
        NfHeader, NfMessage, NfProtoFamily, NfSubsystem,
    };
    use netlink_proto::NetlinkProtoError;

    use super::{ErrorKind, NftablesError};

    fn request() -> NetlinkMessage<NfMessage> {
        NetlinkMessage::from(NfMessage::new(
            NfHeader::new(NfProtoFamily::Unspec, 0, 0),
            netlink_packet_netfilter::nftables::NftablesMessage::GetGen(
                Default::default(),
            ),
        ))
    }

    #[test]
    fn error_kind_display() {
        for (kind, name) in [
            (ErrorKind::Bug, "bug"),
            (ErrorKind::NetlinkError, "netlink_error"),
            (ErrorKind::RequestFailed, "request_failed"),
            (ErrorKind::DecodeError, "decode_error"),
            (ErrorKind::EncodeError, "encode_error"),
            (ErrorKind::IoError, "io_error"),
            (ErrorKind::InvalidInput, "invalid_input"),
            (ErrorKind::NotFound, "not_found"),
            (ErrorKind::AlreadyExists, "already_exists"),
        ] {
            assert_eq!(name, kind.to_string());
        }
    }

    #[test]
    fn invalid_input_reports_kind_and_message() {
        let err = NftablesError::invalid_input("missing name");

        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.msg, "missing name");
        assert_eq!(err.message(), "missing name");
        assert_eq!("invalid_input: missing name", err.to_string());
        assert_eq!(err.raw_os_error(), None);
        assert!(err.netlink_message().is_none());
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn netlink_error_preserves_code_and_request() {
        let mut error = ErrorMessage::default();
        error.code = -libc::EINVAL;
        let request = request();
        let err =
            NftablesError::from_netlink_error(error, Some(request.clone()));

        assert_eq!(err.kind, ErrorKind::NetlinkError);
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(err.netlink_message(), Some(&request));
        assert!(err.msg.contains("Netlink error"));

        let source = std::error::Error::source(&err)
            .expect("netlink error should expose its source");
        let error = source
            .downcast_ref::<ErrorMessage>()
            .expect("source should be the netlink error message");
        assert_eq!(error.code, -libc::EINVAL);
        assert!(error.original_request.is_empty());
    }

    #[test]
    fn extended_ack_message_is_surfaced() {
        let mut error = ErrorMessage::default();
        error.code = -libc::EINVAL;
        error.extended_ack = vec![ExtendedAckAttribute::Msg(
            "invalid prefix length".to_string(),
        )];
        let err = NftablesError::from_netlink_error(error, None);

        assert!(err.msg.contains("invalid prefix length"));
        assert!(err.to_string().contains("invalid prefix length"));
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(err.kind(), ErrorKind::NetlinkError);
    }

    #[test]
    fn errno_mapping_covers_not_found_and_exists() {
        for code in [libc::ENOENT, libc::ESRCH] {
            let mut error = ErrorMessage::default();
            error.code = -code;
            let err = NftablesError::from_netlink_error(error, None);
            assert_eq!(err.kind(), ErrorKind::NotFound);
            assert_eq!(err.raw_os_error(), Some(code));
        }

        let mut error = ErrorMessage::default();
        error.code = -libc::EEXIST;
        let err = NftablesError::from_netlink_error(error, None);
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
    }

    #[test]
    fn proto_socket_errors_use_io_error() {
        let err = NftablesError::from(NetlinkProtoError::SocketIo(
            io::Error::from_raw_os_error(libc::EACCES),
        ));

        assert_eq!(err.kind(), ErrorKind::IoError);
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
        assert!(std::error::Error::source(&err).is_some());
        assert!(err.msg.contains("Permission denied"));
        assert!(err.to_string().contains("io_error: "));
    }

    #[test]
    fn proto_connection_closed_is_request_failed() {
        let err = NftablesError::from(NetlinkProtoError::ConnectionClosed);

        assert_eq!(err.kind(), ErrorKind::RequestFailed);
        assert!(err.msg.contains("closed"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn decode_errors_expose_source() {
        let decode = DecodeError::new(DecodeErrorKind::InvalidLength, "short");
        let err = NftablesError::from(decode.clone());

        assert_eq!(err.kind(), ErrorKind::DecodeError);
        assert_eq!(
            err.msg,
            format!("Failed to decode netlink packet: {decode}")
        );
        assert_eq!(err.to_string(), format!("decode_error: {}", err.msg));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn encode_errors_use_encode_error_kind() {
        let err = NftablesError::from(EncodeError::too_large("attribute"));

        assert_eq!(err.kind(), ErrorKind::EncodeError);
        assert!(err.msg.contains("Failed to encode netlink packet"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn failed_dump_preserves_code() {
        let request = request();
        let err = NftablesError::netlink_dump_error(
            -libc::ENODEV,
            Some(request.clone()),
        );

        assert_eq!(err.kind(), ErrorKind::NetlinkError);
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV));
        assert_eq!(err.netlink_message(), Some(&request));
        assert!(err.msg.contains("No such device"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn missing_dump_maps_to_not_found() {
        let err = NftablesError::netlink_dump_error(-libc::ENOENT, None);
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn overrun_is_request_failed() {
        let request = request();
        let err = NftablesError::overrun(Some(request.clone()));
        assert_eq!(err.kind(), ErrorKind::RequestFailed);
        assert_eq!(err.netlink_message(), Some(&request));
        assert!(err.msg.contains("overrun"));
    }

    #[test]
    fn unexpected_message_is_exposed() {
        let message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(vec![1, 2, 3]),
        );
        let err = NftablesError::unexpected_message(message.clone());

        assert_eq!(err.kind(), ErrorKind::Bug);
        assert_eq!(err.netlink_message(), Some(&message));
        assert!(err.msg.contains("unexpected message"));
    }

    #[test]
    fn subsystem_name_is_not_required() {
        // Keep the import of NfSubsystem used regardless of packet crate
        // feature changes.
        let _ = NfSubsystem::Nftables;
    }
}
