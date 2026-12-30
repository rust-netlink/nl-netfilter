// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::NfProtoFamily;

use crate::NftablesError;

/// Maximum length of an nftables object name, in bytes, excluding the
/// terminating NUL (`NFT_NAME_MAXLEN - 1`).
pub(crate) const NFT_NAME_MAXLEN_MINUS_ONE: usize = 255;
pub(crate) const NFT_USERDATA_MAXLEN: usize = 256;
pub(crate) const NFT_DATA_VALUE_MAXLEN: usize = 64;
pub(crate) const IFNAMSIZ: usize = 16;
pub(crate) const NF_LOG_PREFIXLEN_MINUS_ONE: usize = 127;

pub(crate) fn validate_name(
    field: &str,
    value: &str,
) -> Result<(), NftablesError> {
    if value.is_empty() {
        return Err(invalid_input(format!("{field} must not be empty")));
    }
    if value.len() > NFT_NAME_MAXLEN_MINUS_ONE {
        return Err(invalid_input(format!(
            "{field} is too long: {} bytes, maximum is \
             {NFT_NAME_MAXLEN_MINUS_ONE}",
            value.len()
        )));
    }
    if value.as_bytes().contains(&0) {
        return Err(invalid_input(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(())
}

pub(crate) fn validate_user_data(
    field: &str,
    user_data: &[u8],
) -> Result<(), NftablesError> {
    if user_data.len() > NFT_USERDATA_MAXLEN {
        return Err(invalid_input(format!(
            "{field} is too long: {} bytes, maximum is {NFT_USERDATA_MAXLEN}",
            user_data.len()
        )));
    }
    Ok(())
}

pub(crate) fn validate_ifname(
    field: &str,
    name: &str,
) -> Result<(), NftablesError> {
    if name.is_empty() {
        return Err(invalid_input(format!("{field} must not be empty")));
    }
    if name.len() >= IFNAMSIZ {
        return Err(invalid_input(format!(
            "{field} is too long: {} bytes, maximum is {}",
            name.len(),
            IFNAMSIZ - 1
        )));
    }
    if name.as_bytes().contains(&0) {
        return Err(invalid_input(format!(
            "{field} must not contain NUL bytes"
        )));
    }
    Ok(())
}

pub(crate) fn validate_data_bytes(
    field: &str,
    value: &[u8],
) -> Result<(), NftablesError> {
    if value.is_empty() {
        return Err(invalid_input(format!("{field} must not be empty")));
    }
    if value.len() > NFT_DATA_VALUE_MAXLEN {
        return Err(invalid_input(format!(
            "{field} is too long: {} bytes, maximum is {NFT_DATA_VALUE_MAXLEN}",
            value.len()
        )));
    }
    Ok(())
}

pub(crate) fn validate_family(
    family: NfProtoFamily,
) -> Result<(), NftablesError> {
    match family {
        NfProtoFamily::Inet
        | NfProtoFamily::Ipv4
        | NfProtoFamily::Arp
        | NfProtoFamily::NetDev
        | NfProtoFamily::Bridge
        | NfProtoFamily::Ipv6 => Ok(()),
        other => Err(invalid_input(format!(
            "unsupported nftables protocol family `{other:?}`"
        ))),
    }
}

pub(crate) fn validate_family_or_unspec(
    family: NfProtoFamily,
) -> Result<(), NftablesError> {
    if matches!(family, NfProtoFamily::Unspec) {
        Ok(())
    } else {
        validate_family(family)
    }
}

pub(crate) fn invalid_input(msg: impl Into<String>) -> NftablesError {
    NftablesError::invalid_input(msg)
}
