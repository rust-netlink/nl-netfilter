// SPDX-License-Identifier: MIT

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::{BitOr, BitOrAssign},
};

use netlink_packet_netfilter::{
    NfNla,
    nftables::{
        NfBitwise, NfCmp, NfCounterAttribute, NfCtAttribute, NfCtDirection,
        NfCtKey, NfDataAttribute, NfExpression, NfExpressions, NfImmediate,
        NfLogAttribute, NfMasqAttribute, NfMeta, NfMetaKey, NfNatAttribute,
        NfNatFlags, NfNatType, NfOperator, NfPayload, NfPayloadBase,
        NfRegister, NfVerdict, NfVerdictAttribute,
    },
};

use crate::{
    NftablesError,
    util::{
        NF_LOG_PREFIXLEN_MINUS_ONE, invalid_input, validate_data_bytes,
        validate_ifname, validate_name,
    },
};

/// Conntrack state bitset used by [`ExpressionList::match_ct_state`].
///
/// The values match the `NF_CT_STATE_*` bits returned by the kernel
/// `ct state` expression.
///
/// # Example
///
/// ```
/// use nl_netfilter::CtState;
///
/// let states = CtState::ESTABLISHED | CtState::RELATED;
/// assert_eq!(states.bits(), 6);
/// assert!(states.contains(CtState::ESTABLISHED));
/// assert!(states.contains(CtState::RELATED));
/// assert!(!states.contains(CtState::NEW));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct CtState(u32);

impl CtState {
    /// Invalid packet (`NF_CT_STATE_INVALID_BIT`).
    pub const INVALID: Self = Self(1 << 0);
    /// Established connection (`NF_CT_STATE_BIT(IP_CT_ESTABLISHED)`).
    pub const ESTABLISHED: Self = Self(1 << 1);
    /// Related connection (`NF_CT_STATE_BIT(IP_CT_RELATED)`).
    pub const RELATED: Self = Self(1 << 2);
    /// New connection (`NF_CT_STATE_BIT(IP_CT_NEW)`).
    pub const NEW: Self = Self(1 << 3);
    /// Untracked packet (`NF_CT_STATE_UNTRACKED_BIT`).
    pub const UNTRACKED: Self = Self(1 << 6);

    /// Return the empty state set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Return the raw 32-bit state bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Create a state set if `bits` only contains known state bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        let known = Self::INVALID.0
            | Self::ESTABLISHED.0
            | Self::RELATED.0
            | Self::NEW.0
            | Self::UNTRACKED.0;
        if bits & !known == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Create a state set retaining unknown bits.
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    /// Return whether no state bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Return whether every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Return whether any bit in `other` is set in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

impl BitOr for CtState {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CtState {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Ordered builder for nftables rule expressions.
///
/// Expressions are emitted in the exact order they are added. The helper
/// methods cover the common firewall and NAT patterns and append the
/// corresponding low-level expressions:
///
/// - [`ExpressionList::match_ipv4_source`] and friends append `payload`,
///   optional `bitwise` and `cmp`;
/// - [`ExpressionList::match_iifname`] and friends append `meta` and `cmp`;
/// - [`ExpressionList::match_ct_state`] appends `ct`, `bitwise` and `cmp`;
/// - [`ExpressionList::accept`] and friends append `immediate` verdicts;
/// - [`ExpressionList::masquerade`], [`ExpressionList::snat`] and
///   [`ExpressionList::dnat`] append `masq` or `immediate` + `nat`.
///
/// Use [`ExpressionList::push`] or [`ExpressionList::push_raw`] for any
/// expression or attribute not modeled by a helper; unknown attributes and
/// expressions are preserved by the packet crate types.
///
/// # Example
///
/// ```
/// use std::net::Ipv4Addr;
///
/// use nl_netfilter::{CtState, ExpressionList};
///
/// let exprs = ExpressionList::new()
///     .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)
///     .unwrap()
///     .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)
///     .unwrap()
///     .accept();
///
/// assert_eq!(exprs.len(), 7);
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ExpressionList {
    expressions: Vec<NfExpression>,
}

impl ExpressionList {
    /// Create an empty expression list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an expression list from raw [`NfExpression`] values, keeping
    /// their order.
    pub fn from_expressions(expressions: Vec<NfExpression>) -> Self {
        Self { expressions }
    }

    /// Return the number of expressions.
    pub fn len(&self) -> usize {
        self.expressions.len()
    }

    /// Return whether the list has no expressions.
    pub fn is_empty(&self) -> bool {
        self.expressions.is_empty()
    }

    /// Borrow the ordered expressions.
    pub fn as_slice(&self) -> &[NfExpression] {
        &self.expressions
    }

    /// Consume the list and return the ordered expressions.
    pub fn into_expressions(self) -> Vec<NfExpression> {
        self.expressions
    }

    /// Append a typed expression.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{ExpressionList, packet_netfilter::nftables::NfExpressions};
    ///
    /// let list = ExpressionList::new().push(NfExpressions::Counter(vec![].into()));
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn push(mut self, expression: NfExpressions) -> Self {
        self.expressions.push(NfExpression::from(expression));
        self
    }

    /// Append a raw expression, preserving its attribute list unchanged.
    pub fn push_raw(mut self, expression: NfExpression) -> Self {
        self.expressions.push(expression);
        self
    }

    fn push_typed(mut self, expression: NfExpressions) -> Self {
        self.expressions.push(NfExpression::from(expression));
        self
    }

    /// Append a generic `cmp` expression comparing `source` with `data`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::{
    ///         nftables::{NfDataAttribute, NfOperator, NfRegister},
    ///     },
    /// };
    ///
    /// let list = ExpressionList::new().cmp(
    ///     NfRegister::Reg1,
    ///     NfOperator::Equal,
    ///     NfDataAttribute::Value(vec![0x01]),
    /// );
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn cmp(
        self,
        source: NfRegister,
        op: NfOperator,
        data: NfDataAttribute,
    ) -> Self {
        self.push_typed(NfExpressions::Cmp(
            vec![
                NfCmp::SourceRegister(source),
                NfCmp::Op(op),
                NfCmp::Data(NfNla::new(data)),
            ]
            .into(),
        ))
    }

    /// Append a `bitwise` mask-and-xor expression.
    ///
    /// `mask` and `xor` must both have exactly `length` bytes and `length`
    /// must be between 1 and 64 bytes.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::NfRegister,
    /// };
    ///
    /// let list = ExpressionList::new()
    ///     .bitwise(
    ///         NfRegister::Reg1,
    ///         NfRegister::Reg1,
    ///         4,
    ///         vec![255, 255, 255, 0],
    ///         vec![0, 0, 0, 0],
    ///     )
    ///     .unwrap();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn bitwise(
        self,
        source: NfRegister,
        destination: NfRegister,
        length: u32,
        mask: Vec<u8>,
        xor: Vec<u8>,
    ) -> Result<Self, NftablesError> {
        if length == 0 || length as usize > 64 {
            return Err(invalid_input(format!(
                "bitwise length must be between 1 and 64 bytes, got {length}"
            )));
        }
        let expected = length as usize;
        if mask.len() != expected || xor.len() != expected {
            return Err(invalid_input(format!(
                "bitwise mask and xor must both be {expected} bytes, got mask \
                 {} bytes and xor {} bytes",
                mask.len(),
                xor.len()
            )));
        }
        Ok(self.push_typed(NfExpressions::Bitwise(
            vec![
                NfBitwise::SourceRegister(source),
                NfBitwise::DestinationRegister(destination),
                NfBitwise::Length(length),
                NfBitwise::Mask(NfNla::new(NfDataAttribute::Value(mask))),
                NfBitwise::Xor(NfNla::new(NfDataAttribute::Value(xor))),
            ]
            .into(),
        )))
    }

    /// Append an `immediate` expression storing `data` in `destination`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::{NfDataAttribute, NfRegister},
    /// };
    ///
    /// let list = ExpressionList::new().immediate(
    ///     NfRegister::Reg1,
    ///     NfDataAttribute::Value(vec![0x01, 0x02, 0x03, 0x04]),
    /// );
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn immediate(
        self,
        destination: NfRegister,
        data: NfDataAttribute,
    ) -> Self {
        self.push_typed(NfExpressions::Immediate(
            vec![
                NfImmediate::DestinationRegister(destination),
                NfImmediate::Data(NfNla::new(data)),
            ]
            .into(),
        ))
    }

    /// Append a `meta` load expression.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::{NfMetaKey, NfRegister},
    /// };
    ///
    /// let list = ExpressionList::new()
    ///     .meta(NfMetaKey::L4Proto, NfRegister::Reg1);
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn meta(self, key: NfMetaKey, destination: NfRegister) -> Self {
        self.push_typed(NfExpressions::Meta(
            vec![NfMeta::Key(key), NfMeta::DestinationRegister(destination)]
                .into(),
        ))
    }

    /// Append a `payload` load expression.
    ///
    /// `length` must be between 1 and 255 bytes and `offset` must fit in
    /// `u16`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::{NfPayloadBase, NfRegister},
    /// };
    ///
    /// let list = ExpressionList::new()
    ///     .payload(
    ///         NfPayloadBase::NetworkHeader,
    ///         12,
    ///         4,
    ///         NfRegister::Reg1,
    ///     )
    ///     .unwrap();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn payload(
        self,
        base: NfPayloadBase,
        offset: u32,
        length: u32,
        destination: NfRegister,
    ) -> Result<Self, NftablesError> {
        if length == 0 || length > u32::from(u8::MAX) {
            return Err(invalid_input(format!(
                "payload length must be between 1 and 255 bytes, got {length}"
            )));
        }
        if offset > u32::from(u16::MAX) {
            return Err(invalid_input(format!(
                "payload offset must not exceed 65535, got {offset}"
            )));
        }
        Ok(self.push_typed(NfExpressions::Payload(
            vec![
                NfPayload::DestinationRegister(destination),
                NfPayload::Base(base),
                NfPayload::Offset(offset),
                NfPayload::Len(length),
            ]
            .into(),
        )))
    }

    /// Append a `ct` load expression.
    ///
    /// `direction` is only valid for directional keys and must be `None`
    /// for non-directional keys such as [`NfCtKey::State`].
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::{NfCtKey, NfRegister},
    /// };
    ///
    /// let list = ExpressionList::new().ct(
    ///     NfCtKey::State,
    ///     NfRegister::Reg1,
    ///     None,
    /// );
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn ct(
        self,
        key: NfCtKey,
        destination: NfRegister,
        direction: Option<NfCtDirection>,
    ) -> Self {
        let mut attributes = vec![
            NfCtAttribute::DestinationRegister(destination),
            NfCtAttribute::Key(key),
        ];
        if let Some(direction) = direction {
            attributes.push(NfCtAttribute::Direction(direction));
        }
        self.push_typed(NfExpressions::Ct(attributes.into()))
    }

    /// Append a meta load followed by an equality comparison against `value`.
    ///
    /// The value is compared as raw register bytes, matching the byte order
    /// of the loaded metadata key.
    pub fn match_meta(
        self,
        key: NfMetaKey,
        value: &[u8],
    ) -> Result<Self, NftablesError> {
        validate_data_bytes("meta match value", value)?;
        Ok(self.meta(key, NfRegister::Reg1).cmp(
            NfRegister::Reg1,
            NfOperator::Equal,
            NfDataAttribute::Value(value.to_vec()),
        ))
    }

    /// Match an IPv4 source address or CIDR prefix.
    ///
    /// The expression order is `payload`, `bitwise` (for a prefix shorter
    /// than 32 bits) and `cmp`.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)
    ///     .unwrap();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ipv4_source(
        self,
        address: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip_source(IpAddr::V4(address), prefix_len)
    }

    /// Match an IPv4 destination address or CIDR prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ipv4_destination(Ipv4Addr::new(192, 168, 1, 10), 32)
    ///     .unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_ipv4_destination(
        self,
        address: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip_destination(IpAddr::V4(address), prefix_len)
    }

    /// Match an IPv6 source address or CIDR prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv6Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ipv6_source("2001:db8::".parse::<Ipv6Addr>().unwrap(), 32)
    ///     .unwrap();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ipv6_source(
        self,
        address: Ipv6Addr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip_source(IpAddr::V6(address), prefix_len)
    }

    /// Match an IPv6 destination address or CIDR prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv6Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ipv6_destination("2001:db8::1".parse::<Ipv6Addr>().unwrap(), 128)
    ///     .unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_ipv6_destination(
        self,
        address: Ipv6Addr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip_destination(IpAddr::V6(address), prefix_len)
    }

    /// Match an IPv4 or IPv6 source address or CIDR prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::IpAddr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ip_source("10.0.0.0".parse::<IpAddr>().unwrap(), 8)
    ///     .unwrap();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ip_source(
        self,
        address: IpAddr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip(address, prefix_len, true)
    }

    /// Match an IPv4 or IPv6 destination address or CIDR prefix.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::IpAddr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_ip_destination("192.168.1.0".parse::<IpAddr>().unwrap(), 24)
    ///     .unwrap();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ip_destination(
        self,
        address: IpAddr,
        prefix_len: u8,
    ) -> Result<Self, NftablesError> {
        self.match_ip(address, prefix_len, false)
    }

    fn match_ip(
        self,
        address: IpAddr,
        prefix_len: u8,
        source: bool,
    ) -> Result<Self, NftablesError> {
        let (bytes, offset, max_bits) = match address {
            IpAddr::V4(address) => (
                address.octets().to_vec(),
                if source { 12 } else { 16 },
                32u32,
            ),
            IpAddr::V6(address) => (
                address.octets().to_vec(),
                if source { 8 } else { 24 },
                128u32,
            ),
        };
        if u32::from(prefix_len) > max_bits {
            return Err(invalid_input(format!(
                "invalid prefix length {prefix_len} for an IPv{} address",
                if max_bits == 32 { 4 } else { 6 }
            )));
        }

        let length = bytes.len() as u32;
        let mut list = self.payload(
            NfPayloadBase::NetworkHeader,
            offset,
            length,
            NfRegister::Reg1,
        )?;

        let data = if u32::from(prefix_len) == max_bits {
            bytes
        } else {
            let mask = prefix_mask(bytes.len(), prefix_len);
            let masked = bytes
                .iter()
                .zip(mask.iter())
                .map(|(byte, mask)| byte & mask)
                .collect();
            list = list.bitwise(
                NfRegister::Reg1,
                NfRegister::Reg1,
                length,
                mask,
                vec![0; bytes.len()],
            )?;
            masked
        };

        Ok(list.cmp(
            NfRegister::Reg1,
            NfOperator::Equal,
            NfDataAttribute::Value(data),
        ))
    }

    /// Match the input interface name using `meta iifname`.
    ///
    /// The name is compared against the 16-byte, zero-padded interface name
    /// stored by the kernel. Names must be non-empty and shorter than
    /// `IFNAMSIZ` (16 bytes).
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_iifname("wlan0_ap").unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_iifname(self, name: &str) -> Result<Self, NftablesError> {
        self.match_ifname(NfMetaKey::Iifname, name)
    }

    /// Match the output interface name using `meta oifname`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_oifname("eth0").unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_oifname(self, name: &str) -> Result<Self, NftablesError> {
        self.match_ifname(NfMetaKey::Oifname, name)
    }

    fn match_ifname(
        self,
        key: NfMetaKey,
        name: &str,
    ) -> Result<Self, NftablesError> {
        validate_ifname("interface name", name)?;
        let mut padded = [0u8; 16];
        padded[..name.len()].copy_from_slice(name.as_bytes());
        self.match_meta(key, &padded)
    }

    /// Match the input interface index using `meta iif`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_iif(1).unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_iif(self, ifindex: u32) -> Result<Self, NftablesError> {
        self.match_ifindex(NfMetaKey::Iif, ifindex)
    }

    /// Match the output interface index using `meta oif`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_oif(2).unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_oif(self, ifindex: u32) -> Result<Self, NftablesError> {
        self.match_ifindex(NfMetaKey::Oif, ifindex)
    }

    fn match_ifindex(
        self,
        key: NfMetaKey,
        ifindex: u32,
    ) -> Result<Self, NftablesError> {
        if ifindex == 0 {
            return Err(invalid_input("interface index must not be zero"));
        }
        self.match_meta(key, &ifindex.to_ne_bytes())
    }

    /// Match the layer 4 protocol using `meta l4proto`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_l4_proto(6);
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_l4_proto(self, protocol: u8) -> Self {
        self.meta(NfMetaKey::L4Proto, NfRegister::Reg1).cmp(
            NfRegister::Reg1,
            NfOperator::Equal,
            NfDataAttribute::Value(vec![protocol]),
        )
    }

    /// Match TCP using `meta l4proto 6`.
    pub fn match_tcp(self) -> Self {
        self.match_l4_proto(libc::IPPROTO_TCP as u8)
    }

    /// Match UDP using `meta l4proto 17`.
    pub fn match_udp(self) -> Self {
        self.match_l4_proto(libc::IPPROTO_UDP as u8)
    }

    /// Match a transport layer source port.
    ///
    /// This loads two bytes from the transport header offset 0. Combine it
    /// with [`ExpressionList::match_tcp`] or
    /// [`ExpressionList::match_udp`] when the protocol is not implied by the
    /// chain.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_l4_proto(6)
    ///     .match_source_port(443)
    ///     .unwrap();
    /// assert_eq!(list.len(), 4);
    /// ```
    pub fn match_source_port(self, port: u16) -> Result<Self, NftablesError> {
        self.match_port(0, port)
    }

    /// Match a transport layer destination port.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .match_destination_port(53)
    ///     .unwrap();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn match_destination_port(
        self,
        port: u16,
    ) -> Result<Self, NftablesError> {
        self.match_port(2, port)
    }

    fn match_port(self, offset: u32, port: u16) -> Result<Self, NftablesError> {
        if port == 0 {
            return Err(invalid_input("port must not be zero"));
        }
        Ok(self
            .payload(
                NfPayloadBase::TransportHeader,
                offset,
                2,
                NfRegister::Reg1,
            )?
            .cmp(
                NfRegister::Reg1,
                NfOperator::Equal,
                NfDataAttribute::Value(port.to_be_bytes().to_vec()),
            ))
    }

    /// Match a conntrack state bitset.
    ///
    /// The generated expressions load `ct state`, mask it with the state
    /// bits and compare the result against zero (not equal), matching the
    /// semantics of `ct state established,related`.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{CtState, ExpressionList};
    ///
    /// let list = ExpressionList::new()
    ///     .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)
    ///     .unwrap();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ct_state(self, state: CtState) -> Result<Self, NftablesError> {
        if state.is_empty() {
            return Err(invalid_input("conntrack state must not be empty"));
        }
        Ok(self.push_ct_state(state))
    }

    fn push_ct_state(self, state: CtState) -> Self {
        self.ct(NfCtKey::State, NfRegister::Reg1, None)
            .bitwise(
                NfRegister::Reg1,
                NfRegister::Reg1,
                4,
                state.bits().to_ne_bytes().to_vec(),
                vec![0; 4],
            )
            .unwrap_or_else(|_| ExpressionList::new())
            .cmp(
                NfRegister::Reg1,
                NfOperator::NotEqual,
                NfDataAttribute::Value(vec![0; 4]),
            )
    }

    /// Match established or related conntrack traffic.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().match_ct_established_related();
    /// assert_eq!(list.len(), 3);
    /// ```
    pub fn match_ct_established_related(self) -> Self {
        self.push_ct_state(CtState::ESTABLISHED | CtState::RELATED)
    }

    fn verdict(self, code: NfVerdict, chain: Option<&str>) -> Self {
        let mut attributes = vec![NfVerdictAttribute::Code(code)];
        if let Some(chain) = chain {
            attributes.push(NfVerdictAttribute::Chain(chain.to_string()));
        }
        self.immediate(
            NfRegister::Verdict,
            NfDataAttribute::Verdict(attributes.into()),
        )
    }

    /// Append an immediate `accept` verdict.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().accept();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn accept(self) -> Self {
        self.verdict(NfVerdict::Accept, None)
    }

    /// Append an immediate `drop` verdict.
    pub fn drop(self) -> Self {
        self.verdict(NfVerdict::Drop, None)
    }

    /// Append an immediate `return` verdict.
    pub fn return_(self) -> Self {
        self.verdict(NfVerdict::Return, None)
    }

    /// Append an immediate `continue` verdict.
    pub fn continue_(self) -> Self {
        self.verdict(NfVerdict::Continue, None)
    }

    /// Append an immediate `break` verdict.
    pub fn break_(self) -> Self {
        self.verdict(NfVerdict::Break, None)
    }

    /// Append an immediate `jump` verdict to the named chain.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().jump("forward").unwrap();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn jump(self, chain: &str) -> Result<Self, NftablesError> {
        validate_name("jump chain name", chain)?;
        Ok(self.verdict(NfVerdict::Jump, Some(chain)))
    }

    /// Append an immediate `goto` verdict to the named chain.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().goto("forward").unwrap();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn goto(self, chain: &str) -> Result<Self, NftablesError> {
        validate_name("goto chain name", chain)?;
        Ok(self.verdict(NfVerdict::Goto, Some(chain)))
    }

    /// Append a stateful counter expression without initial counters.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().counter().accept();
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn counter(self) -> Self {
        self.push_typed(NfExpressions::Counter(vec![].into()))
    }

    /// Append a stateful counter expression with initial byte and packet
    /// counts. Zero values are omitted.
    pub fn counter_values(self, bytes: u64, packets: u64) -> Self {
        let mut attributes = Vec::new();
        if bytes != 0 {
            attributes.push(NfCounterAttribute::Bytes(bytes));
        }
        if packets != 0 {
            attributes.push(NfCounterAttribute::Packets(packets));
        }
        self.push_typed(NfExpressions::Counter(attributes.into()))
    }

    /// Append a `log` expression with default settings.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().log();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn log(self) -> Self {
        self.push_typed(NfExpressions::Log(vec![].into()))
    }

    /// Append a `log` expression with a prefix.
    ///
    /// The prefix must be shorter than 128 bytes and must not contain NUL.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().log_prefix("hotspot: ").unwrap();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn log_prefix(self, prefix: &str) -> Result<Self, NftablesError> {
        if prefix.len() > NF_LOG_PREFIXLEN_MINUS_ONE {
            return Err(invalid_input(format!(
                "log prefix is too long: {} bytes, maximum is \
                 {NF_LOG_PREFIXLEN_MINUS_ONE}",
                prefix.len()
            )));
        }
        if prefix.as_bytes().contains(&0) {
            return Err(invalid_input("log prefix must not contain NUL bytes"));
        }
        Ok(self.push_typed(NfExpressions::Log(
            vec![NfLogAttribute::Prefix(prefix.to_string())].into(),
        )))
    }

    /// Append a `log` expression with explicit attributes.
    pub fn log_attributes(
        self,
        attributes: impl IntoIterator<Item = NfLogAttribute>,
    ) -> Self {
        self.push_typed(NfExpressions::Log(attributes.into_iter().collect()))
    }

    /// Append a `masq` expression without extra flags.
    ///
    /// The rule must be in a `nat` type base chain at the postrouting hook.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new().masquerade();
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn masquerade(self) -> Self {
        self.push_typed(NfExpressions::Masq(vec![].into()))
    }

    /// Append a `masq` expression with NAT range flags.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{
    ///     ExpressionList,
    ///     packet_netfilter::nftables::NfNatFlags,
    /// };
    ///
    /// let list = ExpressionList::new()
    ///     .masquerade_with_flags(NfNatFlags::Random);
    /// assert_eq!(list.len(), 1);
    /// ```
    pub fn masquerade_with_flags(self, flags: NfNatFlags) -> Self {
        let mut attributes = Vec::new();
        if flags.bits() != 0 {
            attributes.push(NfMasqAttribute::Flags(flags));
        }
        self.push_typed(NfExpressions::Masq(attributes.into()))
    }

    /// Append an immediate IPv4/IPv6 address load and a `dnat` expression.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .dnat(Ipv4Addr::new(192, 168, 1, 10));
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn dnat(self, address: impl Into<IpAddr>) -> Self {
        self.nat_ip(NfNatType::Destination, address.into(), NfNatFlags::empty())
    }

    /// Append an immediate IPv4/IPv6 address load and a `dnat` expression
    /// with extra NAT range flags.
    pub fn dnat_with_flags(
        self,
        address: impl Into<IpAddr>,
        flags: NfNatFlags,
    ) -> Self {
        self.nat_ip(NfNatType::Destination, address.into(), flags)
    }

    /// Append an immediate IPv4/IPv6 address load and an `snat` expression.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    ///
    /// use nl_netfilter::ExpressionList;
    ///
    /// let list = ExpressionList::new()
    ///     .snat(Ipv4Addr::new(203, 0, 113, 5));
    /// assert_eq!(list.len(), 2);
    /// ```
    pub fn snat(self, address: impl Into<IpAddr>) -> Self {
        self.nat_ip(NfNatType::Source, address.into(), NfNatFlags::empty())
    }

    /// Append an immediate IPv4/IPv6 address load and an `snat` expression
    /// with extra NAT range flags.
    pub fn snat_with_flags(
        self,
        address: impl Into<IpAddr>,
        flags: NfNatFlags,
    ) -> Self {
        self.nat_ip(NfNatType::Source, address.into(), flags)
    }

    fn nat_ip(
        self,
        nat_type: NfNatType,
        address: IpAddr,
        flags: NfNatFlags,
    ) -> Self {
        let (family, bytes) = match address {
            IpAddr::V4(address) => (
                netlink_packet_netfilter::NfProtoFamily::Ipv4,
                address.octets().to_vec(),
            ),
            IpAddr::V6(address) => (
                netlink_packet_netfilter::NfProtoFamily::Ipv6,
                address.octets().to_vec(),
            ),
        };
        let mut attributes = vec![
            NfNatAttribute::Type(nat_type),
            NfNatAttribute::Family(family),
            NfNatAttribute::AddressMinRegister(NfRegister::Reg1),
        ];
        if flags.bits() != 0 {
            attributes.push(NfNatAttribute::Flags(flags));
        }
        self.immediate(NfRegister::Reg1, NfDataAttribute::Value(bytes))
            .push_typed(NfExpressions::Nat(attributes.into()))
    }
}

impl From<Vec<NfExpression>> for ExpressionList {
    fn from(expressions: Vec<NfExpression>) -> Self {
        Self::from_expressions(expressions)
    }
}

impl From<ExpressionList> for Vec<NfExpression> {
    fn from(list: ExpressionList) -> Self {
        list.into_expressions()
    }
}

impl IntoIterator for ExpressionList {
    type Item = NfExpression;
    type IntoIter = std::vec::IntoIter<NfExpression>;

    fn into_iter(self) -> Self::IntoIter {
        self.expressions.into_iter()
    }
}

fn prefix_mask(length: usize, prefix_len: u8) -> Vec<u8> {
    let prefix_bits = u32::from(prefix_len);
    (0..length)
        .map(|index| {
            let start = (index as u32) * 8;
            if prefix_bits >= start + 8 {
                0xff
            } else if prefix_bits <= start {
                0
            } else {
                0xffu8 << (8 - (prefix_bits - start))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Emitable;
    use pretty_assertions::assert_eq;

    use super::*;

    fn expression_kinds(list: &ExpressionList) -> Vec<Option<&str>> {
        list.as_slice().iter().map(NfExpression::name).collect()
    }

    #[test]
    fn ipv4_cidr_emits_payload_bitwise_cmp_in_order() {
        let list = ExpressionList::new()
            .match_ipv4_source(Ipv4Addr::new(10, 42, 0, 0), 24)
            .unwrap();

        assert_eq!(
            expression_kinds(&list),
            vec![Some("payload"), Some("bitwise"), Some("cmp"),]
        );
        assert_eq!(
            list.as_slice()[0].data(),
            Some(&NfExpressions::Payload(
                vec![
                    NfPayload::DestinationRegister(NfRegister::Reg1),
                    NfPayload::Base(NfPayloadBase::NetworkHeader),
                    NfPayload::Offset(12),
                    NfPayload::Len(4),
                ]
                .into()
            ))
        );
        assert_eq!(
            list.as_slice()[1].data(),
            Some(&NfExpressions::Bitwise(
                vec![
                    NfBitwise::SourceRegister(NfRegister::Reg1),
                    NfBitwise::DestinationRegister(NfRegister::Reg1),
                    NfBitwise::Length(4),
                    NfBitwise::Mask(NfNla::new(NfDataAttribute::Value(vec![
                        0xff, 0xff, 0xff, 0x00
                    ]))),
                    NfBitwise::Xor(NfNla::new(NfDataAttribute::Value(vec![
                        0, 0, 0, 0
                    ]))),
                ]
                .into()
            ))
        );
        assert_eq!(
            list.as_slice()[2].data(),
            Some(&NfExpressions::Cmp(
                vec![
                    NfCmp::SourceRegister(NfRegister::Reg1),
                    NfCmp::Op(NfOperator::Equal),
                    NfCmp::Data(NfNla::new(NfDataAttribute::Value(vec![
                        10, 42, 0, 0
                    ]))),
                ]
                .into()
            ))
        );
    }

    #[test]
    fn ipv4_exact_skips_bitwise_and_uses_destination_offset() {
        let list = ExpressionList::new()
            .match_ipv4_destination(Ipv4Addr::new(192, 168, 1, 10), 32)
            .unwrap();
        assert_eq!(expression_kinds(&list), vec![Some("payload"), Some("cmp")]);
        assert_eq!(
            list.as_slice()[0].data(),
            Some(&NfExpressions::Payload(
                vec![
                    NfPayload::DestinationRegister(NfRegister::Reg1),
                    NfPayload::Base(NfPayloadBase::NetworkHeader),
                    NfPayload::Offset(16),
                    NfPayload::Len(4),
                ]
                .into()
            ))
        );
    }

    #[test]
    fn ipv6_cidr_uses_ipv6_offsets_and_mask() {
        let list = ExpressionList::new()
            .match_ipv6_destination("2001:db8::".parse().unwrap(), 32)
            .unwrap();

        assert_eq!(
            expression_kinds(&list),
            vec![Some("payload"), Some("bitwise"), Some("cmp")]
        );
        let NfExpressions::Payload(attrs) = list.as_slice()[0].data().unwrap()
        else {
            panic!("expected payload");
        };
        assert!(attrs.contains(&NfPayload::Offset(24)));
        assert!(attrs.contains(&NfPayload::Len(16)));
        let NfExpressions::Bitwise(attrs) = list.as_slice()[1].data().unwrap()
        else {
            panic!("expected bitwise");
        };
        assert!(attrs.contains(&NfBitwise::Length(16)));
        let NfExpressions::Cmp(attrs) = list.as_slice()[2].data().unwrap()
        else {
            panic!("expected cmp");
        };
        let encoded = {
            let mut buf = Vec::new();
            attrs.emit(&mut buf).unwrap();
            buf
        };
        assert!(!encoded.is_empty());
    }

    #[test]
    fn invalid_prefix_lengths_are_rejected() {
        let err = ExpressionList::new()
            .match_ipv4_source(Ipv4Addr::LOCALHOST, 33)
            .expect_err("prefix > 32 must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        let err = ExpressionList::new()
            .match_ipv6_source(Ipv6Addr::LOCALHOST, 129)
            .expect_err("prefix > 128 must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn interface_name_match_uses_padded_meta_value() {
        let list = ExpressionList::new().match_oifname("eth0").unwrap();
        assert_eq!(expression_kinds(&list), vec![Some("meta"), Some("cmp")]);
        assert_eq!(
            list.as_slice()[0].data(),
            Some(&NfExpressions::Meta(
                vec![
                    NfMeta::Key(NfMetaKey::Oifname),
                    NfMeta::DestinationRegister(NfRegister::Reg1),
                ]
                .into()
            ))
        );
        let NfExpressions::Cmp(attrs) = list.as_slice()[1].data().unwrap()
        else {
            panic!("expected cmp");
        };
        let NfCmp::Data(data) = attrs
            .iter()
            .find(|attr| matches!(attr, NfCmp::Data(_)))
            .unwrap()
        else {
            unreachable!();
        };
        assert_eq!(
            data.value(),
            &NfDataAttribute::Value({
                let mut padded = [0u8; 16];
                padded[..4].copy_from_slice(b"eth0");
                padded.to_vec()
            })
        );
    }

    #[test]
    fn interface_names_and_indexes_are_validated() {
        for name in ["", "0123456789abcdef", "a\0b"] {
            let err = ExpressionList::new()
                .match_iifname(name)
                .expect_err("invalid interface name must fail");
            assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        }
        let err = ExpressionList::new()
            .match_iif(0)
            .expect_err("ifindex zero must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        let list = ExpressionList::new().match_oif(7).unwrap();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn verdicts_are_immediate_verdict_writes() {
        for (list, expected) in [
            (ExpressionList::new().accept(), NfVerdict::Accept),
            (ExpressionList::new().drop(), NfVerdict::Drop),
            (ExpressionList::new().return_(), NfVerdict::Return),
            (ExpressionList::new().continue_(), NfVerdict::Continue),
        ] {
            assert_eq!(expression_kinds(&list), vec![Some("immediate")]);
            let NfExpressions::Immediate(attrs) =
                list.as_slice()[0].data().unwrap()
            else {
                panic!("expected immediate");
            };
            assert!(attrs.contains(&NfImmediate::DestinationRegister(
                NfRegister::Verdict
            )));
            let NfImmediate::Data(data) = attrs
                .iter()
                .find(|attr| matches!(attr, NfImmediate::Data(_)))
                .unwrap()
            else {
                unreachable!();
            };
            let NfDataAttribute::Verdict(verdict_attrs) = data.value() else {
                panic!("expected verdict data");
            };
            assert!(
                verdict_attrs.contains(&NfVerdictAttribute::Code(expected))
            );
        }

        let jump = ExpressionList::new().jump("forward").unwrap();
        let NfExpressions::Immediate(attrs) =
            jump.as_slice()[0].data().unwrap()
        else {
            panic!("expected immediate");
        };
        let NfImmediate::Data(data) = attrs
            .iter()
            .find(|attr| matches!(attr, NfImmediate::Data(_)))
            .unwrap()
        else {
            unreachable!();
        };
        let NfDataAttribute::Verdict(verdict_attrs) = data.value() else {
            panic!("expected verdict data");
        };
        assert!(
            verdict_attrs
                .contains(&NfVerdictAttribute::Chain("forward".to_string()))
        );

        let err = ExpressionList::new()
            .goto("")
            .expect_err("empty chain must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn masquerade_and_nat_expressions_are_built() {
        let masq = ExpressionList::new().masquerade();
        assert_eq!(expression_kinds(&masq), vec![Some("masq")]);
        assert_eq!(
            masq.as_slice()[0].data(),
            Some(&NfExpressions::Masq(vec![].into()))
        );

        let dnat = ExpressionList::new()
            .dnat("192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(
            expression_kinds(&dnat),
            vec![Some("immediate"), Some("nat")]
        );
        assert_eq!(
            dnat.as_slice()[1].data(),
            Some(&NfExpressions::Nat(
                vec![
                    NfNatAttribute::Type(NfNatType::Destination),
                    NfNatAttribute::Family(
                        netlink_packet_netfilter::NfProtoFamily::Ipv4
                    ),
                    NfNatAttribute::AddressMinRegister(NfRegister::Reg1),
                ]
                .into()
            ))
        );
    }

    #[test]
    fn ct_state_match_masks_and_compares_nonzero() {
        let list = ExpressionList::new()
            .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)
            .unwrap();
        assert_eq!(
            expression_kinds(&list),
            vec![Some("ct"), Some("bitwise"), Some("cmp")]
        );
        let NfExpressions::Ct(attrs) = list.as_slice()[0].data().unwrap()
        else {
            panic!("expected ct");
        };
        assert!(attrs.contains(&NfCtAttribute::Key(NfCtKey::State)));
        assert!(
            attrs.contains(&NfCtAttribute::DestinationRegister(
                NfRegister::Reg1
            ))
        );
        let NfExpressions::Bitwise(attrs) = list.as_slice()[1].data().unwrap()
        else {
            panic!("expected bitwise");
        };
        assert!(attrs.contains(&NfBitwise::Mask(NfNla::new(
            NfDataAttribute::Value(6u32.to_ne_bytes().to_vec())
        ))));
        let NfExpressions::Cmp(attrs) = list.as_slice()[2].data().unwrap()
        else {
            panic!("expected cmp");
        };
        assert!(attrs.contains(&NfCmp::Op(NfOperator::NotEqual)));
        assert!(attrs.contains(&NfCmp::Data(NfNla::new(
            NfDataAttribute::Value(vec![0; 4])
        ))));
    }

    #[test]
    fn ct_state_helpers_and_validation() {
        assert_eq!(
            CtState::from_bits(0b110),
            Some(CtState::ESTABLISHED | CtState::RELATED)
        );
        assert_eq!(CtState::from_bits(1 << 20), None);
        assert_eq!(CtState::from_bits_retain(1 << 20).bits(), 1 << 20);
        assert!(CtState::empty().is_empty());
        assert!(
            (CtState::ESTABLISHED | CtState::RELATED)
                .intersects(CtState::RELATED)
        );
        let err = ExpressionList::new()
            .match_ct_state(CtState::empty())
            .expect_err("empty state must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        assert_eq!(
            ExpressionList::new().match_ct_established_related().len(),
            3
        );
    }

    #[test]
    fn counter_and_log_helpers() {
        let list = ExpressionList::new()
            .counter()
            .counter_values(10, 2)
            .log()
            .log_prefix("prefix: ")
            .unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(
            list.as_slice()[0].data(),
            Some(&NfExpressions::Counter(vec![].into()))
        );
        assert_eq!(
            list.as_slice()[1].data(),
            Some(&NfExpressions::Counter(
                vec![
                    NfCounterAttribute::Bytes(10),
                    NfCounterAttribute::Packets(2),
                ]
                .into()
            ))
        );
        assert_eq!(
            list.as_slice()[3].data(),
            Some(&NfExpressions::Log(
                vec![NfLogAttribute::Prefix("prefix: ".to_string())].into()
            ))
        );
        let err = ExpressionList::new()
            .log_prefix(&"x".repeat(128))
            .expect_err("long log prefix must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn transport_port_matches_validate_ports() {
        let list = ExpressionList::new()
            .match_l4_proto(libc::IPPROTO_TCP as u8)
            .match_source_port(443)
            .unwrap()
            .match_destination_port(8443)
            .unwrap();
        assert_eq!(list.len(), 6);
        assert_eq!(expression_kinds(&list)[..2], [Some("meta"), Some("cmp")]);
        let err = ExpressionList::new()
            .match_source_port(0)
            .expect_err("zero port must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn generic_primitives_preserve_inputs_and_order() {
        let list = ExpressionList::new()
            .meta(NfMetaKey::Mark, NfRegister::Reg1)
            .cmp(
                NfRegister::Reg1,
                NfOperator::Equal,
                NfDataAttribute::Value(vec![1, 2, 3, 4]),
            )
            .bitwise(
                NfRegister::Reg1,
                NfRegister::Reg1,
                4,
                vec![0xff; 4],
                vec![0; 4],
            )
            .unwrap()
            .payload(NfPayloadBase::TransportHeader, 2, 2, NfRegister::Reg1)
            .unwrap()
            .ct(NfCtKey::State, NfRegister::Reg1, None)
            .immediate(NfRegister::Reg2, NfDataAttribute::Value(vec![1]))
            .push(NfExpressions::Counter(vec![].into()))
            .push_raw(NfExpression::from(NfExpressions::Log(vec![].into())));
        assert_eq!(
            expression_kinds(&list),
            vec![
                Some("meta"),
                Some("cmp"),
                Some("bitwise"),
                Some("payload"),
                Some("ct"),
                Some("immediate"),
                Some("counter"),
                Some("log"),
            ]
        );
        assert_eq!(list.as_slice().len(), 8);
        assert_eq!(ExpressionList::from(list.clone().into_expressions()), list);
    }

    #[test]
    fn bitwise_and_payload_validation() {
        let err = ExpressionList::new()
            .bitwise(
                NfRegister::Reg1,
                NfRegister::Reg1,
                4,
                vec![0; 3],
                vec![0; 4],
            )
            .expect_err("mask length mismatch must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        let err = ExpressionList::new()
            .bitwise(NfRegister::Reg1, NfRegister::Reg1, 0, vec![], vec![])
            .expect_err("zero length must fail");
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        assert!(
            ExpressionList::new()
                .payload(NfPayloadBase::NetworkHeader, 0, 256, NfRegister::Reg1)
                .is_err()
        );
        assert!(
            ExpressionList::new()
                .payload(
                    NfPayloadBase::NetworkHeader,
                    65536,
                    4,
                    NfRegister::Reg1
                )
                .is_err()
        );
    }
}
