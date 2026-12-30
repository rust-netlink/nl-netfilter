// SPDX-License-Identifier: MIT

use netlink_packet_netfilter::{
    NfNlaList, NfProtoFamily,
    nftables::{
        NfChainAttribute, NfChainFlags, NfChainMessage, NfCounterAttribute,
        NfHook, NfHookNumber, NfInetHookNumber, NfVerdict,
    },
};

use crate::{
    NftablesError,
    util::{
        validate_family, validate_ifname, validate_name, validate_user_data,
    },
};

/// Counter pair for a base chain (`NFTA_CHAIN_COUNTERS`).
///
/// The kernel requires both byte and packet counters.
///
/// # Example
///
/// ```
/// use nl_netfilter::NftChainCounters;
///
/// let counters = NftChainCounters::new(1024, 10);
/// assert_eq!(counters.bytes, 1024);
/// assert_eq!(counters.packets, 10);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftChainCounters {
    /// Initial byte counter.
    pub bytes: u64,
    /// Initial packet counter.
    pub packets: u64,
}

impl NftChainCounters {
    /// Create a chain counter pair.
    pub const fn new(bytes: u64, packets: u64) -> Self {
        Self { bytes, packets }
    }
}

/// Base chain hook specification.
///
/// The hook number family must match the table family of the chain; see
/// [`NftChain::build_message`].
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftChainHook,
///     packet_netfilter::nftables::NfInetHookNumber,
/// };
///
/// let hook = NftChainHook::new(NfInetHookNumber::Forward, 0);
/// assert_eq!(hook.priority, 0);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftChainHook {
    /// Hook number and family.
    pub number: NfHookNumber,
    /// Hook priority; lower values run earlier.
    pub priority: i32,
}

impl NftChainHook {
    /// Create a hook specification for `number` at `priority`.
    pub fn new(number: impl Into<NfHookNumber>, priority: i32) -> Self {
        Self {
            number: number.into(),
            priority,
        }
    }
}

/// Configuration and selector for an nftables chain.
///
/// Regular chains leave [`NftChain::hook`] unset. Base chains set a hook,
/// optionally a chain type (`filter`, `nat`, `route`, ...), policy, device
/// (for `netdev` or `inet` ingress chains), flags, counters, and user data.
///
/// # Example
///
/// ```
/// use nl_netfilter::{
///     NftChain, NftChainHook,
///     packet_netfilter::{
///         NfProtoFamily,
///         nftables::{NfInetHookNumber, NfVerdict},
///     },
/// };
///
/// let chain = NftChain::new(NfProtoFamily::Inet, "example", "forward")
///     .chain_type("filter")
///     .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
///     .policy(NfVerdict::Accept);
///
/// assert!(chain.build_message().is_ok());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NftChain {
    /// Protocol family of the table containing the chain.
    pub family: NfProtoFamily,
    /// Name of the table containing the chain.
    pub table: String,
    /// Chain name.
    pub name: String,
    /// Base chain type such as `"filter"`, `"nat"`, or `"route"`.
    pub chain_type: Option<String>,
    /// Base chain hook specification.
    pub hook: Option<NftChainHook>,
    /// Base chain policy.
    pub policy: Option<NfVerdict>,
    /// Base chain netdevice selector.
    pub device: Option<String>,
    /// Chain flags.
    pub flags: NfChainFlags,
    /// Base chain counters.
    pub counters: Option<NftChainCounters>,
    /// Transaction-local chain ID.
    pub id: Option<u32>,
    /// Numeric chain handle.
    pub handle: Option<u64>,
    /// Optional user data, at most 256 bytes.
    pub user_data: Option<Vec<u8>>,
}

impl NftChain {
    /// Create a regular chain configuration.
    pub fn new(
        family: NfProtoFamily,
        table: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            family,
            table: table.into(),
            name: name.into(),
            chain_type: None,
            hook: None,
            policy: None,
            device: None,
            flags: NfChainFlags::default(),
            counters: None,
            id: None,
            handle: None,
            user_data: None,
        }
    }

    /// Set the base chain type, for example `"filter"` or `"nat"`.
    pub fn chain_type(mut self, chain_type: impl Into<String>) -> Self {
        self.chain_type = Some(chain_type.into());
        self
    }

    /// Set the base chain hook specification.
    pub fn hook(mut self, hook: NftChainHook) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Set the base chain policy.
    ///
    /// Only [`NfVerdict::Accept`] and [`NfVerdict::Drop`] are accepted by the
    /// kernel for base chains.
    pub fn policy(mut self, policy: NfVerdict) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Bind a base chain to a netdevice name.
    ///
    /// Only `netdev` chains and `inet` ingress chains support a device.
    pub fn device(mut self, device: impl Into<String>) -> Self {
        self.device = Some(device.into());
        self
    }

    /// Set the chain flags.
    pub fn flags(mut self, flags: NfChainFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set initial base chain counters.
    pub fn counters(mut self, bytes: u64, packets: u64) -> Self {
        self.counters = Some(NftChainCounters::new(bytes, packets));
        self
    }

    /// Set the transaction-local chain ID (`NFTA_CHAIN_ID`).
    pub fn id(mut self, id: u32) -> Self {
        self.id = Some(id);
        self
    }

    /// Set the numeric chain handle (`NFTA_CHAIN_HANDLE`).
    pub fn handle(mut self, handle: u64) -> Self {
        self.handle = Some(handle);
        self
    }

    /// Attach user data to the chain.
    pub fn user_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.user_data = Some(data.into());
        self
    }

    /// Validate the configuration and build a `NEWCHAIN` message body.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] for invalid names, user
    /// data, hook/family mismatches, or attributes that require a base chain.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftChain, packet_netfilter::NfProtoFamily};
    ///
    /// let body = NftChain::new(NfProtoFamily::Inet, "example", "forward")
    ///     .build_message()
    ///     .unwrap();
    /// assert!(!body.attributes.is_empty());
    /// ```
    pub fn build_message(&self) -> Result<NfChainMessage, NftablesError> {
        validate_family(self.family)?;
        validate_name("chain table name", &self.table)?;
        validate_name("chain name", &self.name)?;
        if let Some(data) = &self.user_data {
            validate_user_data("chain user data", data)?;
        }
        if let Some(chain_type) = &self.chain_type {
            validate_name("chain type", chain_type)?;
        }
        if let Some(policy) = &self.policy {
            if self.hook.is_none() {
                return Err(invalid_input(
                    "chain policy requires a base chain hook",
                ));
            }
            if !matches!(policy, NfVerdict::Accept | NfVerdict::Drop) {
                return Err(invalid_input(format!(
                    "unsupported base chain policy `{policy:?}`"
                )));
            }
        }
        if self.device.is_some() && self.hook.is_none() {
            return Err(invalid_input(
                "chain device requires a base chain hook",
            ));
        }
        if self.chain_type.is_some() && self.hook.is_none() {
            return Err(invalid_input("chain type requires a base chain hook"));
        }
        if self.counters.is_some() && self.hook.is_none() {
            return Err(invalid_input(
                "chain counters require a base chain hook",
            ));
        }

        let mut attributes = vec![
            NfChainAttribute::Table(self.table.clone()),
            NfChainAttribute::Name(self.name.clone()),
        ];
        if let Some(handle) = self.handle {
            attributes.push(NfChainAttribute::Handle(handle));
        }
        if let Some(policy) = &self.policy {
            attributes.push(NfChainAttribute::Policy(*policy));
        }
        if let Some(chain_type) = &self.chain_type {
            attributes.push(NfChainAttribute::Type(chain_type.clone()));
        }
        if let Some(hook) = &self.hook {
            self.validate_hook(hook)?;
            let mut hook_attributes = vec![
                NfHook::Number(hook.number),
                NfHook::Priority(hook.priority),
            ];
            if let Some(device) = &self.device {
                validate_ifname("hook device name", device)?;
                hook_attributes.push(NfHook::NetDeviceName(device.clone()));
            }
            attributes
                .push(NfChainAttribute::Hook(NfNlaList::from(hook_attributes)));
        }
        if !self.flags.is_empty() {
            if self.hook.is_none() && self.flags.contains(NfChainFlags::Base) {
                return Err(invalid_input(
                    "NFT_CHAIN_BASE requires a base chain hook",
                ));
            }
            if self.flags.contains(NfChainFlags::HwOffload)
                && self.device.is_none()
            {
                return Err(invalid_input(
                    "hardware offload requires a hook device",
                ));
            }
            attributes.push(NfChainAttribute::Flags(self.flags));
        }
        if let Some(counters) = &self.counters {
            attributes.push(NfChainAttribute::Counter(NfNlaList::from(vec![
                NfCounterAttribute::Bytes(counters.bytes),
                NfCounterAttribute::Packets(counters.packets),
            ])));
        }
        if let Some(id) = self.id {
            attributes.push(NfChainAttribute::Id(id));
        }
        if let Some(data) = &self.user_data {
            attributes.push(NfChainAttribute::UserData(data.clone()));
        }
        let mut message = NfChainMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }

    fn validate_hook(&self, hook: &NftChainHook) -> Result<(), NftablesError> {
        let compatible = matches!(
            (self.family, hook.number),
            (
                NfProtoFamily::Inet | NfProtoFamily::Ipv4 | NfProtoFamily::Ipv6,
                NfHookNumber::Inet(_),
            ) | (NfProtoFamily::NetDev, NfHookNumber::Dev(_))
                | (NfProtoFamily::Bridge, NfHookNumber::Bridge(_))
                | (NfProtoFamily::Arp, NfHookNumber::Arp(_))
        );
        if !compatible {
            return Err(invalid_input(format!(
                "hook `{:?}` is not valid for family `{:?}`",
                hook.number, self.family
            )));
        }
        if let Some(device) = &self.device {
            let supports_device = matches!(self.family, NfProtoFamily::NetDev)
                || (matches!(self.family, NfProtoFamily::Inet)
                    && matches!(
                        hook.number,
                        NfHookNumber::Inet(NfInetHookNumber::Ingress)
                    ));
            if !supports_device {
                return Err(invalid_input(
                    "hook device is only supported by netdev chains and inet \
                     ingress chains",
                ));
            }
            validate_ifname("hook device name", device)?;
        }
        Ok(())
    }

    /// Validate the selector and build a message body for GET or DELETE
    /// chain requests.
    ///
    /// # Example
    ///
    /// ```
    /// use nl_netfilter::{NftChain, packet_netfilter::NfProtoFamily};
    ///
    /// let selector = NftChain::new(NfProtoFamily::Inet, "example", "forward")
    ///     .build_selector()
    ///     .unwrap();
    /// assert_eq!(selector.attributes.len(), 2);
    /// ```
    pub fn build_selector(&self) -> Result<NfChainMessage, NftablesError> {
        validate_family(self.family)?;
        validate_name("chain table name", &self.table)?;
        validate_name("chain name", &self.name)?;
        let mut attributes = vec![
            NfChainAttribute::Table(self.table.clone()),
            NfChainAttribute::Name(self.name.clone()),
        ];
        if let Some(handle) = self.handle {
            attributes.push(NfChainAttribute::Handle(handle));
        }
        let mut message = NfChainMessage::default();
        message.attributes = NfNlaList::from(attributes);
        Ok(message)
    }
}

fn invalid_input(msg: impl Into<String>) -> NftablesError {
    NftablesError::invalid_input(msg)
}

#[cfg(test)]
mod tests {
    use netlink_packet_netfilter::nftables::{
        NfArpHookNumber, NfDevHookNumber, NfInetHookNumber,
    };

    use super::*;

    #[test]
    fn base_chain_emits_hook_and_policy_in_capture_order() {
        let chain = NftChain::new(NfProtoFamily::Ipv6, "foo_table", "hookin")
            .chain_type("filter")
            .hook(NftChainHook::new(NfInetHookNumber::PreRouting, -300))
            .policy(NfVerdict::Accept);
        let body = chain.build_message().unwrap();
        let kinds: Vec<&NfChainAttribute> = body.attributes.iter().collect();
        assert!(matches!(kinds[0], NfChainAttribute::Table(_)));
        assert!(matches!(kinds[1], NfChainAttribute::Name(_)));
        assert!(matches!(kinds[2], NfChainAttribute::Policy(_)));
        assert!(matches!(kinds[3], NfChainAttribute::Type(_)));
        assert!(matches!(kinds[4], NfChainAttribute::Hook(_)));
    }

    #[test]
    fn family_hook_pairs_are_validated() {
        let cases = [
            (
                NfProtoFamily::Inet,
                NfHookNumber::from(NfDevHookNumber::Ingress),
            ),
            (
                NfProtoFamily::NetDev,
                NfHookNumber::from(NfInetHookNumber::Forward),
            ),
            (
                NfProtoFamily::Bridge,
                NfHookNumber::from(NfArpHookNumber::In),
            ),
            (
                NfProtoFamily::Arp,
                NfHookNumber::from(NfDevHookNumber::Egress),
            ),
        ];
        for (family, number) in cases {
            let err = NftChain::new(family, "table", "chain")
                .hook(NftChainHook::new(number, 0))
                .build_message()
                .expect_err("mismatched hook must fail");
            assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        }

        for (family, number) in [
            (
                NfProtoFamily::Inet,
                NfHookNumber::from(NfInetHookNumber::Forward),
            ),
            (
                NfProtoFamily::NetDev,
                NfHookNumber::from(NfDevHookNumber::Ingress),
            ),
        ] {
            assert!(
                NftChain::new(family, "table", "chain")
                    .hook(NftChainHook::new(number, 0))
                    .build_message()
                    .is_ok()
            );
        }
    }

    #[test]
    fn device_validation() {
        assert!(
            NftChain::new(NfProtoFamily::Ipv4, "t", "c")
                .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
                .device("eth0")
                .build_message()
                .is_err()
        );
        assert!(
            NftChain::new(NfProtoFamily::NetDev, "t", "c")
                .hook(NftChainHook::new(NfDevHookNumber::Ingress, 0))
                .device("eth0")
                .build_message()
                .is_ok()
        );
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .hook(NftChainHook::new(NfInetHookNumber::Ingress, 0))
                .device("eth0")
                .build_message()
                .is_ok()
        );
        assert!(
            NftChain::new(NfProtoFamily::NetDev, "t", "c")
                .hook(NftChainHook::new(NfDevHookNumber::Ingress, 0))
                .device("")
                .build_message()
                .is_err()
        );
    }

    #[test]
    fn base_only_attributes_are_validated() {
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .policy(NfVerdict::Accept)
                .build_message()
                .is_err()
        );
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .chain_type("filter")
                .build_message()
                .is_err()
        );
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .counters(1, 2)
                .build_message()
                .is_err()
        );
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
                .policy(NfVerdict::Jump)
                .build_message()
                .is_err()
        );
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .hook(NftChainHook::new(NfInetHookNumber::Forward, 0))
                .counters(10, 2)
                .user_data(vec![1, 2])
                .build_message()
                .is_ok()
        );
    }

    #[test]
    fn names_and_user_data_are_validated() {
        for name in ["", "x\0y", &"a".repeat(256)] {
            assert!(
                NftChain::new(NfProtoFamily::Inet, "t", name)
                    .build_message()
                    .is_err()
            );
            assert!(
                NftChain::new(NfProtoFamily::Inet, name, "c")
                    .build_message()
                    .is_err()
            );
        }
        assert!(
            NftChain::new(NfProtoFamily::Inet, "t", "c")
                .user_data(vec![0; 257])
                .build_message()
                .is_err()
        );
    }
}
