use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use thiserror::Error;

const MAX_PATTERN_LEN: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// A set of IP addresses to ban, in one of two forms:
///
/// - A network: an address and how many of its leading bits must match, as in `192.168.0.0/16`.
///   A single address converts into a network covering only itself.
/// - A RakNet ban pattern, as in `192.168.*`: an address whose text starts with everything
///   before the `*` and continues past it. Like RakNet, `1.2.3.1*` covers `1.2.3.10` to
///   `1.2.3.19` and `1.2.3.100` to `1.2.3.199` but not `1.2.3.1`, and addresses whose text is
///   longer than 15 characters, which includes most IPv6 addresses, are never covered.
pub struct RakIpRange(Kind);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    Network {
        addr: IpAddr,
        prefix: u8,
    },
    Pattern {
        text: [u8; MAX_PATTERN_LEN],
        len: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
/// Why a [`RakIpRange`] could not be built.
pub enum RakIpRangeError {
    #[error("invalid address")]
    /// The text is neither an address, a network nor a ban pattern.
    InvalidAddress,
    #[error("invalid prefix length")]
    /// The prefix length is not a number.
    InvalidPrefix,
    #[error("prefix length {0} exceeds the address length")]
    /// The prefix length is above 32 for IPv4 or 128 for IPv6.
    PrefixExceeded(u8),
    #[error("ban pattern length {0} exceeds 15 characters")]
    /// A ban pattern is longer than the 15 characters RakNet accepts.
    PatternLengthExceeded(usize),
}

impl RakIpRange {
    /// The addresses sharing the first `prefix` bits with `addr`. IPv4-mapped IPv6 networks are
    /// stored as IPv4.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, RakIpRangeError> {
        let (addr, prefix) = match (addr, addr.to_canonical()) {
            (IpAddr::V6(_), IpAddr::V4(v4)) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
            _ => (addr, prefix),
        };
        let bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > bits {
            return Err(RakIpRangeError::PrefixExceeded(prefix));
        }
        let addr = match addr {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & mask_v4(prefix))),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask_v6(prefix))),
        };
        Ok(Self(Kind::Network { addr, prefix }))
    }

    /// A RakNet ban pattern such as `192.168.*`. Only the text before the first `*` matters.
    pub fn pattern(pattern: &str) -> Result<Self, RakIpRangeError> {
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(RakIpRangeError::PatternLengthExceeded(pattern.len()));
        }
        let Some((head, _)) = pattern.split_once('*') else {
            return Err(RakIpRangeError::InvalidAddress);
        };
        if !head
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
        {
            return Err(RakIpRangeError::InvalidAddress);
        }
        let mut text = [0; MAX_PATTERN_LEN];
        text[..head.len()].copy_from_slice(head.to_ascii_lowercase().as_bytes());
        Ok(Self(Kind::Pattern {
            text,
            len: head.len() as u8,
        }))
    }

    /// The address when the range covers exactly one.
    pub fn single(&self) -> Option<IpAddr> {
        match self.0 {
            Kind::Network {
                addr: IpAddr::V4(v4),
                prefix: 32,
            } => Some(IpAddr::V4(v4)),
            Kind::Network {
                addr: IpAddr::V6(v6),
                prefix: 128,
            } => Some(IpAddr::V6(v6)),
            _ => None,
        }
    }

    /// Whether `ip` falls in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match self.0 {
            Kind::Network { addr, prefix } => match (addr, ip) {
                (IpAddr::V4(range), IpAddr::V4(ip)) => {
                    ip.to_bits() & mask_v4(prefix) == range.to_bits()
                }
                (IpAddr::V6(range), IpAddr::V6(ip)) => {
                    ip.to_bits() & mask_v6(prefix) == range.to_bits()
                }
                _ => false,
            },
            Kind::Pattern { text, len } => {
                let head = &text[..len as usize];
                let ip = ip.to_string();
                ip.len() <= MAX_PATTERN_LEN
                    && ip.len() > head.len()
                    && ip.as_bytes().starts_with(head)
            }
        }
    }
}

fn mask_v4(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0)
}

fn mask_v6(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0)
}

impl From<IpAddr> for RakIpRange {
    fn from(addr: IpAddr) -> Self {
        let addr = addr.to_canonical();
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self(Kind::Network { addr, prefix })
    }
}

impl From<Ipv4Addr> for RakIpRange {
    fn from(addr: Ipv4Addr) -> Self {
        IpAddr::V4(addr).into()
    }
}

impl From<Ipv6Addr> for RakIpRange {
    fn from(addr: Ipv6Addr) -> Self {
        IpAddr::V6(addr).into()
    }
}

impl FromStr for RakIpRange {
    type Err = RakIpRangeError;

    /// Parses `addr/prefix`, a RakNet ban pattern containing `*`, or a bare address as a range
    /// of one.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.contains('*') {
            return Self::pattern(s);
        }
        match s.split_once('/') {
            Some((addr, prefix)) => {
                let addr = addr.parse().map_err(|_| RakIpRangeError::InvalidAddress)?;
                let prefix = prefix.parse().map_err(|_| RakIpRangeError::InvalidPrefix)?;
                Self::new(addr, prefix)
            }
            None => s
                .parse::<IpAddr>()
                .map(Self::from)
                .map_err(|_| RakIpRangeError::InvalidAddress),
        }
    }
}

impl fmt::Display for RakIpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Kind::Network { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Kind::Pattern { text, len } => {
                let head = std::str::from_utf8(&text[..len as usize]).map_err(|_| fmt::Error)?;
                write!(f, "{head}*")
            }
        }
    }
}
