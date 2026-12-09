use crate::util::constants;
use bytes::Bytes;
use rand::random;
use std::time::Duration;

#[derive(Clone, Debug)]
/// Settings for a [`RakServer`](crate::prelude::RakServer).
pub struct RakServerConfig {
    /// Number of ordering channels each accepted session supports (ordered and sequenced frames on higher channels are dropped). Default `32`, which is also the hard ceiling.
    pub max_ordering_channels: i32,

    /// Identifier the server advertises in its replies. Default: random.
    pub guid: u64,
    /// RakNet protocol versions the server accepts; other versions get an incompatible protocol reply. Default `[11]`.
    pub protocols: Box<[u8]>,

    /// Maximum simultaneous sessions; further requests are answered with no free incoming connections. Default `10`. Changeable at runtime with `RakServerInput::SetMaxConnections`.
    pub max_connections: usize,
    /// Maximum simultaneous sessions from one IP address; `None` means unlimited. Default `None`.
    pub max_connections_per_ip: Option<usize>,

    /// Payload returned to unconnected pings. Default empty. Changeable at runtime with `RakServerInput::SetMessage`.
    pub message: Bytes,

    /// Smallest MTU in bytes a connection request may carry; smaller ones are refused. Default `400`.
    pub min_mtu_size: u16,
    /// Largest MTU in bytes the server accepts or offers. Default `1492`.
    pub max_mtu_size: u16,

    /// Maximum pre-connection datagrams accepted per IP address per second; excess is dropped. Default `120`.
    pub packet_limit: i32,
    /// Maximum pre-connection datagrams accepted from all addresses combined per second; excess is dropped. Default `100000`.
    pub total_packet_limit: i32,
    /// Sustained datagrams per second allowed from one connected address (token bucket, burst equal to the rate); exceeding it blocks that address for `block_duration`. `None` disables the limit. Default `Some(10000)`.
    pub online_packet_limit: Option<u32>,

    /// How long an address stays blocked after exceeding `online_packet_limit`. Default 10 s.
    pub block_duration: Duration,

    /// Whether the handshake uses a per-address cookie, and requests with a wrong or missing cookie are ignored. Clients built with RakNet's security support expect a public key alongside the cookie and cannot connect when this is on. Default `false`.
    pub cookies: bool,
    /// How long a session may go without hearing from the peer before it closes with `Timeout`. Default 15 s.
    pub session_timeout: Duration,
    /// Bytes per second of new data each session may send; retransmissions are not limited. `None` leaves only congestion control. Default `None`.
    pub max_outgoing_bytes_per_second: Option<u64>,
    /// How long an unreliable message may wait in the send queue before it is dropped; `None` keeps it until sent. Default `None`.
    pub unreliable_timeout: Option<Duration>,
    /// Password clients must send with their connection request, compared byte for byte; others are refused with an invalid password notice. Default empty.
    pub password: Bytes,
    /// Whether the port the client says it dialled must equal the server's bound port, else the request is refused. Default `false`.
    pub require_dialled_port: bool,
}

impl Default for RakServerConfig {
    fn default() -> RakServerConfig {
        Self {
            max_ordering_channels: constants::MAX_ORDERING_CHANNELS,

            guid: random(),
            protocols: Box::new([constants::PROTOCOL]),

            max_connections: 10,
            max_connections_per_ip: None,

            message: Bytes::new(),

            min_mtu_size: constants::MIN_MTU_SIZE,
            max_mtu_size: constants::MAX_MTU_SIZE,

            packet_limit: constants::PACKET_LIMIT,
            total_packet_limit: constants::TOTAL_PACKET_LIMIT,
            online_packet_limit: Some(constants::ONLINE_PACKET_LIMIT),

            block_duration: constants::BLOCK_DURATION,

            cookies: false,
            password: Bytes::new(),
            unreliable_timeout: None,
            max_outgoing_bytes_per_second: None,
            session_timeout: constants::SESSION_TIMEOUT,
            require_dialled_port: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialled_port_is_not_required_by_default() {
        assert!(!RakServerConfig::default().require_dialled_port);
    }
}
