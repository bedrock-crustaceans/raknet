use crate::util::constants;
use bytes::Bytes;
use rand::random;
use std::time::Duration;

#[derive(Clone, Debug)]
/// Settings for a [`RakClient`](crate::prelude::RakClient) handshake.
pub struct RakClientConfig {
    /// UDP port the transport binds locally; `0` lets the OS choose. Default `0`. Not read by the sans-io client itself.
    pub local_port: u16,
    /// Identifier this client presents to the server. Default: random with the top bit forced set.
    pub guid: u64,
    /// RakNet protocol version offered in the handshake. Default `11`.
    pub protocol: u8,
    /// Smallest MTU in bytes the client will accept from the server; replies below this fail with `InvalidMtu`. Default `400`.
    pub min_mtu_size: u16,
    /// Largest MTU in bytes the client proposes and will negotiate. Default `1492`.
    pub max_mtu_size: u16,
    /// Total time allowed for the whole connect before it fails with `ConnectionFailed`. Default 10 s.
    pub conn_attempt_timeout: Duration,
    /// Delay between handshake retransmissions. Default 1 s.
    pub conn_attempt_interval: Duration,
    /// Maximum handshake packets sent before the connect fails with `ConnectionFailed`. Default `10`.
    pub conn_attempt_max: usize,
    /// How long a session may go without hearing from the peer before it closes with `Timeout`. Default 15 s.
    pub session_timeout: Duration,
    /// Bytes per second of new data each session may send; retransmissions are not limited. `None` leaves only congestion control. Default `None`.
    pub max_outgoing_bytes_per_second: Option<u64>,
    /// How long an unreliable message may wait in the send queue before it is dropped; `None` keeps it until sent. Default `None`.
    pub unreliable_timeout: Option<Duration>,
    /// Password sent with the connection request; a server expecting another one refuses with `InvalidPassword`. Default empty.
    pub password: Bytes,
}

impl Default for RakClientConfig {
    fn default() -> Self {
        Self {
            local_port: 0,
            min_mtu_size: constants::MIN_MTU_SIZE,
            max_mtu_size: constants::MAX_MTU_SIZE,
            protocol: constants::PROTOCOL,
            guid: random::<u64>() | (1 << 63),
            conn_attempt_timeout: constants::CONNECTION_ATTEMPT_TIMEOUT,
            conn_attempt_interval: constants::CONNECTION_ATTEMPT_INTERVAL,
            conn_attempt_max: constants::CONNECTION_ATTEMPT_MAX,
            password: Bytes::new(),
            unreliable_timeout: None,
            max_outgoing_bytes_per_second: None,
            session_timeout: constants::SESSION_TIMEOUT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_guid_is_negative_as_i64() {
        for _ in 0..256 {
            let guid = RakClientConfig::default().guid;
            assert!((guid as i64) < 0, "guid {guid:#x} has the sign bit clear");
        }
    }
}
