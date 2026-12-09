//! RakNet client and server plugins for Bevy.
//!
//! [`RakServerPlugin`](server::RakServerPlugin) and [`RakClientPlugin`](client::RakClientPlugin)
//! drive a [`RakServer`](server::RakServer) or [`RakClient`](client::RakClient) resource in
//! `PreUpdate`. The sessions run on a sans-io core over non-blocking UDP sockets, with no async
//! runtime and no background threads. Systems in `Update` see the events and messages of the
//! current frame.
//!
//! ```no_run
//! use bevy_app::{ScheduleRunnerPlugin, prelude::*};
//! use bevy_ecs::prelude::*;
//! use bevy_raknet::prelude::*;
//! use std::time::Duration;
//!
//! fn echo(mut server: ResMut<RakServer>) {
//!     while let Some((id, packet)) = server.recv() {
//!         let _ = server.send(id, packet, RakReliability::ReliableOrdered, RakPriority::Immediate);
//!     }
//! }
//!
//! # fn main() -> std::io::Result<()> {
//! App::new()
//!     .add_plugins((ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)), RakServerPlugin))
//!     .insert_resource(RakServer::new("127.0.0.1:7777".parse().unwrap(), |_| {})?)
//!     .add_systems(Update, echo)
//!     .run();
//! # Ok(())
//! # }
//! ```
//!
//! As in RakNet, the first byte of a message is its id, and ids `0x00..=0x85` are reserved for
//! RakNet itself. Sending an empty message or one that starts with a reserved id fails with
//! [`RakSessionError::EmptyMessage`](prelude::RakSessionError::EmptyMessage) or
//! [`RakSessionError::ReservedPacketId`](prelude::RakSessionError::ReservedPacketId).

#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

/// The client plugin, resource and events.
pub mod client;
/// The server plugin, resource and events.
pub mod server;
mod socket;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// The plugins, resources and events, with the RakNet types they use.
pub mod prelude {
    pub use crate::client::{RakClient, RakClientEvent, RakClientPlugin, RakClientSet};
    pub use crate::server::{RakServer, RakServerEvent, RakServerPlugin, RakServerSet};
    pub use raknet::prelude::{
        Bytes, RakClientConfig, RakClientError, RakDisconnectReason, RakIpRange, RakPriority,
        RakReceipt, RakReliability, RakSendOptions, RakServerConfig, RakSessionError, RakSessionId,
        RakSessionStats,
    };
}
