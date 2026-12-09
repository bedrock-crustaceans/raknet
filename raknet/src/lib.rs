#![cfg_attr(docsrs, feature(doc_cfg))]

mod client;
mod protocol;
mod sans;
mod server;
mod session;
mod types;
mod util;

pub use bytes;

pub mod prelude {
    pub use crate::client::{
        RakClient, config::RakClientConfig, error::RakClientError, input::RakClientInput,
        output::RakClientOutput,
    };
    pub use crate::sans::Sans;
    pub use crate::server::{
        RakServer, config::RakServerConfig, error::RakServerError, input::RakServerInput,
        output::RakServerOutput,
    };
    pub use crate::session::{
        RakSession, RakSessionId, RakSessionSnapshot,
        config::RakSessionConfig,
        error::RakSessionError,
        input::RakSessionInput,
        output::{RakDisconnectReason, RakReceipt, RakSessionOutput},
        state::RakSessionState,
        stats::RakSessionStats,
    };
    pub use crate::types::*;
    pub use crate::util::constants;
    pub use bytes::Bytes;
}
