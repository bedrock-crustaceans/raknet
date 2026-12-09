use raknet::prelude::Bytes;
use raknet::prelude::{RakSendOptions, RakSessionError, RakSessionSnapshot, RakSessionStats};
use tokio::sync::oneshot::Sender;

pub enum RakSessionMsg {
    Send(Bytes, RakSendOptions, Sender<Result<(), RakSessionError>>),
    #[cfg(feature = "unchecked")]
    SendUnchecked(Bytes, RakSendOptions, Sender<Result<(), RakSessionError>>),
    Close(Sender<Result<(), RakSessionError>>),
    IsClosed(Sender<bool>),
    /// Capture the session's protocol state, leaving the live task running.
    Snapshot(Sender<RakSessionSnapshot>),
    Stats(Sender<RakSessionStats>),
}
