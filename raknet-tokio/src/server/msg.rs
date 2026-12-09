use crate::session::RakSession;
use raknet::prelude::RakSession as RakSessionIntl;
use raknet::prelude::{Bytes, RakIpRange};
use std::time::Duration;
use tokio::sync::oneshot;

pub enum RakServerMsg {
    SetMessage(Bytes),
    SetMaxConnections(usize),
    Block(RakIpRange, Duration),
    Unblock(RakIpRange),
    Stop,
    Adopt(Box<RakSessionIntl>, oneshot::Sender<RakSession>),
}
