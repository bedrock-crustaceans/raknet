pub mod command;

use crate::session::command::RakSessionMsg;
use raknet::prelude::{RakSession as RakSessionIntl, *};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{
    Receiver, Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel,
};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep};
use tracing::debug;

const SESSION_QUEUE_CAPACITY: usize = 4096;

pub struct RakSession {
    pub(crate) msg_tx: UnboundedSender<RakSessionMsg>,
    pub(crate) buf_rx: Receiver<Bytes>,
    pub(crate) receipt_rx: UnboundedReceiver<RakReceipt>,
    pub(crate) addr: SocketAddr,
    pub(crate) max_message_len: usize,
}

impl RakSession {
    pub(crate) fn spawn(
        session: RakSessionIntl,
        datagram_tx: UnboundedSender<(Bytes, SocketAddr)>,
        disconnect_tx: UnboundedSender<RakSessionId>,
    ) -> (Self, Sender<RakSessionInput>) {
        let (msg_tx, msg_rx) = unbounded_channel();
        let (buf_tx, buf_rx) = channel(SESSION_QUEUE_CAPACITY);
        let (receipt_tx, receipt_rx) = unbounded_channel();
        let (tx, rx) = channel(SESSION_QUEUE_CAPACITY);

        let addr = session.addr;
        let id = session.id;
        let max_message_len = session.max_message_len();

        tokio::spawn(async move {
            let mut msg_rx = msg_rx;
            let mut rx = rx;
            let mut session = session;

            let timer = sleep(Duration::ZERO);
            tokio::pin!(timer);

            let mut handle_dropped = false;

            loop {
                tokio::select! {
                    msg = msg_rx.recv(), if !handle_dropped => {
                        if let Some(msg) = msg {
                        match msg {
                            RakSessionMsg::Send(buf, options, sender) => {
                                let now = SystemTime::now();

                                let res = session.handle(RakSessionInput::Send(buf, options, now));
                                let _ = sender.send(res);
                            }
                            #[cfg(feature = "unchecked")]
                            RakSessionMsg::SendUnchecked(buf, options, sender) => {
                                let now = SystemTime::now();

                                let res = session.handle(RakSessionInput::SendUnchecked(buf, options, now));
                                let _ = sender.send(res);
                            }
                            RakSessionMsg::Close(sender) => {
                                let now = SystemTime::now();

                                let res = session.handle(RakSessionInput::Disconnect(now));
                                let _ = sender.send(res);
                            }
                            RakSessionMsg::IsClosed(sender) => {
                                let closed = !matches!(session.get_state(), RakSessionState::Connected);
                                let _ = sender.send(closed);
                            },
                            RakSessionMsg::Snapshot(sender) => {
                                let _ = sender.send(session.snapshot());
                            },
                            RakSessionMsg::Stats(sender) => {
                                let _ = sender.send(session.stats(SystemTime::now()));
                            },
                        }
                        } else {
                            handle_dropped = true;
                            let _ = session.handle(RakSessionInput::Disconnect(SystemTime::now()));
                        }
                    }
                    recv = rx.recv() => match recv {
                        Some(recv) => {
                            let _ = session.handle(recv);
                        }
                        None => {
                            let _ = session.handle(RakSessionInput::DisconnectNow(SystemTime::now()));
                        }
                    },
                    _ = &mut timer => {
                        let now = SystemTime::now();

                        let _ = session.handle(RakSessionInput::Update(now));
                    }
                }

                while let Some(out) = session.poll() {
                    match out {
                        RakSessionOutput::Wait(when) => timer.as_mut().reset(Instant::now() + when),
                        RakSessionOutput::Datagram(buf, addr) => {
                            let _ = datagram_tx.send((buf, addr));
                        }
                        RakSessionOutput::Packet(buf) => {
                            if buf.is_empty() {
                                continue;
                            }

                            match buf_tx.try_send(buf) {
                                Err(TrySendError::Full(_)) => {
                                    debug!(
                                        "closing session with {addr}, its packets are not being read"
                                    );
                                    let _ = session
                                        .handle(RakSessionInput::DisconnectNow(SystemTime::now()));
                                }
                                Err(TrySendError::Closed(_)) if !handle_dropped => {
                                    handle_dropped = true;
                                    let _ = session
                                        .handle(RakSessionInput::Disconnect(SystemTime::now()));
                                }
                                _ => {}
                            }
                        }
                        RakSessionOutput::Receipt(receipt) => {
                            let _ = receipt_tx.send(receipt);
                        }
                        RakSessionOutput::Disconnected(..) => {
                            let _ = disconnect_tx.send(id);
                            return;
                        }
                    }
                }
            }
        });

        (
            Self {
                msg_tx,
                buf_rx,
                receipt_rx,
                addr,
                max_message_len,
            },
            tx,
        )
    }

    /// Waits for the next message. Returns `Closed` once the session has closed and every
    /// message has been read.
    pub async fn recv(&mut self) -> Result<Bytes, RakSessionError> {
        self.buf_rx.recv().await.ok_or(RakSessionError::Closed)
    }

    /// Waits for the outcome of the next message sent with a receipt id. Returns `None` once the
    /// session has closed and every outcome has been read.
    pub async fn recv_receipt(&mut self) -> Option<RakReceipt> {
        self.receipt_rx.recv().await
    }

    /// Queues a message on channel `0`. Its first byte is its id, and ids `0x00..=0x85` are
    /// reserved for RakNet.
    pub async fn send<T>(
        &self,
        buf: T,
        reliability: RakReliability,
        priority: RakPriority,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        self.send_with(buf, RakSendOptions::new(reliability, priority))
            .await
    }

    /// Queues a message with explicit [`RakSendOptions`], such as an ordering channel.
    pub async fn send_with<T>(&self, buf: T, options: RakSendOptions) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let (tx, rx) = oneshot::channel();

        self.msg_tx
            .send(RakSessionMsg::Send(buf.into(), options, tx))
            .map_err(|_| RakSessionError::Closed)?;
        rx.await.map_err(|_| RakSessionError::Closed)?
    }

    /// Like [`send`](Self::send), but skips the reserved id check (`0x00..=0x85`).
    #[cfg(feature = "unchecked")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unchecked")))]
    pub async fn send_unchecked<T>(
        &self,
        buf: T,
        options: RakSendOptions,
    ) -> Result<(), RakSessionError>
    where
        T: Into<Bytes>,
    {
        let (tx, rx) = oneshot::channel();

        self.msg_tx
            .send(RakSessionMsg::SendUnchecked(buf.into(), options, tx))
            .map_err(|_| RakSessionError::Closed)?;
        rx.await.map_err(|_| RakSessionError::Closed)?
    }

    pub async fn close(&self) -> Result<(), RakSessionError> {
        let (tx, rx) = oneshot::channel();

        self.msg_tx
            .send(RakSessionMsg::Close(tx))
            .map_err(|_| RakSessionError::Closed)?;
        rx.await.map_err(|_| RakSessionError::Closed)?
    }

    pub async fn is_closed(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.msg_tx.send(RakSessionMsg::IsClosed(tx));
        rx.await.unwrap_or(true)
    }

    pub fn get_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn max_message_len(&self) -> usize {
        self.max_message_len
    }

    /// Captures this session's protocol state for [`crate::server::RakServer::adopt`].
    ///
    /// The live task keeps running - shutting it down once the target has taken over is
    /// the caller's job, or the two copies diverge.
    pub async fn snapshot(&self) -> Result<RakSessionSnapshot, RakSessionError> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .send(RakSessionMsg::Snapshot(tx))
            .map_err(|_| RakSessionError::Closed)?;
        rx.await.map_err(|_| RakSessionError::Closed)
    }

    /// Traffic and latency figures for this session.
    pub async fn stats(&self) -> Result<RakSessionStats, RakSessionError> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .send(RakSessionMsg::Stats(tx))
            .map_err(|_| RakSessionError::Closed)?;
        rx.await.map_err(|_| RakSessionError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn max_message_len_comes_from_the_session_config() {
        let session = RakSessionIntl::new(
            RakSessionId(0),
            "127.0.0.1:19132".parse().unwrap(),
            0,
            1492,
            |conf| conf.max_queued_bytes = 1 << 19,
        );
        let (datagram_tx, _datagram_rx) = unbounded_channel();
        let (disconnect_tx, _disconnect_rx) = unbounded_channel();

        let (session, _input_tx) = RakSession::spawn(session, datagram_tx, disconnect_tx);

        assert_eq!(session.max_message_len(), 1 << 19);
    }

    #[tokio::test]
    async fn dropping_the_handle_closes_the_session() {
        let session = RakSessionIntl::new(
            RakSessionId(3),
            "127.0.0.1:3".parse().unwrap(),
            0,
            1492,
            |_| {},
        );
        let (datagram_tx, _datagram_rx) = unbounded_channel();
        let (disconnect_tx, mut disconnect_rx) = unbounded_channel();
        let (handle, _input_tx) = RakSession::spawn(session, datagram_tx, disconnect_tx);

        drop(handle);

        let closed = tokio::time::timeout(Duration::from_secs(10), disconnect_rx.recv()).await;
        assert!(matches!(closed, Ok(Some(RakSessionId(3)))));
    }

    #[tokio::test]
    async fn receipts_and_stats_reach_the_handle() {
        let local = RakSessionIntl::new(
            RakSessionId(5),
            "127.0.0.1:1".parse().unwrap(),
            0,
            1492,
            |_| {},
        );
        let mut peer = RakSessionIntl::new(
            RakSessionId(6),
            "127.0.0.1:2".parse().unwrap(),
            1,
            1492,
            |_| {},
        );
        let (datagram_tx, mut datagram_rx) = unbounded_channel();
        let (disconnect_tx, _disconnect_rx) = unbounded_channel();
        let (mut session, input_tx) = RakSession::spawn(local, datagram_tx, disconnect_tx);

        session
            .send_with(
                Bytes::from_static(&[0xFE, 1]),
                RakSendOptions::new(RakReliability::Reliable, RakPriority::Immediate).receipt(9),
            )
            .await
            .unwrap();

        let (datagram, _) = tokio::time::timeout(Duration::from_secs(5), datagram_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let now = SystemTime::now();
        peer.handle(RakSessionInput::Datagram(datagram, now))
            .unwrap();
        peer.tick(now).unwrap();
        while let Some(out) = peer.poll() {
            if let RakSessionOutput::Datagram(buf, _) = out {
                input_tx
                    .send(RakSessionInput::Datagram(buf, now))
                    .await
                    .unwrap();
            }
        }

        let receipt = tokio::time::timeout(Duration::from_secs(5), session.recv_receipt()).await;
        assert_eq!(receipt, Ok(Some(RakReceipt::Acked(9))));

        let stats = session.stats().await.unwrap();
        assert_eq!(stats.messages_sent, 1);
        assert!(stats.bytes_sent > 0);
        assert!(stats.bytes_received > 0);
    }

    #[tokio::test]
    async fn a_session_whose_packets_are_never_read_is_closed() {
        let local = RakSessionIntl::new(
            RakSessionId(7),
            "127.0.0.1:1".parse().unwrap(),
            0,
            1492,
            |_| {},
        );
        let mut peer = RakSessionIntl::new(
            RakSessionId(8),
            "127.0.0.1:2".parse().unwrap(),
            1,
            1492,
            |_| {},
        );
        let (datagram_tx, _datagram_rx) = unbounded_channel();
        let (disconnect_tx, mut disconnect_rx) = unbounded_channel();
        let (_session, input_tx) = RakSession::spawn(local, datagram_tx, disconnect_tx);

        let now = SystemTime::now();
        for _ in 0..SESSION_QUEUE_CAPACITY + 64 {
            peer.handle(RakSessionInput::Send(
                Bytes::from_static(&[0xFE, 1]),
                RakSendOptions::new(RakReliability::Unreliable, RakPriority::Immediate),
                now,
            ))
            .unwrap();
            while let Some(out) = peer.poll() {
                if let RakSessionOutput::Datagram(buf, _) = out
                    && input_tx
                        .send(RakSessionInput::Datagram(buf, now))
                        .await
                        .is_err()
                {
                    break;
                }
            }
        }

        let closed = tokio::time::timeout(Duration::from_secs(5), disconnect_rx.recv()).await;
        assert!(matches!(closed, Ok(Some(RakSessionId(7)))));
    }
}
