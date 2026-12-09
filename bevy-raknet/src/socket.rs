use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use tracing::debug;

pub(crate) const MAX_DATAGRAMS_PER_TICK: usize = 1024;
pub(crate) const MAX_QUEUED_PACKETS: usize = 4096;

pub(crate) fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(crate) fn recv(socket: &UdpSocket, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
    match socket.recv_from(buffer) {
        Ok(received) => Some(received),
        Err(e) if e.kind() == ErrorKind::WouldBlock => None,
        Err(e) => {
            debug!("failed to receive a datagram: {e}");
            None
        }
    }
}

pub(crate) fn send(socket: &UdpSocket, buf: &[u8], addr: SocketAddr) {
    if let Err(e) = socket.send_to(buf, addr) {
        debug!("failed to send a datagram to {addr}: {e}");
    }
}
