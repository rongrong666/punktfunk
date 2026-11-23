//! Native Punktfunk peer connectivity: ID directory, UDP hole punching, and encrypted-protocol-
//! transparent relaying. No WireGuard tunnel, synthetic IP packets, or second encryption layer.

use std::io;
use std::net::{SocketAddr, UdpSocket};

pub mod client;
pub mod directory;
pub mod hub;
pub mod identity;
pub mod native;
pub mod punch;
pub mod relay;
pub mod server;
pub mod telemetry;

pub(crate) const MAX_DATAGRAM: usize = 1 << 16;

pub(crate) fn udp_bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(8 << 20);
    let _ = sock.set_send_buffer_size(8 << 20);
    sock.bind(&addr.into())?;
    Ok(sock.into())
}
