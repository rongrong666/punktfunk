//! Coordinated UDP hole punching over the same sockets that carry WireGuard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const REQUEST_MAGIC: &[u8; 4] = b"YHP1";
pub const HOST_NOTICE_MAGIC: &[u8; 4] = b"YHP2";
pub const CLIENT_NOTICE_MAGIC: &[u8; 4] = b"YHP3";
pub const PUNCH_MAGIC: &[u8; 4] = b"YHP4";
pub const NONCE_LEN: usize = 16;
const REQUEST_LEN: usize = 4 + 32 + NONCE_LEN;
const NOTICE_LEN: usize = 4 + NONCE_LEN + 19;
pub const PUNCH_LEN: usize = 4 + NONCE_LEN;

pub type Nonce = [u8; NONCE_LEN];

fn encode_endpoint(addr: SocketAddr) -> [u8; 19] {
    let mut out = [0u8; 19];
    match addr.ip() {
        IpAddr::V4(ip) => {
            out[0] = 4;
            out[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out[0] = 6;
            out[1..17].copy_from_slice(&ip.octets());
        }
    }
    out[17..19].copy_from_slice(&addr.port().to_be_bytes());
    out
}

fn decode_endpoint(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() != 19 || bytes[17..19] == [0, 0] {
        return None;
    }
    let ip = match bytes[0] {
        4 => IpAddr::V4(Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4])),
        6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[1..17]).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(
        ip,
        u16::from_be_bytes([bytes[17], bytes[18]]),
    ))
}

pub fn build_request(target: &[u8; 32], nonce: &Nonce) -> Vec<u8> {
    let mut out = Vec::with_capacity(REQUEST_LEN);
    out.extend_from_slice(REQUEST_MAGIC);
    out.extend_from_slice(target);
    out.extend_from_slice(nonce);
    out
}

pub fn parse_request(pkt: &[u8]) -> Option<([u8; 32], Nonce)> {
    if pkt.len() != REQUEST_LEN || &pkt[..4] != REQUEST_MAGIC {
        return None;
    }
    Some((
        pkt[4..36].try_into().ok()?,
        pkt[36..REQUEST_LEN].try_into().ok()?,
    ))
}

pub fn build_host_notice(client: SocketAddr, nonce: &Nonce) -> Vec<u8> {
    build_notice(HOST_NOTICE_MAGIC, client, nonce)
}

pub fn build_client_notice(host: SocketAddr, nonce: &Nonce) -> Vec<u8> {
    build_notice(CLIENT_NOTICE_MAGIC, host, nonce)
}

fn build_notice(magic: &[u8; 4], endpoint: SocketAddr, nonce: &Nonce) -> Vec<u8> {
    let mut out = Vec::with_capacity(NOTICE_LEN);
    out.extend_from_slice(magic);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&encode_endpoint(endpoint));
    out
}

pub fn parse_host_notice(pkt: &[u8]) -> Option<(SocketAddr, Nonce)> {
    parse_notice(HOST_NOTICE_MAGIC, pkt)
}

pub fn parse_client_notice(pkt: &[u8]) -> Option<(SocketAddr, Nonce)> {
    parse_notice(CLIENT_NOTICE_MAGIC, pkt)
}

fn parse_notice(magic: &[u8; 4], pkt: &[u8]) -> Option<(SocketAddr, Nonce)> {
    if pkt.len() != NOTICE_LEN || &pkt[..4] != magic {
        return None;
    }
    Some((
        decode_endpoint(&pkt[4 + NONCE_LEN..])?,
        pkt[4..4 + NONCE_LEN].try_into().ok()?,
    ))
}

pub fn build_punch(nonce: &Nonce) -> Vec<u8> {
    [PUNCH_MAGIC.as_slice(), nonce].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_shapes_round_trip_ipv4_and_ipv6() {
        let target = [7u8; 32];
        let nonce = [9u8; NONCE_LEN];
        assert_eq!(
            parse_request(&build_request(&target, &nonce)),
            Some((target, nonce))
        );
        for endpoint in [
            "203.0.113.8:9777".parse().unwrap(),
            "[2001:db8::8]:9777".parse().unwrap(),
        ] {
            let (actual, n) = parse_host_notice(&build_host_notice(endpoint, &nonce)).unwrap();
            assert_eq!((actual, n), (endpoint, nonce));
            let (actual, n) = parse_client_notice(&build_client_notice(endpoint, &nonce)).unwrap();
            assert_eq!((actual, n), (endpoint, nonce));
        }
        assert_eq!(build_punch(&nonce).len(), PUNCH_LEN);
        assert!(parse_request(b"YHP1").is_none());
        assert!(parse_client_notice(&build_host_notice(
            "203.0.113.8:9777".parse().unwrap(),
            &nonce
        ))
        .is_none());
        let mut zero_port = build_client_notice("203.0.113.8:9777".parse().unwrap(), &nonce);
        zero_port[NOTICE_LEN - 2..].fill(0);
        assert!(parse_client_notice(&zero_port).is_none());
    }
}
