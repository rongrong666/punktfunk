//! Native relay envelopes. Payloads are punktfunk/1 QUIC/UDP datagrams, unchanged and encrypted
//! by the native protocol itself; the relay never sees plaintext desktop data.

use crate::punch::Nonce;

pub const REGISTER_MAGIC: &[u8; 4] = b"PFH1";
pub const BIND_MAGIC: &[u8; 4] = b"PFR1";
pub const RELAY_DATA_PORT: u16 = 22001;

pub fn build_register(identity: &[u8; 32], token: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(36 + token.map_or(0, |t| t.len()));
    out.extend_from_slice(REGISTER_MAGIC);
    out.extend_from_slice(identity);
    if let Some(token) = token {
        out.extend_from_slice(token);
    }
    out
}

pub fn parse_register(pkt: &[u8], expected_token: Option<&[u8]>) -> Option<[u8; 32]> {
    if pkt.len() < 36 || &pkt[..4] != REGISTER_MAGIC {
        return None;
    }
    if let Some(token) = expected_token {
        if pkt.len() != 36 + token.len() || &pkt[36..] != token {
            return None;
        }
    }
    pkt[4..36].try_into().ok()
}

pub fn build_bind(target: &[u8; 32], nonce: &Nonce) -> Vec<u8> {
    let mut request = crate::punch::build_request(target, nonce);
    request[..4].copy_from_slice(BIND_MAGIC);
    request
}

pub fn parse_bind(pkt: &[u8]) -> Option<([u8; 32], Nonce)> {
    // PFR1 is the relay-path equivalent of the YHP1 coordination request.
    if pkt.len() < 4 || &pkt[..4] != BIND_MAGIC {
        return None;
    }
    let mut request = pkt.to_vec();
    request[..4].copy_from_slice(crate::punch::REQUEST_MAGIC);
    crate::punch::parse_request(&request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_envelopes_are_exact() {
        let id = [7u8; 32];
        let nonce = [9u8; 16];
        assert_eq!(parse_register(&build_register(&id, None), None), Some(id));
        let registered = build_register(&id, Some(b"secret"));
        assert_eq!(parse_register(&registered, Some(b"secret")), Some(id));
        assert_eq!(parse_register(&registered, Some(b"wrong")), None);
        assert_eq!(parse_bind(&build_bind(&id, &nonce)), Some((id, nonce)));
        assert!(parse_bind(b"PFR1").is_none());
    }
}
