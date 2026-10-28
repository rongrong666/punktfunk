//! The NACK (negative-acknowledgment) retransmit vocabulary, shared by the data plane.
//!
//! The TYPE lives here, not in the (feature-gated) control plane, because both ends of the
//! mechanism are data-plane code: the client reassembler produces candidates and the host's
//! retain ring matches them against sealed wire headers. The control-stream codec and the
//! `MSG_NACK_REQUEST` type byte live with the rest of the control-message family in
//! `crate::quic::control` (feature `quic`).

/// Maximum data shards one [`NackRequest`] can name — the request is for the "tail arrived,
/// only a few shards short" case; wider loss goes through the existing FEC/RFI/keyframe path.
pub const NACK_MAX_SHARDS: usize = 8;

/// `client → host`, any time after the session starts: a negative acknowledgment — re-send
/// THESE data shards of `frame_index`. The client's reassembler saw a frame whose tail arrived
/// (its totals are pinned) but which still lacks 1–=[`NACK_MAX_SHARDS`] data shards after FEC,
/// and asks the host to retransmit exactly those shards from its retained sealed wires instead
/// of waiting out the 120 ms loss-window verdict and the keyframe/RFI recovery it triggers.
/// `shards` are frame-wide data-shard indexes ([`PacketHeader::frame_wide_shard`]), unused slots
/// zeroed. Fire-and-forget — the retransmitted shards are the ack (the client's replay window
/// drops any that turn out to be duplicates of late originals). A host that predates this
/// ignores the unknown control message and the session degrades to the classic recovery path;
/// the client sends at most one request per frame and only when a resend round trip can beat
/// the loss window (RTT < one frame period), so an old host's "unknown control message" log
/// line stays rare.
///
/// [`PacketHeader::frame_wide_shard`]: crate::packet::PacketHeader::frame_wide_shard
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NackRequest {
    /// The access unit whose data shards are missing (the wire `frame_index`).
    pub frame_index: u32,
    /// How many `shards` slots are meaningful, 1–=[`NACK_MAX_SHARDS`].
    pub count: u8,
    /// Frame-wide data-shard indexes to retransmit; slots past `count` are zero.
    pub shards: [u32; NACK_MAX_SHARDS],
}
