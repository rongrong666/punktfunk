//! Wire packet header: the fixed [`PacketHeader`] + the flag/geometry consts every
//! packet carries. Zero-copy (de)serializable; 40 bytes, unpadded.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// Identifies a punktfunk video packet (vs. an input datagram, see [`crate::input`]).
pub const YUNHUAN_MAGIC: u8 = 0xC9;

// Frame flags (mirroring GameStream's FLAG_*).
pub const FLAG_PIC: u8 = 0x1;
pub const FLAG_EOF: u8 = 0x2;
pub const FLAG_SOF: u8 = 0x4;
/// Bandwidth-probe filler, not decodable video: a [`crate::quic::ProbeRequest`] speed test makes
/// the host burst access units carrying this flag so the client measures throughput/loss without
/// feeding them to the decoder. Punktfunk/1 only (GameStream never sets it).
pub const FLAG_PROBE: u8 = 0x8;

/// Application `user_flags` bit (the u32 [`PacketHeader::user_flags`] word, surfaced to the client
/// as [`crate::session::Frame::flags`]) — NOT a transport packet flag. Marks the access unit that
/// **completes an intra-refresh wave**: the picture is loss-free from here even though the frame is
/// a coded `P` (no IDR, so the decoder never sets `AV_FRAME_FLAG_KEY`). The client lifts its
/// post-loss display freeze on this bit as well as on a real keyframe — the only bitstream-invisible
/// clean point it can honor without forcing a full IDR. Lives above the low nibble because the host
/// reuses `FLAG_PIC`/`FLAG_SOF`/`FLAG_PROBE` bit values inside `user_flags`; `0x10` clears all four.
pub const USER_FLAG_RECOVERY_POINT: u32 = 0x10;

/// Application `user_flags` bit — a **definitive single-frame clean re-anchor**. Unlike
/// [`USER_FLAG_RECOVERY_POINT`] (an intra-refresh wave boundary, where the first boundary after a loss
/// is only half-healed so the client waits for the second), this marks an access unit the host coded
/// to reference a **known-good** picture on purpose — an AMD **LTR reference-frame-invalidation**
/// recovery frame (`ForceLTRReferenceBitfield`): a clean P-frame off a long-term reference the client
/// already has, not an IDR. The picture is loss-free the instant this AU decodes, so the client lifts
/// its post-loss freeze on the **first** such mark. Coded `P` (no IDR), so the decoder never sets
/// `AV_FRAME_FLAG_KEY` — this host flag is the only signal.
pub const USER_FLAG_RECOVERY_ANCHOR: u32 = 0x20;

/// `user_flags` bit: the AU's content is **shard-aligned self-delimiting chunks** — every
/// `shard_payload`-sized window of the frame buffer starts a fresh codec packet, padded to the
/// window with zeros (PyroWave datagram-aligned mode, design/pyrowave-codec-plan.md §4.4). Two
/// consequences: a receiver that opted into partial delivery can use an aged-out frame's buffer
/// AS-IS (missing shards stay zeroed; the codec's block walk skips zero windows), and even a
/// COMPLETE frame must be consumed window-by-window (the padding is not part of the stream).
pub const USER_FLAG_CHUNK_ALIGNED: u32 = 0x40;

/// `user_flags` bit: this AU was packetized as a **slice-streamed** frame (the P2 slice
/// pipeline): its sentinel blocks (`block_count == 0`) are SLICE-granularity and carry their
/// shard-aligned BASE byte offset in `frame_bytes` (the legacy fixed-geometry sentinel is the
/// degenerate base-0 case), and its FINAL block's base derives from the totals as
/// `(total_data_shards − final_data_shards) × shard_bytes` — variable-size blocks tile the
/// frame in shard units, so the uniform-geometry offset formula does not apply to ANY of its
/// blocks. On every packet of the AU (not just sentinels) because reorder can deliver the final
/// block first and its placement rule differs. Only emitted toward peers advertising
/// [`VIDEO_CAP_STREAMED_AU`](crate::quic::VIDEO_CAP_STREAMED_AU) ∧
/// [`VIDEO_CAP_MULTI_SLICE`](crate::quic::VIDEO_CAP_MULTI_SLICE) — the pair whose receivers
/// know this contract.
pub const USER_FLAG_SLICE_STREAM: u32 = 0x80;

/// `user_flags` bit: this AU is a host-side **repeat** — the encode loop re-encoded a held
/// frame because the source produced nothing new (the idle keepalive), so it carries no new
/// content. The client's ABR uses it to tell an idle window from an active one (ABR overhaul
/// RFC §4.1): repeat-heavy windows must neither train the latency baselines nor read as "the
/// target wasn't utilized" — that is how a static stretch used to poison the controller
/// against the first moment of motion. Purely informational (no wire-shape change), so it is
/// set unconditionally; receivers that predate it ignore the bit, and a client only TRUSTS
/// its absence as "active frame" when the host advertised
/// [`HOST_CAP2_REPEAT_MARK`](crate::quic::HOST_CAP2_REPEAT_MARK) — against an older host,
/// zero repeat flags means "unknown", not "all active".
pub const USER_FLAG_REPEAT: u32 = 0x100;

/// Widest lost-frame range (frames, wrapping `last - first`) a reference-frame-invalidation
/// recovery may be asked to repair; anything wider goes straight to the keyframe path on BOTH
/// ends. RFI can only re-reference history the encoder still holds — NVENC keeps a 5-frame DPB,
/// AMD LTR ~1 s of marks — and a genuine loss this wide (>1 s even at 240 fps) has no valid
/// reference anywhere, so an RFI request for it is either hopeless or (worse) a phantom range
/// from a desynced counter. Shared by the host's RFI dispatch (range → keyframe fallback) and the
/// client-side gap detectors (huge gap → resync + keyframe request, no RFI).
pub const RFI_MAX_RANGE: u32 = 256;

/// Crypto framing overhead [`Session`](crate::session::Session) adds when encrypting:
/// an 8-byte sequence prefix plus the GCM tag.
pub const CRYPTO_OVERHEAD: usize = 8 + crate::crypto::TAG_LEN;

/// Largest UDP datagram the core will send or accept. `Config::validate` bounds
/// `shard_payload` so `HEADER_LEN + shard_payload + CRYPTO_OVERHEAD ≤ MAX_DATAGRAM_BYTES`.
///
/// Sized for **jumbo frames** (design/shard-payload-reneg.md W0.2): a 9000-MTU LAN carries
/// ~8908-byte shards (sealed 8972-byte UDP payloads), and every receive path — the transport
/// `RECV_BUF`, the session's `recvmmsg` ring — is sized from this constant, so a deployed
/// client can accept a jumbo geometry the moment its host negotiates one. The ring cost is
/// 128 × ~9 KiB ≈ 1.1 MiB per **client** session (lazily allocated on first poll; hosts never
/// allocate it) — measured against the ~256 KiB it was at 2048, an acceptable static price
/// for never having to resize buffers on a mid-session grow. Senders still derive their
/// shard payload from the path MTU (`config::mtu1500_shard_payload*`, the wire-MTU clamps);
/// this is the acceptance ceiling, not a transmit size.
pub const MAX_DATAGRAM_BYTES: usize = 9216;

/// Fixed per-packet header. `#[repr(C)]`, no padding, zero-copy (de)serializable.
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct PacketHeader {
    pub pts_ns: u64,
    pub frame_index: u32,
    pub stream_seq: u32,
    pub frame_bytes: u32,
    pub user_flags: u32,
    pub block_index: u16,
    pub block_count: u16,
    pub data_shards: u16,
    pub recovery_shards: u16,
    pub shard_index: u16,
    pub shard_bytes: u16,
    pub magic: u8,
    pub version: u8,
    pub fec_scheme: u8,
    pub flags: u8,
}

/// Size of [`PacketHeader`] on the wire (40 bytes).
pub const HEADER_LEN: usize = std::mem::size_of::<PacketHeader>();

const _: () = assert!(HEADER_LEN == 40, "PacketHeader must be 40 bytes / unpadded");

impl PacketHeader {
    /// This packet's DATA shard as a frame-wide index — the address space a
    /// [`crate::packet::NackRequest`] names missing shards in, shared by the client's
    /// missing-shard computation and the host's retransmit match so the two can never drift
    /// into two geometry rules. `max_data_shards` is the negotiated `max_data_per_block` (the
    /// uniform-geometry block stride). Returns `None` for a recovery shard — parity is not
    /// NACK-addressable (the host re-sends originals; the receiver's FEC already had its chance
    /// at the block).
    ///
    /// The base mirrors [`crate::packet::Reassembler`]'s placement rules exactly:
    /// - uniform frames (and legacy sentinels): `block_index × max_data_shards`;
    /// - slice-stream sentinels ([`USER_FLAG_SLICE_STREAM`], `block_count == 0`): the wire base,
    ///   `frame_bytes / shard_bytes`;
    /// - a slice-stream final block: `total_data_shards − data_shards` (it tiles the frame's tail).
    pub fn frame_wide_shard(&self, max_data_shards: usize) -> Option<u32> {
        if self.shard_index >= self.data_shards {
            return None;
        }
        let shard_bytes = (self.shard_bytes as usize).max(1);
        let base = if self.user_flags & USER_FLAG_SLICE_STREAM != 0 {
            if self.block_count == 0 {
                self.frame_bytes as usize / shard_bytes
            } else {
                let total = (self.frame_bytes as usize).div_ceil(shard_bytes).max(1);
                total.saturating_sub(self.data_shards as usize)
            }
        } else {
            self.block_index as usize * max_data_shards
        };
        Some((base + self.shard_index as usize) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr() -> PacketHeader {
        PacketHeader {
            pts_ns: 1,
            frame_index: 7,
            stream_seq: 0,
            frame_bytes: 8 * 64,
            user_flags: 0,
            block_index: 0,
            block_count: 2,
            data_shards: 4,
            recovery_shards: 1,
            shard_index: 0,
            shard_bytes: 64,
            magic: YUNHUAN_MAGIC,
            version: 1,
            fec_scheme: 0,
            flags: FLAG_PIC,
        }
    }

    #[test]
    fn frame_wide_shard_geometry() {
        // Uniform: block_index × max_data_shards + shard_index, for sentinels too (they are
        // full-K uniform blocks under the legacy contract).
        let h = PacketHeader {
            block_index: 2,
            shard_index: 3,
            ..hdr()
        };
        assert_eq!(h.frame_wide_shard(4), Some(2 * 4 + 3));
        let sentinel = PacketHeader {
            block_count: 0,
            frame_bytes: 0,
            block_index: 1,
            shard_index: 2,
            ..hdr()
        };
        assert_eq!(sentinel.frame_wide_shard(4), Some(1 * 4 + 2));

        // Slice-stream sentinel: the wire base is `frame_bytes / shard_bytes`.
        let slice_sentinel = PacketHeader {
            user_flags: USER_FLAG_SLICE_STREAM,
            block_count: 0,
            frame_bytes: 10 * 64,
            shard_index: 1,
            ..hdr()
        };
        assert_eq!(slice_sentinel.frame_wide_shard(4), Some(10 + 1));
        // Slice-stream final block: base = total_data_shards − data_shards.
        let slice_final = PacketHeader {
            user_flags: USER_FLAG_SLICE_STREAM,
            block_count: 3,
            block_index: 2,
            frame_bytes: 8 * 64,
            data_shards: 3,
            shard_index: 2,
            ..hdr()
        };
        assert_eq!(slice_final.frame_wide_shard(4), Some(8 - 3 + 2));
        // A final block under a partial tail shard: total rounds up before the subtraction.
        let tail = PacketHeader {
            frame_bytes: 8 * 64 + 1,
            data_shards: 2,
            shard_index: 1,
            ..slice_final
        };
        assert_eq!(tail.frame_wide_shard(4), Some(9 - 2 + 1));

        // Recovery shards are never NACK-addressable, in every geometry.
        let parity = PacketHeader {
            shard_index: 4, // == data_shards → the first recovery shard
            ..hdr()
        };
        assert_eq!(parity.frame_wide_shard(4), None);
        let slice_parity = PacketHeader {
            shard_index: 3,
            ..slice_final
        };
        assert_eq!(slice_parity.frame_wide_shard(4), None);
    }
}
