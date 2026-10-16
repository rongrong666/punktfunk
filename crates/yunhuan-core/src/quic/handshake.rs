//! The `punktfunk/1` positional handshake — Hello / Welcome / Start — and their wire codecs.

use super::*;
use crate::config::{
    CompositorPref, Config, FecConfig, FecScheme, GamepadPref, Mode, ProtocolPhase, Role,
};
use crate::crypto::SessionKey;
use crate::error::{PunktfunkError, Result};

/// `client → host`: open the session, requesting a display mode (the host creates its
/// virtual output at exactly this size/refresh — native resolution end to end).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub abi_version: u32,
    pub mode: Mode,
    /// Which compositor the client would like the host to drive (`Auto` = host decides). The
    /// host honors it only if that backend is available, else falls back and reports the real
    /// choice in [`Welcome::compositor`]. Appended to the wire form — omitted by older clients
    /// (decodes to `Auto`).
    pub compositor: CompositorPref,
    /// Which virtual gamepad the host should create for this session's pads (`Auto` = host
    /// decides: its `YUNHUAN_GAMEPAD` env var, else X-Box 360). Resolved choice echoed in
    /// [`Welcome::gamepad`]. Appended to the wire form — omitted by older clients (decodes
    /// to `Auto`).
    pub gamepad: GamepadPref,
    /// The client's desired video encoder bitrate, in kilobits per second. `0` = no preference
    /// (the host uses its default). The host clamps the request to a supported range and reports
    /// the value it actually configured in [`Welcome::bitrate_kbps`]. Appended to the wire form —
    /// omitted by older clients (decodes to `0`, i.e. host default).
    pub bitrate_kbps: u32,
    /// Human-readable device name ("Enrico's MacBook"), shown by the host when this device knocks
    /// on a pairing-required host (the delegated-approval pending list) and stored on approval.
    /// Appended to the wire form as `len u8 || UTF-8` (≤ [`HELLO_NAME_MAX`] bytes) — omitted by
    /// older clients (decodes to `None`; the host falls back to a fingerprint-derived label).
    pub name: Option<String>,
    /// Library entry the client wants this session to launch (the store-qualified `GameEntry.id`,
    /// e.g. `steam:570` / `custom:abc123`). The host resolves it against ITS OWN library and runs
    /// the matching launch recipe in the session — the client never sends a raw command, so a
    /// remote peer can't inject one. `None` = no game requested (the host's default session).
    /// Appended after `name` as `len u8 || UTF-8` (≤ [`HELLO_LAUNCH_MAX`] bytes); when present but
    /// `name` is absent, a zero-length name placeholder precedes it so the offset stays
    /// deterministic. Omitted by older clients (decodes to `None`).
    pub launch: Option<String>,
    /// Client video capabilities the host may use to upgrade the stream — a bitfield of
    /// [`VIDEO_CAP_10BIT`] (the client can decode 10-bit Main10 HEVC) and [`VIDEO_CAP_HDR`]
    /// (the client can present BT.2020 PQ HDR10). The host enables a 10-bit / HDR encode ONLY
    /// when the matching bit is set, so an older client (decodes to `0`) always gets the 8-bit
    /// BT.709 stream it understands. Appended after `launch` as a single trailing byte; a
    /// zero-length name/launch placeholder precedes it when those are absent so the offset stays
    /// deterministic. Omitted by older clients (decodes to `0`).
    pub video_caps: u8,
    /// Requested audio channel count: `2` (stereo, default), `6` (5.1) or `8` (7.1). The host
    /// resolves it against what it can capture and echoes the final count in
    /// [`Welcome::audio_channels`], which is what both ends build their Opus (multistream)
    /// codec from. Appended after `video_caps` as a single trailing byte; when it differs from
    /// the stereo default the name/launch/video_caps placeholders are forced (0) so it lands at a
    /// deterministic offset. Omitted by older clients / when `2` (decodes to `2`, i.e. stereo) so
    /// the stereo wire form stays byte-identical to the pre-surround build.
    pub audio_channels: u8,
    /// Which video codecs the client can decode — a bitfield of [`CODEC_H264`] / [`CODEC_HEVC`] /
    /// [`CODEC_AV1`]. The host picks one it can also produce (see [`resolve_codec`]) and reports it in
    /// [`Welcome::codec`]; a client that only reaches a GPU-less **software** host must set
    /// [`CODEC_H264`] (openh264 emits H.264). Appended after `audio_channels` as a single trailing
    /// byte (forcing the video_caps/audio_channels placeholders when present). Omitted by older
    /// clients (decodes to `0`, which [`resolve_codec`] treats as HEVC-only — every pre-negotiation
    /// build decoded HEVC).
    pub video_codecs: u8,
    /// The client's *preferred* codec (a single [`CODEC_H264`] / [`CODEC_HEVC`] / [`CODEC_AV1`] bit),
    /// or `0` = no preference (host decides by its own precedence). A **soft** hint: the host emits
    /// it when it can also produce it (and the client advertised it in `video_codecs`), else falls
    /// back to the best shared codec — see [`resolve_codec`]. Mirrors the [`Hello::compositor`] /
    /// [`Hello::gamepad`] preference pattern; the resolved codec is echoed in [`Welcome::codec`].
    /// Appended after `video_codecs` as a single trailing byte. Omitted by older clients (→ `0`).
    pub preferred_codec: u8,
    /// The client's **display** HDR colour volume — primaries / white point / luminance range in
    /// the ST.2086 units of [`HdrMeta`] — read from the client OS (e.g. Windows
    /// `IDXGIOutput6::GetDesc1`) when it advertised [`VIDEO_CAP_HDR`]. The host forwards it into
    /// the virtual display's EDID (the pf-vdisplay CTA-861.3 HDR static-metadata block), so host
    /// apps and the OS tone-map to the CLIENT's real panel instead of the driver's built-in
    /// ~1000-nit placeholder — the client can then present the PQ stream untouched. Also echoed
    /// back as the session's `0xCE` mastering metadata. Appended after `preferred_codec` as a
    /// fixed [`super::datagram::HDR_META_BODY_LEN`]-byte block (the [`HdrMeta`] wire body, no tag),
    /// forcing the earlier placeholders. Omitted by older clients / when the client has no HDR
    /// display (decodes to `None` — the host keeps its built-in EDID defaults).
    pub display_hdr: Option<HdrMeta>,
    /// Non-video client capabilities — a bitfield of [`CLIENT_CAP_CURSOR`] (the client renders
    /// the host cursor locally; the host stops compositing it and forwards shape + state
    /// instead). Appended as a single byte AFTER `display_hdr`; because that block is a fixed
    /// [`super::datagram::HDR_META_BODY_LEN`]-byte optional with no placeholder form, presence is
    /// disambiguated by REMAINING LENGTH at decode: fewer than `HDR_META_BODY_LEN` bytes after
    /// `preferred_codec` ⇒ no HDR block, the tail bytes are the post-HDR fields directly. This
    /// caps everything after `display_hdr` at `HDR_META_BODY_LEN − 1` bytes total — document any
    /// future field here and mind the budget (`client_caps` 1 + `max_shard_payload` 2 +
    /// `audio_rate_hz` 4 + `audio_bits` 1 = **8 of the 27 spent, 19 free**). Omitted when zero
    /// and by older clients (→ `0`).
    pub client_caps: u8,
    /// The largest video shard payload this client's receive path accepts — sealed datagrams for
    /// shards up to this size fit its transport buffers ([`crate::config::max_shard_payload`]).
    /// One field carries BOTH facts the host needs for mid-session shard renegotiation
    /// (design/shard-payload-reneg.md W0.3): non-zero ⇒ the client reassembles per-frame
    /// geometry (a mid-session `shard_payload` change is safe to send), and the value is the
    /// hard ceiling a jumbo grow may never exceed. Appended after `client_caps` as 2 trailing
    /// LE bytes (forcing the earlier placeholders). Omitted by older clients (decodes to `0`
    /// = legacy: the host must not change the sealed geometry mid-session, and never above
    /// the `Welcome` value).
    pub max_shard_payload: u16,
    /// The sample rate this client is **asking** the host to capture and send at — `48_000` (the
    /// legacy rate every build speaks) or any other rate
    /// [`pcm::rate_is_supported`](crate::audio::pcm::rate_is_supported) admits: `96_000`, and the
    /// 44.1 kHz family `44_100` / `88_200` / `176_400` (`design/hi-res-audio.md` §3/§4.1 — the
    /// family was deferred only until [`JitterPolicy`](crate::audio::JitterPolicy) stopped
    /// dividing by 1 000 before it multiplied, which it no longer does).
    ///
    /// A request, never a fact. The host resolves it against what its capture path can *genuinely*
    /// deliver — never by padding an upsampled stream, which is the trap §4.3 exists to prevent —
    /// and states the resolved value in [`Welcome::audio_rate_hz`]. **The client must open its
    /// output device from the `Welcome`, not from this.** Meaningless unless the client also set
    /// [`CLIENT_CAP_AUDIO_HIRES`]: the bit is the opt-in, this is only the parameter.
    ///
    /// Appended after `max_shard_payload` as 4 trailing LE bytes (forcing every earlier
    /// placeholder). `0` on the wire and absence both decode to the legacy
    /// [`SAMPLE_RATE_HZ`](crate::audio::SAMPLE_RATE_HZ), so an older client always reads as a
    /// plain 48 kHz request and this field costs the legacy wire form nothing.
    pub audio_rate_hz: u32,
    /// The sample depth this client is **asking** for — [`BITS_16`](crate::audio::pcm::BITS_16)
    /// or [`BITS_24`](crate::audio::pcm::BITS_24). Same request-not-fact discipline as
    /// [`audio_rate_hz`](Self::audio_rate_hz): the host resolves it and answers in
    /// [`Welcome::audio_bits`], which is what the client's device must be opened from.
    ///
    /// 24-bit is the depth the feature exists for — it is also the one a lossless coder saves
    /// least on, which is why the plane carries raw PCM rather than a codec
    /// (`crate::audio::pcm`). Appended after `audio_rate_hz` as a single trailing byte; `0` and
    /// absence both decode to [`BITS_16`](crate::audio::pcm::BITS_16). This is the LAST field of
    /// the whole message, so it forces every earlier placeholder (including a 4-byte
    /// `audio_rate_hz` written as the legacy 48 000) while nothing can force it: a 96 kHz/16-bit
    /// request emits the rate and stops there.
    pub audio_bits: u8,
}

/// QUIC application error code a punktfunk/1 client closes the control connection with on a
/// **deliberate quit** (a user "stop", not a network drop). The host reads it off the connection's
/// `ApplicationClosed` reason and tears the session's virtual display down immediately, skipping the
/// keep-alive linger; any other close reason (idle timeout, reset, a bare code 0) still lingers so a
/// reconnect can resume. Shared so host + every client agree on the code.
pub const QUIT_CLOSE_CODE: u32 = 0x51;

/// QUIC application error code the **host** closes the control connection with when a **dedicated game
/// session's game process exits** (the nested gamescope died — the user quit the game), so a launcher
/// client can distinguish "the game ended" from an error and return to its library cleanly rather than
/// surfacing a failure (`design/gamemode-and-dedicated-sessions.md` §5.3). Sibling of
/// [`QUIT_CLOSE_CODE`]; a client that doesn't special-case it still ends the session (every client
/// returns to its launcher on session end), so it is purely refinement. Shared so host + clients agree.
pub const APP_EXITED_CLOSE_CODE: u32 = 0x52;

/// Longest device name carried in a [`Hello`] (bytes of UTF-8; longer names are truncated on
/// encode, rejected on decode — a one-byte length prefix caps it at 255 anyway).
pub const HELLO_NAME_MAX: usize = 64;

/// Longest library id carried in a [`Hello::launch`] (bytes of UTF-8). Ids are short
/// (`steam:<appid>` / `custom:<12 hex>`); the cap just bounds an attacker-controlled field.
pub const HELLO_LAUNCH_MAX: usize = 128;

/// [`Welcome::cipher`] id: AES-128-GCM — the default session AEAD every peer speaks (and the
/// only one pre-cipher builds know).
pub const CIPHER_AES_128_GCM: u8 = 0;
/// [`Welcome::cipher`] id: ChaCha20-Poly1305 (RFC 8439) — negotiated via
/// [`VIDEO_CAP_CHACHA20`] for clients without hardware AES.
pub const CIPHER_CHACHA20_POLY1305: u8 = 1;

/// [`Welcome::audio_codec`] id: **Opus on the `0xC9` plane** — the legacy default, 48 kHz, what
/// every pre-hi-res build sends and what every declined hi-res negotiation resolves back to
/// (`design/hi-res-audio.md` §8.4: a fallback to today's transparent 256 kbps Opus is not a
/// defeat; silence is the one unacceptable outcome). `0`, so an absent field and an older host
/// both read as Opus and the common Welcome stays byte-identical to the pre-hi-res wire form.
pub const AUDIO_CODEC_OPUS: u8 = 0;
/// [`Welcome::audio_codec`] id **reserved for FLAC** on the `0xD3` plane — deliberately reserved
/// and deliberately **unimplemented**.
///
/// The design doc numbers the audio codecs `0` = Opus, `1` = FLAC, `2` = PCM, and this project has
/// been bitten before by wire ids that drifted from the document that specifies them. The id is
/// therefore burned rather than compacted: `AUDIO_CODEC_PCM` is `2` because the doc says `2`.
///
/// FLAC lost on the merits, and the reasoning is recorded in `crate::audio::pcm`'s module docs so
/// it does not have to be re-derived: the plane is never fragmented, so a frame must be sized from
/// the codec's WORST case (a FLAC VERBATIM subframe — raw samples plus a header), which means FLAC
/// and PCM negotiate the same frame duration, the same packet rate and the same send-buffer
/// sizing. A codec would buy average bytes on a plane that is provisioned for peak, at the cost of
/// a new dependency in the NDK / xcframework / flatpak / MSIX / Arch packaging targets. No host
/// emits this id and no client should accept it; it exists so that a future one could.
pub const AUDIO_CODEC_FLAC_RESERVED: u8 = 1;
/// [`Welcome::audio_codec`] id: **raw interleaved LE PCM on the `0xD3` plane** (`crate::audio::pcm`)
/// — the lossless format this negotiation exists to reach, at the resolved
/// [`Welcome::audio_rate_hz`] / [`audio_bits`](Welcome::audio_bits) /
/// [`audio_frame_us`](Welcome::audio_frame_us).
///
/// `2` rather than `1` because [`AUDIO_CODEC_FLAC_RESERVED`] holds `1` — see there.
pub const AUDIO_CODEC_PCM: u8 = 2;

/// `host → client`: the complete session offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub abi_version: u32,
    /// Host UDP port for the data plane.
    pub udp_port: u16,
    pub mode: Mode,
    pub fec: FecConfig,
    pub shard_payload: u16,
    pub encrypt: bool,
    pub key: [u8; 16],
    pub salt: [u8; 4],
    /// Seed/testing: how many frames the host will send (0 = unbounded).
    pub frames: u32,
    /// The compositor the host actually resolved for this session (the client's
    /// [`Hello::compositor`] preference if available, else the host's auto-detected choice).
    /// Appended to the wire form — `Auto` when an older host omitted it (i.e. "unknown").
    pub compositor: CompositorPref,
    /// The virtual gamepad backend the host actually resolved (the client's [`Hello::gamepad`]
    /// preference if available, else env var / X-Box 360). A client uses this to know whether
    /// DualSense feedback (0xCD) can arrive at all. Appended to the wire form — `Auto` when an
    /// older host omitted it (i.e. "unknown, assume X-Box 360").
    pub gamepad: GamepadPref,
    /// The encoder bitrate the host actually configured for this session, in kilobits per second
    /// (the client's [`Hello::bitrate_kbps`] clamped to the host's supported range, or the host
    /// default when the client requested `0`). Appended to the wire form — `0` when an older host
    /// omitted it (i.e. "unknown").
    pub bitrate_kbps: u32,
    /// The luma/chroma bit depth the host actually encodes at — `8` (default / older host) or
    /// `10` (Main10, enabled only when the client advertised [`VIDEO_CAP_10BIT`]). The client
    /// configures its decoder for 10-bit (P010) when this is `10`. Appended to the wire form as a
    /// single trailing byte; `8` when an older host omitted it.
    pub bit_depth: u8,
    /// The colour signalling (CICP primaries/transfer/matrix/range) the host encodes with — BT.709
    /// limited SDR by default, BT.2020 PQ when a 10-bit HDR session was negotiated. Appended after
    /// `bit_depth` as 4 trailing bytes; an older host that omits them decodes to
    /// [`ColorInfo::SDR_BT709`]. The client configures its decoder/presenter from this instead of
    /// guessing from the bitstream; the mastering metadata arrives separately on [`HDR_META_MAGIC`].
    pub color: ColorInfo,
    /// The chroma subsampling the host actually encodes at, as the HEVC `chroma_format_idc`:
    /// [`CHROMA_IDC_420`] (4:2:0, default / older host) or [`CHROMA_IDC_444`] (full-chroma 4:4:4,
    /// enabled only when the client advertised [`VIDEO_CAP_444`] *and* the host could open a real
    /// 4:4:4 encode). The client sizes its decoder/surface pool from this; the in-band SPS carries
    /// the authoritative value, so this is a hint (and the honest-downgrade channel — if the host
    /// requested 4:4:4 but the GPU declined, this reads `CHROMA_IDC_420`). Appended after the colour
    /// bytes as a single trailing byte; an older host that omits it decodes to [`CHROMA_IDC_420`].
    pub chroma_format: u8,
    /// The audio channel count the host actually resolved and **will** send on the `0xC9` plane:
    /// `2` (stereo, default), `6` (5.1) or `8` (7.1). Echoes [`Hello::audio_channels`] clamped to
    /// what the host can capture (Linux PipeWire always synthesizes the count; Windows WASAPI
    /// loopback is clamped to the render endpoint's mix-format channels). The client builds its Opus
    /// (multistream) decoder from THIS value via [`crate::audio::layout_for`] — never from its own
    /// request — so an older host that omits the byte (→ `2`) always yields working stereo. Appended
    /// after `chroma_format` as a single trailing byte.
    pub audio_channels: u8,
    /// The single video codec the host resolved and **will** emit — [`CODEC_H264`], [`CODEC_HEVC`]
    /// (default), or [`CODEC_AV1`] — from [`resolve_codec`] over the client's [`Hello::video_codecs`]
    /// and the host encoder's capability. The client builds its decoder from THIS (never assuming
    /// HEVC). Appended after `audio_channels` as a single trailing byte; an older host that omits it
    /// decodes to [`CODEC_HEVC`] (every pre-negotiation host sent HEVC).
    pub codec: u8,
    /// Host input capabilities — a bitfield of [`HOST_CAP_GAMEPAD_STATE`]. The client picks the
    /// wire form its gamepad events take from this (snapshots for a capable host, the legacy
    /// per-transition events otherwise). Appended after `codec` as a single trailing byte; an
    /// older host that omits it decodes to `0` (no capabilities — legacy events only).
    pub host_caps: u8,
    /// The session AEAD the data plane seals with — [`CIPHER_AES_128_GCM`] (`0`, the default
    /// every peer speaks) or [`CIPHER_CHACHA20_POLY1305`] (`1`). The host sets `1` ONLY toward
    /// a client that advertised [`VIDEO_CAP_CHACHA20`] (the soft-AES armv7 targets). Appended
    /// after `host_caps` at offset 68 and — unlike the earlier trailing fields — emitted only
    /// when non-zero, so an AES session's Welcome stays **byte-identical** to the pre-cipher
    /// wire form; an older host omits it (→ `0`, AES). Decode is fail-closed: an unknown id is
    /// an `Err`, never a silent AES fallback — the host only picks a cipher this client
    /// advertised, so an unknown id reaching us is a bug, and falling back would yield an
    /// undecryptable session with a confusing failure signature.
    pub cipher: u8,
    /// The host's management-API port — where its game library is served, distinct from every
    /// other port here (`udp_port` is the data plane; the control plane is the QUIC port the
    /// client already dialed). `0` = not advertised (an older host), and the client falls back to
    /// the compiled-in 47990.
    ///
    /// **Why this is on the wire at all:** the port was previously discoverable ONLY from the
    /// mDNS `mgmt` TXT. A host that moved it off 47990 — the supported way to share a machine with
    /// a Sunshine fork, whose web UI owns that port — therefore had a working library only where
    /// multicast worked. Carrying it in the `Welcome` means the client learns it over the
    /// connection it has already authenticated, so a VPN-only, routed-subnet or manually-added
    /// host needs no discovery at all.
    ///
    /// Appended AFTER the cipher block (offset 69, or 101 when a ChaCha key precedes it) rather
    /// than at the next free fixed offset, and emitting it forces the `cipher` placeholder — see
    /// the note in [`Welcome::encode`]. `0` when an older host omitted it.
    pub mgmt_port: u16,
    /// The session's effective access grants — the [`GRANT_GAMEPAD`](super::GRANT_GAMEPAD)-family
    /// bitmask (per-client access, `design/per-client-access.md` §7). Courtesy, not authority:
    /// the HOST enforces the mask regardless; the client uses this to not capture what can't
    /// land (no keyboard grab without the bit — "my keyboard does nothing and nobody says why"
    /// is the failure mode this prevents) and to label the session ("Controller only").
    /// Appended after `mgmt_port` as 4 trailing bytes; absent (an older host) →
    /// [`GRANT_ALL`](super::GRANT_ALL), the pre-grants behavior.
    pub grants: u32,
    /// Seconds until this device's access expires, measured when the Welcome is built; `0` =
    /// permanent (also what an older host's omission decodes to). Mid-session changes ride
    /// [`AccessUpdate`](super::AccessUpdate); the expiry itself closes with
    /// [`ACCESS_EXPIRED_CLOSE_CODE`](crate::reject). Appended after `grants` as 4 trailing
    /// bytes.
    pub expires_in_secs: u32,
    /// The 256-bit ChaCha20-Poly1305 session key (RFC 8439 requires the full 32 bytes; wire
    /// cost is once per handshake) — present iff `cipher == 1`, at offsets 69..101. The legacy
    /// 16-byte `key` keeps its offset and stays independently random, so nothing downstream
    /// ever observes an all-zero key. Decode rejects `cipher == 1` with fewer than 32 key
    /// bytes following.
    pub key_chacha: Option<[u8; 32]>,
    /// Which audio plane this session runs — [`AUDIO_CODEC_OPUS`] (`0`, the default: Opus at
    /// 48 kHz on `0xC9`, with `0xD2` redundancy when negotiated) or [`AUDIO_CODEC_PCM`] (`2`:
    /// lossless PCM on [`AUDIO_PCM_MAGIC`](super::datagram::AUDIO_PCM_MAGIC), `0xD3`).
    /// [`AUDIO_CODEC_FLAC_RESERVED`] (`1`) is reserved and never emitted.
    ///
    /// A statement about the wire, resolved once at handshake by the five-condition gate in
    /// `design/hi-res-audio.md` §8.4, and paired with [`HOST_CAP_AUDIO_HIRES`] in `host_caps`.
    /// A session runs `0xC9`/`0xD2` **or** `0xD3`, never both, and the host does not switch
    /// mid-session — the client's output device is open at a fixed format, so a change would mean
    /// a re-open. Every decline resolves back to Opus 48 kHz and is logged with its reason.
    ///
    /// This is also the field that decides whether the whole audio tail is on the wire at all:
    /// anything other than `AUDIO_CODEC_OPUS` forces the four audio fields AND every earlier
    /// placeholder (`cipher`, `mgmt_port`, `grants`, `expires_in_secs`) to be emitted, so a plain
    /// Opus session's Welcome stays **byte-identical** to the pre-hi-res wire form. See
    /// [`Welcome::encode`] — this is the same chain `mgmt_port` and the access advert already
    /// extend, one link further, and the reason it must hold is unchanged: a field that slips
    /// into offset 68 is read as `cipher` by every shipped client, whose decode is fail-closed.
    ///
    /// Appended after `expires_in_secs`, i.e. at offset **79** in an AES session and **111**
    /// behind a ChaCha key. Absent (an older host) → [`AUDIO_CODEC_OPUS`].
    pub audio_codec: u8,
    /// The **resolved** capture rate — what the host is actually reading off its endpoint, not
    /// what [`Hello::audio_rate_hz`] asked for. May be lower than requested; that is the whole
    /// point of "the client asks, the host obliges if it can".
    ///
    /// ⚠ **The client opens its output device from THIS, never from its own request.** The
    /// failure this prevents is the one `design/hi-res-audio.md` §4.3 is written around: WASAPI's
    /// `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM` will happily accept a 96 kHz request against a 48 kHz
    /// engine and hand back interpolated samples with no error — a session that spends 3.2 Mbps,
    /// reports 96 kHz everywhere, and carries nothing above 24 kHz. The host is required to read
    /// its engine's true rate and decline rather than pad, and this field is where that honesty
    /// surfaces. A client whose device then opens at some *other* rate must say so and fall back
    /// rather than resample quietly (§9) — the rule is the same at both ends: never claim a rate
    /// you did not get.
    ///
    /// 4 LE bytes after `audio_codec` (80..84, or 112..116 behind a ChaCha key). Absent, or `0`
    /// on the wire, → the legacy [`SAMPLE_RATE_HZ`](crate::audio::SAMPLE_RATE_HZ).
    pub audio_rate_hz: u32,
    /// The **resolved** sample depth — [`BITS_16`](crate::audio::pcm::BITS_16) or
    /// [`BITS_24`](crate::audio::pcm::BITS_24). Same authority as
    /// [`audio_rate_hz`](Self::audio_rate_hz): it is what the client unpacks `0xD3` payloads at,
    /// and getting it wrong desynchronises every sample after the first (a 24-bit payload read at
    /// 2 bytes per sample is not silence, it is noise).
    ///
    /// One byte at 84 (or 116). Absent, `0`, or a depth this plane cannot carry (checked with
    /// [`depth_is_supported`](crate::audio::pcm::depth_is_supported)) → `BITS_16` — the
    /// `audio_channels` precedent, so a corrupt byte can never build a decoder at a stride the
    /// plane does not speak. Only a corrupt or future wire reaches that branch: the Welcome rides
    /// the pinned-TLS control stream, and the host resolves this from a two-value set.
    pub audio_bits: u8,
    /// The **resolved** frame duration in microseconds — how much audio one `0xD3` datagram
    /// carries. `0` for an Opus session (whose frame length is the fixed 5 ms of the `0xC9`
    /// plane), and one rung of [`FRAME_US_LADDER`](crate::audio::pcm::FRAME_US_LADDER) otherwise.
    ///
    /// ⚠ **Negotiated, never assumed — do not hardcode it.** The host computes it with
    /// [`frame_us_for`](crate::audio::pcm::frame_us_for) from `(rate, depth, channels,
    /// conn.max_datagram_size())`, because a datagram over the path MTU is not sent *at all* and
    /// this plane is never fragmented. At 96 kHz/24-bit the default 1472-byte MTU ceiling only
    /// leaves room for 2 ms frames, and the host must not ask before QUIC MTU discovery has
    /// settled or it sizes the whole session against the conservative initial value
    /// (`design/hi-res-audio.md` §4.2).
    ///
    /// 2 LE bytes at 85..87 (or 117..119). Absent → `0`.
    pub audio_frame_us: u16,
    /// The host's display name (its `YUNHUAN_HOST_NAME`, else the machine hostname) — how the
    /// client should label this host in its saved-hosts list. This is how a manually-added or
    /// WireGuard-only host gets a NAME at all: the name previously travelled only in the mDNS
    /// advert, so with discovery removed there was no channel left and the list fell back to
    /// showing the address. Carrying it in the `Welcome` means the client learns it over the
    /// connection it has already authenticated — the exact argument `mgmt_port` above made for
    /// the same wire.
    ///
    /// Wire form: `u8 len || UTF-8 bytes`, appended after the audio block (`audio_off + 8`, i.e.
    /// offset 87 for AES / 119 behind a ChaCha key). Emitting it forces EVERY earlier placeholder
    /// (cipher, mgmt_port, grants/expiry, the audio block — all at their defaults when unset), the
    /// same chain discipline as every link before it; an older host that omits it decodes to
    /// `host_name_len == 0` = no name. Fixed-size storage keeps `Welcome` `Copy`; names are capped
    /// at 64 bytes (truncated on a char boundary by [`Welcome::set_host_name`]).
    pub host_name: [u8; 64],
    /// Byte length of the valid prefix of [`host_name`](Self::host_name); `0` = no name.
    pub host_name_len: u8,
    /// The second host-capability byte — the `0x80` wall in `host_caps` predicted it; see
    /// [`HOST_CAP2_REPEAT_MARK`](super::HOST_CAP2_REPEAT_MARK) (currently its only bit).
    /// The LAST link of the placeholder chain: it trails the host-name block (one byte at
    /// `audio_off + 9 + host_name_len`), so emitting it forces every earlier placeholder —
    /// the name block included, which then rides as `len = 0`, exactly what its absence
    /// decodes to. Absent (an older host) → `0`: no repeat marking, and the client's ABR
    /// keeps its legacy window arithmetic.
    pub host_caps2: u8,
    /// The hub relay this host registers with (`--wg-register`), as `ip:port` UTF-8 —
    /// the chain's LAST link, trailing `host_caps2` as `u8 len || bytes`. A client that
    /// reads it learns the relay as a transport fallback (the loss probe's relay path,
    /// and a direct-dial-failure retry) with zero platform config; an older client skips
    /// it by the same placeholder discipline (absent → `hub_addr_len == 0`). Fixed-size
    /// storage like `host_name` (63-byte cap — "255.255.255.255:65535" is 21).
    pub hub_addr: [u8; 64],
    /// Byte length of the valid prefix of [`hub_addr`](Self::hub_addr); `0` = the host
    /// registers with no hub.
    pub hub_addr_len: u8,
}

/// `client → host`: data plane is bound, begin streaming.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub client_udp_port: u16,
}

/// Truncate `s` to at most `max` bytes on a UTF-8 char boundary (so a multi-byte char straddling
/// the cap is dropped whole, never split). Shared by Hello's length-prefixed name/launch fields
/// and [`PairRequest`](super::PairRequest)'s copy of the same name cap.
pub(super) fn truncate_to(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(22);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.abi_version.to_le_bytes());
        b.extend_from_slice(&self.mode.width.to_le_bytes());
        b.extend_from_slice(&self.mode.height.to_le_bytes());
        b.extend_from_slice(&self.mode.refresh_hz.to_le_bytes());
        b.push(self.compositor.to_u8()); // appended at offset 20 — older hosts read [0..20] and skip it
        b.push(self.gamepad.to_u8()); // appended at offset 21 — same back-compat discipline
        b.extend_from_slice(&self.bitrate_kbps.to_le_bytes()); // appended at offset 22..26
                                                               // name at offset 26: len u8 || UTF-8. Omitted when `None` *and* there is no later field —
                                                               // so a Hello with neither name nor launch stays byte-identical to the bitrate-era form
                                                               // (26 bytes). When `launch` is present we must still emit name's length byte (0 for None)
                                                               // so `launch` lands at a deterministic offset.
                                                               // `video_caps`/`audio_channels` are the trailing fields, after `launch`; when either is
                                                               // present (video_caps non-zero / audio_channels not stereo) the name/launch length bytes
                                                               // AND the video_caps byte must still be emitted (0 / 0) so the later byte lands at a
                                                               // deterministic offset — the same discipline `launch` already imposes on `name`.
                                                               // Trailing single-byte fields, in wire order. Each is emitted when it (or ANY later field)
                                                               // carries a non-default value, so a present field always lands at a deterministic offset.
        let ac_present = self.audio_channels != 2;
        let vcodecs_present = self.video_codecs != 0;
        let pref_present = self.preferred_codec != 0;
        let hdr_present = self.display_hdr.is_some();
        let ccaps_present = self.client_caps != 0;
        let msp_present = self.max_shard_payload != 0;
        // The hi-res audio request (design/hi-res-audio.md §7). BOTH the wire's `0` and the legacy
        // value count as "default": decode resolves an absent field to 48 000 / 16 bits, so a
        // struct carrying those explicitly must produce the same bytes as one left at zero —
        // otherwise "the legacy request" would have two wire forms, only one of them byte-identical
        // to the pre-hi-res Hello, and which one you got would depend on how the caller spelled it.
        let arate_present =
            self.audio_rate_hz != 0 && self.audio_rate_hz != crate::audio::SAMPLE_RATE_HZ;
        let abits_present = self.audio_bits != 0 && self.audio_bits != crate::audio::pcm::BITS_16;
        let audio_present = arate_present || abits_present;
        let need_placeholders = self.video_caps != 0
            || ac_present
            || vcodecs_present
            || pref_present
            || hdr_present
            || ccaps_present
            || msp_present
            || audio_present;
        match (&self.name, &self.launch) {
            (None, None) if !need_placeholders => {}
            (name, _) => {
                let n = truncate_to(name.as_deref().unwrap_or(""), HELLO_NAME_MAX);
                b.push(n.len() as u8);
                b.extend_from_slice(n.as_bytes());
            }
        }
        // launch after name: len u8 || UTF-8.
        if self.launch.is_some() || need_placeholders {
            let l = truncate_to(self.launch.as_deref().unwrap_or(""), HELLO_LAUNCH_MAX);
            b.push(l.len() as u8);
            b.extend_from_slice(l.as_bytes());
        }
        // video_caps: single trailing byte. Emitted when non-zero OR when a later field follows (so
        // that field lands at a deterministic offset right after it).
        if need_placeholders {
            b.push(self.video_caps);
        }
        // audio_channels: emitted when non-stereo OR a later field follows.
        if ac_present
            || vcodecs_present
            || pref_present
            || hdr_present
            || ccaps_present
            || msp_present
            || audio_present
        {
            b.push(self.audio_channels);
        }
        // video_codecs: emitted when non-zero OR a later field follows.
        if vcodecs_present
            || pref_present
            || hdr_present
            || ccaps_present
            || msp_present
            || audio_present
        {
            b.push(self.video_codecs);
        }
        // preferred_codec: emitted when non-zero OR a later field follows.
        if pref_present || hdr_present || ccaps_present || msp_present || audio_present {
            b.push(self.preferred_codec);
        }
        // display_hdr: fixed HDR_META_BODY_LEN-byte HdrMeta body; omitted when `None` even if
        // later fields follow (no placeholder form — the decoder disambiguates by remaining
        // length, which caps the post-HDR tail at HDR_META_BODY_LEN − 1 bytes).
        if let Some(m) = &self.display_hdr {
            super::datagram::write_hdr_meta_body(m, &mut b);
        }
        // client_caps: single byte after the (optional) HDR block. Emitted when non-zero OR a
        // later field follows.
        if ccaps_present || msp_present || audio_present {
            b.push(self.client_caps);
        }
        // max_shard_payload: 2 trailing LE bytes after client_caps. Emitted when non-zero OR a
        // later field follows.
        if msp_present || audio_present {
            b.extend_from_slice(&self.max_shard_payload.to_le_bytes());
        }
        // audio_rate_hz: 4 trailing LE bytes. Emitted when non-default OR `audio_bits` follows —
        // in which case it goes out as the legacy 48 000 rather than as `self.audio_rate_hz`,
        // because a caller that left the rate at the struct's `0` still means "48 kHz" and the
        // byte a decoder reads must say the same thing the struct does.
        if audio_present {
            let rate = if arate_present {
                self.audio_rate_hz
            } else {
                crate::audio::SAMPLE_RATE_HZ
            };
            b.extend_from_slice(&rate.to_le_bytes());
        }
        // audio_bits: the last byte of the message, so nothing can force it — emitted only when
        // the depth itself is non-default (a 96 kHz/16-bit request stops after the rate).
        if abits_present {
            b.push(self.audio_bits);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Hello> {
        if b.len() < 20 || &b[0..4] != MAGIC {
            return Err(PunktfunkError::InvalidArg("bad Hello"));
        }
        let u32at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        // Locate the trailing single-byte fields once. name (26) and launch are `len u8 || UTF-8`
        // blocks; their RAW length bytes (even when zero placeholders, or oversized garbage)
        // determine where the tail starts, so a corrupt name never panics — it just pushes the
        // later offsets out of range and those fields decode to their defaults.
        let name_len = b.get(26).copied().unwrap_or(0) as usize;
        let launch_off = 27 + name_len; // launch's length byte
        let launch_len = b.get(launch_off).copied().unwrap_or(0) as usize;
        let tail = launch_off + 1 + launch_len; // first trailing byte: video_caps

        // Where the post-HDR tail starts. `display_hdr` is a FIXED HDR_META_BODY_LEN-byte block
        // with no placeholder form, so its presence is decided by REMAINING LENGTH: ≥ that many
        // bytes after `preferred_codec` ⇒ the block is there and the post-HDR fields follow it;
        // fewer ⇒ there is no block and those bytes ARE the post-HDR fields. Sound only while the
        // whole post-HDR tail stays under HDR_META_BODY_LEN bytes — the budget documented on
        // [`Hello::client_caps`] (8 of 27 spent). Computed ONCE: every field from `client_caps` on
        // reads off it, and four copies of this predicate would be four chances to update three.
        let has_hdr = b.len().saturating_sub(tail + 4) >= super::datagram::HDR_META_BODY_LEN;
        let post_hdr = if has_hdr {
            tail + 4 + super::datagram::HDR_META_BODY_LEN
        } else {
            tail + 4
        };
        Ok(Hello {
            abi_version: u32at(4),
            mode: Mode {
                width: u32at(8),
                height: u32at(12),
                refresh_hz: u32at(16),
            },
            // Optional trailing bytes — an older client that omits them requests `Auto`.
            compositor: b
                .get(20)
                .map(|&v| CompositorPref::from_u8(v))
                .unwrap_or_default(),
            gamepad: b
                .get(21)
                .map(|&v| GamepadPref::from_u8(v))
                .unwrap_or_default(),
            // Optional trailing 4 bytes (LE) — absent on an older client → `0` (host default).
            bitrate_kbps: b
                .get(22..26)
                .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                .unwrap_or(0),
            // Optional trailing device name: len u8 || UTF-8. Absent / oversized / non-UTF-8 →
            // `None` (never fail the handshake over a label).
            name: (name_len > 0 && name_len <= HELLO_NAME_MAX)
                .then(|| {
                    b.get(27..27 + name_len)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .map(String::from)
                })
                .flatten(),
            // Optional trailing launch id, right after name's block (same len/UTF-8 discipline).
            launch: (launch_len > 0 && launch_len <= HELLO_LAUNCH_MAX)
                .then(|| {
                    b.get(launch_off + 1..launch_off + 1 + launch_len)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .map(String::from)
                })
                .flatten(),
            // The trailing single bytes, in wire order from `tail` (see the encode-side layout).
            // Each is absent on an older client and decodes to its documented default.
            video_caps: b.get(tail).copied().unwrap_or(0),
            // Normalized so a corrupt/unsupported channel count can't build a bad decoder.
            audio_channels: crate::audio::normalize_channels(b.get(tail + 1).copied().unwrap_or(2)),
            // `0` = an older client (which `resolve_codec` treats as HEVC-only).
            video_codecs: b.get(tail + 2).copied().unwrap_or(0),
            // `0` = no preference; the host decides by precedence.
            preferred_codec: b.get(tail + 3).copied().unwrap_or(0),
            // Optional trailing HdrMeta body (fixed length) — absent on an older client / a
            // client without an HDR display → `None` (the host keeps its EDID defaults). See
            // `has_hdr` above for why presence is a length question rather than a flag.
            display_hdr: has_hdr
                .then(|| {
                    b.get(tail + 4..tail + 4 + super::datagram::HDR_META_BODY_LEN)
                        .map(super::datagram::read_hdr_meta_body)
                })
                .flatten(),
            // client_caps: the byte after the HDR block when present, else directly at tail+4.
            client_caps: b.get(post_hdr).copied().unwrap_or(0),
            // max_shard_payload: 2 LE bytes after client_caps.
            // Absent on an older client → 0 = no mid-session renegotiation, no jumbo.
            max_shard_payload: b
                .get(post_hdr + 1..post_hdr + 3)
                .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
                .unwrap_or(0),
            // The hi-res audio request: 4 LE rate bytes then the depth byte. Absent (an older
            // client) or an explicit `0` → the legacy 48 kHz / 16-bit, which is what a client
            // that never heard of this feature is asking for. Resolved to the SEMANTIC default
            // rather than left as a raw 0 so nothing downstream has to remember that "0 means
            // 48 000" — the host's gate and the client's device-open both read a real rate.
            //
            // Beyond zero the rate is NOT range-checked: the ladder is 48/96 kHz today and grows
            // once JitterPolicy's integer samples-per-ms arithmetic is reworked, and quietly
            // rewriting a rate we don't recognise into one we do is the "label right, content
            // wrong" lie this whole feature is built to avoid. The HOST decides what it can
            // honour, and answers in `Welcome::audio_rate_hz`.
            audio_rate_hz: b
                .get(post_hdr + 3..post_hdr + 7)
                .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                .filter(|&hz| hz != 0)
                .unwrap_or(crate::audio::SAMPLE_RATE_HZ),
            // The depth IS checked, because it is a byte stride rather than a label: a value the
            // plane cannot carry would size a `0xD3` unpack wrongly. It can only come off a
            // corrupt or future wire (this message rides the pinned-TLS control stream), and a
            // request is only a request — falling back to 16 costs a hi-res session, never
            // correctness.
            audio_bits: match b.get(post_hdr + 7).copied() {
                Some(d) if crate::audio::pcm::depth_is_supported(d) => d,
                _ => crate::audio::pcm::BITS_16,
            },
        })
    }
}

impl Welcome {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.abi_version.to_le_bytes());
        b.extend_from_slice(&self.udp_port.to_le_bytes());
        b.extend_from_slice(&self.mode.width.to_le_bytes());
        b.extend_from_slice(&self.mode.height.to_le_bytes());
        b.extend_from_slice(&self.mode.refresh_hz.to_le_bytes());
        b.push(match self.fec.scheme {
            FecScheme::Gf8 => 0,
            FecScheme::Gf16 => 1,
        });
        b.push(self.fec.fec_percent);
        b.extend_from_slice(&self.fec.max_data_per_block.to_le_bytes());
        b.extend_from_slice(&self.shard_payload.to_le_bytes());
        b.push(self.encrypt as u8);
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.frames.to_le_bytes());
        b.push(self.compositor.to_u8()); // appended at offset 53 — older clients read [0..53] and skip it
        b.push(self.gamepad.to_u8()); // appended at offset 54 — same back-compat discipline
        b.extend_from_slice(&self.bitrate_kbps.to_le_bytes()); // appended at offset 55..59
        b.push(self.bit_depth); // appended at offset 59 — older clients read [0..59] and skip it
                                // Colour signalling at offsets 60..64 — older clients stop before these → SDR BT.709.
        b.push(self.color.primaries);
        b.push(self.color.transfer);
        b.push(self.color.matrix);
        b.push(self.color.full_range);
        // Chroma subsampling at offset 64 — older clients stop before this → 4:2:0 (CHROMA_IDC_420).
        b.push(self.chroma_format);
        // Audio channel count at offset 65 — older clients stop before this → stereo (2).
        b.push(self.audio_channels);
        // Resolved video codec at offset 66 — older clients stop before this → HEVC.
        b.push(self.codec);
        // Host input caps at offset 67 — older clients stop before this → 0 (legacy input only).
        b.push(self.host_caps);
        // Session cipher at offset 68 + the 32-byte ChaCha key at 69..101 — emitted ONLY when a
        // non-default cipher was negotiated, so an AES session's Welcome stays byte-identical
        // to the pre-cipher wire form. The host only sets cipher toward a client that
        // advertised VIDEO_CAP_CHACHA20, so an old client never sees these bytes at all.
        debug_assert_eq!(
            self.cipher == CIPHER_CHACHA20_POLY1305,
            self.key_chacha.is_some(),
            "key_chacha present iff cipher == 1"
        );
        //
        // ⚠ `mgmt_port` follows the cipher block, so emitting it FORCES the cipher byte even for
        // an AES session — the placeholder discipline `Hello::encode` already uses for
        // `audio_channels`/`preferred_codec`. Without that, an AES Welcome carrying a mgmt port
        // would put the port's low byte at offset 68, exactly where every 0.28.x client reads
        // `cipher` — and that decode is deliberately fail-closed on an unknown id, so the whole
        // handshake would break against currently-shipped clients. An explicit `cipher = 0` is
        // harmless by comparison: a current client reads AES (correct), and a pre-cipher client
        // stops before 68 regardless.
        // The access advert (grants + expiry) follows `mgmt_port`, extending the same chain:
        // emitting it forces BOTH placeholders before it — the cipher byte (as 0 = AES) and the
        // mgmt port (as 0 = not advertised, exactly what its absence decodes to) — so the two
        // u32s always land at a deterministic offset. A full-control permanent session
        // (`GRANT_ALL`, no deadline) is what every absent-field decode yields anyway, so it is
        // omitted and the common case stays byte-identical to the pre-grants wire form.
        // The hi-res audio block (codec + resolved rate/depth/frame) extends the chain one link
        // further still, and its presence test is the CODEC alone: "this session is not plain
        // legacy Opus". Deliberately not "any of the four differs from its default" — a hi-res
        // session at 48 kHz/16-bit would then be indistinguishable on the wire from an Opus one,
        // and the client would open the wrong plane. Conversely an Opus session never emits the
        // block whatever the other three say, so today's Welcome stays byte-identical — the
        // interop guarantee the cipher byte bought and every link since has had to keep.
        let mgmt_present = self.mgmt_port != 0;
        let access_present = self.grants != super::access::GRANT_ALL || self.expires_in_secs != 0;
        let audio_present = self.audio_codec != AUDIO_CODEC_OPUS;
        // The host name is the last link of the placeholder chain: emitting it forces the cipher
        // byte, the mgmt port, the access pair AND the audio block (each at its default when
        // unset — an Opus session emits codec 0 / 48 kHz / 16-bit / 0, which decodes exactly like
        // their absence), so the name lands at a deterministic offset for every receiver.
        let name_present = self.host_name_len != 0;
        debug_assert!(
            self.host_name_len as usize <= self.host_name.len(),
            "host_name_len within the 64-byte storage"
        );
        // `host_caps2` is the chain's last link, trailing the (variable-length) name block: a
        // set caps2 with no name emits the name block as `len = 0` — the placeholder decodes
        // to exactly what its absence meant, the discipline every link of the chain keeps.
        let caps2_present = self.host_caps2 != 0;
        // …and the hub address trails caps2, one link further (same rule: its presence
        // forces caps2 as a placeholder, which a hub-only host then writes as 0).
        let hub_present = self.hub_addr_len != 0;
        debug_assert!(
            self.hub_addr_len as usize <= self.hub_addr.len(),
            "hub_addr_len within the 64-byte storage"
        );
        if self.cipher != CIPHER_AES_128_GCM
            || mgmt_present
            || access_present
            || audio_present
            || name_present
            || caps2_present
            || hub_present
        {
            b.push(self.cipher);
            if let Some(k) = &self.key_chacha {
                b.extend_from_slice(k);
            }
            if mgmt_present
                || access_present
                || audio_present
                || name_present
                || caps2_present
                || hub_present
            {
                b.extend_from_slice(&self.mgmt_port.to_le_bytes());
            }
            if access_present || audio_present || name_present || caps2_present || hub_present {
                b.extend_from_slice(&self.grants.to_le_bytes());
                b.extend_from_slice(&self.expires_in_secs.to_le_bytes());
            }
            if audio_present || name_present || caps2_present || hub_present {
                b.push(self.audio_codec);
                b.extend_from_slice(&self.audio_rate_hz.to_le_bytes());
                b.push(self.audio_bits);
                b.extend_from_slice(&self.audio_frame_us.to_le_bytes());
            }
            if name_present || caps2_present || hub_present {
                b.push(self.host_name_len);
                b.extend_from_slice(&self.host_name[..self.host_name_len as usize]);
            }
            if caps2_present || hub_present {
                b.push(self.host_caps2);
            }
            if hub_present {
                b.push(self.hub_addr_len);
                b.extend_from_slice(&self.hub_addr[..self.hub_addr_len as usize]);
            }
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Welcome> {
        // Layout (LE): magic[0..4] abi[4..8] port[8..10] w[10..14] h[14..18] hz[18..22]
        // scheme[22] pct[23] max_data[24..26] shard[26..28] encrypt[28] key[29..45]
        // salt[45..49] frames[49..53] compositor[53] gamepad[54] bitrate_kbps[55..59]
        // bit_depth[59] color.primaries[60] color.transfer[61] color.matrix[62] color.range[63]
        // chroma_format[64] audio_channels[65] codec[66] host_caps[67] cipher[68]
        // key_chacha[69..101] mgmt_port[69..71 | 101..103] grants[71..75 | 103..107]
        // expires_in_secs[75..79 | 107..111] audio_codec[79 | 111] audio_rate_hz[80..84 | 112..116]
        // audio_bits[84 | 116] audio_frame_us[85..87 | 117..119] host_name_len[87 | 119]
        // host_name[88..88+len | 120..120+len] host_caps2[88+len | 120+len] (everything from
        // compositor on is
        // an optional trailing byte; an older host stops earlier; cipher/key_chacha are present
        // only when ChaCha was negotiated). `mgmt_port`, the access pair and the audio block are
        // the fields whose offsets are NOT fixed: they follow the cipher block, shifted by 32 when
        // a ChaCha key precedes them — which is why every one of them is read off `mgmt_off`
        // rather than a constant, and why the tests cover BOTH ciphers. Emitting a later field
        // forces every earlier one (see `encode`), so "cipher absent" and "mgmt_port present" —
        // or "grants absent" and "audio_codec present" — can never both hold. Full length: 87
        // bytes for a hi-res AES session, 119 behind a ChaCha key.
        if b.len() < 53 || &b[0..4] != MAGIC {
            return Err(PunktfunkError::InvalidArg("bad Welcome"));
        }
        let u32at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u16at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let mut key = [0u8; 16];
        key.copy_from_slice(&b[29..45]);
        let mut salt = [0u8; 4];
        salt.copy_from_slice(&b[45..49]);
        // Session cipher at 68 — absent on an older host → AES-128-GCM. Fail-closed on
        // anything else: `cipher == 1` with fewer than 32 key bytes must be an error (a silent
        // AES fallback would yield an undecryptable session with a confusing failure
        // signature), and an unknown id (≥ 2) reaching us is a bug — a host only picks a
        // cipher this client advertised — never a legitimate negotiation.
        let cipher = b.get(68).copied().unwrap_or(CIPHER_AES_128_GCM);
        let key_chacha = match cipher {
            CIPHER_AES_128_GCM => None,
            CIPHER_CHACHA20_POLY1305 => {
                let bytes = b
                    .get(69..101)
                    .ok_or(PunktfunkError::InvalidArg("bad Welcome"))?;
                let mut k = [0u8; 32];
                k.copy_from_slice(bytes);
                Some(k)
            }
            _ => return Err(PunktfunkError::InvalidArg("bad Welcome")),
        };
        // The mgmt port sits after the cipher block, so its offset depends on whether a ChaCha key
        // preceded it. Absent (an older host, or one that did not advertise) → `0` = unknown, and
        // the client falls back to the compiled-in default.
        let mgmt_off = if cipher == CIPHER_CHACHA20_POLY1305 {
            101
        } else {
            69
        };
        let mgmt_port = b
            .get(mgmt_off..mgmt_off + 2)
            .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
            .unwrap_or(0);
        // The access advert trails the mgmt port. Absent (an older host, or a full-control
        // permanent session — encode omits the default) → GRANT_ALL / no deadline, which is
        // exactly the pre-grants behavior; a truncated tail is never half an advert.
        let grants_off = mgmt_off + 2;
        let grants = b
            .get(grants_off..grants_off + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
            .unwrap_or(super::access::GRANT_ALL);
        let expires_in_secs = b
            .get(grants_off + 4..grants_off + 8)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
            .unwrap_or(0);
        // The audio block trails the access advert — 79 for AES, 111 behind a ChaCha key. Absent
        // (an older host, or any session the §8.4 gate resolved back to Opus, which encode omits)
        // → Opus at the legacy 48 kHz / 16-bit, frame length not applicable. That is exactly what
        // every pre-hi-res host meant, so nothing has to distinguish "old host" from "declined".
        let audio_off = grants_off + 8;
        // The codec id is taken VERBATIM, unlike the rate and depth below. A value we don't know
        // is not something to fold onto a default: `audio_codec` is what selects the plane, and
        // silently reporting Opus while the host ships 0xD3 would be silence — the one outcome
        // §8.4 calls unacceptable. The client cross-checks this against HOST_CAP_AUDIO_HIRES and
        // refuses a plane it cannot play, which is a decision it must make anyway and can make
        // loudly. (`1` = FLAC is reserved and emitted by nothing; see AUDIO_CODEC_FLAC_RESERVED.)
        let audio_codec = b.get(audio_off).copied().unwrap_or(AUDIO_CODEC_OPUS);
        // The resolved rate. Not clamped to the rates we know: the host states what it actually
        // opened, and a decoder that "corrected" 44 100 to 48 000 would be manufacturing precisely
        // the label-right/content-wrong lie §4.3 exists to prevent. Only `0`/absent is resolved,
        // to the legacy rate.
        let audio_rate_hz = b
            .get(audio_off + 1..audio_off + 5)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
            .filter(|&hz| hz != 0)
            .unwrap_or(crate::audio::SAMPLE_RATE_HZ);
        // The resolved depth IS range-checked, because unlike the rate it feeds an unpack stride:
        // a depth the plane cannot carry would have the client walking a `0xD3` payload at the
        // wrong step and reading noise, so it folds to 16 — the `audio_channels` precedent. Only a
        // corrupt or future wire reaches that branch (this rides the pinned-TLS control stream).
        let audio_bits = match b.get(audio_off + 5).copied() {
            Some(d) if crate::audio::pcm::depth_is_supported(d) => d,
            _ => crate::audio::pcm::BITS_16,
        };
        // The resolved frame duration. `0` = not applicable (an Opus session, or an older host).
        let audio_frame_us = b
            .get(audio_off + 6..audio_off + 8)
            .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
            .unwrap_or(0);
        // The host-name block trails the audio block (`u8 len || UTF-8 bytes`). Absent (an older
        // host, or a truncated tail) or a length that overruns the message / the 64-byte cap →
        // no name, exactly what a pre-name host meant; a corrupt byte can never read past the
        // buffer or the fixed storage.
        let name_off = audio_off + 8;
        let (host_name, host_name_len) = match b.get(name_off).copied() {
            Some(len) if len > 0 && len as usize <= 64 => {
                match b.get(name_off + 1..name_off + 1 + len as usize) {
                    Some(bytes) => {
                        let mut name = [0u8; 64];
                        name[..len as usize].copy_from_slice(bytes);
                        (name, len)
                    }
                    None => ([0u8; 64], 0),
                }
            }
            _ => ([0u8; 64], 0),
        };
        // `host_caps2` trails the name block — one byte at `name_off + 1 + len`. Absent (an
        // older host), an unreadable name length, or a truncated tail → 0: no repeat marking,
        // and the client's ABR keeps its legacy window arithmetic.
        let host_caps2 = match b.get(name_off).copied() {
            Some(len) if len as usize <= 64
                && b.len() >= name_off + 2 + len as usize =>
            {
                b[name_off + 1 + len as usize]
            }
            _ => 0,
        };
        // …and the hub address trails caps2 — `u8 len || bytes`. Absent (an older host), a
        // name length that cannot be trusted, or a torn tail → no hub, never an error and
        // never an over-read.
        let (hub_addr, hub_addr_len) = match b.get(name_off).copied() {
            Some(nlen) if nlen as usize <= 64
                && b.len() >= name_off + 2 + nlen as usize =>
            {
                let hub_off = name_off + 2 + nlen as usize; // one past the caps2 byte
                match b.get(hub_off).copied() {
                    Some(len) if len as usize <= 64 => {
                        match b.get(hub_off + 1..hub_off + 1 + len as usize) {
                            Some(bytes) => {
                                let mut a = [0u8; 64];
                                a[..len as usize].copy_from_slice(bytes);
                                (a, len)
                            }
                            None => ([0u8; 64], 0),
                        }
                    }
                    _ => ([0u8; 64], 0),
                }
            }
            _ => ([0u8; 64], 0),
        };
        Ok(Welcome {
            abi_version: u32at(4),
            udp_port: u16at(8),
            mode: Mode {
                width: u32at(10),
                height: u32at(14),
                refresh_hz: u32at(18),
            },
            fec: FecConfig {
                scheme: if b[22] == 1 {
                    FecScheme::Gf16
                } else {
                    FecScheme::Gf8
                },
                fec_percent: b[23],
                max_data_per_block: u16at(24),
            },
            shard_payload: u16at(26),
            encrypt: b[28] != 0,
            key,
            salt,
            frames: u32at(49),
            // Optional trailing bytes — an older host that omits them leaves the resolved
            // compositor / gamepad backend unknown (`Auto`).
            compositor: b
                .get(53)
                .map(|&v| CompositorPref::from_u8(v))
                .unwrap_or_default(),
            gamepad: b
                .get(54)
                .map(|&v| GamepadPref::from_u8(v))
                .unwrap_or_default(),
            // Optional trailing 4 bytes (LE) — absent on an older host → `0` (unknown).
            bitrate_kbps: b
                .get(55..59)
                .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
                .unwrap_or(0),
            // Optional trailing byte — absent on an older host → `8` (8-bit, the only depth they
            // encode).
            bit_depth: b.get(59).copied().unwrap_or(8),
            // Optional trailing colour bytes — absent on an older host → SDR BT.709 limited.
            color: ColorInfo {
                primaries: b.get(60).copied().unwrap_or(ColorInfo::CP_BT709),
                transfer: b.get(61).copied().unwrap_or(ColorInfo::TRC_BT709),
                matrix: b.get(62).copied().unwrap_or(ColorInfo::MC_BT709),
                full_range: b.get(63).copied().unwrap_or(0),
            },
            // Optional trailing chroma byte — absent on an older host (or an explicit 0 / unknown
            // value) → 4:2:0. Only `CHROMA_IDC_444` flips the client to a 4:4:4 decode.
            chroma_format: match b.get(64).copied() {
                Some(CHROMA_IDC_444) => CHROMA_IDC_444,
                _ => CHROMA_IDC_420,
            },
            // Optional trailing audio-channel byte — absent on an older host → stereo. Any
            // non-{6,8} value normalizes to stereo so a corrupt byte never builds a bad decoder.
            audio_channels: crate::audio::normalize_channels(b.get(65).copied().unwrap_or(2)),
            // Optional trailing codec byte — absent on an older host (or an unknown value) → HEVC,
            // the codec every pre-negotiation host emitted.
            codec: match b.get(66).copied() {
                Some(CODEC_H264) => CODEC_H264,
                Some(CODEC_AV1) => CODEC_AV1,
                Some(CODEC_PYROWAVE) => CODEC_PYROWAVE,
                _ => CODEC_HEVC,
            },
            // Optional trailing host-caps byte — absent on an older host → 0 (no gamepad-state
            // snapshots; the client keeps sending legacy per-transition events).
            host_caps: b.get(67).copied().unwrap_or(0),
            mgmt_port,
            grants,
            expires_in_secs,
            cipher,
            key_chacha,
            audio_codec,
            audio_rate_hz,
            audio_bits,
            audio_frame_us,
            host_name,
            host_name_len,
            host_caps2,
            hub_addr,
            hub_addr_len,
        })
    }

    /// The hub relay this host registers with, if any (`hub_addr_len == 0` or non-UTF-8 →
    /// `None`). A client learns it as a transport fallback.
    pub fn hub_addr(&self) -> Option<&str> {
        let len = self.hub_addr_len as usize;
        if len == 0 || len > self.hub_addr.len() {
            return None;
        }
        std::str::from_utf8(&self.hub_addr[..len]).ok()
    }

    /// Set the advertised hub address, truncated to the 64-byte storage.
    pub fn set_hub_addr(&mut self, addr: &str) {
        let t = truncate_to(addr, 64);
        self.hub_addr = [0u8; 64];
        self.hub_addr[..t.len()].copy_from_slice(t.as_bytes());
        self.hub_addr_len = t.len() as u8;
    }

    /// The host's advertised display name, if any (`host_name_len == 0` or non-UTF-8 → `None`).
    pub fn host_name(&self) -> Option<&str> {
        let len = self.host_name_len as usize;
        if len == 0 || len > self.host_name.len() {
            return None;
        }
        std::str::from_utf8(&self.host_name[..len]).ok()
    }

    /// Set the advertised display name, truncated to the 64-byte storage on a UTF-8 char
    /// boundary (an over-long name loses whole trailing chars, never half a char).
    pub fn set_host_name(&mut self, name: &str) {
        let t = truncate_to(name, 64);
        self.host_name = [0u8; 64];
        self.host_name[..t.len()].copy_from_slice(t.as_bytes());
        self.host_name_len = t.len() as u8;
    }

    /// Build the data-plane [`Config`] this offer describes (for `role`).
    pub fn session_config(&self, role: Role) -> Config {
        let mut c = Config::p1_defaults(role);
        c.phase = ProtocolPhase::P1GameStream; // wire phase id pending the P2 packet rev
        c.fec = self.fec;
        c.shard_payload = self.shard_payload as usize;
        c.encrypt = self.encrypt;
        // The negotiated AEAD: the ChaCha key when cipher == 1 (guaranteed present by decode —
        // the `(1, None)` shape is unreachable off the wire), the legacy AES key otherwise.
        c.key = match (self.cipher, self.key_chacha) {
            (CIPHER_CHACHA20_POLY1305, Some(k)) => SessionKey::ChaCha20Poly1305(k),
            _ => SessionKey::Aes128Gcm(self.key),
        };
        c.salt = self.salt;
        // Client-side reassembler ceiling: p1_defaults' 64 MiB hostile-header memory bound is
        // ~10x larger than any real access unit. Derive it from the negotiated rate instead:
        // 4x the average frame size at the resolved bitrate (IDR headroom), floored at 8 MiB,
        // capped at the old 64 MiB. Purely local — the host never reassembles video and the
        // wire is self-describing, so old hosts are unaffected; a host that reports bitrate 0
        // (pre-negotiation) keeps the old bound.
        if role == Role::Client && self.bitrate_kbps > 0 {
            let per_frame = (self.bitrate_kbps as usize).saturating_mul(125)
                / self.mode.refresh_hz.max(1) as usize;
            c.max_frame_bytes = per_frame.saturating_mul(4).clamp(8 << 20, 64 << 20);
        }
        c
    }
}

/// Extension tag `5` on `Start`: `[profile, flags]` — the delivery profile this client
/// asks the host to stream under (`0` burst, `1` capped, `2` smooth) and what it wants
/// besides (the upstream flag bits 0x01 host-facts / 0x02 probe-only belong to the network
/// check, not ported here). A host that reads the tag answers it with
/// [`DeliveryChanged`](super::control::DeliveryChanged), and that answer is the client's
/// licence to send anything else about delivery; a host that skips it answers nothing and
/// streams as it always has. Absent = asks nothing.
pub const EXT_TAG_DELIVERY: u16 = 5;

/// What a client asks about delivery on `Start` ([`EXT_TAG_DELIVERY`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryAsk {
    /// `0` burst, `1` capped, `2` smooth; the host maps anything else to burst.
    pub profile: u8,
    pub flags: u8,
}

impl DeliveryAsk {
    pub fn encode(&self) -> [u8; 2] {
        [self.profile, self.flags]
    }

    /// The ask in a decoded block; `None` when the tag is absent or empty. A one-byte
    /// value asks for a profile and nothing else.
    pub fn from_ext(entries: &[(u16, &[u8])]) -> Option<DeliveryAsk> {
        let (_, v) = entries.iter().find(|(tag, _)| *tag == EXT_TAG_DELIVERY)?;
        Some(DeliveryAsk {
            profile: *v.first()?,
            flags: v.get(1).copied().unwrap_or(0),
        })
    }
}

/// Largest extension block on the wire, its `ext_len` header included. The block is read
/// before the peer is trusted, so this bounds what one message makes the other side hold.
pub const EXT_MAX_BYTES: usize = 4096;

/// Most entries in one block. Tags are unique, so this only bounds a flood of zero-length
/// entries inside [`EXT_MAX_BYTES`].
pub const EXT_MAX_ENTRIES: usize = 64;

/// Encode `ext_len u16 || (tag u16 || len u16 || value)*`, the block that follows the
/// frozen positional layout. `Err` on a repeated tag, a value past `u16::MAX`, or a block
/// past [`EXT_MAX_BYTES`] / [`EXT_MAX_ENTRIES`] — the rules [`decode_ext_block`] enforces,
/// so a peer never emits what the other side would reject.
pub fn encode_ext_block(entries: &[(u16, &[u8])]) -> Result<Vec<u8>> {
    let bad = || PunktfunkError::InvalidArg("bad handshake extension");
    let dup = || PunktfunkError::InvalidArg("duplicate handshake extension tag");
    if entries.len() > EXT_MAX_ENTRIES {
        return Err(bad());
    }
    let mut b = vec![0u8, 0u8];
    for (i, (tag, value)) in entries.iter().enumerate() {
        if entries[..i].iter().any(|(seen, _)| seen == tag) {
            return Err(dup());
        }
        let len = u16::try_from(value.len()).map_err(|_| bad())?;
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(value);
    }
    if b.len() > EXT_MAX_BYTES {
        return Err(bad());
    }
    let len = (b.len() - 2) as u16;
    b[0..2].copy_from_slice(&len.to_le_bytes());
    Ok(b)
}

/// Parse a block written by [`encode_ext_block`]. An unknown tag comes back untouched for
/// the caller to skip, never an error — that is what lets a newer peer talk to an older
/// one. `Err` on a truncated or oversized block or a repeated tag: the handshake fails
/// closed rather than act on half of what the peer meant.
pub fn decode_ext_block(b: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let bad = || PunktfunkError::InvalidArg("bad handshake extension");
    let dup = || PunktfunkError::InvalidArg("duplicate handshake extension tag");
    let len = b
        .get(0..2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()) as usize)
        .ok_or_else(bad)?;
    if len + 2 > EXT_MAX_BYTES {
        return Err(bad());
    }
    let mut rest = b.get(2..2 + len).ok_or_else(bad)?;
    let mut out: Vec<(u16, &[u8])> = Vec::new();
    while !rest.is_empty() {
        let head = rest.get(0..4).ok_or_else(bad)?;
        let tag = u16::from_le_bytes([head[0], head[1]]);
        let value_len = u16::from_le_bytes([head[2], head[3]]) as usize;
        // Bounds-checked before the split: a length a peer made up must not slice.
        let value = rest.get(4..4 + value_len).ok_or_else(bad)?;
        if out.len() == EXT_MAX_ENTRIES {
            return Err(bad());
        }
        if out.iter().any(|&(seen, _)| seen == tag) {
            return Err(dup());
        }
        out.push((tag, value));
        rest = &rest[4 + value_len..];
    }
    Ok(out)
}

/// The extension entries a client appends to its `Start`: currently just the delivery ask.
///
/// Empty toward a host without [`HOST_CAP2_EXT`](super::HOST_CAP2_EXT): that host reads
/// `Start`'s six frozen bytes and nothing else, so it never learns the ask — today's
/// behaviour, reached by never being told.
pub(crate) fn start_ext(host_caps2: u8, delivery: &[u8]) -> Vec<(u16, &[u8])> {
    if host_caps2 & super::HOST_CAP2_EXT == 0 {
        return Vec::new();
    }
    let mut out: Vec<(u16, &[u8])> = Vec::with_capacity(1);
    if !delivery.is_empty() {
        out.push((EXT_TAG_DELIVERY, delivery));
    }
    out
}

impl Start {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(6);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.client_udp_port.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Start> {
        if b.len() < 6 || &b[0..4] != MAGIC {
            return Err(PunktfunkError::InvalidArg("bad Start"));
        }
        Ok(Start {
            client_udp_port: u16::from_le_bytes([b[4], b[5]]),
        })
    }

    /// Start plus a tagged extension block at its fixed 6 bytes. The client sends one only
    /// after a Welcome carrying [`HOST_CAP2_EXT`](super::HOST_CAP2_EXT); Hello is frozen, so
    /// this is where a client-side extension rides.
    pub fn encode_ext(&self, entries: &[(u16, &[u8])]) -> Result<Vec<u8>> {
        let mut b = self.encode();
        b.extend_from_slice(&encode_ext_block(entries)?);
        Ok(b)
    }

    /// Entries a client appended to this Start; empty when it sent none. Call after
    /// [`Start::decode`] has accepted the prefix.
    pub fn decode_ext(b: &[u8]) -> Result<Vec<(u16, &[u8])>> {
        if b.len() <= 6 {
            return Ok(Vec::new());
        }
        decode_ext_block(&b[6..])
    }
}

#[cfg(test)]
mod tests {
    use crate::audio::pcm::{depth_is_supported, frame_us_for, BITS_16, BITS_24};
    use crate::audio::SAMPLE_RATE_HZ;
    use crate::config::{CompositorPref, FecConfig, FecScheme, GamepadPref, Mode, Role};
    use crate::quic::*;

    #[test]
    fn welcome_roundtrip() {
        let w = Welcome {
            abi_version: 1,
            udp_port: 9999,
            mode: Mode {
                width: 2560,
                height: 1440,
                refresh_hz: 240,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 20,
                max_data_per_block: 4096,
            },
            shard_payload: 1200,
            encrypt: true,
            key: [7u8; 16],
            salt: [1, 2, 3, 4],
            frames: 600,
            compositor: CompositorPref::Gamescope,
            gamepad: GamepadPref::DualSense,
            bitrate_kbps: 50_000,
            bit_depth: 10,
            color: ColorInfo::HDR10_BT2020_PQ,
            chroma_format: CHROMA_IDC_444,
            audio_channels: 2,
            codec: CODEC_H264, // exercise a non-default codec through the roundtrip
            host_caps: HOST_CAP_GAMEPAD_STATE,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: 0,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        assert_eq!(Welcome::decode(&w.encode()).unwrap(), w);

        // Client-side reassembler ceiling derives from the negotiated rate: 4x the average frame at
        // 50 Mbps/240 Hz is ~104 KB, so the 8 MiB floor governs. The host keeps the p1_defaults
        // bound (it never reassembles video), as does a client of a bitrate-0 (older) host.
        let cc = w.session_config(Role::Client);
        assert_eq!(cc.max_frame_bytes, 8 << 20);
        cc.validate().expect("derived client config validates");
        assert_eq!(w.session_config(Role::Host).max_frame_bytes, 64 << 20);
        let old_host = Welcome {
            bitrate_kbps: 0,
            ..w
        };
        assert_eq!(
            old_host.session_config(Role::Client).max_frame_bytes,
            64 << 20
        );
        // A high-rate mode scales past the floor: 1.5 Gbps at 60 Hz = 4 x 3.125 MB = 12.5 MB.
        let fat = Welcome {
            bitrate_kbps: 1_500_000,
            mode: Mode {
                width: 5120,
                height: 1440,
                refresh_hz: 60,
            },
            ..w
        };
        let derived = fat.session_config(Role::Client).max_frame_bytes;
        assert_eq!(derived, 4 * 1_500_000 * 125 / 60);
        assert!(derived > (8 << 20) && derived < (64 << 20));
    }

    #[test]
    fn welcome_cipher_negotiation_wire_and_back_compat() {
        use crate::crypto::SessionKey;
        let base = Welcome {
            abi_version: 2,
            udp_port: 7000,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 20,
                max_data_per_block: 4096,
            },
            shard_payload: 1200,
            encrypt: true,
            key: [7u8; 16],
            salt: [9, 8, 7, 6],
            frames: 0,
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 50_000,
            bit_depth: 8,
            color: ColorInfo::SDR_BT709,
            chroma_format: CHROMA_IDC_420,
            audio_channels: 2,
            codec: CODEC_HEVC,
            host_caps: 0,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: CIPHER_AES_128_GCM,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        // An AES session's Welcome is byte-identical to the pre-cipher wire form (68 bytes) —
        // the old-client × new-host interop guarantee.
        let enc = base.encode();
        assert_eq!(enc.len(), 68);
        assert_eq!(Welcome::decode(&enc).unwrap(), base);

        // ChaCha roundtrip: cipher byte at 68, the 32-byte key at 69..101.
        let k32: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let cha = Welcome {
            cipher: CIPHER_CHACHA20_POLY1305,
            key_chacha: Some(k32),
            ..base
        };
        let cenc = cha.encode();
        assert_eq!(cenc.len(), 68 + 1 + 32);
        assert_eq!(Welcome::decode(&cenc).unwrap(), cha);

        // A truncated old-host Welcome (no cipher byte) decodes to the AES default.
        let old_host = Welcome::decode(&cenc[..68]).unwrap();
        assert_eq!(old_host.cipher, CIPHER_AES_128_GCM);
        assert_eq!(old_host.key_chacha, None);

        // cipher == 1 with a missing / short key → Err, fail-closed (a silent AES fallback
        // would yield an undecryptable session with a confusing failure signature).
        assert!(Welcome::decode(&cenc[..69]).is_err());
        assert!(Welcome::decode(&cenc[..100]).is_err());

        // An unknown cipher id (≥ 2) → Err: the host only picks a cipher we advertised, so an
        // unknown id reaching us is a bug, never a legitimate negotiation.
        let mut bad = cenc.clone();
        bad[68] = 2;
        assert!(Welcome::decode(&bad).is_err());

        // session_config maps both variants onto the data-plane key, and both validate.
        let aes_cfg = base.session_config(Role::Client);
        assert_eq!(aes_cfg.key, SessionKey::Aes128Gcm([7u8; 16]));
        aes_cfg.validate().expect("AES config validates");
        let cha_cfg = cha.session_config(Role::Client);
        assert_eq!(cha_cfg.key, SessionKey::ChaCha20Poly1305(k32));
        cha_cfg.validate().expect("ChaCha config validates");

        // ── mgmt_port, the trailing field after the cipher block ──────────────────────────────
        //
        // ⚠ THE HAZARD THIS PINS: `mgmt_port` follows `cipher`, and `cipher` is emitted only when
        // non-default. Appending the port to an AES Welcome without forcing the cipher byte would
        // land the port's LOW BYTE at offset 68 — exactly where every shipped client reads
        // `cipher`, whose decode is fail-closed on an unknown id. 47991 is 0xBB57, so byte 68
        // would read 0x57 = 87, an unknown id, and EVERY 0.28.x client would fail the handshake
        // against a host that had merely moved its mgmt port. Assert the placeholder is there.
        let mgmt = Welcome {
            mgmt_port: 47991,
            ..base
        };
        let menc = mgmt.encode();
        assert_eq!(menc.len(), 68 + 1 + 2, "cipher placeholder + LE u16 port");
        assert_eq!(
            menc[68], CIPHER_AES_128_GCM,
            "the cipher byte MUST be present (as 0) so a current client still reads AES here"
        );
        assert_eq!(&menc[69..71], &47991u16.to_le_bytes());
        assert_eq!(Welcome::decode(&menc).unwrap(), mgmt);

        // With ChaCha the port sits after the 32-byte key instead, at 101..103.
        let both = Welcome {
            mgmt_port: 47991,
            cipher: CIPHER_CHACHA20_POLY1305,
            key_chacha: Some(k32),
            ..base
        };
        let benc = both.encode();
        assert_eq!(benc.len(), 68 + 1 + 32 + 2);
        assert_eq!(&benc[101..103], &47991u16.to_le_bytes());
        assert_eq!(Welcome::decode(&benc).unwrap(), both);

        // A host that advertises no mgmt port emits nothing extra — an AES Welcome stays exactly
        // 68 bytes, so this field costs the common case zero and cannot perturb an old client.
        assert_eq!(base.encode().len(), 68);
        // ...and an old host's Welcome decodes to 0 = unknown, never to a port we might dial.
        assert_eq!(Welcome::decode(&enc).unwrap().mgmt_port, 0);
        assert_eq!(Welcome::decode(&cenc).unwrap().mgmt_port, 0);
        // A truncated tail (one byte of the port) is not half a port: it reads as unknown.
        assert_eq!(Welcome::decode(&menc[..70]).unwrap().mgmt_port, 0);

        // ── grants + expiry, the access advert after the mgmt port ────────────────────────────
        //
        // Same chain discipline one link further: emitting the access pair forces BOTH the
        // cipher byte (as 0 = AES) and the mgmt port (as 0 = not advertised) so the two u32s
        // land at a deterministic offset — 71..79 for AES, 103..111 behind a ChaCha key.
        let guest = Welcome {
            grants: GRANT_PRESET_CONTROLLER_ONLY,
            expires_in_secs: 4 * 3600,
            ..base
        };
        let genc = guest.encode();
        assert_eq!(
            genc.len(),
            68 + 1 + 2 + 8,
            "cipher + mgmt placeholders + 2 u32s"
        );
        assert_eq!(genc[68], CIPHER_AES_128_GCM, "forced cipher placeholder");
        assert_eq!(
            &genc[69..71],
            &0u16.to_le_bytes(),
            "forced mgmt placeholder"
        );
        assert_eq!(&genc[71..75], &GRANT_PRESET_CONTROLLER_ONLY.to_le_bytes());
        assert_eq!(&genc[75..79], &(4u32 * 3600).to_le_bytes());
        assert_eq!(Welcome::decode(&genc).unwrap(), guest);
        // The forced-zero mgmt placeholder decodes exactly like its absence: unknown.
        assert_eq!(Welcome::decode(&genc).unwrap().mgmt_port, 0);

        // All three trailing features together, behind a ChaCha key: 103..111.
        let full_chain = Welcome {
            mgmt_port: 47991,
            grants: GRANT_PRESET_VIEW_ONLY,
            expires_in_secs: 60,
            cipher: CIPHER_CHACHA20_POLY1305,
            key_chacha: Some(k32),
            ..base
        };
        let fenc = full_chain.encode();
        assert_eq!(fenc.len(), 68 + 1 + 32 + 2 + 8);
        assert_eq!(&fenc[103..107], &GRANT_PRESET_VIEW_ONLY.to_le_bytes());
        assert_eq!(&fenc[107..111], &60u32.to_le_bytes());
        assert_eq!(Welcome::decode(&fenc).unwrap(), full_chain);

        // Old-welcome-decodes-with-defaults: every shorter wire form — the pre-cipher 68 bytes,
        // a cipher-only form, and a mgmt-port form — reads as full control, permanent. Grants
        // arriving as GRANT_ALL from an old host is the CORRECT meaning: that host enforces
        // nothing, exactly like a full-control session.
        for old in [&enc[..], &cenc[..], &menc[..]] {
            let w = Welcome::decode(old).unwrap();
            assert_eq!(w.grants, GRANT_ALL);
            assert_eq!(w.expires_in_secs, 0);
        }
        // A truncated advert (partial u32) is never half a mask; grants-without-expiry reads
        // the mask and leaves the deadline permanent.
        assert_eq!(Welcome::decode(&genc[..73]).unwrap().grants, GRANT_ALL);
        let g_only = Welcome::decode(&genc[..75]).unwrap();
        assert_eq!(g_only.grants, GRANT_PRESET_CONTROLLER_ONLY);
        assert_eq!(g_only.expires_in_secs, 0);

        // New-welcome-decoded-by-old-reader semantics: a 0.29-era reader stops at the bytes it
        // knows. The mgmt-port-era reader consumes [..71] of the guest Welcome and sees a valid
        // session (cipher 0 = AES, port 0 = unknown) — the appended advert never perturbs it.
        let old_view = Welcome::decode(&genc[..71]).unwrap();
        assert_eq!(old_view.cipher, CIPHER_AES_128_GCM);
        assert_eq!(old_view.mgmt_port, 0);
        assert_eq!(old_view, base);

        // A full-control permanent session emits NO advert — the common case stays
        // byte-identical to the pre-grants wire form (and to the pre-cipher one).
        assert_eq!(base.encode().len(), 68);
    }

    #[test]
    fn codec_negotiation_and_back_compat() {
        // resolve_codec precedence (HEVC > AV1 > H.264), no preference (0).
        assert_eq!(
            resolve_codec(CODEC_H264 | CODEC_HEVC, CODEC_HEVC | CODEC_AV1, 0),
            Some(CODEC_HEVC)
        );
        assert_eq!(
            resolve_codec(CODEC_H264 | CODEC_AV1, CODEC_AV1 | CODEC_H264, 0),
            Some(CODEC_AV1)
        );
        assert_eq!(resolve_codec(CODEC_H264, CODEC_H264, 0), Some(CODEC_H264));
        // A software host (H.264 only) + an HEVC-only client share nothing → refuse.
        assert_eq!(resolve_codec(CODEC_HEVC, CODEC_H264, 0), None);
        // An older client (0 = no codec byte) is treated as HEVC-only.
        assert_eq!(
            resolve_codec(0, CODEC_HEVC | CODEC_H264, 0),
            Some(CODEC_HEVC)
        );
        assert_eq!(resolve_codec(0, CODEC_H264, 0), None);

        // Soft preference: honored when the host can also emit it, overriding precedence...
        assert_eq!(
            resolve_codec(CODEC_H264 | CODEC_HEVC, CODEC_H264 | CODEC_HEVC, CODEC_H264),
            Some(CODEC_H264)
        );
        assert_eq!(
            resolve_codec(CODEC_HEVC | CODEC_AV1, CODEC_HEVC | CODEC_AV1, CODEC_AV1),
            Some(CODEC_AV1)
        );
        // ...but falls back to precedence when the preferred codec isn't in the shared set.
        assert_eq!(
            resolve_codec(CODEC_HEVC | CODEC_H264, CODEC_HEVC | CODEC_H264, CODEC_AV1),
            Some(CODEC_HEVC)
        );
        // A preference the host can't emit still can't rescue a no-shared-codec case.
        assert_eq!(resolve_codec(CODEC_HEVC, CODEC_H264, CODEC_HEVC), None);

        // PyroWave is opt-in ONLY (plan §3): mutual support NEVER auto-selects it — the ladder
        // ignores it entirely...
        assert_eq!(
            resolve_codec(CODEC_HEVC | CODEC_PYROWAVE, CODEC_HEVC | CODEC_PYROWAVE, 0),
            Some(CODEC_HEVC)
        );
        // ...even when it is the ONLY shared codec (an all-intra 200 Mbps stream must never be a
        // silent fallback)...
        assert_eq!(resolve_codec(CODEC_PYROWAVE, CODEC_PYROWAVE, 0), None);
        // ...it is reachable exclusively through the client's explicit preference.
        assert_eq!(
            resolve_codec(
                CODEC_HEVC | CODEC_PYROWAVE,
                CODEC_HEVC | CODEC_PYROWAVE,
                CODEC_PYROWAVE
            ),
            Some(CODEC_PYROWAVE)
        );
        // A pyrowave preference against a host without the backend falls back to the ladder.
        assert_eq!(
            resolve_codec(CODEC_HEVC | CODEC_PYROWAVE, CODEC_HEVC, CODEC_PYROWAVE),
            Some(CODEC_HEVC)
        );
        // And the negotiated bit SURVIVES the Welcome wire roundtrip — the decode whitelist
        // once folded unknown codec bytes (incl. PyroWave) to HEVC, which sent wavelet AUs
        // into an FFmpeg HEVC decoder on the first on-glass run.
        let mut pw_w = Welcome::decode(
            &Welcome {
                abi_version: 2,
                udp_port: 1,
                mode: Mode {
                    width: 1280,
                    height: 720,
                    refresh_hz: 60,
                },
                fec: FecConfig {
                    scheme: FecScheme::Gf16,
                    fec_percent: 0,
                    max_data_per_block: 1024,
                },
                shard_payload: 1024,
                encrypt: false,
                key: [0; 16],
                salt: [0; 4],
                frames: 0,
                compositor: CompositorPref::Auto,
                gamepad: GamepadPref::Auto,
                bitrate_kbps: 0,
                bit_depth: 8,
                color: ColorInfo::SDR_BT709,
                chroma_format: CHROMA_IDC_420,
                audio_channels: 2,
                codec: CODEC_PYROWAVE,
                host_caps: 0,
                mgmt_port: 0,
                grants: GRANT_ALL,
                expires_in_secs: 0,
                cipher: 0,
                key_chacha: None,
                audio_codec: AUDIO_CODEC_OPUS,
                audio_rate_hz: SAMPLE_RATE_HZ,
                audio_bits: BITS_16,
                audio_frame_us: 0,
                host_name: [0u8; 64],
                host_name_len: 0,
                host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(pw_w.codec, CODEC_PYROWAVE);
        // A genuinely unknown future bit still folds to the HEVC default.
        pw_w.codec = 0x40;
        assert_eq!(Welcome::decode(&pw_w.encode()).unwrap().codec, CODEC_HEVC);

        // A Hello advertising codecs roundtrips, and the wire form of a codec-only Hello decodes on
        // a build that ignores the trailing byte (back-compat: extra bytes are skipped).
        let h = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1280,
                height: 720,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2, // stereo — forces the video_caps/audio_channels placeholders
            video_codecs: CODEC_H264 | CODEC_HEVC,
            preferred_codec: CODEC_H264,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        let enc = h.encode();
        let dec = Hello::decode(&enc).unwrap();
        assert_eq!(dec.video_codecs, CODEC_H264 | CODEC_HEVC);
        assert_eq!(dec.preferred_codec, CODEC_H264);
        // Drop the preferred_codec byte → still decodes, video_codecs intact, preference gone.
        let no_pref = &enc[..enc.len() - 1];
        assert_eq!(
            Hello::decode(no_pref).unwrap().video_codecs,
            CODEC_H264 | CODEC_HEVC
        );
        assert_eq!(Hello::decode(no_pref).unwrap().preferred_codec, 0);
        // A pre-codec Hello (no video_codecs/preferred bytes) decodes to 0 → HEVC-only.
        let legacy = &enc[..enc.len() - 2];
        assert_eq!(Hello::decode(legacy).unwrap().video_codecs, 0);
        assert_eq!(Hello::decode(legacy).unwrap().preferred_codec, 0);

        // A pre-codec Welcome (no codec byte) decodes to HEVC.
        let mut w = Welcome::decode(
            &Welcome {
                abi_version: 2,
                udp_port: 1,
                mode: h.mode,
                fec: FecConfig {
                    scheme: FecScheme::Gf16,
                    fec_percent: 0,
                    max_data_per_block: 1024,
                },
                shard_payload: 1024,
                encrypt: false,
                key: [0; 16],
                salt: [0; 4],
                frames: 0,
                compositor: CompositorPref::Auto,
                gamepad: GamepadPref::Auto,
                bitrate_kbps: 0,
                bit_depth: 8,
                color: ColorInfo::SDR_BT709,
                chroma_format: CHROMA_IDC_420,
                audio_channels: 2,
                codec: CODEC_H264,
                host_caps: 0,
                mgmt_port: 0,
                grants: GRANT_ALL,
                expires_in_secs: 0,
                cipher: 0,
                key_chacha: None,
                audio_codec: AUDIO_CODEC_OPUS,
                audio_rate_hz: SAMPLE_RATE_HZ,
                audio_bits: BITS_16,
                audio_frame_us: 0,
                host_name: [0u8; 64],
                host_name_len: 0,
                host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(w.codec, CODEC_H264);
        w.codec = CODEC_HEVC;
        let wenc = w.encode();
        assert_eq!(
            Welcome::decode(&wenc[..wenc.len() - 1]).unwrap().codec,
            CODEC_HEVC
        );
    }

    #[test]
    fn hello_start_roundtrip() {
        let h = Hello {
            abi_version: 1,
            mode: Mode {
                width: 1280,
                height: 720,
                refresh_hz: 120,
            },
            compositor: CompositorPref::Kwin,
            gamepad: GamepadPref::DualSense,
            bitrate_kbps: 25_000,
            name: Some("Test Device".into()),
            launch: Some("steam:570".into()),
            video_caps: VIDEO_CAP_10BIT,
            audio_channels: 2,
            video_codecs: CODEC_H264 | CODEC_HEVC, // exercise the codec bitfield roundtrip
            preferred_codec: CODEC_HEVC,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        assert_eq!(Hello::decode(&h.encode()).unwrap(), h);
        let s = Start {
            client_udp_port: 1234,
        };
        assert_eq!(Start::decode(&s.encode()).unwrap(), s);
    }

    #[test]
    fn hello_welcome_compositor_back_compat() {
        // Trailing optional bytes (compositor at 20/53, gamepad at 21/54): a legacy peer's
        // shorter message still decodes (missing fields = Auto), and a legacy peer reading a
        // new message ignores the trailing bytes. Simulate both directions by truncation.
        let h = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Mutter,
            gamepad: GamepadPref::DualSense,
            bitrate_kbps: 80_000,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        let enc = h.encode();
        assert_eq!(enc.len(), 26);
        // Legacy (20-byte) Hello → both Auto, no bitrate, mode intact.
        let legacy = Hello::decode(&enc[..20]).unwrap();
        assert_eq!(legacy.compositor, CompositorPref::Auto);
        assert_eq!(legacy.gamepad, GamepadPref::Auto);
        assert_eq!(legacy.bitrate_kbps, 0);
        assert_eq!(legacy.mode, h.mode);
        // Compositor-era (21-byte) Hello → compositor intact, gamepad Auto.
        let mid = Hello::decode(&enc[..21]).unwrap();
        assert_eq!(mid.compositor, CompositorPref::Mutter);
        assert_eq!(mid.gamepad, GamepadPref::Auto);
        // Gamepad-era (22-byte) Hello → compositor + gamepad intact, bitrate 0 (host default).
        let pre_bitrate = Hello::decode(&enc[..22]).unwrap();
        assert_eq!(pre_bitrate.gamepad, GamepadPref::DualSense);
        assert_eq!(pre_bitrate.bitrate_kbps, 0);
        // Full message → bitrate intact.
        assert_eq!(Hello::decode(&enc).unwrap().bitrate_kbps, 80_000);

        let w = Welcome {
            abi_version: 2,
            udp_port: 7000,
            mode: h.mode,
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 20,
                max_data_per_block: 4096,
            },
            shard_payload: 1200,
            encrypt: true,
            key: [3u8; 16],
            salt: [9, 8, 7, 6],
            frames: 0,
            compositor: CompositorPref::Kwin,
            gamepad: GamepadPref::Xbox360,
            bitrate_kbps: 120_000,
            bit_depth: 10,
            color: ColorInfo::HDR10_BT2020_PQ,
            chroma_format: CHROMA_IDC_444,
            audio_channels: 6, // 5.1 — exercises the non-default trailing byte
            codec: CODEC_HEVC,
            host_caps: HOST_CAP_GAMEPAD_STATE,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: 0,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        let wenc = w.encode();
        assert_eq!(wenc.len(), 68); // 60 base + 4 colour + chroma + audio-channels + codec + host-caps
        let legacy_w = Welcome::decode(&wenc[..53]).unwrap();
        assert_eq!(legacy_w.compositor, CompositorPref::Auto);
        assert_eq!(legacy_w.gamepad, GamepadPref::Auto);
        assert_eq!(legacy_w.bitrate_kbps, 0);
        assert_eq!(legacy_w.frames, 0);
        assert_eq!(legacy_w.key, w.key);
        let mid_w = Welcome::decode(&wenc[..54]).unwrap();
        assert_eq!(mid_w.compositor, CompositorPref::Kwin);
        assert_eq!(mid_w.gamepad, GamepadPref::Auto);
        // Gamepad-era (55-byte) Welcome → gamepad intact, bitrate 0 (unknown).
        let pre_bitrate_w = Welcome::decode(&wenc[..55]).unwrap();
        assert_eq!(pre_bitrate_w.gamepad, GamepadPref::Xbox360);
        assert_eq!(pre_bitrate_w.bitrate_kbps, 0);
        assert_eq!(pre_bitrate_w.bit_depth, 8); // older host (no trailing byte) → 8-bit assumed
        assert_eq!(legacy_w.bit_depth, 8);
        // A pre-colour (60-byte) Welcome → SDR BT.709 (the only colour those hosts produced).
        let pre_color_w = Welcome::decode(&wenc[..60]).unwrap();
        assert_eq!(pre_color_w.bit_depth, 10);
        assert_eq!(pre_color_w.color, ColorInfo::SDR_BT709);
        assert_eq!(pre_color_w.chroma_format, CHROMA_IDC_420); // pre-chroma host → 4:2:0
        assert_eq!(legacy_w.color, ColorInfo::SDR_BT709);
        assert_eq!(legacy_w.chroma_format, CHROMA_IDC_420);
        // A pre-chroma (64-byte) Welcome carries colour but no chroma/audio bytes → 4:2:0 + stereo.
        let pre_chroma_w = Welcome::decode(&wenc[..64]).unwrap();
        assert_eq!(pre_chroma_w.color, ColorInfo::HDR10_BT2020_PQ);
        assert_eq!(pre_chroma_w.chroma_format, CHROMA_IDC_420);
        assert_eq!(pre_chroma_w.audio_channels, 2); // audio byte (offset 65) absent → stereo
                                                    // A pre-audio (65-byte) Welcome carries chroma but no audio byte → 4:4:4 + stereo.
        let pre_audio_w = Welcome::decode(&wenc[..65]).unwrap();
        assert_eq!(pre_audio_w.chroma_format, CHROMA_IDC_444);
        assert_eq!(pre_audio_w.audio_channels, 2);
        assert_eq!(Welcome::decode(&wenc).unwrap().bitrate_kbps, 120_000);
        assert_eq!(Welcome::decode(&wenc).unwrap().bit_depth, 10); // full form carries it
        assert_eq!(
            Welcome::decode(&wenc).unwrap().color,
            ColorInfo::HDR10_BT2020_PQ
        );
        assert_eq!(
            Welcome::decode(&wenc).unwrap().chroma_format,
            CHROMA_IDC_444
        ); // full form carries 4:4:4
        assert_eq!(Welcome::decode(&wenc).unwrap().audio_channels, 6); // ...and 5.1
                                                                       // A pre-host-caps (67-byte) Welcome → 0 (legacy input only); the full form carries the bit.
        assert_eq!(Welcome::decode(&wenc[..67]).unwrap().host_caps, 0);
        assert_eq!(
            Welcome::decode(&wenc).unwrap().host_caps,
            HOST_CAP_GAMEPAD_STATE
        );
    }

    #[test]
    fn hello_name_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1280,
                height: 720,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: Some("Enrico's MacBook".into()),
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        let enc = base.encode();
        assert_eq!(
            Hello::decode(&enc).unwrap().name.as_deref(),
            Some("Enrico's MacBook")
        );
        // A bitrate-era (26-byte) peer reading a named Hello ignores the trailing name; a named
        // host reading a bitrate-era Hello decodes name = None.
        assert_eq!(Hello::decode(&enc[..26]).unwrap().name, None);
        // No name → wire form is byte-identical to the bitrate-era message (26 bytes).
        let unnamed = Hello {
            name: None,
            ..base.clone()
        };
        assert_eq!(unnamed.encode().len(), 26);
        // Over-long names truncate to a char boundary within HELLO_NAME_MAX on encode.
        let long = Hello {
            name: Some(format!("{}ü", "x".repeat(HELLO_NAME_MAX - 1))), // ü straddles the cap
            ..base.clone()
        };
        let dec = Hello::decode(&long.encode()).unwrap();
        let n = dec.name.expect("truncated name still present");
        assert!(n.len() <= HELLO_NAME_MAX && n.starts_with('x'));
        // A corrupt length byte (longer than the buffer) or bad UTF-8 degrades to None, never Err.
        let mut bad_len = unnamed.encode();
        bad_len.push(40); // claims 40 name bytes, none follow
        assert_eq!(Hello::decode(&bad_len).unwrap().name, None);
        let mut bad_utf8 = unnamed.encode();
        bad_utf8.extend_from_slice(&[2, 0xFF, 0xFE]);
        assert_eq!(Hello::decode(&bad_utf8).unwrap().name, None);
    }

    #[test]
    fn hello_launch_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        // launch alone (no name): a zero-length name placeholder keeps the offset deterministic.
        let with_launch = Hello {
            launch: Some("steam:570".into()),
            ..base.clone()
        };
        assert_eq!(Hello::decode(&with_launch.encode()).unwrap(), with_launch);
        // launch + name together.
        let both = Hello {
            name: Some("Enrico's Mac".into()),
            launch: Some("custom:abc123".into()),
            ..base.clone()
        };
        assert_eq!(Hello::decode(&both.encode()).unwrap(), both);
        // name but no launch (a name-era client): launch decodes None.
        let name_only = Hello {
            name: Some("Enrico's Mac".into()),
            ..base.clone()
        };
        assert_eq!(Hello::decode(&name_only.encode()).unwrap().launch, None);
        // Neither field → still the 26-byte bitrate-era form (no launch placeholder emitted).
        assert_eq!(base.encode().len(), 26);
        assert_eq!(Hello::decode(&base.encode()).unwrap().launch, None);
        // A bitrate-era (26-byte) peer reading a launch-bearing Hello ignores it.
        assert_eq!(
            Hello::decode(&with_launch.encode()[..26]).unwrap().launch,
            None
        );
        // Over-long ids truncate on a char boundary within HELLO_LAUNCH_MAX.
        let long = Hello {
            launch: Some(format!("{}ü", "x".repeat(HELLO_LAUNCH_MAX - 1))),
            ..base.clone()
        };
        let dec = Hello::decode(&long.encode())
            .unwrap()
            .launch
            .expect("present");
        assert!(dec.len() <= HELLO_LAUNCH_MAX && dec.starts_with('x'));
    }

    #[test]
    fn hello_display_hdr_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 3840,
                height: 2160,
                refresh_hz: 120,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: VIDEO_CAP_10BIT | VIDEO_CAP_HDR,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        // A real client-panel volume (P3 primaries, 800-nit peak, 0.05-nit floor, 400-nit FALL).
        let vol = HdrMeta {
            display_primaries: [[13250, 34500], [7500, 3000], [34000, 16000]], // G, B, R
            white_point: [15635, 16450],                                       // D65
            max_display_mastering_luminance: 8_000_000,                        // 800 nits
            min_display_mastering_luminance: 500,                              // 0.05 nits
            max_cll: 0,
            max_fall: 400,
        };
        let with_hdr = Hello {
            display_hdr: Some(vol),
            ..base.clone()
        };
        // Full roundtrip, including the forced placeholders for the earlier trailing fields.
        assert_eq!(Hello::decode(&with_hdr.encode()).unwrap(), with_hdr);
        // display_hdr alone (every earlier optional at its default) still lands at a deterministic
        // offset — the placeholder discipline holds through the whole tail.
        let hdr_only = Hello {
            video_caps: 0,
            display_hdr: Some(vol),
            ..base.clone()
        };
        assert_eq!(Hello::decode(&hdr_only.encode()).unwrap(), hdr_only);
        // An older host reading a display_hdr-bearing Hello ignores the trailing block (its decode
        // stops at preferred_codec); a new host reading an older client's Hello gets None.
        let enc = with_hdr.encode();
        assert_eq!(
            Hello::decode(&enc[..enc.len() - HDR_META_BODY_LEN]).unwrap(),
            Hello {
                display_hdr: None,
                ..with_hdr.clone()
            }
        );
        assert_eq!(Hello::decode(&base.encode()).unwrap().display_hdr, None);
        // A TRUNCATED trailing block (mid-datagram cut) degrades to None, never a partial read.
        assert_eq!(
            Hello::decode(&enc[..enc.len() - 1]).unwrap().display_hdr,
            None
        );
        // Exact wire length: 26 bitrate-era bytes + the 6 forced single-byte placeholders
        // (name len, launch len, video_caps, audio_channels, video_codecs, preferred_codec) + the body.
        assert_eq!(hdr_only.encode().len(), 26 + 6 + HDR_META_BODY_LEN);
    }

    #[test]
    fn control_messages_disjoint_from_hello() {
        // A Hello uses MAGIC (PKF1); control messages use CTL_MAGIC (PKFc). No Hello — at
        // any abi_version — can be misparsed as a control message, and vice-versa.
        for abi in [1u32, 2, 16, 0x10, 0x0113, 0x1410] {
            let h = Hello {
                abi_version: abi,
                mode: Mode {
                    width: 1280,
                    height: 720,
                    refresh_hz: 60,
                },
                compositor: CompositorPref::Auto,
                gamepad: GamepadPref::Auto,
                bitrate_kbps: 0,
                name: None,
                launch: None,
                video_caps: 0,
                audio_channels: 2,
                video_codecs: 0,
                preferred_codec: 0,
                display_hdr: None,
                client_caps: 0,
                max_shard_payload: 0,
                audio_rate_hz: SAMPLE_RATE_HZ,
                audio_bits: BITS_16,
            }
            .encode();
            assert!(PairRequest::decode(&h).is_err(), "abi {abi} parsed as pair");
            assert!(Reconfigure::decode(&h).is_err());
        }
        // And a PairRequest never parses as a Hello.
        let pr = PairRequest {
            name: "x".into(),
            spake_a: vec![0u8; 33],
        }
        .encode();
        assert!(Hello::decode(&pr).is_err());
    }
    #[test]
    fn hello_client_caps_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        let vol = HdrMeta {
            display_primaries: [[13250, 34500], [7500, 3000], [34000, 16000]],
            white_point: [15635, 16450],
            max_display_mastering_luminance: 8_000_000,
            min_display_mastering_luminance: 500,
            max_cll: 0,
            max_fall: 400,
        };
        // caps WITHOUT an HDR block: the single byte after preferred_codec (remaining < the
        // fixed block length, so the decoder must NOT read it as a truncated HdrMeta).
        let caps_only = Hello {
            client_caps: CLIENT_CAP_CURSOR,
            max_shard_payload: 0,
            ..base.clone()
        };
        assert_eq!(Hello::decode(&caps_only.encode()).unwrap(), caps_only);
        // caps AND the HDR block: caps lands after the fixed block.
        let both = Hello {
            display_hdr: Some(vol),
            client_caps: CLIENT_CAP_CURSOR,
            max_shard_payload: 0,
            ..base.clone()
        };
        assert_eq!(Hello::decode(&both.encode()).unwrap(), both);
        // HDR without caps stays byte-identical to the pre-caps wire form and decodes caps 0.
        let hdr_only = Hello {
            display_hdr: Some(vol),
            ..base.clone()
        };
        assert_eq!(Hello::decode(&hdr_only.encode()).unwrap(), hdr_only);
        // An older client (no trailing byte at all) decodes to 0.
        assert_eq!(Hello::decode(&base.encode()).unwrap().client_caps, 0);
        // An older HOST reading a caps-bearing Hello: its decode simply never looks past the
        // fields it knows — nothing before the caps byte moved.
        let enc = both.encode();
        assert_eq!(
            Hello::decode(&enc[..enc.len() - 1]).unwrap(),
            Hello {
                client_caps: 0,
                max_shard_payload: 0,
                ..both.clone()
            }
        );
    }

    /// `max_shard_payload` (mid-session shard renegotiation, design/shard-payload-reneg.md
    /// W0.3): roundtrips, forces the earlier placeholders (deterministic offset), composes
    /// with the optional HDR block, and degrades to 0 = legacy in BOTH directions.
    #[test]
    fn hello_max_shard_payload_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        // The advertisement alone: every earlier trailing field is emitted as a placeholder
        // so the 2 LE bytes land at a deterministic offset — and the whole thing roundtrips.
        let adv = Hello {
            max_shard_payload: crate::config::max_shard_payload() as u16,
            ..base.clone()
        };
        assert_eq!(Hello::decode(&adv.encode()).unwrap(), adv);
        // Composes with client_caps AND the fixed HDR block (the remaining-length
        // disambiguation must still find both fields after it).
        let vol = HdrMeta {
            display_primaries: [[13250, 34500], [7500, 3000], [34000, 16000]],
            white_point: [15635, 16450],
            max_display_mastering_luminance: 8_000_000,
            min_display_mastering_luminance: 500,
            max_cll: 0,
            max_fall: 400,
        };
        let full = Hello {
            display_hdr: Some(vol),
            client_caps: CLIENT_CAP_CURSOR,
            max_shard_payload: 8908,
            ..base.clone()
        };
        assert_eq!(Hello::decode(&full.encode()).unwrap(), full);
        // An older client (no trailing bytes at all) decodes to 0 = legacy: the host must
        // not change the sealed geometry mid-session.
        assert_eq!(Hello::decode(&base.encode()).unwrap().max_shard_payload, 0);
        // An older HOST reading an advertising Hello never looks past the fields it knows —
        // truncating the 2 trailing bytes yields the same Hello minus the advertisement.
        let enc = full.encode();
        assert_eq!(
            Hello::decode(&enc[..enc.len() - 2]).unwrap(),
            Hello {
                max_shard_payload: 0,
                ..full.clone()
            }
        );
    }

    /// The audio codec ids are a registry the design doc owns, not a compact enum. Pinned
    /// because `1` is deliberately burned on an unimplemented format: if someone later
    /// "tidies" PCM down to `1`, every host and client that already shipped `2` reads the
    /// wrong plane off the wire, and the failure is silence rather than an error.
    #[test]
    fn audio_codec_ids_match_the_design_doc_numbering() {
        assert_eq!(AUDIO_CODEC_OPUS, 0);
        assert_eq!(AUDIO_CODEC_FLAC_RESERVED, 1);
        assert_eq!(AUDIO_CODEC_PCM, 2);
        // Opus MUST be the zero id — the whole byte-identical-legacy-wire property rests on an
        // absent field decoding to it.
        assert_eq!(AUDIO_CODEC_OPUS, 0, "absence decodes to Opus");
    }

    /// The hi-res audio block on `Welcome` (`design/hi-res-audio.md` §4.7, §7).
    ///
    /// ⚠ THE HAZARD THIS PINS: `Welcome`'s tail is CONDITIONAL. `cipher` sits at 68 and the
    /// 32-byte ChaCha key at 69..101 are emitted only when ChaCha was negotiated, so every field
    /// appended after them lands at two different offsets — 79 under AES, 111 behind a key. A
    /// decoder that computed either from a fixed constant, or a test that only covered AES, ships
    /// a working stream to everyone except the soft-AES clients (webOS) that asked for ChaCha
    /// precisely because they are the slowest devices in the fleet. §4.7 calls this out by name;
    /// this test is the answer.
    #[test]
    fn welcome_hires_audio_wire_under_both_ciphers() {
        let base = Welcome {
            abi_version: 2,
            udp_port: 7000,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 20,
                max_data_per_block: 4096,
            },
            shard_payload: 1200,
            encrypt: true,
            key: [7u8; 16],
            salt: [9, 8, 7, 6],
            frames: 0,
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 50_000,
            bit_depth: 8,
            color: ColorInfo::SDR_BT709,
            chroma_format: CHROMA_IDC_420,
            audio_channels: 2,
            codec: CODEC_HEVC,
            host_caps: 0,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: CIPHER_AES_128_GCM,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        // ── The interop floor: a plain Opus session is byte-identical to the pre-hi-res wire ──
        //
        // Everything below only holds because the common case pays nothing. 68 bytes is the
        // pre-cipher length, and every field appended since (cipher, mgmt_port, the access
        // advert, and now these four) has had to keep it.
        assert_eq!(base.encode().len(), 68);
        assert_eq!(Welcome::decode(&base.encode()).unwrap(), base);

        // …and presence is decided by the CODEC ALONE. A rate/depth that differ from the legacy
        // values do NOT put the block on the wire: an Opus session has no other format to be in,
        // and if the other three fields could force the block, an ordinary Opus Welcome would
        // stop being byte-identical the moment anything set them speculatively.
        let opus_with_stray_format = Welcome {
            audio_rate_hz: 96_000,
            audio_bits: BITS_24,
            audio_frame_us: 2000,
            ..base
        };
        assert_eq!(
            opus_with_stray_format.encode().len(),
            68,
            "only audio_codec puts the block on the wire"
        );

        // ── The resolved hi-res session ───────────────────────────────────────────────────────
        //
        // The frame duration comes from the ladder, never a constant: at 96 kHz/24-bit stereo a
        // ~1400 B usable datagram only carries 2 ms, and this plane is never fragmented, so a
        // hardcoded 2.5 ms would produce datagrams the path silently refuses to send (§4.2).
        let frame_us = frame_us_for(96_000, BITS_24, 2, 1400).expect("a rung fits the default MTU");
        assert_eq!(
            frame_us, 2000,
            "the documented rung at the default MTU ceiling"
        );
        let hires = Welcome {
            host_caps: HOST_CAP_AUDIO_HIRES,
            audio_codec: AUDIO_CODEC_PCM,
            audio_rate_hz: 96_000,
            audio_bits: BITS_24,
            audio_frame_us: frame_us as u16,
            ..base
        };

        // AES: the block lands at 79..87 — cipher(1) + mgmt(2) + grants(4) + expiry(4) past 68.
        let enc = hires.encode();
        assert_eq!(enc.len(), 87, "68 + cipher 1 + mgmt 2 + access 8 + audio 8");
        assert_eq!(enc[68], CIPHER_AES_128_GCM, "forced cipher placeholder");
        assert_eq!(&enc[69..71], &0u16.to_le_bytes(), "forced mgmt placeholder");
        assert_eq!(&enc[71..75], &GRANT_ALL.to_le_bytes(), "forced grants");
        assert_eq!(&enc[75..79], &0u32.to_le_bytes(), "forced expiry");
        assert_eq!(enc[79], AUDIO_CODEC_PCM);
        assert_eq!(&enc[80..84], &96_000u32.to_le_bytes());
        assert_eq!(enc[84], BITS_24);
        assert_eq!(&enc[85..87], &(frame_us as u16).to_le_bytes());
        assert_eq!(Welcome::decode(&enc).unwrap(), hires);

        // ChaCha: the SAME eight bytes, shifted by the 32-byte key — 111..119.
        let k32: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let cha = Welcome {
            cipher: CIPHER_CHACHA20_POLY1305,
            key_chacha: Some(k32),
            ..hires
        };
        let cenc = cha.encode();
        assert_eq!(cenc.len(), 119, "87 + the 32-byte ChaCha key");
        assert_eq!(&cenc[101..103], &0u16.to_le_bytes(), "forced mgmt");
        assert_eq!(&cenc[103..107], &GRANT_ALL.to_le_bytes(), "forced grants");
        assert_eq!(&cenc[107..111], &0u32.to_le_bytes(), "forced expiry");
        assert_eq!(cenc[111], AUDIO_CODEC_PCM);
        assert_eq!(&cenc[112..116], &96_000u32.to_le_bytes());
        assert_eq!(cenc[116], BITS_24);
        assert_eq!(&cenc[117..119], &(frame_us as u16).to_le_bytes());
        assert_eq!(Welcome::decode(&cenc).unwrap(), cha);
        // The block is the same eight bytes in both, at a 32-byte offset — which is the whole
        // claim: the decoder derives its position from `cipher`, not from a constant.
        assert_eq!(&enc[79..87], &cenc[111..119]);

        // ── The forced placeholders really decode as their own absence ────────────────────────
        //
        // Emitting audio drags four earlier fields onto the wire that the session does not
        // otherwise use. They must read exactly as they would have if omitted, or a hi-res
        // session would silently acquire a mgmt port / an access mask it never had.
        for w in [
            Welcome::decode(&enc).unwrap(),
            Welcome::decode(&cenc).unwrap(),
        ] {
            assert_eq!(w.mgmt_port, 0, "forced placeholder, not an advertised port");
            assert_eq!(w.grants, GRANT_ALL, "forced placeholder, full control");
            assert_eq!(w.expires_in_secs, 0, "forced placeholder, permanent");
            assert!(depth_is_supported(w.audio_bits));
        }

        // …and the block composes with real values in those slots rather than only with zeros.
        let guest_hires = Welcome {
            mgmt_port: 47991,
            grants: GRANT_PRESET_CONTROLLER_ONLY,
            expires_in_secs: 4 * 3600,
            ..hires
        };
        let genc = guest_hires.encode();
        assert_eq!(
            genc.len(),
            87,
            "same length — the placeholders were already paid for"
        );
        assert_eq!(&genc[69..71], &47991u16.to_le_bytes());
        assert_eq!(&genc[71..75], &GRANT_PRESET_CONTROLLER_ONLY.to_le_bytes());
        assert_eq!(&genc[79..87], &enc[79..87], "the audio block is unmoved");
        assert_eq!(Welcome::decode(&genc).unwrap(), guest_hires);

        // ── Back-compat: every shorter wire form is a legacy Opus session ─────────────────────
        //
        // An older host and a host whose §8.4 gate declined produce the same bytes, and must
        // therefore decode the same way. Resolving to 48 000/16 rather than to a raw 0 is what
        // lets a client open its device straight off the Welcome without knowing the difference.
        let mgmt_era = Welcome {
            mgmt_port: 47991,
            ..base
        }
        .encode();
        for old in [&base.encode()[..], &mgmt_era[..], &enc[..79], &cenc[..111]] {
            let w = Welcome::decode(old).unwrap();
            assert_eq!(w.audio_codec, AUDIO_CODEC_OPUS);
            assert_eq!(w.audio_rate_hz, SAMPLE_RATE_HZ);
            assert_eq!(w.audio_bits, BITS_16);
            assert_eq!(w.audio_frame_us, 0);
        }
        // An access-era reader consuming exactly the prefix it knows sees the base session, plus
        // the HOST_CAP_AUDIO_HIRES bit — which rides the long-standing `host_caps` byte at 67, not
        // the appended block. That is the point: nothing BEFORE the block moved, and a cap bit an
        // older client doesn't recognise is inert.
        assert_eq!(
            Welcome::decode(&enc[..79]).unwrap(),
            Welcome {
                host_caps: HOST_CAP_AUDIO_HIRES,
                ..base
            }
        );

        // A truncated block is never HALF a rate: cut mid-u32 and the rate reads as the legacy
        // value, not as two bytes of 96 000 zero-extended.
        let torn = Welcome::decode(&enc[..82]).unwrap();
        assert_eq!(torn.audio_codec, AUDIO_CODEC_PCM, "the codec byte survived");
        assert_eq!(torn.audio_rate_hz, SAMPLE_RATE_HZ);
        assert_eq!(torn.audio_frame_us, 0);

        // A depth this plane cannot carry folds to 16 rather than being handed to a client that
        // would then walk a 0xD3 payload at the wrong stride. Only a corrupt wire gets here (the
        // Welcome rides the pinned-TLS control stream), which is exactly why it is worth pinning.
        let mut bad_depth = enc.clone();
        bad_depth[84] = 32;
        assert_eq!(Welcome::decode(&bad_depth).unwrap().audio_bits, BITS_16);
        // The RATE, by contrast, is passed through verbatim. Clamping an unrecognised rate to one
        // we know is the §4.3 lie — label right, content wrong — so a rate outside today's ladder
        // must reach the client, which refuses it loudly.
        let mut odd_rate = enc.clone();
        odd_rate[80..84].copy_from_slice(&44_100u32.to_le_bytes());
        assert_eq!(Welcome::decode(&odd_rate).unwrap().audio_rate_hz, 44_100);
    }

    /// The hi-res audio request on `Hello` (`design/hi-res-audio.md` §7) — the placeholder
    /// discipline, the post-`display_hdr` byte budget, and the legacy defaults in both
    /// directions.
    ///
    /// `Hello` does NOT use `Welcome`'s conditional-tail pattern: every trailing field has a
    /// placeholder form, so a present field always lands at a deterministic offset. The one
    /// exception is `display_hdr`, a fixed 28-byte block with NO placeholder whose presence is
    /// disambiguated by REMAINING LENGTH — which is what caps the whole tail after it at 27
    /// bytes and makes the budget below load-bearing rather than bookkeeping.
    #[test]
    fn hello_hires_audio_request_roundtrip_and_back_compat() {
        let base = Hello {
            abi_version: 2,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 0,
            name: None,
            launch: None,
            video_caps: 0,
            audio_channels: 2,
            video_codecs: 0,
            preferred_codec: 0,
            display_hdr: None,
            client_caps: 0,
            max_shard_payload: 0,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
        };
        // The legacy request costs nothing: still the 26-byte bitrate-era form.
        assert_eq!(base.encode().len(), 26);
        assert_eq!(Hello::decode(&base.encode()).unwrap(), base);

        // ── The request forces the whole earlier chain ────────────────────────────────────────
        //
        // 26 bitrate-era bytes + 6 single-byte placeholders (name len, launch len, video_caps,
        // audio_channels, video_codecs, preferred_codec) + client_caps 1 + max_shard_payload 2 +
        // the 4-byte rate. No HDR block, and no depth byte: 16-bit is the default and nothing
        // follows it to force it out.
        let rate_only = Hello {
            audio_rate_hz: 96_000,
            ..base.clone()
        };
        let enc = rate_only.encode();
        assert_eq!(enc.len(), 26 + 6 + 1 + 2 + 4);
        assert_eq!(&enc[26..28], &[0, 0], "name + launch length placeholders");
        assert_eq!(enc[28], 0, "video_caps placeholder");
        assert_eq!(enc[29], 2, "audio_channels placeholder = stereo");
        assert_eq!(
            &enc[30..32],
            &[0, 0],
            "video_codecs + preferred placeholders"
        );
        assert_eq!(enc[32], 0, "client_caps placeholder");
        assert_eq!(
            &enc[33..35],
            &0u16.to_le_bytes(),
            "max_shard_payload placeholder"
        );
        assert_eq!(&enc[35..39], &96_000u32.to_le_bytes());
        let dec = Hello::decode(&enc).unwrap();
        assert_eq!(dec, rate_only);
        assert_eq!(
            dec.client_caps, 0,
            "the forced placeholder reads as absence"
        );
        assert_eq!(dec.max_shard_payload, 0, "…and so does this one");
        assert_eq!(dec.audio_bits, BITS_16, "absent depth → the legacy 16");

        // The depth is the LAST field, so it forces the rate out ahead of it — as the legacy
        // 48 000, not as the struct's value, which is the same thing said twice. Without that,
        // "16-bit at the default rate" and "24-bit at the default rate" would disagree about
        // where the depth byte lives.
        let bits_only = Hello {
            audio_bits: BITS_24,
            ..base.clone()
        };
        let benc = bits_only.encode();
        assert_eq!(benc.len(), 26 + 6 + 1 + 2 + 4 + 1);
        assert_eq!(&benc[35..39], &SAMPLE_RATE_HZ.to_le_bytes(), "forced rate");
        assert_eq!(benc[39], BITS_24);
        assert_eq!(Hello::decode(&benc).unwrap(), bits_only);

        // The real thing a client sends: capable-and-opted-in, both parameters set.
        let req = Hello {
            client_caps: CLIENT_CAP_AUDIO_HIRES,
            audio_rate_hz: 96_000,
            audio_bits: BITS_24,
            ..base.clone()
        };
        let renc = req.encode();
        assert_eq!(Hello::decode(&renc).unwrap(), req);
        assert_eq!(renc[32], CLIENT_CAP_AUDIO_HIRES);
        // ⚠ And it must NOT be mistaken for an HdrMeta block. The 8-byte tail is under the
        // fixed 28-byte block length, so the remaining-length test correctly says "no HDR" —
        // the budget below is what keeps that true.
        assert_eq!(Hello::decode(&renc).unwrap().display_hdr, None);

        // ── The budget the tail is spending (documented on `Hello::client_caps`) ──────────────
        //
        // Everything after `display_hdr` must stay under HDR_META_BODY_LEN bytes or the
        // remaining-length disambiguation stops being sound: a tail that long is indistinguishable
        // from an HDR block, and every field in it decodes as garbage. 8 spent, 19 free.
        let vol = HdrMeta {
            display_primaries: [[13250, 34500], [7500, 3000], [34000, 16000]],
            white_point: [15635, 16450],
            max_display_mastering_luminance: 8_000_000,
            min_display_mastering_luminance: 500,
            max_cll: 0,
            max_fall: 400,
        };
        let full = Hello {
            display_hdr: Some(vol),
            client_caps: CLIENT_CAP_AUDIO_HIRES | CLIENT_CAP_CURSOR,
            max_shard_payload: 8908,
            audio_rate_hz: 96_000,
            audio_bits: BITS_24,
            ..base.clone()
        };
        let fenc = full.encode();
        let post_hdr = fenc.len() - (26 + 6 + HDR_META_BODY_LEN);
        assert_eq!(
            post_hdr, 8,
            "client_caps 1 + max_shard_payload 2 + audio_rate_hz 4 + audio_bits 1"
        );
        assert!(
            post_hdr < HDR_META_BODY_LEN,
            "the post-display_hdr tail must stay under {HDR_META_BODY_LEN} bytes — \
             at or past it, a Hello WITHOUT an HDR block is read as one WITH"
        );
        // …and with the block actually present, every field after it is still found.
        assert_eq!(Hello::decode(&fenc).unwrap(), full);

        // ── Back-compat, both directions ──────────────────────────────────────────────────────
        //
        // A pre-hi-res client omits both fields; a pre-hi-res HOST truncates its read before
        // them. Either way the request resolves to 48 kHz / 16-bit — what such a peer means.
        assert_eq!(
            Hello::decode(&base.encode()).unwrap().audio_rate_hz,
            SAMPLE_RATE_HZ
        );
        assert_eq!(Hello::decode(&base.encode()).unwrap().audio_bits, BITS_16);
        let pre_audio = Hello::decode(&renc[..35]).unwrap();
        assert_eq!(pre_audio.audio_rate_hz, SAMPLE_RATE_HZ);
        assert_eq!(pre_audio.audio_bits, BITS_16);
        assert_eq!(pre_audio.max_shard_payload, 0);
        // A torn rate is never half a rate.
        assert_eq!(
            Hello::decode(&renc[..37]).unwrap().audio_rate_hz,
            SAMPLE_RATE_HZ
        );
        // An unsupported depth folds to 16 — a request is only a request, so falling back costs
        // a hi-res session and never correctness.
        let mut bad_depth = renc.clone();
        bad_depth[39] = 32;
        assert_eq!(Hello::decode(&bad_depth).unwrap().audio_bits, BITS_16);
        assert!(depth_is_supported(Hello::decode(&renc).unwrap().audio_bits));
    }

    /// The host-name block: last link of the Welcome placeholder chain. Roundtrip under both
    /// ciphers, the forced-placeholder layout, the absent→no-name decode, and the cap/overrun
    /// fail-safes.
    #[test]
    fn welcome_host_name_wire_and_back_compat() {
        let base = Welcome {
            abi_version: 2,
            udp_port: 7000,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 20,
                max_data_per_block: 4096,
            },
            shard_payload: 1200,
            encrypt: true,
            key: [7u8; 16],
            salt: [9, 8, 7, 6],
            frames: 0,
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 50_000,
            bit_depth: 8,
            color: ColorInfo::SDR_BT709,
            chroma_format: CHROMA_IDC_420,
            audio_channels: 2,
            codec: CODEC_HEVC,
            host_caps: 0,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: CIPHER_AES_128_GCM,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        // No name → the wire form is unchanged (68 bytes for AES), and any shorter decode has
        // no name.
        assert_eq!(base.encode().len(), 68);
        assert_eq!(Welcome::decode(&base.encode()).unwrap().host_name(), None);

        // An AES session carrying a name: every earlier placeholder is forced (cipher byte as 0,
        // mgmt port as 0, grants as GRANT_ALL/0, the audio block at Opus/48k/16/0) so the name
        // lands at the deterministic offset 87.
        let mut named = base;
        named.set_host_name("客厅主机");
        let nenc = named.encode();
        assert_eq!(nenc.len(), 87 + 1 + "客厅主机".len());
        assert_eq!(nenc[68], CIPHER_AES_128_GCM, "forced cipher placeholder");
        assert_eq!(&nenc[69..71], &0u16.to_le_bytes(), "forced mgmt placeholder");
        assert_eq!(nenc[79], AUDIO_CODEC_OPUS, "forced audio-block placeholder");
        assert_eq!(nenc[87] as usize, "客厅主机".len());
        let dec = Welcome::decode(&nenc).unwrap();
        assert_eq!(dec, named);
        assert_eq!(dec.host_name(), Some("客厅主机"));
        // The forced placeholders decode exactly like their absence.
        assert_eq!(dec.mgmt_port, 0);
        assert_eq!(dec.grants, GRANT_ALL);
        assert_eq!(dec.audio_codec, AUDIO_CODEC_OPUS);
        assert_eq!(dec.audio_rate_hz, SAMPLE_RATE_HZ);

        // Behind a ChaCha key the name sits at 120.. instead.
        let k32: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let mut cha = named;
        cha.cipher = CIPHER_CHACHA20_POLY1305;
        cha.key_chacha = Some(k32);
        let cenc = cha.encode();
        assert_eq!(cenc.len(), 119 + 1 + "客厅主机".len());
        assert_eq!(Welcome::decode(&cenc).unwrap(), cha);

        // A name announced but torn off the tail is not half a name: it reads as none.
        let torn = &nenc[..nenc.len() - 2];
        assert_eq!(Welcome::decode(torn).unwrap().host_name(), None);
        // A length byte over the 64-byte storage cap reads as none, never an over-read.
        let mut bad_len = nenc.clone();
        bad_len[87] = 200;
        assert_eq!(Welcome::decode(&bad_len).unwrap().host_name(), None);

        // set_host_name truncates to the 64-byte storage on a char boundary (21 3-byte chars
        // = 63 bytes fit; the 22nd would straddle the cap and is dropped whole).
        let mut long = base;
        long.set_host_name(&"界".repeat(22));
        assert_eq!(long.host_name_len, 63);
        assert_eq!(long.host_name(), Some("界".repeat(21).as_str()));
    }

    /// `host_caps2` — the chain's last link, trailing the (variable-length) name block (ABR
    /// overhaul RFC §4.1): its presence forces every earlier placeholder, the name block
    /// included (`len = 0`), each of which must decode to exactly what its absence meant;
    /// absent (an older host) → 0.
    #[test]
    fn welcome_host_caps2_wire_under_both_ciphers() {
        let base = Welcome {
            abi_version: 1,
            udp_port: 1,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 10,
                max_data_per_block: 4096,
            },
            shard_payload: 1408,
            encrypt: true,
            key: [7; 16],
            salt: [3; 4],
            frames: 0,
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 20_000,
            bit_depth: 8,
            color: ColorInfo::SDR_BT709,
            chroma_format: CHROMA_IDC_420,
            audio_channels: 2,
            codec: CODEC_HEVC,
            host_caps: HOST_CAP_GAMEPAD_STATE,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: CIPHER_AES_128_GCM,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: 0,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        };
        // Zero = not emitted: the plain Welcome keeps the 68-byte interop floor.
        assert_eq!(base.encode().len(), 68);

        // Set, over AES, no name: the whole chain is forced as placeholders, the name block
        // rides as `len = 0`, and caps2 lands at 88 (one past the name-length byte at 87).
        let marked = Welcome {
            host_caps2: HOST_CAP2_REPEAT_MARK,
            ..base
        };
        let enc = marked.encode();
        assert_eq!(enc.len(), 89);
        assert_eq!(enc[87], 0, "forced name placeholder");
        assert_eq!(enc[88], HOST_CAP2_REPEAT_MARK);
        let got = Welcome::decode(&enc).unwrap();
        assert_eq!(got, marked);
        // The forced placeholders decode to exactly what absence meant — an Opus session with
        // caps2 must not read as hi-res, granted-nothing, a mgmt port, or a named host.
        assert_eq!(got.audio_codec, AUDIO_CODEC_OPUS);
        assert_eq!(got.audio_rate_hz, SAMPLE_RATE_HZ);
        assert_eq!(got.grants, GRANT_ALL);
        assert_eq!(got.mgmt_port, 0);
        assert_eq!(got.host_name(), None);

        // With a name AND caps2 the byte trails the name (87 len + 4 name + caps2 at 92).
        let mut named = base;
        named.set_host_name("客厅主机");
        named.host_caps2 = HOST_CAP2_REPEAT_MARK;
        let nenc = named.encode();
        assert_eq!(nenc.len(), 89 + "客厅主机".len());
        assert_eq!(Welcome::decode(&nenc).unwrap(), named);

        // Behind a ChaCha key the byte shifts with the rest of the tail (121, total 122).
        let chacha = Welcome {
            cipher: CIPHER_CHACHA20_POLY1305,
            key_chacha: Some([9; 32]),
            host_caps2: HOST_CAP2_REPEAT_MARK,
            ..base
        };
        let enc = chacha.encode();
        assert_eq!(enc.len(), 121);
        assert_eq!(Welcome::decode(&enc).unwrap(), chacha);

        // An older host's shorter wire decodes to 0 — "no repeat marking", never an error.
        assert_eq!(Welcome::decode(&base.encode()).unwrap().host_caps2, 0);
        // A named older host (pre-caps2) decodes to 0 too: the byte simply isn't there.
        let mut old_named = base;
        old_named.set_host_name("客厅主机");
        let onenc = old_named.encode();
        assert_eq!(Welcome::decode(&onenc).unwrap().host_caps2, 0);
    }

    /// The `Start` extension block: round-trip, bounds, and the duplicate-tag refusal — plus
    /// the gating that keeps a pre-EXT host on exactly the six frozen bytes it knows.
    #[test]
    fn start_delivery_ext_round_trips_and_stays_gated() {
        let start = Start {
            client_udp_port: 42,
        };
        // No ext → the wire is the frozen 6 bytes, and decode_ext reads empty.
        assert_eq!(start.encode().len(), 6);
        assert!(Start::decode_ext(&start.encode()).unwrap().is_empty());

        let ask = DeliveryAsk {
            profile: 2,
            flags: 0,
        };
        let ask_bytes = ask.encode();
        let entries = start_ext(HOST_CAP2_EXT, &ask_bytes);
        assert_eq!(entries.len(), 1);
        let wire = start.encode_ext(&entries).unwrap();
        assert_eq!(Start::decode(&wire).unwrap(), start, "prefix decodes as before");
        let got = Start::decode_ext(&wire).unwrap();
        assert_eq!(DeliveryAsk::from_ext(&got), Some(ask));

        // A host WITHOUT HOST_CAP2_EXT gets no block at all — it reads six bytes and streams
        // as it always has.
        assert!(start_ext(0, &ask_bytes).is_empty());
        assert!(start_ext(HOST_CAP2_REPEAT_MARK, &ask_bytes).is_empty());

        // An empty ask (profile 0 rides as a present tag; absent means "asks nothing").
        assert!(start_ext(HOST_CAP2_EXT, &[]).is_empty());

        // A repeated tag fails closed.
        let dup = [EXT_TAG_DELIVERY, EXT_TAG_DELIVERY];
        let vals: [&[u8]; 2] = [&[1u8], &[2u8]];
        let bad: Vec<(u16, &[u8])> = dup.iter().copied().zip(vals).collect();
        assert!(encode_ext_block(&bad).is_err());
        // A truncated block is an error, never a partial read.
        assert!(decode_ext_block(&wire[6..wire.len() - 1]).is_err());
    }

    /// The hub-address block — the chain's last link, trailing caps2 (`u8 len || bytes`).
    /// An OLD client (a decoder that stops after caps2, i.e. everything before this change)
    /// reads the same Welcome byte-for-byte up to caps2 and simply never looks further —
    /// the interop guarantee the placeholder chain exists for.
    #[test]
    fn welcome_hub_addr_round_trips_and_stays_backward_compatible() {
        let base = welcome_host_caps2_wire_under_both_ciphers_base();

        // Hub set, no name: caps2 rides at its real value, hub trails it.
        let mut with_hub = base;
        with_hub.set_hub_addr("101.132.74.90:21999");
        let enc = with_hub.encode();
        let got = Welcome::decode(&enc).unwrap();
        assert_eq!(got, with_hub);
        assert_eq!(got.hub_addr(), Some("101.132.74.90:21999"));

        // BACKWARD COMPAT: decode the SAME wire with a pre-hub reader — every field up to
        // caps2 decodes to exactly what the old build produced, and truncating right after
        // caps2 (what an old decoder effectively does) is a valid, hub-less Welcome.
        let name_off = 79; // AES: audio block starts at 79; name len at 87, caps2 at 88
        let nlen = enc[name_off + 8] as usize;
        let caps2_off = name_off + 9 + nlen;
        let old_view = &enc[..caps2_off + 1]; // everything through the caps2 byte
        let old = Welcome::decode(old_view).unwrap();
        assert_eq!(old.hub_addr(), None);
        assert_eq!(old.host_caps2, with_hub.host_caps2);
        assert_eq!(old.host_name(), with_hub.host_name());
        assert_eq!(old.audio_codec, with_hub.audio_codec);
        assert_eq!(old.grants, with_hub.grants);
        assert_eq!(old.bitrate_kbps, with_hub.bitrate_kbps);

        // A torn hub block (announced length past the buffer) reads as no hub, never an
        // over-read or an error.
        let torn = &enc[..enc.len() - 2];
        assert_eq!(Welcome::decode(torn).unwrap().hub_addr(), None);
        // A huge length byte never over-reads either.
        let mut bad = enc.clone();
        let hub_len_off = caps2_off + 1;
        bad[hub_len_off] = 200;
        assert_eq!(Welcome::decode(&bad).unwrap().hub_addr(), None);
    }

    /// The caps2 test's base Welcome, shared with the hub test.
    fn welcome_host_caps2_wire_under_both_ciphers_base() -> Welcome {
        Welcome {
            abi_version: 1,
            udp_port: 1,
            mode: Mode {
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
            fec: FecConfig {
                scheme: FecScheme::Gf16,
                fec_percent: 10,
                max_data_per_block: 4096,
            },
            shard_payload: 1408,
            encrypt: true,
            key: [7; 16],
            salt: [3; 4],
            frames: 0,
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: 20_000,
            bit_depth: 8,
            color: ColorInfo::SDR_BT709,
            chroma_format: CHROMA_IDC_420,
            audio_channels: 2,
            codec: CODEC_HEVC,
            host_caps: HOST_CAP_GAMEPAD_STATE,
            mgmt_port: 0,
            grants: GRANT_ALL,
            expires_in_secs: 0,
            cipher: CIPHER_AES_128_GCM,
            key_chacha: None,
            audio_codec: AUDIO_CODEC_OPUS,
            audio_rate_hz: SAMPLE_RATE_HZ,
            audio_bits: BITS_16,
            audio_frame_us: 0,
            host_name: [0u8; 64],
            host_name_len: 0,
            host_caps2: HOST_CAP2_REPEAT_MARK,
            hub_addr: [0u8; 64],
            hub_addr_len: 0,
        }
    }
}

