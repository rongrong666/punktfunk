//! The native `punktfunk/1` mid-stream control task (plan §W1 — carved out of [`super`]'s
//! `serve_session`). After the handshake the control stream stays open for renegotiation and
//! speed tests; this task multiplexes the inbound client requests (`Reconfigure` /
//! `RequestKeyframe` / `RfiRequest` / `LossReport` / `SetBitrate` / `ProbeRequest` / `ClockProbe`)
//! with the outbound probe-result and mode-correction channels, handing every validated change to
//! the data-plane thread over the session's mpsc bridges.

use super::*;
use pf_clipboard::ClipCoordCmd;
use yunhuan_core::quic::{ClipControl, ClipOffer, ClipState};

/// The profile this session streams under from the next frame: the client's ask, unless
/// `YUNHUAN_DELIVERY` pins one for every session. Stored for the send loop and answered.
fn apply_delivery(
    delivery: &std::sync::atomic::AtomicU8,
    asked: u8,
) -> yunhuan_core::quic::DeliveryChanged {
    let forced = crate::send_pacing::forced_delivery();
    let profile = forced.unwrap_or_else(|| crate::send_pacing::DeliveryProfile::from_u8(asked));
    delivery.store(profile as u8, Ordering::Relaxed);
    tracing::info!(
        asked,
        profile = ?profile,
        forced = forced.is_some(),
        "delivery profile set"
    );
    yunhuan_core::quic::DeliveryChanged {
        profile: profile as u8,
        forced: forced.is_some(),
    }
}

/// Run the control task for one live session. Owns the control streams (`serve_session` hands them
/// off after negotiation) plus every channel end that bridges to the data-plane thread, and the
/// [`pf_clipboard::ClipCoord`] handle bridging to the clipboard coordinator. Returns when the
/// control stream closes or a data-plane channel drops.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    mut ctrl_send: quinn::SendStream,
    ctrl_recv: quinn::RecvStream,
    initial_mode: yunhuan_core::Mode,
    codec: crate::encode::Codec,
    live_reconfig_ok: bool,
    adaptive_fec: bool,
    session_bitrate_kbps: u32,
    // Encoder-truth bridge (data plane → here, §ABR overdrive): the encoder's live applied rate,
    // its discovered codec-level ceiling (0 = unknown), and the "encode can't hold cadence"
    // flag. Read at `SetBitrate`-resolve time so the ack — the base the client's controller
    // climbs from — never promises a rate the encoder won't run at.
    live_bitrate: Arc<AtomicU32>,
    encoder_ceiling_kbps: Arc<AtomicU32>,
    cadence_degraded: Arc<AtomicBool>,
    cadence_behind_score: Arc<AtomicU32>,
    fec_target_ctl: Arc<AtomicU8>,
    // Phase-locked capture bridge: client PhaseReports land here latest-wins; the encode loop's
    // controller drains at its own ~1 Hz cadence (design/phase-locked-capture.md).
    phase_ctl: Arc<super::stream::PhaseCtl>,
    reconfig_tx: std::sync::mpsc::Sender<yunhuan_core::Mode>,
    keyframe_tx: std::sync::mpsc::Sender<()>,
    rfi_tx: std::sync::mpsc::Sender<(u32, u32)>,
    bitrate_tx: std::sync::mpsc::Sender<u32>,
    probe_tx: std::sync::mpsc::Sender<ProbeRequest>,
    // Client NACK retransmit requests → the send loop's retain ring. Rate-limited below
    // (one answer per frame + a global per-second ceiling) so a broken or hostile client
    // can't turn resends into a bandwidth amplifier.
    nack_tx: std::sync::mpsc::Sender<yunhuan_core::packet::NackRequest>,
    mut probe_result_rx: tokio::sync::mpsc::UnboundedReceiver<ProbeResult>,
    mut reconfig_result_rx: tokio::sync::mpsc::UnboundedReceiver<Reconfigured>,
    // Host-initiated bitrate re-target (a rebuild re-resolved an Automatic rate): forwarded to
    // the client as a `BitrateChanged` so its controller's climb base tracks the real encoder.
    mut retarget_rx: tokio::sync::mpsc::UnboundedReceiver<u32>,
    // Pipeline-gap announcements (see `gap_tx`): a rebuild that kept the session up stopped the
    // stream for this many ms, forwarded to the client as a `PipelineGap` so its bitrate
    // controller discards the report window that straddled our own stall.
    mut gap_rx: tokio::sync::mpsc::UnboundedReceiver<u32>,
    // Mid-session shard renegotiation (design/shard-payload-reneg.md): the wire-MTU watcher
    // asks for a `ShardPayloadChanged` here (this task is the control stream's sole writer),
    // and the client's `ShardPayloadAck`s flow back on `shard_ack_tx` — the grow gate.
    mut shard_change_rx: tokio::sync::mpsc::UnboundedReceiver<u16>,
    shard_ack_tx: tokio::sync::mpsc::UnboundedSender<u16>,
    mut cursor_shape_rx: tokio::sync::mpsc::UnboundedReceiver<yunhuan_core::quic::CursorShape>,
    cursor_client_draws: Arc<AtomicBool>,
    clip_enabled: Arc<AtomicBool>,
    clip: pf_clipboard::ClipCoord,
    // Per-client access (design/per-client-access.md §5): the session's LIVE grant mask — the
    // same atomic the datagram filter reads; the deadline/watch task folds console edits into
    // it, so a `ClipControl` arriving after a mid-session revoke resolves against the new mask.
    session_grants: Arc<AtomicU32>,
    // `AccessUpdate`s from the session's deadline/watch task (expiry warnings + mid-session
    // grant edits) — this task is the control stream's sole writer, so they cross here.
    mut access_rx: tokio::sync::mpsc::UnboundedReceiver<yunhuan_core::quic::AccessUpdate>,
    // Paced delivery (v0.43.0): the profile slot the send thread reads per AU, and the
    // client's `Start`-tag ask to answer once this task runs (`None` = asked nothing).
    delivery: Arc<AtomicU8>,
    delivery_ask: Option<yunhuan_core::quic::DeliveryAsk>,
) {
    let pf_clipboard::ClipCoord {
        available: clip_available,
        cmd_tx: clip_cmd_tx,
        offer_rx: mut clip_offer_rx,
    } = clip;
    // Set once `clip_offer_rx` closes (coordinator gone / inert handle) so its `select!` branch
    // stops firing on a perpetually-ready `None`.
    let mut clip_offer_closed = false;
    // Same discipline for the wire-MTU watcher's channel — its bounded lifetime ends mid-session
    // on every healthy path.
    let mut shard_change_closed = false;
    // …and for the access-update channel: a session with no fingerprint (an `--open` anonymous
    // client) never spawns the deadline/watch task, so the sender drops immediately.
    let mut access_closed = false;
    let mut active = initial_mode;
    // Host-side switch rate limit (a backstop against a hostile/broken client spamming
    // Reconfigure into pipeline-rebuild churn — the drain-to-newest in the data plane already
    // coalesces a well-behaved resize drag; compliant clients self-limit to ≥ 1 s).
    const MIN_SWITCH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);
    let mut last_accepted_switch: Option<std::time::Instant> = None;
    // Speed-test probes get the same treatment as mode switches, for the same reason.
    //
    // Each probe is individually clamped (5 s, 10 Gbps) but nothing capped how many a client could
    // queue, so one could pause its own video and pin the host's uplink indefinitely by simply
    // asking again — `Reconfigure` on this very task was rate-limited and `ProbeRequest` was not
    // (2026-08-05 review L-3). One probe per 10 s is far more than a real client needs (it probes
    // at session start and on a manual speed test) and makes the channel useless as an amplifier.
    const MIN_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
    let mut last_probe: Option<std::time::Instant> = None;
    // NACK rate limit (same family as the two above, for the same reason): a well-behaved
    // client asks at most once per frame and only for small-missing frames, so one forwarded
    // request per frame index plus a global ceiling of 240/s covers even a 144 fps stream
    // losing a few shards on two of every three frames — anything past it is an anomaly to
    // shed, not serve.
    const NACK_MAX_PER_SEC: u32 = 240;
    let mut nack_frames: std::collections::VecDeque<u32> = std::collections::VecDeque::new();
    let mut nack_window_start = std::time::Instant::now();
    let mut nack_window_count: u32 = 0;
    // Resumable framing: this read is one arm of a `select!` whose siblings fire on every probe
    // result / reconfigure / clip offer, so the read future is dropped routinely. `io::read_msg`
    // would lose the partial frame and misalign the stream for the rest of the session.
    let mut ctrl_reader = io::MsgReader::new(ctrl_recv);
    // Answer the `Start` delivery tag: what this session streams under from the first frame.
    // The answer is also how the client learns this host reads delivery messages at all (an
    // older host answers nothing, and the client never sends a `SetDelivery`).
    if let Some(ask) = delivery_ask {
        let ack = apply_delivery(&delivery, ask.profile);
        if io::write_msg(&mut ctrl_send, &ack.encode()).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            msg = ctrl_reader.read_msg() => {
                let Ok(msg) = msg else { break }; // stream closed
                if let Ok(req) = Reconfigure::decode(&msg) {
                    let now = std::time::Instant::now();
                    let valid = req.mode.refresh_hz > 0
                        && crate::encode::validate_dimensions(
                            codec,
                            req.mode.width,
                            req.mode.height,
                        )
                        .is_ok();
                    let too_soon = last_accepted_switch
                        .is_some_and(|t| now.duration_since(t) < MIN_SWITCH_INTERVAL);
                    let ok = if !live_reconfig_ok {
                        // Backend can't live-reconfigure (gamescope / synthetic /
                        // per-client-mode identity — see the gate above): honest downgrade,
                        // the client keeps scaling client-side.
                        tracing::info!(mode = ?req.mode,
                            "mode switch rejected (backend cannot live-reconfigure)");
                        false
                    } else if !valid {
                        tracing::warn!(mode = ?req.mode, "mode switch rejected (invalid dimensions)");
                        false
                    } else if too_soon {
                        tracing::warn!(mode = ?req.mode, "mode switch rejected (rate-limited)");
                        false
                    } else {
                        true
                    };
                    if ok {
                        active = req.mode;
                        last_accepted_switch = Some(now);
                        tracing::info!(mode = ?req.mode, "mode switch accepted");
                    }
                    let ack = Reconfigured { accepted: ok, mode: active };
                    if io::write_msg(&mut ctrl_send, &ack.encode()).await.is_err() {
                        break;
                    }
                    if ok && reconfig_tx.send(req.mode).is_err() {
                        break; // data plane gone
                    }
                } else if RequestKeyframe::decode(&msg).is_ok() {
                    // Client recovery: its decoder wedged — force the next encoded frame to
                    // be an IDR. Coalesced in the encode loop (a wedge fires several before
                    // the IDR lands); a send error just means the data plane is gone.
                    tracing::debug!("client requested keyframe (decode recovery)");
                    if keyframe_tx.send(()).is_err() {
                        break; // data plane gone
                    }
                } else if let Ok(req) = RfiRequest::decode(&msg) {
                    // Client LTR-RFI recovery: it lost the frame range `[first, last]` and asks
                    // the encoder to re-reference a known-good older frame instead of paying for
                    // a full IDR. The encode loop attempts `invalidate_ref_frames`, falling back
                    // to a coalesced keyframe when the encoder can't (range too old / no RFI).
                    tracing::debug!(
                        first = req.first_frame,
                        last = req.last_frame,
                        "client requested reference-frame invalidation (loss recovery)"
                    );
                    if rfi_tx.send((req.first_frame, req.last_frame)).is_err() {
                        break; // data plane gone
                    }
                } else if let Ok(req) = yunhuan_core::packet::NackRequest::decode(&msg) {
                    // Client NACK retransmit (loss recovery): a frame's tail arrived at the
                    // client but a few data shards are still missing after FEC — the send loop
                    // resends their original sealed wires from its retain ring. Conservative
                    // rate limit: one answer per frame index, and a global per-second ceiling,
                    // so a broken/hostile client can't use resends as a bandwidth amplifier.
                    let now = std::time::Instant::now();
                    if now.duration_since(nack_window_start) >= std::time::Duration::from_secs(1)
                    {
                        nack_window_start = now;
                        nack_window_count = 0;
                    }
                    if nack_frames.contains(&req.frame_index) {
                        tracing::debug!(
                            frame_index = req.frame_index,
                            "duplicate NACK for a frame already served — dropped"
                        );
                    } else if nack_window_count >= NACK_MAX_PER_SEC {
                        tracing::debug!("NACK rate limit reached — request dropped");
                    } else {
                        nack_frames.push_back(req.frame_index);
                        while nack_frames.len() > 64 {
                            nack_frames.pop_front();
                        }
                        nack_window_count += 1;
                        if nack_tx.send(req).is_err() {
                            break; // data plane gone
                        }
                    }
                } else if let Ok(rep) = LossReport::decode(&msg) {
                    // Adaptive FEC: size recovery to the loss the client is seeing. The data-plane
                    // send loop reads `fec_target_ctl` and applies it per frame. Ignored when FEC
                    // is pinned via YUNHUAN_FEC_PCT.
                    if adaptive_fec {
                        // Fast attack, slow decay: jump straight to what the reported loss
                        // needs, but come DOWN only one point per clean report (~750 ms). The
                        // memoryless controller ping-ponged on periodic burst loss (Wi-Fi
                        // scans / BT coexistence, a burst every few seconds): a single clean
                        // window dropped FEC back to the floor, so every next burst hit an
                        // unprotected stream — an unrecoverable frame, a freeze, and a
                        // recovery-IDR burst, once per cycle. Decaying over ~10 windows keeps
                        // the stream covered across the gap while still converging to FEC_MIN
                        // on a genuinely clean link.
                        let prev = fec_target_ctl.load(Ordering::Relaxed);
                        let target = adapt_fec(rep.loss_ppm).max(prev.saturating_sub(1));
                        fec_target_ctl.store(target, Ordering::Relaxed);
                        if prev != target {
                            tracing::debug!(
                                loss_ppm = rep.loss_ppm,
                                fec_pct = target,
                                prev_fec_pct = prev,
                                "adaptive FEC adjusted"
                            );
                        }
                    }
                } else if let Ok(req) = yunhuan_core::quic::SetDelivery::decode(&msg) {
                    // Mid-session delivery-profile move (paced delivery): the client sends
                    // this only after the `Start` tag was answered, so a decode hit here is
                    // always a real ask.
                    let ack = apply_delivery(&delivery, req.profile);
                    if io::write_msg(&mut ctrl_send, &ack.encode()).await.is_err() {
                        break;
                    }
                } else if let Ok(req) = SetBitrate::decode(&msg) {
                    // Mid-stream bitrate renegotiation (adaptive bitrate): clamp exactly like
                    // the Hello request, ack the resolved value, then hand it to the data-plane
                    // thread, which rebuilds the encoder in place at the same mode — the fresh
                    // encoder's first frame is an IDR with in-band parameter sets, so the
                    // client's decoder follows without a reconnect.
                    // PyroWave: the rate is PINNED (§4.6 — quality collapses under rate
                    // descent; recovery pressure is answered by codec fallback, not AIMD).
                    // Our client controller is off for this codec; this guards older or
                    // foreign clients by acking the unchanged session rate.
                    let resolved = if codec == crate::encode::Codec::PyroWave {
                        tracing::info!(
                            requested_kbps = req.bitrate_kbps,
                            pinned_kbps = session_bitrate_kbps,
                            "PyroWave session: mid-stream bitrate retarget refused (pinned)"
                        );
                        session_bitrate_kbps
                    } else {
                        let mut r = resolve_bitrate_kbps(req.bitrate_kbps);
                        // Encoder truth (§ABR overdrive): the ack below is the base the
                        // client's controller climbs from, so it must not promise past the
                        // encoder's discovered codec-level ceiling — the pre-fix path acked
                        // 1.01 Gbps while the ASIC ran 794 Mbps, and the controller climbed
                        // from the phantom number forever (a ~0.6 s rebuild + IDR per step).
                        let ceiling = encoder_ceiling_kbps.load(Ordering::Relaxed);
                        if ceiling != 0 && r > ceiling {
                            r = ceiling;
                        }
                        // Climb refusal while encode can't hold cadence: on a fat LAN no
                        // network signal ever stops the climb, and past the compute knee more
                        // bits only deepen the miss. Resolve a CLIMB to the current applied
                        // rate (descents pass — they're the cure); the short ack teaches the
                        // client controller its ceiling.
                        let live = live_bitrate.load(Ordering::Relaxed);
                        if cadence_degraded.load(Ordering::Relaxed) && live != 0 && r > live {
                            tracing::info!(
                                requested_kbps = req.bitrate_kbps,
                                held_kbps = live,
                                // The refusal's evidence: without it a field log shows WHAT was
                                // held but never WHY, and a session at the ABR floor is
                                // indistinguishable from a network problem.
                                behind_score = cadence_behind_score.load(Ordering::Relaxed),
                                "bitrate climb refused — encode is behind cadence"
                            );
                            r = live;
                        }
                        r
                    };
                    tracing::debug!(
                        requested_kbps = req.bitrate_kbps,
                        resolved_kbps = resolved,
                        "mid-stream bitrate change requested"
                    );
                    let ack = BitrateChanged {
                        bitrate_kbps: resolved,
                    };
                    if io::write_msg(&mut ctrl_send, &ack.encode()).await.is_err() {
                        break;
                    }
                    if bitrate_tx.send(resolved).is_err() {
                        break; // data plane gone
                    }
                } else if let Ok(ack) = yunhuan_core::quic::ShardPayloadAck::decode(&msg) {
                    // Mid-session shard renegotiation: the client applied (or granted) a
                    // geometry change. Forward to the wire-MTU watcher — for a grow this IS
                    // the gate that lets the packetizer go above the old size. A dropped
                    // send just means the watcher already ended (shrink acks are telemetry).
                    tracing::info!(
                        shard_payload = ack.shard_payload,
                        "client acked shard-payload change"
                    );
                    let _ = shard_ack_tx.send(ack.shard_payload);
                } else if let Ok(req) = ProbeRequest::decode(&msg) {
                    let now = std::time::Instant::now();
                    if last_probe.is_some_and(|t| now.duration_since(t) < MIN_PROBE_INTERVAL) {
                        tracing::warn!(
                            target_kbps = req.target_kbps,
                            "speed-test probe rejected (rate-limited)"
                        );
                        continue;
                    }
                    last_probe = Some(now);
                    tracing::info!(
                        target_kbps = req.target_kbps,
                        duration_ms = req.duration_ms,
                        "speed-test probe requested"
                    );
                    if probe_tx.send(req).is_err() {
                        break; // data plane gone
                    }
                } else if let Ok(probe) = ClockProbe::decode(&msg) {
                    // Wall-clock skew handshake: echo the client's t1 with our receive (t2) and
                    // send (t3) stamps, both in the host clock the AU pts_ns uses. Answered
                    // inline on the control stream — cheap, no data-plane involvement.
                    let t2_ns = now_ns();
                    let echo = ClockEcho {
                        t1_ns: probe.t1_ns,
                        t2_ns,
                        t3_ns: now_ns(),
                    };
                    if io::write_msg(&mut ctrl_send, &echo.encode()).await.is_err() {
                        break;
                    }
                } else if let Ok(pr) = yunhuan_core::quic::PhaseReport::decode(&msg) {
                    // Phase-locked capture: latest-wins into the bridge — no data-plane hop, the
                    // encode loop polls on its own cadence. Only vsync-aware presenters send
                    // these (CLIENT_CAP_PHASE_LOCK), and YUNHUAN_PHASE_LOCK=0 host-side leaves
                    // the stored report undrained/inert.
                    phase_ctl.store(pr);
                } else if let Ok(m) = yunhuan_core::quic::CursorRenderMode::decode(&msg) {
                    // Who renders the pointer (design/remote-desktop-sweep.md §8): the client's
                    // mouse-model flip. Latest-wins into the shared flag; the data-plane loop
                    // edge-detects it per tick (forward+exclude vs composite). Inert for
                    // sessions that never negotiated the cursor cap.
                    cursor_client_draws.store(m.client_draws, Ordering::Relaxed);
                    tracing::info!(
                        client_draws = m.client_draws,
                        "cursor render mode set by client"
                    );
                } else if let Ok(ctl) = ClipControl::decode(&msg) {
                    // Shared clipboard enable/disable (design/clipboard-and-file-transfer.md
                    // §3.1). Reply with the resolved state; the operator policy is authoritative
                    // over the client's request, and the device's CLIPBOARD grant is ANDed into
                    // it (per-client access §5.4). Refusals carry the honest reason so the
                    // client can say *why*. The resolved `enabled` gates the coordinator.
                    let granted = session_grants.load(Ordering::Relaxed)
                        & yunhuan_core::quic::GRANT_CLIPBOARD
                        != 0;
                    let (enabled, resolved_policy, reason) =
                        resolve_clip_control(pf_clipboard::policy(), granted, clip_available, ctl);
                    clip_enabled.store(enabled, Ordering::SeqCst);
                    // Drive the coordinator: enable re-announces the current host clipboard,
                    // disable drops any selection we own. A dropped send (inert handle) is fine.
                    let _ = clip_cmd_tx.send(ClipCoordCmd::SetEnabled(enabled));
                    tracing::info!(
                        enabled,
                        files = enabled
                            && resolved_policy & yunhuan_core::quic::CLIP_POLICY_FILES != 0,
                        "clipboard control"
                    );
                    let state = ClipState {
                        enabled,
                        policy: resolved_policy,
                        reason,
                    };
                    if io::write_msg(&mut ctrl_send, &state.encode()).await.is_err() {
                        break;
                    }
                } else if let Ok(offer) = ClipOffer::decode(&msg) {
                    // The client copied: hand its lazy format list to the coordinator, which
                    // installs a host-side source that fetches from the client on host paste.
                    tracing::debug!(
                        seq = offer.seq,
                        kinds = offer.kinds.len(),
                        "clipboard offer from client"
                    );
                    let mimes = offer.kinds.iter().map(|k| k.mime.clone()).collect();
                    let _ = clip_cmd_tx.send(ClipCoordCmd::RemoteOffer {
                        seq: offer.seq,
                        mimes,
                    });
                } else {
                    tracing::warn!("unknown control message — ignoring");
                }
            }
            result = probe_result_rx.recv() => {
                let Some(result) = result else { break }; // data plane gone
                if io::write_msg(&mut ctrl_send, &result.encode()).await.is_err() {
                    break;
                }
            }
            n = shard_change_rx.recv(), if !shard_change_closed => {
                // Mid-session shard renegotiation: the wire-MTU watcher decided (shrink on a
                // constrained-path verdict / ack-gated jumbo grow). Only ever fires toward a
                // client that advertised `Hello::max_shard_payload` — the watcher owns that
                // gate. `None` = the watcher's bounded lifetime ended (normal, NOT a session
                // end): disable this branch, exactly the `clip_offer_closed` pattern — a
                // closed mpsc yields `None` perpetually and would busy-spin the select.
                let Some(n) = n else { shard_change_closed = true; continue };
                let msg = yunhuan_core::quic::ShardPayloadChanged { shard_payload: n };
                if io::write_msg(&mut ctrl_send, &msg.encode()).await.is_err() {
                    break;
                }
            }
            shape = cursor_shape_rx.recv() => {
                // Cursor-forward bridge (M2): the encode loop diffed a new pointer bitmap.
                // Rare (shape changes are human-paced); ≤ ~58 KiB fits the u16 frame by
                // construction (cursor_fwd downscales).
                let Some(shape) = shape else { break }; // data plane gone
                if io::write_msg(&mut ctrl_send, &shape.encode()).await.is_err() {
                    break;
                }
            }
            update = access_rx.recv(), if !access_closed => {
                // Per-client access: an expiry warning (T−5 m / T−1 m) or a mid-session grant
                // edit from the session's deadline/watch task — forward to the client
                // (best-effort, latest-wins; an old client ignores the unknown message). `None`
                // = the task ended (or never existed for an anonymous session): disable this
                // branch, the `clip_offer_closed` pattern.
                match update {
                    Some(u) => {
                        if io::write_msg(&mut ctrl_send, &u.encode()).await.is_err() {
                            break;
                        }
                    }
                    None => access_closed = true,
                }
            }
            offer = clip_offer_rx.recv(), if !clip_offer_closed => {
                // Host copied → the coordinator minted a `ClipOffer`; forward it to the client
                // (only while sync is on — a race with a just-received disable would otherwise
                // leak a stale offer). `None` = coordinator gone; disable this branch.
                match offer {
                    Some(offer) => {
                        if clip_enabled.load(Ordering::SeqCst)
                            && io::write_msg(&mut ctrl_send, &offer.encode()).await.is_err()
                        {
                            break;
                        }
                    }
                    None => clip_offer_closed = true,
                }
            }
            retarget = retarget_rx.recv() => {
                // A pipeline rebuild re-resolved the Automatic rate (see `retarget_tx`). Same
                // message the `SetBitrate` path answers with — the client's controller treats
                // any `BitrateChanged` as authoritative for what the encoder now targets, which
                // is exactly right here: it IS what the encoder now targets, we just weren't
                // asked. PyroWave reaches this too, and should: its rate is pinned against
                // mid-stream RETARGETS, but a mode switch legitimately re-resolves the pin
                // (~1.6 bpp for the new pixel rate) and the client's live-rate display is
                // otherwise stuck on the old one. Its controller is off, so nothing acts on it.
                let Some(kbps) = retarget else { break }; // data plane gone
                tracing::info!(
                    kbps,
                    "encoder re-targeted by a pipeline rebuild — telling the client"
                );
                if io::write_msg(&mut ctrl_send, &BitrateChanged { bitrate_kbps: kbps }.encode())
                    .await
                    .is_err()
                {
                    break;
                }
            }
            gap = gap_rx.recv() => {
                // A rebuild that kept the session up (a mode switch, or the Windows
                // exclusive-topology eviction recovery) just finished. Tell the client how long
                // its stream was stopped so its bitrate controller can throw the straddling
                // report window away instead of reading our own stall as congestion — see
                // `PipelineGap`. Sent here because this task is the control stream's sole writer,
                // and sent AFTER the fact so `gap_ms` is a measurement rather than a promise.
                let Some(gap_ms) = gap else { break }; // data plane gone
                tracing::info!(
                    gap_ms,
                    "pipeline rebuilt in place — telling the client the stream had a gap"
                );
                if io::write_msg(&mut ctrl_send, &PipelineGap { gap_ms }.encode())
                    .await
                    .is_err()
                {
                    break;
                }
            }
            correction = reconfig_result_rx.recv() => {
                // H2 rollback/correction ack: the data plane reports the mode ACTUALLY live
                // after a rebuild that failed (stayed at the old mode) or that the backend
                // honored at a different refresh. Track it so a later rejection's
                // `mode: active` echo is truthful too.
                let Some(ack) = correction else { break }; // data plane gone
                active = ack.mode;
                if io::write_msg(&mut ctrl_send, &ack.encode()).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Resolve a client's [`ClipControl`] against the three authorities, in precedence order:
/// the operator policy (`None` = clipboard off host-wide), the device's `CLIPBOARD` grant
/// (per-client access §5.4 — ANDed into the policy, never overriding it), and backend
/// availability. Returns `(enabled, resolved_policy, reason)` for the [`ClipState`] ack.
///
/// The grant refusal still reports the operator policy bits (like the backend refusal): the
/// client's UI can then say "not permitted for this device" without also greying the file
/// toggle for the wrong reason.
fn resolve_clip_control(
    policy: Option<u8>,
    granted: bool,
    clip_available: bool,
    ctl: ClipControl,
) -> (bool, u8, u8) {
    match policy {
        None => (false, 0, yunhuan_core::quic::CLIP_REASON_POLICY_DISABLED),
        Some(p) if !granted => (false, p, yunhuan_core::quic::CLIP_REASON_NOT_PERMITTED),
        Some(p) if ctl.enabled && !clip_available => (
            false,
            p,
            yunhuan_core::quic::CLIP_REASON_BACKEND_UNAVAILABLE,
        ),
        Some(p) => {
            let files_ok = p & yunhuan_core::quic::CLIP_POLICY_FILES != 0;
            let wants_files = ctl.flags & yunhuan_core::quic::CLIP_FLAG_FILES != 0;
            let reason = if wants_files && !files_ok {
                yunhuan_core::quic::CLIP_REASON_NO_FILES
            } else {
                yunhuan_core::quic::CLIP_REASON_OK
            };
            (ctl.enabled, p, reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yunhuan_core::quic::{
        CLIP_FLAG_FILES, CLIP_POLICY_FILES, CLIP_POLICY_TEXT, CLIP_REASON_BACKEND_UNAVAILABLE,
        CLIP_REASON_NOT_PERMITTED, CLIP_REASON_NO_FILES, CLIP_REASON_OK,
        CLIP_REASON_POLICY_DISABLED,
    };

    const ON: ClipControl = ClipControl {
        enabled: true,
        flags: 0,
    };

    /// The three-way clipboard resolution (per-client access WP5): operator policy off →
    /// POLICY_DISABLED; policy on but the device's grant unbit → NOT_PERMITTED (grants AND into
    /// the policy, and the refusal names the device, not the host); granted + policy on →
    /// today's backend/files resolution unchanged.
    #[test]
    fn clip_resolution_three_way() {
        let both = CLIP_POLICY_TEXT | CLIP_POLICY_FILES;

        // Operator policy off: the host-wide refusal wins over everything, grant included.
        assert_eq!(
            resolve_clip_control(None, false, true, ON),
            (false, 0, CLIP_REASON_POLICY_DISABLED)
        );
        assert_eq!(
            resolve_clip_control(None, true, true, ON),
            (false, 0, CLIP_REASON_POLICY_DISABLED)
        );

        // Policy on, grant unbit: refused as not-permitted — even with a live backend, and for
        // a DISABLE too (an ungranted device can't "resolve" any clipboard state but off).
        assert_eq!(
            resolve_clip_control(Some(both), false, true, ON),
            (false, both, CLIP_REASON_NOT_PERMITTED)
        );

        // Granted: the pre-grants resolution, unchanged — backend gate…
        assert_eq!(
            resolve_clip_control(Some(both), true, false, ON),
            (false, both, CLIP_REASON_BACKEND_UNAVAILABLE)
        );
        // …files-vs-policy…
        assert_eq!(
            resolve_clip_control(
                Some(CLIP_POLICY_TEXT),
                true,
                true,
                ClipControl {
                    enabled: true,
                    flags: CLIP_FLAG_FILES,
                }
            ),
            (true, CLIP_POLICY_TEXT, CLIP_REASON_NO_FILES)
        );
        // …and the plain enable.
        assert_eq!(
            resolve_clip_control(Some(both), true, true, ON),
            (true, both, CLIP_REASON_OK)
        );
    }
}
