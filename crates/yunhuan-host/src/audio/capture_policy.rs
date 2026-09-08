//! Desktop-audio capture POLICY — the parts of [`wasapi_cap`](super::wasapi_cap) that are pure
//! decisions rather than WASAPI plumbing, split out for the same reason
//! [`wiring_plan`](super::wiring_plan) is: so they compile and their unit tests RUN on every
//! platform. Both of these encode field-report behaviour, and regressing either must fail CI on
//! Linux too, not only on a Windows box.
//!
//! * [`FightDamper`] — how hard to fight another program for the default playback device.
//! * [`CaptureStats`] — the audio plane's vitals, so a log can tell a quiet host from a broken
//!   endpoint from one we are damaging ourselves.

use std::time::{Duration, Instant};

/// Default-playback re-assertions inside [`FIGHT_WINDOW`] before we stop fighting.
pub(crate) const FIGHT_LIMIT: u32 = 4;
pub(crate) const FIGHT_WINDOW: Duration = Duration::from_secs(20);
/// How long to leave the default alone once another program has proven it will take it back.
pub(crate) const FIGHT_BACKOFF: Duration = Duration::from_secs(60);

/// Damping for the default-playback tug-of-war (WP2.4).
///
/// The 2026-08-03 field log recorded seven full re-assert cycles in sixteen seconds — something on
/// that box re-set the default playback to CABLE Input every ~4 s and we snapped it back every
/// time, each round a capture teardown plus a wiring pass with `IPolicyConfig` writes. Winning that
/// argument is not possible and every round was an audible dropout, so: re-assert a few times
/// (transient churn does settle), then concede for a minute and say so once.
///
/// Time is passed IN rather than read here, which keeps the policy pure and testable.
pub(crate) struct FightDamper {
    /// Re-assertions in the current window, and when the window opened.
    count: u32,
    window_started: Instant,
    /// Set while we are deliberately not fighting.
    paused_until: Option<Instant>,
    /// One warning per fight burst, and one per concession.
    warned_fighting: bool,
    warned_giving_up: bool,
    now: Instant,
}

impl FightDamper {
    pub(crate) fn new(now: Instant) -> FightDamper {
        FightDamper {
            count: 0,
            window_started: now,
            paused_until: None,
            warned_fighting: false,
            warned_giving_up: false,
            now,
        }
    }

    /// A dud default-device change was observed at `now`.
    pub(crate) fn observed_at(&mut self, now: Instant) {
        self.now = now;
        if now.duration_since(self.window_started) >= FIGHT_WINDOW {
            self.window_started = now;
            self.count = 0;
            self.warned_fighting = false;
        }
        if self.paused_until.is_some_and(|t| now >= t) {
            self.paused_until = None;
            self.warned_giving_up = false;
            self.count = 0;
            self.window_started = now;
        }
    }

    /// Should we put the default back? False while paused, or once this window's budget is spent.
    pub(crate) fn should_reassert(&mut self) -> bool {
        if self.paused_until.is_some() {
            return false;
        }
        if self.count >= FIGHT_LIMIT {
            self.paused_until = Some(self.now + FIGHT_BACKOFF);
            return false;
        }
        self.count += 1;
        true
    }

    /// Warn on the FIRST re-assert of a burst only (the rest are noise).
    pub(crate) fn warn_now(&mut self) -> bool {
        !std::mem::replace(&mut self.warned_fighting, true)
    }

    /// Warn once when we concede.
    pub(crate) fn warn_giving_up(&mut self) -> bool {
        self.paused_until.is_some() && !std::mem::replace(&mut self.warned_giving_up, true)
    }

    /// Currently conceding (test/diagnostic accessor).
    pub(crate) fn is_paused(&self) -> bool {
        self.paused_until.is_some()
    }
}

/// How often the capture loop reports its vitals (WP0.2).
pub(crate) const STATS_EVERY: Duration = Duration::from_secs(30);

/// Shortest callback-to-callback delta that can be called a gap, whatever the quantum. At the
/// 5 ms quantum we ask for, `2 × quantum` would be 10 ms anyway; this floor is what stops a
/// graph running an even smaller quantum (the 2026-08-15 field host negotiated 128 frames =
/// 2.7 ms) from scoring ordinary scheduling noise as a hole.
const GAP_FLOOR: Duration = Duration::from_millis(10);

/// Upper edges (exclusive, ms) of the gap-size histogram's first buckets; the last bucket is
/// everything at or above the final edge. Chosen around what the client can hide: libopus PLC
/// covers ~50 ms of a seq gap, the drought fuse twice a de-prime window (80–120 ms by preset), so
/// `<20` is a hiccup nobody hears, `<50` is concealable, `<100` is on the edge, and `≥100` is a
/// dropout however good the concealment.
pub(crate) const GAP_HIST_EDGES_MS: [u64; 3] = [20, 50, 100];

/// One reporting window's worth of capture vitals.
///
/// The point is to make three states that used to look identical in a log tell themselves apart: a
/// genuinely quiet host (`peak` ~0, no drops), a working stream (`peak` > 0), and a stream we are
/// damaging ourselves (`dropped_chunks` > 0). The 2026-08-03 field log — 3,600 lines, filed over an
/// audio-quality complaint — could distinguish none of them, because the audio plane logged nothing
/// at all between "capturing" and the session ending.
#[derive(Default)]
pub(crate) struct CaptureStats {
    pub(crate) frames: u64,
    /// Interleaved SAMPLES seen — the RMS denominator. Deliberately separate from `frames`:
    /// dividing the sum of squares by the frame count instead inflates RMS by sqrt(channels),
    /// which made a sine report an RMS equal to its own peak.
    pub(crate) samples: u64,
    /// Loudest |sample| in the window — tells a silent endpoint from a working one.
    pub(crate) peak: f32,
    /// Sum of squares, for the window's RMS: a level far below peak means a badly attenuated
    /// endpoint (a parked device sitting at 20 % volume costs ~14 dB before Opus ever sees it).
    pub(crate) sumsq: f64,
    /// Chunks the encode thread was too slow to take. Silent data loss, previously uncounted:
    /// the encoder simply concatenates across the hole, so it is a click AND a permanent shift of
    /// everything after it.
    pub(crate) dropped_chunks: u64,
    /// Windows in which the callback simply did not run on time (WP-A2). `delivered_pct` proves
    /// audio is missing but structurally cannot say HOW: one 2 s hole and three hundred 8 ms
    /// hiccups produce the same percentage and want completely different answers (a device or
    /// graph fault vs. a scheduling fault). The 2026-08-15 field log sat at 84–97 % for 24
    /// minutes of loud gameplay with `dropped_chunks=0` and no way to tell those apart.
    pub(crate) gaps: u64,
    /// The largest of those, µs. Reported in ms; kept in µs so a sub-ms threshold is expressible.
    pub(crate) max_gap_us: u64,
    /// The SHAPE of those gaps: how many fell in each of [`GAP_HIST_EDGES_MS`]'s buckets, and
    /// the audio they cost in total. `gaps` + `max_gap_ms` say "sixty holes, the worst 146 ms"
    /// and leave a reader unable to tell sixty 30 ms stalls (a periodic scheduler on the box)
    /// from fifty-nine 12 ms hiccups and one outage — a different fault with a different fix.
    /// The 2026-08-17 field log had exactly that ambiguity across 53 windows. `missing_us` also
    /// closes the arithmetic between `gaps` and `delivered_pct`: when the sum of the gaps
    /// accounts for the shortfall the loss is all in counted holes, and when it does not, the
    /// remainder is sub-threshold losses the counter cannot see (see [`GAP_FLOOR`]).
    pub(crate) gap_hist: [u64; GAP_HIST_EDGES_MS.len() + 1],
    pub(crate) missing_us: u64,
    /// Callbacks that ran but carried nothing — no buffer to dequeue, no `datas`, no mapped
    /// memory. Every one of these used to `return` silently, so a stream that fired its callback
    /// on time and handed us nothing looked identical to a stream nobody was feeding.
    pub(crate) missed_dequeues: u64,
    /// Spans this window spent with the stream NOT in `Streaming`, and how long they totalled.
    ///
    /// `gaps` deliberately cannot see these (see [`Self::observe_callback`]) — a paused stream
    /// fires no callbacks at all, so there is no delta to score and the caller drops its cadence
    /// stamp on every transition. The cost of that correct decision was that the outage went
    /// somewhere else entirely: into `delivered_pct`, as an unattributed shortfall, because the
    /// reporting window is flushed from the callback and therefore STRETCHES by exactly the time
    /// we were not being scheduled.
    ///
    /// Measured on a live host on 2026-08-15: a 16.2 s pause produced
    /// `delivered_pct=63 gaps=0 max_gap_ms=0`. Every number was correct and the line still could
    /// not say what happened — the explanation existed only in the state DEBUG lines, which a
    /// field journal at INFO does not carry. These two fields are that explanation, at INFO,
    /// beside the percentage they explain.
    pub(crate) pauses: u64,
    pub(crate) paused_us: u64,
}

impl CaptureStats {
    pub(crate) fn observe(&mut self, samples: &[f32], channels: u32) {
        self.frames += (samples.len() / channels.max(1) as usize) as u64;
        self.samples += samples.len() as u64;
        for &s in samples {
            let a = s.abs();
            if a > self.peak {
                self.peak = a;
            }
            self.sumsq += (s as f64) * (s as f64);
        }
    }

    /// Score one callback arrival against the previous one.
    ///
    /// `since_last` is `None` for the first callback of a stream — and, deliberately, for the
    /// first after a state transition: the caller drops its stamp when the stream pauses, so a
    /// legitimately Paused span is not scored as one enormous hole.
    ///
    /// That leaves this counter about ONE thing — holes inside a stream that is running — and
    /// pushes the other kind onto [`Self::observe_pause`]. The split matters because the two want
    /// opposite answers: a run of sub-10 ms holes is a scheduling problem on the box, whereas a
    /// multi-second pause is our node not being in the graph at all. A single "gap" number that
    /// mixed them would be worse than either.
    ///
    /// `quantum` is the NEGOTIATED buffer duration, not the one we asked for: a graph handing us
    /// 21.3 ms buffers is not gapping when its callbacks are 21.3 ms apart — it is doing exactly
    /// what it negotiated, and the quantum warning above already said so.
    pub(crate) fn observe_callback(&mut self, since_last: Option<Duration>, quantum: Duration) {
        let Some(delta) = since_last else { return };
        if delta > (quantum * 2).max(GAP_FLOOR) {
            // The MISSING audio, not the callback delta: one quantum of that delta is the buffer
            // we were legitimately handed. Reporting the delta would inflate every gap by the
            // quantum and — worse — mean something different from the Windows feed, which sizes
            // its holes from the device position and so reports missing audio by construction.
            self.observe_gap(delta.saturating_sub(quantum));
        }
    }

    /// Score one hole of `missing` audio — the shared accounting behind both feeds: the Linux
    /// callback cadence above, and the Windows discontinuity flag, which measures the hole from
    /// the device position and calls this directly.
    pub(crate) fn observe_gap(&mut self, missing: Duration) {
        self.gaps += 1;
        let us = missing.as_micros() as u64;
        self.max_gap_us = self.max_gap_us.max(us);
        self.missing_us = self.missing_us.saturating_add(us);
        let ms = us / 1_000;
        let bucket = GAP_HIST_EDGES_MS
            .iter()
            .position(|&edge| ms < edge)
            .unwrap_or(GAP_HIST_EDGES_MS.len());
        self.gap_hist[bucket] += 1;
    }

    /// The window's worst gap in whole ms — the unit the log line and the field reports speak.
    pub(crate) fn max_gap_ms(&self) -> u64 {
        self.max_gap_us / 1_000
    }

    /// Audio the window's counted gaps cost in total, whole ms.
    pub(crate) fn missing_ms(&self) -> u64 {
        self.missing_us / 1_000
    }

    /// The gap-size histogram as one log field, `a/b/c/d` = counts under 20 / 50 / 100 ms and
    /// at-or-above 100 ms ([`GAP_HIST_EDGES_MS`]). One field rather than four so the line stays
    /// greppable and the buckets read as a shape.
    pub(crate) fn gap_hist(&self) -> String {
        self.gap_hist
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Record one span the stream spent away from `Streaming`.
    ///
    /// Called on the transition BACK, so the whole span lands in the window that is flushed after
    /// the resume — which is the same window whose `delivered_pct` the span diluted. Keeping the
    /// two together is the entire point: apart, neither is interpretable.
    pub(crate) fn observe_pause(&mut self, span: Duration) {
        self.pauses += 1;
        self.paused_us += span.as_micros() as u64;
    }

    /// Total time away from `Streaming` this window, in whole ms.
    pub(crate) fn paused_ms(&self) -> u64 {
        self.paused_us / 1_000
    }

    /// `(peak dBFS, rms dBFS, delivered %)` for this window. Silence reports -120 dB rather than
    /// -inf so the log line stays parseable.
    pub(crate) fn summary(&self, elapsed: Duration, sample_rate: u32) -> (f64, f64, f64) {
        let rms = (self.sumsq / (self.samples as f64).max(1.0)).sqrt();
        let db = |v: f64| if v > 0.0 { 20.0 * v.log10() } else { -120.0 };
        // Expected frames for the window — a shortfall means the endpoint is not delivering at
        // real time (a stalling virtual device), which a peak/RMS alone cannot show.
        let expected = elapsed.as_secs_f64() * sample_rate as f64;
        (
            db(self.peak as f64),
            db(rms),
            (self.frames as f64 / expected.max(1.0)) * 100.0,
        )
    }
}

/// One reporting window of AUDIO EGRESS vitals (WP-C).
///
/// Capture has been instrumented since WP-A2 and the send path has not, so a field log could show
/// audio arriving at the tap and say nothing whatsoever about how it left. That asymmetry is not
/// neutral: it made "the host paces audio badly" unfalsifiable, and an unfalsifiable suspect stays
/// on the list forever. Across five 2026-08-15 field logs the entire egress path emitted 14 lines,
/// all of them the same session-open banner.
///
/// The point of these counters is to be *boring*. If departures are clean while capture reports
/// holes, the pacing rework introduced in v0.25 is acquitted permanently and the search moves
/// upstream for good.
///
/// **Denominated in the SESSION's frame**, like [`InfillPolicy`] and for the same reason — see
/// [`SendStats::new`].
pub(crate) struct SendStats {
    /// One protocol frame of THIS session, and therefore the SLIP THRESHOLD: a departure at least
    /// this far past its paced slot is a slip worth counting rather than ordinary jitter, so a
    /// frame that merely rounds late never scores.
    ///
    /// Carried rather than read from the Opus [`FRAME_MS`](yunhuan_core::audio::FRAME_MS), which
    /// is what this threshold used to be. The RULE was always "one whole protocol frame"; only the
    /// arithmetic assumed there was one such thing. On a lossless plane pacing 1 ms frames a
    /// session could miss every slot by four whole frames and still report `late=0` — a counter
    /// reading clean for a plane that is not, which is worse than no counter at all given why
    /// these exist (an unfalsifiable suspect stays on the list forever).
    frame: Duration,
    pub(crate) sent: u64,
    /// Frames synthesized to cover a capture hole. Wire continuity and captured continuity are
    /// different claims and a log that conflates them cannot be used to judge either.
    pub(crate) infilled: u64,
    /// Departures that missed their paced slot by at least one whole [`frame`](Self::frame).
    pub(crate) late: u64,
    /// The worst such miss, µs — kept even when the count is zero, because "never late" and
    /// "never late by a whole frame" are different statements.
    pub(crate) max_late_us: u64,
    /// Widest gap between two consecutive departures, µs. The number a client-side starvation
    /// complaint is actually about: the wire going quiet, whatever the reason.
    pub(crate) max_spacing_us: u64,
    /// Times the schedule fell more than `PACE_REANCHOR` behind and was re-anchored instead of
    /// chased. Each one silently forgives accumulated debt, which is exactly the kind of event
    /// that leaves no trace and then gets blamed on the network.
    pub(crate) reanchors: u64,
}

impl SendStats {
    /// A fresh window for a session pacing `frame_us`-long frames — `audio_frame_us` from the
    /// `Welcome` on the lossless plane, 5 000 on the Opus one. The same value [`InfillPolicy`] and
    /// the encode loop's pacer are built from, so all three agree on what a frame is.
    ///
    /// A 5 ms session is bit-identical to the pre-hi-res behaviour: the slip threshold is the 5 ms
    /// it always was.
    ///
    /// Replaces `Default`, which is not merely absent but WRONG here: a zero frame makes
    /// `late >= self.frame` true for every departure, so a window built by mistake would report
    /// 100 % slipped slots. Windows are re-made on every flush, so that would not have been a
    /// once-per-session error either.
    pub(crate) fn new(frame_us: u32) -> SendStats {
        SendStats {
            // Same floor, and same reason, as `InfillPolicy::new`'s.
            frame: Duration::from_micros(frame_us.max(1) as u64),
            sent: 0,
            infilled: 0,
            late: 0,
            max_late_us: 0,
            max_spacing_us: 0,
            reanchors: 0,
        }
    }

    /// Score one frame leaving the host. `late` is how far past its paced slot it went (zero when
    /// the schedule is unanchored), `since_prev` the spacing from the previous departure.
    pub(crate) fn observe_departure(
        &mut self,
        late: Duration,
        since_prev: Option<Duration>,
        infilled: bool,
    ) {
        self.sent += 1;
        if infilled {
            self.infilled += 1;
        }
        self.max_late_us = self.max_late_us.max(late.as_micros() as u64);
        // One whole frame of THIS session — inclusive, exactly as the old constant comparison was.
        if late >= self.frame {
            self.late += 1;
        }
        if let Some(gap) = since_prev {
            self.max_spacing_us = self.max_spacing_us.max(gap.as_micros() as u64);
        }
    }

    pub(crate) fn observe_reanchor(&mut self) {
        self.reanchors += 1;
    }

    pub(crate) fn max_late_ms(&self) -> u64 {
        self.max_late_us / 1_000
    }

    pub(crate) fn max_spacing_ms(&self) -> u64 {
        self.max_spacing_us / 1_000
    }
}

/// How much silence one hole may be covered with. Past this the host is not glitching, it is
/// QUIET — a desktop between games is legitimately silent for hours and paying a few kbps to keep
/// saying so is absurd — so the wire stops, which is exactly the behaviour that shipped before.
///
/// Deliberately NOT re-derived from the frame duration, unlike everything else in
/// [`InfillPolicy`]: this is a statement about WALL CLOCK — how long a hole stays worth covering
/// before we admit the desktop is simply quiet — and half a second is half a second whether the
/// plane sends 100 or 500 frames into it. What did have to change is the ACCOUNTING: the budget
/// used to be spent in units of the Opus frame whatever the session's real frame was, so a 1 ms
/// lossless frame burned the whole 500 ms in 100 ms of real time (`design/hi-res-audio.md` §4.2 —
/// the lossless plane's frames are shorter than 5 ms by construction).
pub(crate) const INFILL_MAX: Duration = Duration::from_millis(500);

// NB there is no module-scope frame constant here any more, deliberately. Both figures that used
// to be written against `yunhuan_core::audio::FRAME_MS` — the infill threshold and the egress
// slip threshold — are now carried by the policy that uses them ([`InfillPolicy::new`],
// [`SendStats::new`]), because that constant is the OPUS plane's frame and only its frame: the
// lossless `0xD3` plane's is whatever the handshake negotiated. Anything denominated in it up here
// would be measuring one plane with the other's ruler. The tests below keep a local copy to write
// the "a 5 ms session is unchanged" assertions against.

/// What the wire owes for the slot that is due now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Infill {
    /// Nothing: audio is flowing, or the hole is still too young to be worth covering.
    Wait,
    /// One frame of silence, on the pacer's schedule and continuous with what came before.
    Silence,
    /// The budget is spent. Say nothing — and the next real chunk begins a NEW continuity.
    Quiet,
}

/// Whether, and for how long, the wire covers a capture hole with silence (WP-B1).
///
/// A hole used to cost far more than the audio it swallowed. `audio_thread` blocked in
/// `next_chunk` for its whole duration, so nothing at all left the host: the client's de-jitter
/// ring drained, underran, de-primed, and then had to re-prime — turning a 30 ms hole into a much
/// longer audible artifact, and doing it 3–16 % of the time on the 2026-08-15 field host. Silence
/// on the same 5 ms schedule, with continuous `seq` and pts, keeps that ring fed and its playout
/// anchored, so what the listener loses shrinks to exactly the audio that was genuinely missing.
///
/// Time is passed IN, so the policy is pure and its tests run on every platform.
///
/// **Denominated in the SESSION's frame, not in [`FRAME_MS`]** — see [`InfillPolicy::new`]. Every
/// figure here used to be written against the Opus 5 ms frame, which was correct for as long as
/// 5 ms was the only frame there was.
pub(crate) struct InfillPolicy {
    /// One protocol frame of THIS session: the fixed 5 ms of the Opus `0xC9` plane, or the
    /// negotiated `audio_frame_us` of the lossless `0xD3` one. The two are not interchangeable —
    /// a 96/24 session paces 1 ms frames, so a policy written in 5 ms units would be off by 5×
    /// in both directions at once (covering a hole a fifth as long, and spending its budget five
    /// times as fast).
    frame: Duration,
    /// Silence already sent for the open hole. Denominated in TIME rather than in frames or
    /// callbacks, which is the recorded lesson from the client's de-prime fuse: a count there made
    /// an iPad give up three times sooner than a Mac for no reason anyone intended. Exactly the
    /// bug this field's `u32` millisecond predecessor had, one layer down: it counted `FRAME_MS`
    /// per *actual* frame, so the same 500 ms budget meant a different amount of real time on
    /// every rung of the lossless frame ladder.
    filled: Duration,
    /// Latched once a hole outlives the budget and the wire falls silent.
    broke: bool,
    /// The largest capture chunk seen, as a duration — see [`Self::after`]. Zero until the
    /// caller reports one, which leaves every figure here at its frame-denominated default.
    quantum: Duration,
}

impl InfillPolicy {
    /// `frame_us` is the session's RESOLVED frame duration: `audio_frame_us` from the `Welcome`
    /// on the lossless plane, 5 000 on the Opus one — the same value the encode loop paces and
    /// stamps `pts_ns` with, so the wire and this policy cannot disagree about what a frame is.
    ///
    /// A 5 ms session is bit-identical to the pre-hi-res behaviour: [`Self::after`] is the 10 ms
    /// it always was, and the budget is still exactly 100 frames of silence.
    ///
    /// The `max(1)` is a floor against a malformed plane, not a real case — the §8.4 gate never
    /// resolves a zero-length frame, and the encode loop applies the same floor to its pacer. A
    /// zero here would leave [`Self::decide`] unable to spend the budget at all, so a hole would
    /// be covered with silence forever.
    pub(crate) fn new(frame_us: u32) -> InfillPolicy {
        InfillPolicy {
            frame: Duration::from_micros(frame_us.max(1) as u64),
            filled: Duration::ZERO,
            broke: false,
            quantum: Duration::ZERO,
        }
    }

    /// Tell the policy how big the capture chunks actually are. Called with each chunk's
    /// duration; only the largest is kept, so a graph that hands us 21 ms buffers lifts
    /// [`after`](Self::after) once and a single short buffer never lowers it.
    pub(crate) fn note_quantum(&mut self, chunk: Duration) {
        self.quantum = self.quantum.max(chunk);
    }

    /// How long a capture hole may run before the wire starts covering it. Two protocol frames:
    /// long enough that ordinary quantum jitter never trips it, short enough that the client's
    /// ring never notices the hole. Two frames of THIS session — the client's ring is sized in
    /// its own frames, so that is what "before it notices" is measured in.
    ///
    /// …at a quantum of a frame or two. A graph that clamps us to a 21 ms buffer (a VM's
    /// `min-quantum = 1024`, see `audio::linux`) legitimately goes 21 ms between chunks, and
    /// two frames after the last one is the MIDDLE of a normal cycle: a chunk merely a couple
    /// of milliseconds late would read as a hole, be covered, and leave one frame of surplus
    /// behind for good. So the threshold is never less than one chunk plus one frame — the
    /// jitter budget a chunk is allowed before it counts as missing. Identical to two frames
    /// wherever the quantum is a frame, which is every host that asked for one and got it.
    pub(crate) fn after(&self) -> Duration {
        (self.frame * 2).max(self.quantum + self.frame)
    }

    /// Decide the slot that is due now. Call EXACTLY once per due frame — it consumes budget.
    pub(crate) fn decide(&mut self, since_last_chunk: Duration) -> Infill {
        if since_last_chunk < self.after() {
            return Infill::Wait;
        }
        if self.filled >= INFILL_MAX {
            self.broke = true;
            return Infill::Quiet;
        }
        // One frame of silence costs one frame of budget — the identity that was missing, and the
        // whole of the fix. Nothing else in this file needs to know what a frame is worth.
        self.filled += self.frame;
        Infill::Silence
    }

    /// True once the budget is spent, so the caller can go back to blocking for real audio
    /// instead of waking every few milliseconds to decide to stay quiet.
    pub(crate) fn exhausted(&self) -> bool {
        self.filled >= INFILL_MAX
    }

    /// Silence sent for the hole currently open. Read after [`decide`](Self::decide) says
    /// `Silence`: equal to one frame means that frame is the FIRST of the hole — the one that
    /// carries the fade out of the last real audio (see the caller) — and anything larger is
    /// deep enough into the hole to be plain silence.
    pub(crate) fn covered(&self) -> Duration {
        self.filled
    }

    /// One frame of this session, the unit [`covered`](Self::covered) counts in.
    pub(crate) fn frame(&self) -> Duration {
        self.frame
    }

    /// A real chunk arrived. Returns whether the hole it closed BROKE continuity — the wire went
    /// silent across it, so the redundancy predecessor and any partial frame straddling the hole
    /// both describe audio from before a discontinuity, and neither may be spliced onto what
    /// comes next.
    pub(crate) fn chunk_arrived(&mut self) -> bool {
        self.filled = Duration::ZERO;
        std::mem::take(&mut self.broke)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replays the 2026-08-03 field shape: a dud default change every ~2 s, forever. We must put
    /// the default back a few times, then concede — and warn exactly once for each.
    #[test]
    fn fight_damper_concedes_instead_of_looping_forever() {
        let t0 = Instant::now();
        let mut d = FightDamper::new(t0);
        let mut reasserts = 0;
        let (mut warns_fighting, mut warns_giving_up) = (0, 0);
        for i in 0..8 {
            d.observed_at(t0 + Duration::from_millis(i * 2_000));
            if d.should_reassert() {
                reasserts += 1;
                if d.warn_now() {
                    warns_fighting += 1;
                }
            } else if d.warn_giving_up() {
                warns_giving_up += 1;
            }
        }
        assert_eq!(
            reasserts, FIGHT_LIMIT,
            "must stop after the window's budget"
        );
        assert_eq!(warns_fighting, 1, "one warning per burst, not one per flip");
        assert_eq!(warns_giving_up, 1, "concede exactly once");
    }

    /// Occasional, genuinely transient churn must ALWAYS be corrected — the damper must not
    /// accumulate across widely-spaced events and quietly stop doing its job.
    #[test]
    fn fight_damper_always_fixes_isolated_changes() {
        let t0 = Instant::now();
        let mut d = FightDamper::new(t0);
        let mut reasserts = 0;
        for i in 1..=10 {
            d.observed_at(t0 + FIGHT_WINDOW * i);
            if d.should_reassert() {
                reasserts += 1;
            }
        }
        assert_eq!(reasserts, 10, "isolated changes must always be corrected");
    }

    /// After the backoff expires the damper re-arms, so a program that goes quiet and comes back
    /// later is fought again rather than being conceded to for the rest of the session.
    #[test]
    fn fight_damper_rearms_after_the_backoff() {
        let t0 = Instant::now();
        let mut d = FightDamper::new(t0);
        for i in 0..FIGHT_LIMIT + 2 {
            d.observed_at(t0 + Duration::from_millis(i as u64 * 500));
            d.should_reassert();
        }
        assert!(d.is_paused(), "should have conceded");
        d.observed_at(t0 + FIGHT_BACKOFF + FIGHT_WINDOW * 2);
        assert!(d.should_reassert(), "must re-arm once the backoff expires");
    }

    /// Peak/RMS must separate the states a log could not previously tell apart.
    #[test]
    fn capture_stats_separate_silence_from_signal() {
        let mut quiet = CaptureStats::default();
        quiet.observe(&[0.0; 480], 2);
        let (peak, rms, _) = quiet.summary(Duration::from_secs(1), 48_000);
        assert_eq!(peak, -120.0, "digital silence reports the floor, not -inf");
        assert_eq!(rms, -120.0);

        let mut loud = CaptureStats::default();
        let tone: Vec<f32> = (0..480).map(|i| (i as f32 * 0.13).sin() * 0.5).collect();
        loud.observe(&tone, 2);
        assert_eq!(
            loud.frames, 240,
            "480 interleaved stereo samples = 240 frames"
        );
        let (peak, rms, _) = loud.summary(Duration::from_secs(1), 48_000);
        assert!(
            peak > -8.0 && peak <= 0.0,
            "peak {peak} dBFS should track a 0.5 tone"
        );
        // A sine's RMS is its amplitude / sqrt(2) — about 3 dB below peak. Getting this equal to
        // peak is exactly what a frames-vs-samples mix-up in the denominator looks like, so the
        // margin is asserted rather than just the ordering.
        assert!(
            rms < peak - 2.0,
            "RMS {rms} vs peak {peak}: a sine must sit ~3 dB below its peak"
        );
    }

    /// The delivered-percentage is what shows an endpoint that has stopped feeding us in real
    /// time — invisible in peak/RMS, and the shape a stalling virtual device makes.
    #[test]
    fn capture_stats_report_a_delivery_shortfall() {
        let mut full = CaptureStats::default();
        full.observe(&vec![0.1f32; 48_000 * 2], 2); // exactly 1 s of stereo
        let (_, _, pct) = full.summary(Duration::from_secs(1), 48_000);
        assert!((pct - 100.0).abs() < 1.0, "expected ~100 %, got {pct}");

        let mut half = CaptureStats::default();
        half.observe(&vec![0.1f32; 48_000], 2); // 0.5 s of stereo in a 1 s window
        let (_, _, pct) = half.summary(Duration::from_secs(1), 48_000);
        assert!((pct - 50.0).abs() < 1.0, "expected ~50 %, got {pct}");
    }

    /// The 5 ms quantum we ask for — the shape all three gap tests are measured against.
    const Q: Duration = Duration::from_millis(5);

    /// The product gap the 2026-08-15 field log left open, closed: `delivered_pct` alone reports
    /// the SAME 93 % for one 2 s hole and for three hundred 8 ms hiccups, and those are different
    /// faults with different fixes. The counters have to separate them without a second log.
    #[test]
    fn gap_accounting_tells_one_long_hole_from_many_short_ones() {
        let mut one = CaptureStats::default();
        one.observe_callback(None, Q); // first callback of the stream — nothing to compare to
        one.observe_callback(Some(Duration::from_secs(2)), Q);
        assert_eq!(one.gaps, 1);
        // Two seconds between callbacks, one quantum of which was audio we were handed.
        assert_eq!(one.max_gap_ms(), 2_000 - Q.as_millis() as u64);

        // …versus three hundred 8 ms holes, each arriving as a 13 ms callback delta.
        let mut many = CaptureStats::default();
        for _ in 0..300 {
            many.observe_callback(Some(Q + Duration::from_millis(8)), Q);
        }
        assert_eq!(many.gaps, 300);
        assert_eq!(many.max_gap_ms(), 8);

        // Both shapes lose comparable audio; only the counters tell them apart.
        assert!(
            one.max_gap_ms() > many.max_gap_ms() * 100,
            "the discriminator is the SHAPE, not the total"
        );
    }

    /// The histogram is what tells sixty 30 ms stalls from fifty-nine 12 ms hiccups and one
    /// outage — `gaps=60` either way, and the 2026-08-17 field log had exactly that ambiguity.
    /// Buckets sit on the client-concealment edges, the total is the audio the holes cost, and
    /// both feeds (Linux cadence, Windows discontinuity) land in the same accounting.
    #[test]
    fn gap_histogram_gives_the_shape_and_the_cost() {
        let mut stalls = CaptureStats::default();
        for _ in 0..60 {
            // A 30 ms hole arrives as a 35 ms callback delta at the 5 ms quantum.
            stalls.observe_callback(Some(Q + Duration::from_millis(30)), Q);
        }
        assert_eq!(stalls.gaps, 60);
        assert_eq!(stalls.gap_hist(), "0/60/0/0", "all in the <50 ms bucket");
        assert_eq!(stalls.missing_ms(), 60 * 30);

        let mut mixed = CaptureStats::default();
        for _ in 0..59 {
            mixed.observe_callback(Some(Q + Duration::from_millis(12)), Q);
        }
        // The Windows feed measures the hole from the device position and calls this directly.
        mixed.observe_gap(Duration::from_millis(1_092));
        assert_eq!(mixed.gaps, 60, "same count as the stalls above…");
        assert_eq!(
            mixed.gap_hist(),
            "59/0/0/1",
            "…and nothing like the same shape"
        );
        assert_eq!(mixed.missing_ms(), 59 * 12 + 1_092);
        assert_eq!(mixed.max_gap_ms(), 1_092);

        // Edges are exclusive on the upper side: exactly 20 ms is the second bucket.
        let mut edge = CaptureStats::default();
        edge.observe_gap(Duration::from_millis(20));
        edge.observe_gap(Duration::from_micros(19_999));
        edge.observe_gap(Duration::from_millis(100));
        assert_eq!(edge.gap_hist(), "1/1/0/1");
    }

    /// A stream delivering exactly what it negotiated is never a gap — including the clamped
    /// 21.3 ms quantum a VM's `default.clock.min-quantum` forces, which would otherwise score a
    /// gap on every single callback and bury the real ones.
    #[test]
    fn a_negotiated_cadence_is_never_a_gap() {
        let mut s = CaptureStats::default();
        for _ in 0..100 {
            s.observe_callback(Some(Duration::from_micros(5_100)), Q); // 5 ms + jitter
        }
        assert_eq!(s.gaps, 0, "ordinary jitter at the negotiated quantum");

        let clamped = Duration::from_micros(21_333); // 1024 frames @ 48 kHz
        let mut vm = CaptureStats::default();
        for _ in 0..100 {
            vm.observe_callback(Some(clamped), clamped);
        }
        assert_eq!(vm.gaps, 0, "a clamped quantum is slow, not gapping");
        // …and a real hole on that same graph still scores.
        vm.observe_callback(Some(Duration::from_millis(200)), clamped);
        assert_eq!(vm.gaps, 1);
    }

    /// One OPUS protocol frame — the `0xC9` plane's fixed 5 ms. Test-scope on purpose: nothing in
    /// the policies above is denominated in it any more (see the note by [`INFILL_MAX`]), and the
    /// only thing it is still good for is writing the "a 5 ms session is unchanged" assertions.
    const FRAME_MS: u32 = yunhuan_core::audio::FRAME_MS;
    /// The same, in µs — what [`InfillPolicy::new`] and [`SendStats::new`] are handed for a `0xC9`
    /// session.
    const OPUS_FRAME_US: u32 = FRAME_MS * 1_000;

    /// Drive one hole from the moment it opens until the policy gives up on it, the way the
    /// encode loop does: one decision per due frame slot, `frame` apart.
    fn cover_a_hole(p: &mut InfillPolicy, frame: Duration) -> usize {
        let mut silence = 0usize;
        let mut open = p.after();
        loop {
            match p.decide(open) {
                Infill::Silence => {
                    silence += 1;
                    open += frame;
                }
                Infill::Quiet => return silence,
                Infill::Wait => {
                    unreachable!("the hole is open — {open:?} is past the infill threshold")
                }
            }
            assert!(silence < 10_000, "the budget must be finite");
        }
    }

    /// The wire covers a hole for exactly as long as the budget allows, and then admits the host
    /// is simply quiet. Both halves matter: without the first, a 30 ms hole costs the client a
    /// de-prime and a re-prime; without the second, an idle desktop pays for silence datagrams
    /// forever.
    #[test]
    fn infill_covers_a_hole_and_then_admits_the_host_is_quiet() {
        let frame = Duration::from_millis(FRAME_MS as u64);
        let mut p = InfillPolicy::new(OPUS_FRAME_US);
        // Ordinary quantum jitter, not a hole — nothing owed.
        assert_eq!(p.decide(Duration::ZERO), Infill::Wait);
        assert_eq!(p.decide(p.after() - Duration::from_millis(1)), Infill::Wait);

        let silence = cover_a_hole(&mut p, frame);
        assert_eq!(
            silence as u64 * FRAME_MS as u64,
            INFILL_MAX.as_millis() as u64,
            "the wire must cover exactly the budget, in frames of {FRAME_MS} ms"
        );
        assert!(p.exhausted(), "…and then stop asking");
    }

    /// A clamped quantum lifts the hole threshold to one chunk plus one frame, so a 21 ms VM
    /// buffer arriving a couple of milliseconds late is jitter, not a hole to be covered — and
    /// at a frame-sized quantum nothing moves. `covered()`/`frame()` let the caller pick out the
    /// first frame of a hole, which is the one that carries the fade.
    #[test]
    fn infill_threshold_follows_a_clamped_quantum() {
        let frame = Duration::from_millis(FRAME_MS as u64);
        let mut tight = InfillPolicy::new(OPUS_FRAME_US);
        tight.note_quantum(Duration::from_micros(2_667)); // 128 frames at 48 kHz
        tight.note_quantum(frame); // 240 frames — what we ask for
        assert_eq!(
            tight.after(),
            frame * 2,
            "a frame-sized quantum changes nothing"
        );

        let mut vm = InfillPolicy::new(OPUS_FRAME_US);
        vm.note_quantum(Duration::from_micros(21_333)); // 1024 frames at 48 kHz
        vm.note_quantum(Duration::from_micros(2_667)); // one short buffer never lowers it
        assert_eq!(
            vm.after(),
            Duration::from_micros(26_333),
            "one chunk plus one frame"
        );
        assert_eq!(
            vm.decide(Duration::from_millis(23)),
            Infill::Wait,
            "a chunk 2 ms late on a 21 ms quantum is not a hole"
        );
        assert_eq!(vm.decide(Duration::from_millis(27)), Infill::Silence);
        assert_eq!(vm.covered(), vm.frame(), "the first frame of the hole");
        assert_eq!(vm.decide(Duration::from_millis(32)), Infill::Silence);
        assert_eq!(vm.covered(), vm.frame() * 2, "…and no longer the first");
        vm.chunk_arrived();
        assert_eq!(vm.covered(), Duration::ZERO, "a chunk closes the hole");
    }

    /// **The gate on re-deriving these policies from `audio_frame_us`.** A 5 ms Opus session must
    /// behave exactly as it did when all three figures were written against `FRAME_MS` — same
    /// 10 ms infill threshold, same 100 frames of cover, same 5 ms slip threshold — or a change
    /// made for the lossless plane has silently retuned the plane every shipping client uses.
    #[test]
    fn a_five_millisecond_opus_session_is_unchanged() {
        let mut p = InfillPolicy::new(OPUS_FRAME_US);
        assert_eq!(p.after(), Duration::from_millis(10), "two 5 ms frames");
        assert_eq!(
            cover_a_hole(&mut p, Duration::from_millis(FRAME_MS as u64)),
            100,
            "500 ms of budget in 5 ms frames"
        );

        // …and the egress side's slip threshold, which was the same constant. BOTH sides of the
        // boundary, because one alone pins nothing: "4.999 ms is not late" also passes for a
        // threshold of infinity, and "5 ms is late" also passes for a threshold of zero.
        let mut s = SendStats::new(OPUS_FRAME_US);
        s.observe_departure(Duration::from_micros(4_999), None, false);
        assert_eq!(s.late, 0, "just under a 5 ms frame is jitter");
        s.observe_departure(Duration::from_millis(5), None, false);
        assert_eq!(s.late, 1, "one whole 5 ms frame is a slipped slot");
    }

    /// …and the point of the exercise: every rung of the lossless frame ladder gets the SAME
    /// wall-clock budget, rather than the same frame COUNT. Denominated in `FRAME_MS`, a 1 ms
    /// frame spent all 500 ms of budget in 100 ms of real time — the wire fell silent five times
    /// sooner than the policy says it should, on the one plane that has no PLC to hide it.
    #[test]
    fn every_lossless_frame_length_gets_the_same_wall_clock_budget() {
        for frame_us in yunhuan_core::audio::pcm::FRAME_US_LADDER {
            let frame = Duration::from_micros(frame_us as u64);
            let mut p = InfillPolicy::new(frame_us);
            assert_eq!(p.after(), frame * 2, "{frame_us} µs: two of its own frames");
            let silence = cover_a_hole(&mut p, frame);
            // Covered to within ONE frame, not exactly: a frame is atomic, so a rung that does
            // not divide 500 ms (3 ms → 167 frames = 501 ms) rounds up by less than one frame
            // rather than stopping short. The 5 ms Opus rung divides it exactly, which is what
            // keeps that plane bit-identical.
            let covered = frame * silence as u32;
            assert!(
                covered >= INFILL_MAX && covered < INFILL_MAX + frame,
                "{frame_us} µs covered {silence} frames = {covered:?}, want {INFILL_MAX:?} \
                 rounded up by under one frame"
            );
        }
    }

    /// A stream that is flowing must never synthesize anything — this policy is invisible until
    /// something is actually wrong.
    #[test]
    fn a_flowing_stream_never_infills() {
        let mut p = InfillPolicy::new(OPUS_FRAME_US);
        for _ in 0..1_000 {
            assert_eq!(
                p.decide(Duration::from_millis(FRAME_MS as u64)),
                Infill::Wait
            );
        }
        assert!(!p.exhausted());
        assert!(!p.chunk_arrived(), "no hole means no discontinuity");
    }

    /// Only a hole the wire could NOT cover breaks continuity. The distinction is the whole point
    /// of the budget: across a covered hole `seq` and pts never broke, so the redundancy
    /// predecessor still describes the frame before this one and the client can keep using it.
    #[test]
    fn only_an_uncovered_hole_breaks_continuity() {
        let frame = Duration::from_millis(FRAME_MS as u64);
        let mut covered = InfillPolicy::new(OPUS_FRAME_US);
        for k in 0..20u32 {
            covered.decide(covered.after() + frame * k);
        }
        assert!(
            !covered.chunk_arrived(),
            "a covered hole is continuous — the client heard silence, not a splice"
        );

        let mut lost = InfillPolicy::new(OPUS_FRAME_US);
        cover_a_hole(&mut lost, frame);
        assert!(
            lost.chunk_arrived(),
            "past the budget the wire went quiet, so nothing before the hole may be spliced on"
        );
        // …and the next hole starts from a clean budget rather than an exhausted one.
        assert!(!lost.exhausted());
        assert_eq!(cover_a_hole(&mut lost, frame) as u64 * FRAME_MS as u64, 500);
    }

    /// A deliberate pause is not a hole. The caller drops its stamp across a state transition, so
    /// the span reaches us as `None` — without that rule every Paused↔Streaming flap (three of
    /// them in minute 1 of the field log, around each format renegotiation) would report a gap
    /// the size of the pause and drown the sub-10 ms ones that actually matter.
    #[test]
    fn a_paused_span_is_not_scored() {
        let mut s = CaptureStats::default();
        s.observe_callback(Some(Duration::from_millis(5)), Q);
        s.observe_callback(None, Q); // resumed: the pause spanned an unknowable amount of time
        s.observe_callback(Some(Duration::from_millis(5)), Q);
        assert_eq!(s.gaps, 0);
        assert_eq!(s.max_gap_ms(), 0);
    }

    /// The companion to the test above, and the reason it is safe: a pause stays out of `gaps`,
    /// but it does NOT stay out of the log line. Numbers are the ones measured on a live host on
    /// 2026-08-15, where a 16.2 s pause reported `delivered_pct=63 gaps=0 max_gap_ms=0` and no
    /// field in the line could say why.
    #[test]
    fn a_paused_span_is_reported_even_though_it_is_not_a_gap() {
        let mut s = CaptureStats::default();
        s.observe_callback(Some(Duration::from_millis(5)), Q);
        s.observe_pause(Duration::from_millis(16_214));
        s.observe_callback(None, Q); // resumed
        s.observe_callback(Some(Duration::from_millis(5)), Q);

        assert_eq!(s.gaps, 0, "a pause is still not a delivery gap");
        assert_eq!(s.max_gap_ms(), 0);
        assert_eq!(s.pauses, 1, "…but it is now countable");
        assert_eq!(s.paused_ms(), 16_214);
    }

    /// One long outage and a burst of short flaps must not read alike — the same argument that
    /// makes `gaps` and `max_gap_ms` two fields instead of one. The triple here is the shape every
    /// Skynet and AVALON session start produced: three dwells, no format actually changing.
    #[test]
    fn pause_spans_accumulate_and_stay_countable() {
        let mut long = CaptureStats::default();
        long.observe_pause(Duration::from_millis(38_400));

        let mut flappy = CaptureStats::default();
        for ms in [12_534, 17_030, 8_765] {
            flappy.observe_pause(Duration::from_millis(ms));
        }

        assert_eq!(long.pauses, 1);
        assert_eq!(flappy.pauses, 3);
        assert_eq!(flappy.paused_ms(), 38_329);
        assert!(
            long.paused_ms().abs_diff(flappy.paused_ms()) < 100,
            "near-identical dead time, and the count is the only thing that separates them"
        );
    }

    /// The discriminator the field logs needed. A stream that is running and starved reports gaps
    /// and NO pause; a stream that was never scheduled reports the mirror image. Both dilute
    /// `delivered_pct` identically, which is exactly why neither can be diagnosed from it alone.
    #[test]
    fn starvation_and_absence_are_told_apart() {
        let mut starved = CaptureStats::default();
        for _ in 0..60 {
            starved.observe_callback(Some(Duration::from_millis(30)), Q);
        }

        let mut absent = CaptureStats::default();
        absent.observe_pause(Duration::from_millis(1_800));

        assert_eq!(starved.gaps, 60);
        assert_eq!(starved.pauses, 0, "a running stream was never absent");
        assert_eq!(absent.gaps, 0);
        assert_eq!(absent.pauses, 1, "an absent stream never got to be slow");
        assert_eq!(absent.paused_ms(), 1_800);
    }

    /// The acquittal case, and the whole reason [`SendStats`] exists: a pacer doing its job must
    /// produce a line a reader can dismiss at a glance.
    #[test]
    fn a_healthy_pacer_reports_nothing_alarming() {
        let mut s = SendStats::new(OPUS_FRAME_US);
        let frame = Duration::from_millis(FRAME_MS as u64);
        for i in 0..200 {
            s.observe_departure(Duration::ZERO, (i > 0).then_some(frame), false);
        }
        assert_eq!(s.sent, 200);
        assert_eq!(s.late, 0);
        assert_eq!(s.reanchors, 0);
        assert_eq!(s.infilled, 0);
        assert_eq!(s.max_late_ms(), 0);
        assert_eq!(s.max_spacing_ms(), FRAME_MS as u64);
    }

    /// Lateness under one frame is jitter, not a slip — but it must still be *visible*, or
    /// "never late" and "never late by a whole frame" become the same report.
    #[test]
    fn sub_frame_lateness_is_measured_without_being_counted() {
        let mut s = SendStats::new(OPUS_FRAME_US);
        s.observe_departure(Duration::from_micros(3_400), None, false);
        assert_eq!(s.late, 0, "3.4 ms has not slipped a whole 5 ms slot");
        assert_eq!(s.max_late_ms(), 3, "…and it is still on the record");
    }

    /// The egress twin of `every_lossless_frame_length_gets_the_same_wall_clock_budget`: a slipped
    /// slot is one frame of WHATEVER this session paces.
    ///
    /// Written against the Opus 5 ms constant, a 96/24 session pacing 1 ms frames could miss every
    /// single slot by four whole frames and still report `late=0` — the log line's most load-bearing
    /// number reading clean for a plane that is not, which is the exact opposite of why [`SendStats`]
    /// was added. The lossless plane makes that reachable; nothing about it was reachable before.
    #[test]
    fn a_slipped_slot_is_one_frame_of_whatever_this_session_paces() {
        for frame_us in yunhuan_core::audio::pcm::FRAME_US_LADDER {
            let frame = Duration::from_micros(frame_us as u64);
            let mut s = SendStats::new(frame_us);
            // One microsecond under a frame is jitter; the frame itself is a slip — inclusive,
            // exactly as the `>= LATE_DEPARTURE` comparison always was.
            s.observe_departure(frame - Duration::from_micros(1), None, false);
            assert_eq!(s.late, 0, "{frame_us} µs: sub-frame lateness is jitter");
            s.observe_departure(frame, None, false);
            assert_eq!(
                s.late, 1,
                "{frame_us} µs: one whole frame is a slipped slot"
            );
            // …and both were MEASURED regardless, which is the property that makes "never late"
            // and "never late by a whole frame" different reports.
            assert_eq!(s.max_late_us, frame.as_micros() as u64);
        }
    }

    /// A slot missed by a whole frame or more is the event the field logs could never show.
    #[test]
    fn a_slipped_slot_is_counted_and_its_worst_case_kept() {
        let mut s = SendStats::new(OPUS_FRAME_US);
        s.observe_departure(Duration::from_millis(6), None, false);
        s.observe_departure(
            Duration::from_millis(41),
            Some(Duration::from_millis(47)),
            false,
        );
        s.observe_departure(Duration::ZERO, Some(Duration::from_millis(5)), false);
        s.observe_reanchor();

        assert_eq!(s.late, 2);
        assert_eq!(s.max_late_ms(), 41);
        assert_eq!(s.max_spacing_ms(), 47, "the wire's worst quiet stretch");
        assert_eq!(s.reanchors, 1);
    }

    /// Wire continuity is not captured continuity. A window whose frames were all synthesized
    /// looks perfect on every other counter, and must not be readable as healthy audio.
    #[test]
    fn synthesized_frames_stay_distinguishable_from_captured_ones() {
        let mut s = SendStats::new(OPUS_FRAME_US);
        let frame = Duration::from_millis(FRAME_MS as u64);
        for _ in 0..100 {
            s.observe_departure(Duration::ZERO, Some(frame), true);
        }
        assert_eq!(s.sent, 100);
        assert_eq!(
            s.infilled, 100,
            "every one of these was silence we invented"
        );
        assert_eq!(s.late, 0);
    }
}
