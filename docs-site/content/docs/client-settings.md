---
title: Client settings
description: Every setting a Punktfunk client stores — what it does, what it defaults to, and which of them the host can overrule.
---

The host has [its own settings reference](/docs/configuration). This page is the other half: the
settings each **client** keeps. Most are a *request* — the client asks, the host answers in the
handshake, and a setting the host can't honor is a quiet downgrade rather than an error.

## Where the settings live

The Linux, Windows, Mac, iPhone/iPad and Android apps group settings the same way — **General**,
**Display**, **Input**, **Audio**, **Controllers** — under *Preferences* on Linux and *Settings*
elsewhere. The Apple TV app and any settings screen reached with a controller show one steppable
list instead — **Stream**, **Video**, **Presentation**, **Audio**, **Controller**, **Touchscreen**,
**Interface**, **Profiles** — the client's **console home** (not the host's
[web console](/docs/web-console)). On a Steam Deck that list *is* the settings surface: the
[Decky plugin](/docs/steam-deck) is a launcher with no settings of its own, and its **Open
Punktfunk** button opens the console home from the Quick Access Menu.

Linux stores them in `~/.config/punktfunk/client-gtk-settings.json` (shared with the console home);
Windows in `%APPDATA%\punktfunk\client-windows-settings.json`; the Apple and Android apps use their
own stores.

Changes apply to the **next** session. (*Match window* is also read at connect, but once on, every
window resize renegotiates the mode.) Names below are the Linux app's; differences that matter are
noted per setting.

## Video

**Resolution** — *default: Native display.* The host builds a virtual display at exactly this size;
nothing is scaled. Native resolves at connect to the mode of the display your window is on. The
Apple app stores an explicit size (1920 × 1080 out of the box) with a **Use this display's mode**
button on iPhone/iPad/Mac; Apple TV picks a combined **Stream mode** preset ("This TV (native)",
720p, 1080p or 4K at 60 Hz). A host pinned to stream a *real* monitor declines the request and your
client scales — see [Virtual displays](/docs/virtual-displays#stream-a-real-monitor-instead).

**Match window** — *default: off.* The stream mode follows your window; each resize renegotiates
the host's display and encoder. Fullscreen degenerates to the display's native mode. Linux,
Windows, Mac, iPhone/iPad and the console home (inside the Resolution picker; a Gaming-Mode stream
is always fullscreen, so there it lands on native); not Android.

**Refresh rate** — *default: Native*, the refresh of the display your window is on. The Apple app
stores an explicit rate (60 Hz default): iPhone and iPad offer the device's displayable rates, on a
Mac you type one in, and Apple TV's rate rides with the Stream mode preset.

**Bitrate** — *default: Automatic.* For H.264, HEVC and AV1, Automatic means the host's default,
**20 Mbps**, plus two things an explicit rate switches off: adaptive bitrate, and a link-capacity
probe about two seconds in that lets the rate climb past 20 Mbps. Automatic never descends below
**2 Mbps** — on a link that thin the picture goes visibly soft rather than lossy, and the client
logs a one-line warning the first time it happens. An explicit rate is fixed for the session,
clamped to **500 kbps – 8 Gbps**. A host card's menu has **Test network speed…** to suggest a
value.

PyroWave has no useful low-rate regime: its Automatic is a fixed per-pixel budget for the negotiated
mode (hundreds of Mbps), with adaptive bitrate and the probe off for the whole session.

**Render scale** — *default: Native (1×).* The host renders and encodes at your mode times this;
your device resamples to its window. Above 1× supersamples at more bandwidth and decode work; below
1× is lighter on both. Stops 0.5×–4×; the result is floored to an even size and capped per axis at
4096 px for H.264, 8192 px otherwise. Offered everywhere.

**Video codec** — *default: Automatic.* A soft preference: your choice when the host can produce
it, else the best codec you both speak, in the order HEVC → AV1 → H.264. **PyroWave** is never
auto-picked — pick it explicitly on Linux, Windows, the console home, or an Apple device whose
decode probe passes; elsewhere asking for it lands on that same order. See
[PyroWave](/docs/pyrowave). Android and Apple hide AV1 without a hardware AV1 decoder; Android never
offers PyroWave.

**10-bit HDR** — *default: on.* Off means "never send me 10-bit". On, the stream goes 10-bit
BT.2020 PQ only when the host has HDR content *and* the encoder can do 10-bit. Android disables the
toggle, and never advertises HDR, on a panel that can't present HDR10. Full detail: [HDR](/docs/hdr).

**Full chroma (4:4:4)** — *default: off.* Crisp small text and thin lines, at more bandwidth. Needs
HEVC or PyroWave, the host's 4:4:4 policy on, a capture path that delivers full chroma, and a GPU
that can encode it; if any gate fails the host says 4:2:0 before your decoder is built. Apple
(hardware decode probe required), Linux, Windows and the console home; not Android.

**Prioritize** — *default: Lowest latency.* **Lowest latency** shows every frame the moment the
display can take it — a network hiccup becomes an occasional repeated or skipped frame.
**Smoothness** holds a small buffer that evens hiccups out, at that buffer's worth of added delay.
Linux, Windows, the console home, Apple and Android — stored under the same name everywhere, so a
[profile](/docs/profiles-and-links) means the same thing on every device.

**Smoothness buffer** — *default: Automatic (two frames).* Frames held back before showing. Each
absorbs roughly one screen refresh of jitter and costs one refresh of delay — on a 120 Hz screen,
two frames ≈ 17 ms both ways. Appears wherever **Prioritize** is offered, once **Smoothness** is
picked.

**V-Sync** — *default: off.* On gives tear-free presentation. Off shows each frame the instant it's ready:
the lowest delay a display can give, with visible tearing on fast motion. Best-effort — where the
driver or compositor has no tearing mode the stream stays tear-free, and the Detailed
[stats overlay](/docs/stats) names the mode actually in use. Linux, Windows, console home.

**Follow variable refresh rate** — *default: on.* On a VRR / FreeSync / G-Sync screen, the panel
refreshes in step with the stream. Applies to **fullscreen** sessions; harmless on a fixed-refresh
screen. Needs a driver with the modern queue-free display mode; on an older driver it does nothing
unless `PUNKTFUNK_VRR_FIFO=1` is set (see [configuration](/docs/configuration)). The stats overlay
reports `vrr yes` once it has *measured* the panel following. Linux, Windows, console home.

**Host compositor** — *default: Automatic.* Which backend a **Linux** host uses to drive the
virtual output. Advisory: a host without that backend auto-detects instead.

## Audio

**Audio channels** — *default: Stereo.* **5.1** or **7.1** on request; anything else reads as
stereo. The count the host will really send comes back in the handshake and your decoder is built
from *that*. A **Linux** host claims a sink with exactly that many channels (real surround); a
**Windows** host loopback-captures the current output endpoint and lets Windows convert — 5.1 from
a stereo endpoint is an upmix. Offered everywhere.

**Microphone** — *default: off on Linux, Windows, Android and the console home; on in the Apple
app.* Sends this device's microphone to the host's virtual mic. Spelled *Stream microphone* on
Linux and Windows; **Ctrl+Alt+Shift+V** mutes it mid-stream — see
[Muting your microphone](/docs/input#muting-your-microphone).

**Echo cancellation** — *default: on.* Stops the host's audio, playing from this device's speakers,
from re-entering the microphone. It uses the system's own canceller: an echo-cancelled PipeWire
source on **Linux**, the WASAPI Communications stream category on **Windows**, the platform
voice-processing mode on **Apple** and **Android**. Turn it off if your microphone runs its own
processing or the canceller thins your voice. Sits under the microphone toggle, greyed out while
the mic is off. Linux, Windows, Apple, Android, console home. See
[Why do I hear myself](/docs/echo).

**Speaker** and **Microphone** device pickers — *default: System default.* Which endpoint plays the
stream, and which input feeds the uplink. Only the Linux app (PipeWire nodes) and the **Mac** app
(plus a microphone *channel* picker) have these; the Windows app ignores a stored speaker choice. A
vanished device keeps a "(not detected)" entry on Linux, "Unavailable device" on the Mac. A Steam
Deck in Gaming Mode has no endpoint picker: the session uses what the Desktop-Mode app last stored.

## Input

Touch modes, mouse modes and the in-stream chords have their own page: [Input](/docs/input). Five
more settings are worth naming here.

**Forward controllers** — *default: on*, everywhere. Off, controllers connected to *this* device
are not sent to the host — what you want when the controller already reaches the host another way
([USB passthrough](/docs/automation#recipe-full-controller-passthrough-virtualhere) such as
VirtualHere, or a pad plugged into the host), where forwarding would hand games two controllers for
one pair of hands.

On Linux and Windows, opening a controller *claims* it (SDL takes the device node), and a
passthrough tool can't bind a claimed device; off, the session never opens the pad. Consequence:
the [controller escape chord](/docs/input#leaving-with-a-controller) is read off forwarded pads, so
on those two it is unavailable while this is off — leave with the keyboard chord or the client's
UI. The Apple and Android apps claim nothing, so their chords keep working; Android does stop its
DualSense and Steam Controller 2 USB captures, which do claim the device. The rows below grey out
while this is off.

**Gamepad type** (*Controller type* on Apple, Android and the console home) — *default: Automatic*,
which matches each physical controller. Pickers offer Xbox 360, Xbox One, DualSense and DualShock 4
everywhere, plus Steam Deck on Linux, Android and the console home. The host builds each virtual
pad from the declared type; a type the host has no backend for degrades to an Xbox 360 pad (Xbox
One on a Windows host, any Sony pad on a Linux host that can't open `/dev/uhid`).

That degrade matters for **motion**: an Xbox-class virtual pad has no gyroscope, so a session on
one throws every motion sample away. Automatic lands there for any pad not recognised as Sony or
Valve (an 8BitDo with a gyro, say), and for a Switch Pro streaming to a Windows host. **If you want
motion, pick a DualSense-class type** — DualSense, DualSense Edge, DualShock 4, Switch Pro or Steam
Deck all carry a motion plane. Clients say so on-screen when it happens; the setting applies from
the next session. On a **Steam Deck as the client**, motion also needs Steam Input off for
punktfunk — with it on, Steam hands the app its own virtual Xbox pad.

**Forwarded controller** (*Use controller* on Apple and the console home) — *default: Automatic*,
which forwards *every* connected controller, each as its own player. Pinning one restricts the
session to that controller alone. Linux, Windows, Apple, console home; not Android.

**Steam / guide button** (*Guide button* on Apple and Android) — *default: Automatic*, everywhere.
Where guide (Xbox/PS/Steam) and quick-access presses go while streaming: **Send to host** forwards
them raw, **This device** keeps them local. Automatic forwards everywhere except Gaming Mode, where
SteamOS opens its own menus for those buttons regardless — forwarding raw there opens both menus at
once. Full story:
[the guide button](/docs/input#the-guide-button-xbox--ps--steam-and-quick-access).

**Hold Select for guide** — *default: Automatic*, everywhere. The gesture that presses the host's
guide button from any controller: hold Select (Back/View) alone ~⅓ s; keep holding for the host's
long-press. Automatic arms it only where the raw press can't reach the host cleanly — Gaming Mode,
iPhone/iPad, Apple TV — because the gesture costs: a Select *tap* arrives a beat late, and a game
expecting a *held* Select would trigger it. **On**/**Off** overrule.

**Controller haptics** — *default: on*, and **Controller speaker** — *default: on* on Linux and
Windows, *off* on Android. The two halves of [controller audio](/docs/controller-audio): a
DualSense's voice-coil haptics and the pad's speaker. Both need a **wired** DualSense or DualSense
Edge — Bluetooth exposes no audio device, and both settings quietly do nothing. The plane is
negotiated, so neither costs anything without a host that sends them. Linux, Windows and Android.
On Linux the client also switches the pad's sound card to Pro Audio while it needs the voice coils
and puts it back afterwards — see
[the controller-audio page](/docs/controller-audio#on-a-linux-client-the-pads-own-profile-matters-too).

**Capture system shortcuts** — *default: on.* Linux, Windows (spelled *Capture system shortcuts
(Alt+Tab, Win, …)*), macOS and the console home; on a Deck it matters only for an attached keyboard
(gamescope holds nothing back). On, Alt+Tab and the Windows/Super key reach the host while input is
captured; off, they act locally. Either way the chords return when you release capture with
**Ctrl+Alt+Shift+Q**, the window loses focus, or the stream ends —
[Desktop mouse mode](/docs/input#mouse-modes) never takes them at all. Leaving it on means
**Ctrl+Alt+Shift+Q is your way out**, since Alt+Tab no longer is.

On macOS the chords in question are the **⌘** ones — on, ⌘Q, ⌘W, ⌘H and the rest go to the host
while input is captured (⌘Q arrives as Super+Q); off, they act on the Mac, which means ⌘Q quits
Punktfunk mid-stream. **⌘⎋ always stays local** — it releases capture, as does ⌃⌥⇧Q, and ⌃⌘F keeps
working on the window. ⌘Tab, ⌘Space and the Mission Control keys never reach the host either way —
macOS claims them first.

On Linux this needs a compositor with keyboard-shortcuts-inhibit — KDE Plasma, GNOME and wlroots
compositors have it, X11 sessions grab the keyboard directly. Under [gamescope](/docs/gamescope)
there is nothing to inhibit.

**Invert scroll direction** — *default: off*, i.e. the host scrolls the way this machine does.

## Behavior

**Auto-wake on connect** — *default: on.* Connecting to a saved host that looks offline sends
Wake-on-LAN and waits — only for a host whose MAC this client has learned. Turn it off for hosts
reached over a VPN, where the wake only adds delay. Linux, Windows, Apple, Android and the console
home; on a Steam Deck it also governs the [Decky plugin's](/docs/steam-deck) launches. The console
home additionally offers wake as an explicit action on an offline host, whatever the toggle says.
See [Wake-on-LAN](/docs/wake-on-lan).

**Show game library** — *Apple and Android only, default: on.* Browse a paired host's games and
launch one directly. Linux and Windows have **Browse library…** on every paired host's card, and
the console home a **Library** button — nothing to switch. See [Game library](/docs/game-library).

**Start streams in fullscreen** — *default: on.* On Linux and Windows, Ctrl+Alt+Enter leaves
fullscreen live. On a Mac the setting is **Fullscreen while streaming**, and the window returns
with the host list. The console home carries the row for the desktop client that shares the store —
a Gaming-Mode launch is fullscreen regardless. Not on iPhone, iPad, Apple TV or Android.

## Interface

How the client itself looks. None touches a stream, so none can live in a
[profile](/docs/profiles-and-links).

**Gamepad-optimized browsing** — *default: on.* Swaps the touch/desktop home for the
controller-optimized one: host carousel, larger focus targets, a swipeable cover browser, steppable
settings. Apple and Android have the switch; on Linux, Windows and the Steam Deck the
controller-optimized home is a separate entry point. An Android TV is always in this mode.

**Show it** — *default: With a controller.* Shown while the switch above is on. **With a
controller**: the controller-optimized home appears as a pad connects, the touch interface returns
when the last one disconnects. **Always** keeps it either way — for a phone or tablet docked to a
TV. Apple and Android (an Android TV is in that mode regardless).

**Background** — *default: Violet.* The colour family of the controller-optimized home's backdrop.
Thirteen: seven dark — **Violet**, **OLED**, **Nebula**, **Abyss**, **Ember**, **Moss**,
**Graphite** — and six pale — **Holo**, **Sunset**, **Bloom**, **Dawn**, **Mint**, **Opal** — which
flip the interface to dark text on a light field. The backdrop recolours as you step the row.
**OLED** is true black: most of the frame is pixels switched off — no glow, no power on an
OLED/AMOLED panel. Stored under the same name on every client. The row lives in the
controller-optimized settings (**X** from the controller-optimized home) everywhere that has one,
including the Steam Deck and the Linux/Windows console home; the Apple TV carries it in ordinary
Settings next to **Show it** instead, so it's reachable from the Siri Remote.

## Overlay

**Statistics overlay** — *default: Normal.* Four tiers — Off, Compact, Normal, Detailed — each a
superset of the last. This picks the tier a session *starts* at; cycle live in-stream with a
per-platform shortcut. The Apple app also picks the corner (Top/Bottom × Left/Right). The console
home has the tier picker under **Interface**. Shortcuts and every number:
[Understanding the stats overlay](/docs/stats).

## Settings that are facts about your device

These describe the machine you're sitting at, stay global, and **cannot be put in a settings
profile**:

- **Video decoder** and **GPU** — the decode path and adapter this device uses. Automatic is
  vendor-ordered and falls back on its own; change only when debugging; `PUNKTFUNK_DECODER`
  overrides it ([Configuration](/docs/configuration#client-side-native-clients)). Decoder picker:
  Linux, Windows, console home. GPU picker: Windows, and Linux with more than one adapter. Apple
  and Android have neither.
- **Speaker** and **Microphone** device pickers — this device's audio endpoints.
- **Forwarded controller** — which physical pad is in your hands. (The *type* the host creates is a
  preference and can live in a profile, as can **Forward controllers**.)
- **Auto-wake on connect**, and **Show game library** where it exists (Apple, Android).
- Everything under **Interface**.

One switch you might expect here isn't in Settings at all: **Share clipboard** lives in a saved
host's own edit sheet, because handing a machine your clipboard is a decision about that one host —
see [Shared clipboard](/docs/clipboard).

Everything else on this page can be overridden per profile and bound to a host; the rows above are
exactly [what a profile can't change](/docs/profiles-and-links#what-a-profile-cant-change).

## When the client and the host disagree

| You ask for | What the host does |
|---|---|
| Resolution and refresh | Builds a display at exactly that mode. A host pinned to a real monitor keeps that monitor's resolution and you scale locally. A size the encoder can't take — odd, or past the codec's per-axis limit — fails the connect rather than being quietly changed. |
| A bitrate | Clamps it to 500 kbps – 8 Gbps, or uses its 20 Mbps default for Automatic (a per-pixel budget for Automatic PyroWave). |
| A codec | Honors it when it can encode it, else the best shared codec in the order HEVC → AV1 → H.264. |
| 10-bit HDR | Upgrades only for HDR content on an encoder that can do 10-bit; otherwise 8-bit SDR. |
| 4:4:4 chroma | Sends it only when every gate passes; otherwise 4:2:0. |
| A channel count | Normalizes it to 2, 6 or 8. |
| A gamepad type | Uses it as the session default; an unsupported type becomes an Xbox 360 pad. |
| A compositor | Treats it as advisory and auto-detects when it isn't available. |

Every one of those answers arrives before your decoder and speakers are set up, so what you see and
hear is built from what the host really sent — never from what you asked for.
