//! Native VAAPI decode — M6 of the native-decode program, and the FFmpeg-free
//! replacement for `video_vaapi`, the libavcodec VAAPI rung M10 deleted.
//!
//! `pf-vaadec` turns one pf-bitstream `AuPlan` into the buffers a
//! `vaRenderPicture` call carries; this module is everything libva-shaped around
//! that: the display, the config and context, the surface pool, the submission, and
//! the DRM-PRIME export the presenter imports. Its output is
//! [`DecodedImage::NativeDmabuf`] — physically identical to what the libavcodec VAAPI
//! rung delivered, and deliberately a different variant so that while both existed no
//! log could confuse them (see that variant's docs).
//!
//! # libva is dlopen'd, never linked
//!
//! Everything here resolves `libva.so.2` and `libva-drm.so.2` at runtime. Three
//! things follow, and all three are the point:
//!
//! * `pf-client-core` gains no build-time libva dependency, so the **pf-lxcheck2
//!   container compiles and clippies this whole rung** even though it has no
//!   `libva-dev`. On a program where `cfg(windows)` code could only ever be checked
//!   on a box, that is the difference between a defect found on a laptop and one
//!   found on hardware.
//! * A machine without libva gets a clean refusal at construction — the ladder
//!   falls through exactly as it does for any other unavailable rung — instead of a
//!   packaging dependency or a link error.
//! * Nothing in the shipped packages needs to change to try it.
//!
//! # The surface pool, and why it is not the slot map
//!
//! VAAPI has no DPB slots: `VAPictureH264::picture_id` is a `VASurfaceID`, and
//! `vaBeginPicture` takes the target surface itself. The slot ledger
//! ([`pf_vaadec::SlotMap`], borrowed from the Vulkan rung) is our own indirection
//! from a stable `PicId` to a small integer, and a slot is emphatically NOT a
//! surface index.
//!
//! It cannot be, because [`pf_vaadec::SlotMap::assign`] hands out the lowest free
//! slot and a slot freed by this access unit's own removals is free by then —
//! measured at **225 of the vendored vector's 250 access units** (pf-vaadec's
//! `the_setup_picture_routinely_inherits_a_just_freed_slot`). A surface bound by
//! slot index would therefore decode, on nine frames in ten, straight into the
//! surface holding the picture that was just displayed. Under zero-copy the
//! presenter is still sampling that surface: it holds the frame until its fence has
//! been waited, which is exactly what "zero-copy" costs.
//!
//! So the pool follows pf-vkdecode's image model. Surfaces outnumber slots by
//! [`pf_vaadec::config::PRESENTER_HEADROOM`], the decode target is taken from a free
//! list at activation time and bound to its slot afterwards, and a surface the
//! presenter holds simply stays off the free list until its release token comes
//! back. A surface is free when no live picture is bound to it AND no consumer holds
//! it — two conditions, tracked separately, because they end at different times.
//!
//! # One access unit in, one frame out — and the queue that makes that honest
//!
//! [`NativeVaapiDecoder::decode`] hands the pump at most one frame, because that is the
//! pump's contract. An access unit can make SEVERAL pictures displayable at once: an
//! IDR with `no_output_of_prior_pics_flag` clear drains the whole DPB, and ordinary
//! reordering bumps a burst whenever the buffer empties. Until 2026-08-07 this rung
//! showed the last of them and retired the rest unshown, and nothing flushed the DPB at
//! the end of a stream — measured at 225 of 250 frames on the vendored H.264 vector,
//! 204 of 250 on H.265 and 45 of 50 on HEVC Main 10, while the D3D11VA and Vulkan rungs
//! delivered every one.
//!
//! The surplus now waits in [`NativeVaapiDecoder::deliverable`] for the access units
//! that output nothing — on a reordering stream, exactly where the reorder buffer
//! refills — bounded by [`max_deliverable`], and [`NativeVaapiDecoder::flush`] drains
//! the tail. It costs the surface pool nothing, because a queued frame INHERITS the
//! claim the picture had as a DPB reference rather than adding a new one; that
//! arithmetic is [`max_deliverable`]'s docs and
//! `the_queue_never_needs_a_surface_the_pool_does_not_have`.
//!
//! ⚠ None of it engages on the wire. punktfunk hosts emit zero-reorder low-delay
//! output, so `outputs` never holds more than one picture, the queue is empty on every
//! access unit, and the flush finds an empty DPB. That is why the defect survived to be
//! found by a conformance vector rather than by a session.
//!
//! # Why this rung is exempt from the decode-into-a-reference defect
//!
//! The D3D11VA and Vulkan rungs both had to grow a `release_after_decode` deferral:
//! their conversions released the pictures an access unit displaces INSIDE the
//! conversion, then assigned the decode target a slot, and [`pf_vaadec::SlotMap::assign`]
//! handed back the slot just vacated — so one surface was named as both the decode
//! target and one of that submission's own references. On H.264 that fired on **117 of
//! 120** access units of a punktfunk host's low-delay output.
//!
//! `pf-vaadec`'s conversions still release inline and this rung is still exempt, for a
//! reason that is a property of the interface rather than of any stream: **a slot is
//! not a surface here.** `plan_to_va` never invents a surface — every reference it can
//! name is read out of the `surfaces` table it is handed — and the decode target is a
//! separate parameter the caller takes from OUTSIDE that table. Two things carry that,
//! and both are load-bearing:
//!
//! * [`Session::acquire_target`] returns the target and the table **together, from one
//!   snapshot**, because they are only safe together. A free surface is by construction
//!   a surface no slot binds, and the table is exactly what the slots bind, so the
//!   target cannot be in it. Taking the two at different moments — the table before
//!   this access unit's removals, where references must resolve, and the free surface
//!   after them, where the displaced picture's surface has become free — is precisely
//!   the defect, and `taking_the_free_surface_after_the_removals_would_hand_out_a_
//!   referenced_surface` shows it happening.
//! * The conversion's half is pinned across every platform by `pf-vaadec`'s
//!   `no_submission_names_its_decode_target_as_one_of_its_own_references`, driven over
//!   the same low-delay stream, with
//!   `taking_the_decode_target_from_the_slot_table_aliases_on_the_low_delay_stream` as
//!   the counterfactual that shows the walk can see the defect when it is there.
//!
//! It holds for all three codecs and for the same one-line reason: `setup_surface`
//! reaches the submission at exactly ONE field in each conversion — H.264 and H.265'
//! `curr_pic.picture_id`, AV1's `current_frame`/`current_display_picture` — and every
//! reference field is resolved through the `surfaces` table. HEVC is doubly covered:
//! its per-slice `RefPicList` stores an INDEX into `reference_frames`, so it cannot
//! name a surface that array does not already hold.
//!
//! ⚠ One documented exception, and it is not this defect: `plan_to_va_av1` substitutes
//! a live surface for a reference slot the planner reports empty, and where the store
//! resolved NOTHING at all the fallback is the decode target itself (that conversion's
//! module docs say why, and prefer a resolved reference wherever one exists). It names
//! the target only when there is no other live surface to name, on a frame that is
//! already concealed and will not be shown.
//!
//! ⚠ And one assumption, stated because it is the only way the argument fails: the pool
//! holds DISTINCT `VASurfaceID`s. Two pool entries with one id would let a free index
//! resolve to a bound surface. `vaCreateSurfaces` cannot return duplicates — this rung
//! also destroys each exactly once, which the same duplication would double-free — so
//! it is an assumption about libva rather than about this file.

use std::os::fd::AsRawFd as _;
use std::os::fd::FromRawFd as _;
use std::os::fd::OwnedFd;
use std::os::raw::c_char;
use std::os::raw::c_int;
use std::os::raw::c_uint;
use std::os::raw::c_void;
use std::sync::mpsc;

use anyhow::anyhow;
use anyhow::bail;
use anyhow::Context as _;
use anyhow::Result;

use crate::video::DecodeHealth;
use crate::video::DmabufFrame;
use crate::video::DmabufPlane;
use crate::video::DrmFrameGuard;
use crate::video::StreamFormat;
use crate::video_color::ColorDesc;

/// `YUNHUAN_DECODER=native-vaapi` — the pin that selects this rung.
///
/// ⚠ This rung has decoded nothing on any hardware (`video::native_evidence`). Since M10
/// deleted libavcodec's VAAPI hwaccel it is the only VAAPI there is, so `auto` reaches it
/// in the vendor order and the session log says at `warn` that nothing has run it.
///
/// The PIN is what makes the missing evidence generatable: it skips the vendor order, so a
/// lab run can reach this rung on a box where `auto` puts Vulkan first. A rule that gated
/// the pin too would be a rule no hardware run could ever satisfy.
pub(crate) const DECODER_PIN: &str = "native-vaapi";

// ---------------------------------------------------------------------------
// libva, resolved at runtime
// ---------------------------------------------------------------------------

/// `VADisplay` — an opaque driver handle.
type VaDisplay = *mut c_void;
type VaStatus = c_int;
type VaSurfaceId = c_uint;
type VaConfigId = c_uint;
type VaContextId = c_uint;
type VaBufferId = c_uint;

const VA_STATUS_SUCCESS: VaStatus = 0;
/// `VA_INVALID_ID` — also the "no surface" sentinel in a slot table.
const VA_INVALID_ID: c_uint = 0xffff_ffff;
/// `VA_PROGRESSIVE` — the only picture structure this rung's envelope contains.
const VA_PROGRESSIVE: c_uint = 0x0001;

/// `VAGenericValue` — 16 bytes, value at offset 8, align 8 (measured).
///
/// The C type's `value` is a union of `int`/`float`/`void*`/function pointer. Two
/// consequences are written out here rather than left to a Rust `union` declaration:
///
/// * the union holds a pointer, so it is **eight-byte aligned** — which is why the
///   enum ahead of it is followed by four bytes of padding, and why the whole thing
///   is 16 bytes and not 12. The compile-time assertion below caught exactly that
///   mistake in this file;
/// * a Rust union initialised through its `i32` arm leaves the other four bytes
///   **uninitialised**, and those are the bytes a driver reading the pointer arm
///   would see. Naming the remainder and writing zero means everything crossing the
///   FFI boundary was written by us.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct VaGenericValue {
    kind: c_int,
    _pad: u32,
    /// The union's integer arm, first in the union — where `VAGenericValue.i` lives.
    i: i32,
    /// The rest of the union. Always zero.
    _rest: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VaSurfaceAttrib {
    kind: c_int,
    flags: c_uint,
    value: VaGenericValue,
}

/// `VASurfaceAttribPixelFormat` / `VAGenericValueTypeInteger` /
/// `VA_SURFACE_ATTRIB_SETTABLE` — measured by `pf-vaadec/layout-probe.c`.
const VA_SURFACE_ATTRIB_PIXEL_FORMAT: c_int = 1;
const VA_GENERIC_VALUE_TYPE_INTEGER: c_int = 1;
const VA_SURFACE_ATTRIB_SETTABLE: c_uint = 0x0002;

// The layouts these calls pass by value, measured (`pf-vaadec/layout-probe.c`).
const _: () = {
    assert!(size_of::<VaGenericValue>() == 16);
    assert!(std::mem::offset_of!(VaGenericValue, i) == 8);
    assert!(size_of::<VaSurfaceAttrib>() == 24);
    assert!(std::mem::offset_of!(VaSurfaceAttrib, flags) == 4);
    assert!(std::mem::offset_of!(VaSurfaceAttrib, value) == 8);
};

/// The libva entry points this rung calls, resolved from `libva.so.2` and
/// `libva-drm.so.2` at runtime (the same pattern the host's NVML and CUDA loaders
/// use — no link-time dependency, absent library = clean refusal).
struct Libva {
    _va: libloading::Library,
    _drm: libloading::Library,
    get_display_drm: unsafe extern "C" fn(c_int) -> VaDisplay,
    initialize: unsafe extern "C" fn(VaDisplay, *mut c_int, *mut c_int) -> VaStatus,
    terminate: unsafe extern "C" fn(VaDisplay) -> VaStatus,
    error_str: unsafe extern "C" fn(VaStatus) -> *const c_char,
    query_config_entrypoints:
        unsafe extern "C" fn(VaDisplay, c_int, *mut c_int, *mut c_int) -> VaStatus,
    max_entrypoints: unsafe extern "C" fn(VaDisplay) -> c_int,
    create_config: unsafe extern "C" fn(
        VaDisplay,
        c_int,
        c_int,
        *mut c_void,
        c_int,
        *mut VaConfigId,
    ) -> VaStatus,
    destroy_config: unsafe extern "C" fn(VaDisplay, VaConfigId) -> VaStatus,
    create_surfaces: unsafe extern "C" fn(
        VaDisplay,
        c_uint,
        c_uint,
        c_uint,
        *mut VaSurfaceId,
        c_uint,
        *mut VaSurfaceAttrib,
        c_uint,
    ) -> VaStatus,
    destroy_surfaces: unsafe extern "C" fn(VaDisplay, *mut VaSurfaceId, c_int) -> VaStatus,
    create_context: unsafe extern "C" fn(
        VaDisplay,
        VaConfigId,
        c_int,
        c_int,
        c_int,
        *mut VaSurfaceId,
        c_int,
        *mut VaContextId,
    ) -> VaStatus,
    destroy_context: unsafe extern "C" fn(VaDisplay, VaContextId) -> VaStatus,
    create_buffer: unsafe extern "C" fn(
        VaDisplay,
        VaContextId,
        c_uint,
        c_uint,
        c_uint,
        *mut c_void,
        *mut VaBufferId,
    ) -> VaStatus,
    destroy_buffer: unsafe extern "C" fn(VaDisplay, VaBufferId) -> VaStatus,
    begin_picture: unsafe extern "C" fn(VaDisplay, VaContextId, VaSurfaceId) -> VaStatus,
    render_picture:
        unsafe extern "C" fn(VaDisplay, VaContextId, *mut VaBufferId, c_int) -> VaStatus,
    end_picture: unsafe extern "C" fn(VaDisplay, VaContextId) -> VaStatus,
    sync_surface: unsafe extern "C" fn(VaDisplay, VaSurfaceId) -> VaStatus,
    /// `vaExportSurfaceHandle(dpy, surface_id, mem_type, flags, descriptor)` — five
    /// parameters, and the descriptor's type is decided by `mem_type`.
    export_surface_handle:
        unsafe extern "C" fn(VaDisplay, VaSurfaceId, c_uint, c_uint, *mut c_void) -> VaStatus,
}

impl Libva {
    fn load() -> Result<Libva> {
        // SAFETY: `Library::new` runs the trusted system libva's initialisers, and each
        // `lib.get` resolves a documented libva symbol to the matching `unsafe extern "C"`
        // signature transcribed from `va.h` / `va_drm.h` (by-value integers and pointers
        // throughout, no callbacks). Both `Library` handles are stored in the returned
        // struct, so every resolved pointer outlives its uses.
        unsafe {
            let va = libloading::Library::new("libva.so.2")
                .context("libva.so.2 (no VAAPI runtime on this system)")?;
            let drm = libloading::Library::new("libva-drm.so.2")
                .context("libva-drm.so.2 (no VAAPI DRM backend on this system)")?;
            // Each symbol is resolved AT the field's own type — `Library::get` is
            // generic, so the struct's declared signature is what `dlsym`'s pointer
            // is read as. No `transmute` anywhere: a mistyped entry point is then a
            // mismatch the reader can see next to the declaration rather than a cast
            // that accepts anything. Bound with `let` (not inline in the literal) so
            // each borrow of the `Library` ends before it is moved into the struct.
            macro_rules! get {
                ($lib:expr, $name:literal) => {
                    *$lib
                        .get(concat!($name, "\0").as_bytes())
                        .map_err(|e| anyhow!(concat!("dlsym ", $name, ": {}"), e))?
                };
            }
            let get_display_drm = get!(drm, "vaGetDisplayDRM");
            let initialize = get!(va, "vaInitialize");
            let terminate = get!(va, "vaTerminate");
            let error_str = get!(va, "vaErrorStr");
            let query_config_entrypoints = get!(va, "vaQueryConfigEntrypoints");
            let max_entrypoints = get!(va, "vaMaxNumEntrypoints");
            let create_config = get!(va, "vaCreateConfig");
            let destroy_config = get!(va, "vaDestroyConfig");
            let create_surfaces = get!(va, "vaCreateSurfaces");
            let destroy_surfaces = get!(va, "vaDestroySurfaces");
            let create_context = get!(va, "vaCreateContext");
            let destroy_context = get!(va, "vaDestroyContext");
            let create_buffer = get!(va, "vaCreateBuffer");
            let destroy_buffer = get!(va, "vaDestroyBuffer");
            let begin_picture = get!(va, "vaBeginPicture");
            let render_picture = get!(va, "vaRenderPicture");
            let end_picture = get!(va, "vaEndPicture");
            let sync_surface = get!(va, "vaSyncSurface");
            let export_surface_handle = get!(va, "vaExportSurfaceHandle");
            Ok(Libva {
                get_display_drm,
                initialize,
                terminate,
                error_str,
                query_config_entrypoints,
                max_entrypoints,
                create_config,
                destroy_config,
                create_surfaces,
                destroy_surfaces,
                create_context,
                destroy_context,
                create_buffer,
                destroy_buffer,
                begin_picture,
                render_picture,
                end_picture,
                sync_surface,
                export_surface_handle,
                _va: va,
                _drm: drm,
            })
        }
    }

    /// libva's own text for a status code, so a driver's reason reaches the log
    /// instead of a bare number.
    fn err(&self, what: &str, status: VaStatus) -> anyhow::Error {
        // SAFETY: `vaErrorStr` is documented total — it returns a pointer into libva's
        // static string table for any input, valid while the library is loaded, which
        // `&self` proves.
        let text = unsafe {
            let p = (self.error_str)(status);
            if p.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        if text.is_empty() {
            anyhow!("{what} failed ({status})")
        } else {
            anyhow!("{what} failed: {text} ({status})")
        }
    }

    fn check(&self, what: &str, status: VaStatus) -> Result<()> {
        if status == VA_STATUS_SUCCESS {
            Ok(())
        } else {
            Err(self.err(what, status))
        }
    }
}

// ---------------------------------------------------------------------------
// The display
// ---------------------------------------------------------------------------

/// An initialised `VADisplay` over a DRM render node.
struct Display {
    va: Libva,
    display: VaDisplay,
    /// The render node. libva does NOT dup the fd it is given, so the display is
    /// only valid while this is open — it is dropped after `vaTerminate`.
    node: Option<OwnedFd>,
    /// Which node, for the field report that asks "which GPU decoded?".
    path: String,
    version: (c_int, c_int),
}

// SAFETY: the display is created and used from ONE thread (the pump), and `Send` only
// permits MOVING that ownership. libva is not safe for concurrent calls on one
// display, which is why `Sync` is deliberately absent: every path into it goes through
// `&mut NativeVaapiDecoder`, and that is the serialisation.
unsafe impl Send for Display {}

impl Display {
    /// Open a render node and initialise libva on it.
    ///
    /// `YUNHUAN_VAAPI_DEVICE` pins a node explicitly. Otherwise nodes are tried in
    /// name order and the first that initialises wins — the rule libavcodec's VAAPI
    /// device creation uses when given no device string, so a box that got hardware
    /// decode from the libavcodec rung this replaced gets the same GPU here.
    ///
    /// ⚠ On a multi-GPU box that is not necessarily the PRESENTER's GPU, and a dmabuf
    /// exported from one GPU and imported into another either fails outright or
    /// copies. The libavcodec rung had the same property; the env pin is the
    /// escape hatch, and the chosen node is logged so a field report can name it.
    fn open(va: Libva) -> Result<Display> {
        if let Some(pin) = std::env::var_os("YUNHUAN_VAAPI_DEVICE") {
            let path = pin.to_string_lossy().into_owned();
            let (display, node, version) = Display::probe(&va, &path)
                .with_context(|| format!("YUNHUAN_VAAPI_DEVICE={path}"))?;
            return Ok(Display {
                va,
                display,
                node: Some(node),
                path,
                version,
            });
        }
        let mut nodes: Vec<std::path::PathBuf> = std::fs::read_dir("/dev/dri")
            .context("/dev/dri (no DRM devices on this machine)")?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("renderD"))
            })
            .collect();
        nodes.sort();
        let mut tried: Vec<String> = Vec::new();
        for node in &nodes {
            let path = node.to_string_lossy().into_owned();
            match Display::probe(&va, &path) {
                Ok((display, node, version)) => {
                    return Ok(Display {
                        va,
                        display,
                        node: Some(node),
                        path,
                        version,
                    })
                }
                Err(e) => {
                    tracing::debug!(node = %path, reason = %format!("{e:#}"), "not a VAAPI device");
                    tried.push(path);
                }
            }
        }
        bail!(
            "no render node initialised a VAAPI display ({})",
            if tried.is_empty() {
                "/dev/dri has no renderD* nodes".to_string()
            } else {
                format!("tried {}", tried.join(", "))
            }
        )
    }

    /// Try ONE node, borrowing the loaded library — so a box with several GPUs
    /// dlopens libva once rather than once per node, and a failure carries only its
    /// reason.
    fn probe(va: &Libva, path: &str) -> Result<(VaDisplay, OwnedFd, (c_int, c_int))> {
        let node = OwnedFd::from(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("open {path}"))?,
        );
        // SAFETY: `vaGetDisplayDRM` takes the render node's fd by value and returns an
        // opaque display or null; `vaInitialize` writes the two version ints through
        // the out-pointers, which are locals live across the call. The fd stays open in
        // `node` for as long as the display exists — libva does not dup it.
        unsafe {
            let display = (va.get_display_drm)(node.as_raw_fd());
            if display.is_null() {
                bail!("vaGetDisplayDRM({path}) returned no display");
            }
            let (mut major, mut minor) = (0, 0);
            let status = (va.initialize)(display, &mut major, &mut minor);
            if status != VA_STATUS_SUCCESS {
                let e = va.err("vaInitialize", status);
                // The display is unusable but still allocated; terminate it so the
                // driver's own state goes with the attempt.
                (va.terminate)(display);
                // No path in the context: every caller already names the node it
                // asked about, and on a box where nothing initialises that printed
                // the node twice on every line.
                return Err(e);
            }
            Ok((display, node, (major, minor)))
        }
    }
}

impl Display {
    /// Does this device decode that profile?
    ///
    /// Asked BEFORE `vaCreateConfig` so an unsupported profile is a clean refusal
    /// naming the profile, not a driver status code — the ladder falls through
    /// either way, but only one of them tells a field report why.
    fn require_entrypoint(&self, profile: c_int) -> Result<()> {
        // SAFETY: `vaMaxNumEntrypoints` returns the array size this display needs;
        // the vector is allocated to exactly that and `count` is a local written
        // through by the call.
        unsafe {
            let max = (self.va.max_entrypoints)(self.display);
            if max <= 0 {
                bail!("vaMaxNumEntrypoints returned {max}");
            }
            let mut entrypoints = vec![0 as c_int; max as usize];
            let mut count: c_int = 0;
            self.va.check(
                "vaQueryConfigEntrypoints",
                (self.va.query_config_entrypoints)(
                    self.display,
                    profile,
                    entrypoints.as_mut_ptr(),
                    &mut count,
                ),
            )?;
            let vld = pf_vaadec::VA_ENTRYPOINT_VLD as c_int;
            if !entrypoints[..count.clamp(0, max) as usize].contains(&vld) {
                bail!("this device has no VLD decode entrypoint for VAProfile {profile}");
            }
        }
        Ok(())
    }

    /// `vaCreateBuffer` with the data copied in — libva's documented behaviour for a
    /// non-null `data` pointer, and what makes the caller's structs free to die
    /// straight after.
    ///
    /// `size` is ONE element's size and `count` is how many follow, because that is
    /// how `vaCreateBuffer` is declared and the two are not interchangeable. Every
    /// H.264 and H.265 buffer here passes `count = 1`; **AV1's tile-parameter buffer
    /// is the one exception** — libavcodec's `vaapi_av1.c` sends a whole tile group's
    /// records in a single buffer beside that group's one data buffer, and a driver
    /// reads `num_elements` records out of it.
    fn create_buffer(
        &self,
        context: VaContextId,
        kind: u32,
        size: usize,
        count: usize,
        data: *const c_void,
    ) -> Result<VaBufferId> {
        let mut id: VaBufferId = VA_INVALID_ID;
        // SAFETY: a live display and context; `data` points at `size * count` readable
        // bytes for the duration of the call (the caller's live struct or slice), and
        // `id` is a local written through. libva copies the payload before returning.
        self.va.check("vaCreateBuffer", unsafe {
            (self.va.create_buffer)(
                self.display,
                context,
                kind as c_uint,
                size as c_uint,
                count as c_uint,
                data.cast_mut(),
                &mut id,
            )
        })?;
        Ok(id)
    }

    /// Destroy every buffer of a submission.
    ///
    /// ⚠ Not optional and not automatic. `va.h` is explicit — *"The user must call
    /// vaDestroyBuffer() to destroy a buffer"*, and *"a buffer can be re-used and
    /// sent to the server by another Begin/Render/End sequence if vaDestroyBuffer()
    /// is not called"*. The libva 0.x behaviour where `vaEndPicture` consumed them is
    /// long gone; leaking two-plus buffers per picture at 60 fps exhausts the
    /// driver's buffer store in minutes.
    fn destroy_buffers(&self, buffers: &[VaBufferId]) {
        for &b in buffers {
            if b == VA_INVALID_ID {
                continue;
            }
            // SAFETY: each id came from `create_buffer` on this display and is
            // destroyed exactly once — the submission's list is consumed here.
            unsafe { (self.va.destroy_buffer)(self.display, b) };
        }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        // SAFETY: `self.display` was initialised in `open_node` and nothing else
        // terminates it; `Drop` runs once. The node fd is dropped AFTER this, which is
        // the order libva requires — it holds the fd, it does not own it.
        unsafe { (self.va.terminate)(self.display) };
        self.node = None;
    }
}

// ---------------------------------------------------------------------------
// The stream shape a session is built for
// ---------------------------------------------------------------------------

/// Everything about a stream that sizes or configures a session. Any change rebuilds
/// the whole thing: the config, the context, the surface pool and the slot map all
/// derive from it, and a half-rebuilt session hands out surfaces the pool does not
/// have. (M5's review found the depth/chroma half of this missing on the D3D11 rung —
/// the Windows host flips an HDR desktop to PQ in-band with a NEW SPS at unchanged
/// size, so a shape keyed on size alone decodes 10-bit samples into an 8-bit pool.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamShape {
    coded_width: u32,
    coded_height: u32,
    display_width: u32,
    display_height: u32,
    max_dpb_frames: usize,
    chroma_format_idc: u8,
    bit_depth: u8,
}

/// Which codec, and the planner that plans it.
enum Planner {
    H264(Box<pf_vaadec::H264Planner>),
    H265(Box<pf_vaadec::H265Planner>),
    Av1(Box<pf_vaadec::Av1Planner>),
}

impl Planner {
    fn name(&self) -> &'static str {
        match self {
            Planner::H264(_) => "native-vaapi h264",
            Planner::H265(_) => "native-vaapi h265",
            Planner::Av1(_) => "native-vaapi av1",
        }
    }
}

// ---------------------------------------------------------------------------
// Surface release: the consumer's half of the zero-copy contract
// ---------------------------------------------------------------------------

/// What a shipped frame hands back when the consumer is done with it.
///
/// `generation` is what makes a renegotiation safe: a token from a retired pool
/// names a surface index that no longer exists, and freeing that index in the NEW
/// pool would hand a live surface to the decoder as if it were spare.
#[derive(Debug, Clone, Copy)]
struct VaRelease {
    surface: usize,
    generation: u64,
}

/// Holds one shipped picture's surface out of the decoder's free list, and owns the
/// fds exported for it.
///
/// The presenter DUPS every fd it imports (`pf-presenter`'s dmabuf import says so in
/// as many words) and drops the frame — and so this guard — only after the fence for
/// its sampling submission has been waited. So "guard dropped" means "the GPU is done
/// reading", which is exactly when the surface may be decoded into again.
pub struct VaFrameGuard {
    /// The exported PRIME fds, closed by this field's own drop. One per OBJECT, not
    /// per plane: several planes routinely name one object, and closing a shared fd
    /// twice would close an unrelated file.
    _fds: Vec<OwnedFd>,
    tx: mpsc::Sender<VaRelease>,
    release: VaRelease,
}

impl Drop for VaFrameGuard {
    fn drop(&mut self) {
        // A dead channel means the decoder is gone; there is nothing to release to.
        let _ = self.tx.send(self.release);
    }
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// The facts that belong to a PICTURE rather than to the access unit that happens to
/// bump it out of the DPB.
///
/// Recorded when the picture decodes, because that is the only moment they are known
/// to be its own. On a reordering stream the access unit that displays a picture can
/// be several units later and says something different about all three:
///
/// * **`keyframe`** was the whole defect. [`finish`] used to be handed the CURRENT
///   access unit's `is_idr` and stamp it on whichever picture bumping displaced — so
///   an IDR bumped out three units after it decoded arrived flagged `false`, and the
///   later AU that drained the DPB flagged some ordinary trailing picture as a
///   keyframe. That flag is [`crate::video::DecodedImage::is_keyframe`], the pump's
///   post-loss re-anchor signal: mislabelled, the pump re-anchors on the wrong frame
///   and keeps asking for a keyframe it has already been sent.
/// * **`color`** is read per picture off the ACTIVE SPS/VUI and never latched,
///   because the Windows host switches an HDR desktop to PQ/BT.2020 in-band with a
///   new SPS. Stamping the displaying AU's description onto a picture decoded under
///   the previous one is the same mistake one field along.
/// * **`display`** is a per-FRAME value on AV1 (5.9.6's render size, which may change
///   without a key frame), so a queued frame shown two units later would be cropped
///   to whatever the newest frame asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PictureFacts {
    /// Intra keyframe (IDR / AV1 key frame) — THIS picture's, not its display AU's.
    keyframe: bool,
    color: ColorDesc,
    /// The DISPLAY region. A recorded fact rather than a read of `s.shape` because
    /// AV1's is per-frame.
    display: (u32, u32),
}

/// A decoded picture that still owes an output, and where it lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingPicture {
    id: u64,
    /// Pool index.
    surface: usize,
    facts: PictureFacts,
}

/// The live config, context and surface pool for one [`StreamShape`].
struct Session {
    shape: StreamShape,
    config: VaConfigId,
    context: VaContextId,
    /// The pool. Indices into this are what everything else here refers to.
    surfaces: Vec<VaSurfaceId>,
    /// A consumer holds this surface. Cleared when its release token returns.
    held: Vec<bool>,
    /// DPB slot → pool index, rebound at ACTIVATION (module docs). `None` for a slot
    /// holding no picture.
    slot_surface: Vec<Option<usize>>,
    /// Decoded pictures the planner has not output yet. Separate from the slot
    /// binding because the two end at different times: a non-reference picture
    /// leaves the DPB immediately but still owes an output.
    pending: Vec<PendingPicture>,
    slots: pf_vaadec::SlotMap,
    /// The surface fourcc the pool was created with (NV12 or P010).
    fourcc: u32,
    /// Bumped on every rebuild; stamped into release tokens.
    generation: u64,
}

impl Session {
    /// A surface bound to no live picture, owed no output, and held by no consumer.
    ///
    /// All three conditions, because they end at different moments: a picture leaves
    /// the DPB when the planner removes it, stops being pending when it is output,
    /// and stops being held when the presenter's fence has been waited — and the
    /// display is usually the LAST of the three.
    ///
    /// ⚠ `held` covers TWO claims since the deliverable queue existed: a frame the
    /// consumer has, and a frame waiting in [`NativeVaapiDecoder::deliverable`] for a
    /// later access unit. They are deliberately one flag, because a queued frame has
    /// already been exported and its guard is what returns the surface either way —
    /// so a frame dropped by [`trim_deliverable`] frees its surface by exactly the
    /// same path a presented one does.
    fn free_surface(&self) -> Option<usize> {
        (0..self.surfaces.len()).find(|i| {
            !self.held[*i]
                && !self.slot_surface.contains(&Some(*i))
                && !self.pending.iter().any(|p| p.surface == *i)
        })
    }

    /// Re-derive the slot bindings from the ledger: a slot the planner released
    /// binds nothing.
    ///
    /// Done by reading the ledger rather than by tracking `removed` here, so there is
    /// exactly one source of truth for which slots are live. `plan_to_va` has already
    /// applied this AU's removals by the time it returns.
    fn sync_slot_bindings(&mut self) {
        let mut live = vec![false; self.slot_surface.len()];
        for (slot, _) in self.slots.held() {
            if let Some(l) = live.get_mut(usize::from(slot)) {
                *l = true;
            }
        }
        for (slot, bound) in self.slot_surface.iter_mut().enumerate() {
            if !live[slot] {
                *bound = None;
            }
        }
    }

    /// Slot → `VASurfaceID`, for the pictures the DPB holds RIGHT NOW.
    ///
    /// Built before the conversion, because references resolve against the
    /// pre-removal state. An unbound slot reads [`VA_INVALID_ID`], never 0 — a zero
    /// there is a plausible surface id, and the conversion only ever indexes slots
    /// the ledger says are live, so the sentinel exists to make a bug in that
    /// argument visible rather than silent.
    fn surface_table(&self) -> Vec<VaSurfaceId> {
        self.slot_surface
            .iter()
            .map(|b| b.map_or(VA_INVALID_ID, |i| self.surfaces[i]))
            .collect()
    }

    /// The decode target — pool index and `VASurfaceID` — together with the reference
    /// table the conversion resolves against. `None` when the pool is exhausted.
    ///
    /// **The three are returned together because they are only safe together**, and
    /// that is this rung's whole exemption from the aliasing defect the other two
    /// backends had to defer their way out of (module docs). A free surface is by
    /// definition a surface no slot binds; [`Self::surface_table`] is exactly what the
    /// slots bind; so a target drawn from the same snapshot cannot appear in the table,
    /// and no reference the conversion resolves through that table can be the surface
    /// it is about to write.
    ///
    /// ⚠ Taking the two at DIFFERENT moments is the defect. References must resolve
    /// against the store as it stood BEFORE this access unit's removals, so the table
    /// has to be the pre-removal one; and a free list consulted AFTER those removals
    /// offers the displaced picture's surface, which the pre-removal table still names.
    /// `taking_the_free_surface_after_the_removals_would_hand_out_a_referenced_surface`
    /// is that mismatch, made to happen. Returning a tuple is what stops a future edit
    /// from reintroducing it by moving one call and not the other.
    fn acquire_target(&self) -> Option<(usize, VaSurfaceId, Vec<VaSurfaceId>)> {
        let index = self.free_surface()?;
        Some((index, self.surfaces[index], self.surface_table()))
    }

    /// Release every libva object this session owns, in creation-reverse order.
    /// Called explicitly (a `Drop` here could not reach the display).
    fn destroy(mut self, d: &Display) {
        // SAFETY: every handle was created on this display by `build` and is
        // destroyed exactly once — `destroy` consumes `self`. Surfaces are freed
        // after the context that referenced them, which is the order libva documents.
        unsafe {
            (d.va.destroy_context)(d.display, self.context);
            (d.va.destroy_surfaces)(
                d.display,
                self.surfaces.as_mut_ptr(),
                self.surfaces.len() as c_int,
            );
            (d.va.destroy_config)(d.display, self.config);
        }
    }

    /// Build a config, a surface pool and a context for one stream shape.
    fn build(d: &Display, codec: pf_vaadec::Codec, shape: StreamShape) -> Result<Session> {
        let profile = pf_vaadec::profile_for(codec, shape.chroma_format_idc, shape.bit_depth)
            .map_err(|e| anyhow!("{e}"))?;
        let rt_format = pf_vaadec::rt_format(shape.chroma_format_idc, shape.bit_depth)
            .map_err(|e| anyhow!("{e}"))?;
        let fourcc = match shape.bit_depth {
            8 => pf_vaadec::VA_FOURCC_NV12,
            10 => pf_vaadec::VA_FOURCC_P010,
            other => bail!("no VAAPI surface format for {other}-bit output"),
        };
        d.require_entrypoint(profile.value)?;

        // `VAConfigAttribRTFormat` (= 0, measured) is set explicitly rather than left
        // to the driver's default: on a Main 10 stream the default is the 8-bit
        // format, and a decoder writing 10-bit samples into an 8-bit surface is the
        // silent-narrowing failure this program refuses everywhere else.
        let mut attrib = VaConfigAttrib {
            kind: VA_CONFIG_ATTRIB_RT_FORMAT,
            value: rt_format,
        };
        let mut config: VaConfigId = VA_INVALID_ID;
        // SAFETY: a live display; `attrib` and `config` are locals that outlive the
        // call, and the count matches the slice length.
        d.va.check("vaCreateConfig", unsafe {
            (d.va.create_config)(
                d.display,
                profile.value,
                pf_vaadec::VA_ENTRYPOINT_VLD as c_int,
                (&mut attrib as *mut VaConfigAttrib).cast::<c_void>(),
                1,
                &mut config,
            )
        })?;

        // From here every early return must destroy what has been created, so the
        // fallible tail is written as a closure and unwound once.
        let built = (|| -> Result<Session> {
            let count = pf_vaadec::surface_count(shape.max_dpb_frames);
            let mut surfaces: Vec<VaSurfaceId> = vec![VA_INVALID_ID; count];
            let mut pixel = VaSurfaceAttrib {
                kind: VA_SURFACE_ATTRIB_PIXEL_FORMAT,
                flags: VA_SURFACE_ATTRIB_SETTABLE,
                value: VaGenericValue {
                    kind: VA_GENERIC_VALUE_TYPE_INTEGER,
                    _pad: 0,
                    // The fourcc is an i32 in libva's integer arm; the top bit is
                    // clear for every fourcc here, so the cast is value-preserving.
                    i: fourcc as i32,
                    _rest: 0,
                },
            };
            // Surfaces are allocated at the CODED size. The conformance window is a
            // display-time crop, and a pool sized to the display region would be
            // short by the codec's granule padding — the scar that smears rows.
            // SAFETY: live display; the surface array and the attribute are locals
            // that outlive the call and the counts match their lengths.
            d.va.check("vaCreateSurfaces", unsafe {
                (d.va.create_surfaces)(
                    d.display,
                    rt_format,
                    shape.coded_width,
                    shape.coded_height,
                    surfaces.as_mut_ptr(),
                    count as c_uint,
                    &mut pixel,
                    1,
                )
            })?;

            let mut context: VaContextId = VA_INVALID_ID;
            // SAFETY: live display and the config/surfaces just created; `context` is
            // a local that outlives the call. libva copies the surface array.
            let status = unsafe {
                (d.va.create_context)(
                    d.display,
                    config,
                    shape.coded_width as c_int,
                    shape.coded_height as c_int,
                    VA_PROGRESSIVE as c_int,
                    surfaces.as_mut_ptr(),
                    count as c_int,
                    &mut context,
                )
            };
            if let Err(e) = d.va.check("vaCreateContext", status) {
                // SAFETY: destroying the surfaces this closure just created, on the
                // unwind path, before they are moved into a Session.
                unsafe {
                    (d.va.destroy_surfaces)(
                        d.display,
                        surfaces.as_mut_ptr(),
                        surfaces.len() as c_int,
                    )
                };
                return Err(e);
            }

            let slots = pf_vaadec::SlotMap::new(shape.max_dpb_frames);
            let slot_count = slots.capacity();
            tracing::info!(
                node = %d.path,
                va = format_args!("{}.{}", d.version.0, d.version.1),
                profile = profile.name,
                coded = format_args!("{}x{}", shape.coded_width, shape.coded_height),
                display = format_args!("{}x{}", shape.display_width, shape.display_height),
                bit_depth = shape.bit_depth,
                surfaces = count,
                dpb_slots = slot_count,
                "native VAAPI decode session built"
            );
            Ok(Session {
                shape,
                config,
                context,
                surfaces,
                held: vec![false; count],
                slot_surface: vec![None; slot_count],
                pending: Vec::new(),
                slots,
                fourcc,
                generation: 0,
            })
        })();
        if built.is_err() {
            // SAFETY: destroying the config created above, on the unwind path; no
            // Session took ownership of it.
            unsafe { (d.va.destroy_config)(d.display, config) };
        }
        built
    }
}

/// `VAConfigAttrib` — 8 bytes, `{type, value}` at 0 and 4 (measured).
#[repr(C)]
#[derive(Clone, Copy)]
struct VaConfigAttrib {
    kind: c_int,
    value: c_uint,
}

/// `VAConfigAttribRTFormat` — measured, and 0 is a real enumerator here rather than
/// a "left unset", which is why it is named.
const VA_CONFIG_ATTRIB_RT_FORMAT: c_int = 0;

/// `VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2` — the export memory type that yields a
/// [`pf_vaadec::VaDrmPrimeSurfaceDescriptor`]. Measured; the older
/// `..._DRM_PRIME` (0x2000_0000) hands back a different, smaller structure.
const VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2: c_uint = 0x4000_0000;

const _: () = {
    assert!(size_of::<VaConfigAttrib>() == 8);
    assert!(std::mem::offset_of!(VaConfigAttrib, value) == 4);
};

// ---------------------------------------------------------------------------
// The decoder
// ---------------------------------------------------------------------------

/// How many display-ready frames this rung holds back for LATER access units before it
/// starts dropping the oldest (see [`trim_deliverable`]).
///
/// **The DPB's own depth, and derived rather than chosen.** The deepest burst one
/// access unit can bump is the whole DPB plus the picture that caused the bump — an
/// IDR with `no_output_of_prior_pics_flag` clear draining a full buffer, which is
/// exactly what the vendored H.264 vector does three times (measured: seven pictures
/// output by one AU, on a stream whose `max_dpb_frames` is seven). One of them ships
/// immediately, so the CARRY-OVER a bump can leave is the DPB's depth and no more.
///
/// It costs the pool **at most one surface**, and that is a property of THIS rung
/// rather than a hope. A surface is claimed three separate ways here — a live slot, a
/// pending output, a `held` frame — and a bumped picture MOVES from the first two to
/// the third: [`settle`] takes it out of `pending` in the same breath the bump
/// released its slot, and [`ship`] then marks it `held`. So `|slots ∪ pending| +
/// |queued|` is conserved across a bump, and between bumps it is flat — every access
/// unit decodes one picture into the pool and ships one frame out of the queue.
/// Measured by [`the_queue_never_needs_a_surface_the_pool_does_not_have`] over the
/// real vectors with no device: the deepest simultaneous claim is **9 of a 16-surface
/// pool** on H.264 — where the queue's marginal cost is exactly zero, on the vector
/// with the deepest bursts there are — and 8 of 14 on both HEVC vectors, one more
/// than the same walk with no queue at all. Six or seven of the eight surfaces
/// [`pf_vaadec::config::PRESENTER_HEADROOM`] exists for are still there for the
/// consumer.
///
/// ⚠ This is where it diverges from the Vulkan rung's [`crate::video_vk_native`]
/// `MAX_DELIVERABLE`, which is `HOLD_HEADROOM - PIPELINE_HOLD` = **1** — and the
/// difference is real, not a disagreement. There a delivered-but-unreleased frame is
/// counted against `picture_count = required_slots + HOLD_HEADROOM` ON TOP of the
/// DPB's own residency (`build_frame` marks the picture held the moment the decoder
/// declares it ready), so its queue and the pipeline share one budget of eight. Here
/// they do not share: the queue inherits the claim the DPB just gave up. A bound of
/// one would have left this rung dropping five of every seven-picture drain — 235 of
/// 250 on the H.264 vector instead of 250, which is most of the defect this fix
/// exists to end still in place.
///
/// It is a bound and not a plain queue for the reason the Vulkan rung gives at
/// length: "transient" is an assumption about the HOST, and a stream that reliably
/// made two frames displayable per access unit would grow this by one per AU until
/// the pool ran out — after which every AU refuses with "surface pool exhausted",
/// three in a second demote the rung, and nothing in the log would say the cause was
/// a queue that could never drain.
///
/// ⚠ On H.264 and H.265 that shape cannot arise and the bound is pure defence: an
/// access unit decodes at most ONE picture, so it can only ever output what earlier
/// units decoded, and the queue sheds one per unit — which is why the vendored
/// vectors drop nothing at any depth. An AV1 temporal unit may decode several, and
/// that is where the bound is load-bearing rather than decorative. On the wire none
/// of it engages: punktfunk hosts emit zero-reorder low-delay output, so `outputs`
/// never holds more than one picture and the queue is empty on every single access
/// unit.
fn max_deliverable(s: &Session) -> usize {
    s.shape.max_dpb_frames
}

/// One `warn` per this many dropped deliverable frames, after the first.
///
/// The same rate limit and the same reasoning as the Vulkan rung's: the shape that
/// drops at all drops on EVERY access unit, and a warn per frame at frame rate buries
/// the log it exists to explain — while a single line at the start of a session that
/// then goes quiet reads as a one-off. So: the first drop in full, then a heartbeat
/// with the running total (~every 5 s at 60 fps).
const DROP_WARN_EVERY: u64 = 300;

/// Trim the deliverable queue to `cap` by dropping from the FRONT, returning the
/// dropped frames so the caller can count them.
///
/// Oldest-first, for the Vulkan rung's reason: by the time a queue this deep exists
/// the front frame is several access units stale and the consumer one stage on is
/// itself newest-wins (the pump's `force_send` overwrites an unconsumed frame).
/// Dropping the NEWEST would keep the stalest picture and present the stream in
/// ever-lagging order; dropping the oldest keeps display order for everything that
/// survives and costs the frames that were already too late to matter.
///
/// ⚠ Called AFTER this access unit's own frame has been taken off the front, so `cap`
/// bounds the CARRY-OVER — what is held back for later access units — exactly as
/// [`max_deliverable`] says. Trimming before the take would make a unit that produced
/// two outputs drop the FIRST of them and ship the second, which is display order
/// inverted inside a single access unit.
///
/// A dropped frame needs no explicit release: its [`VaFrameGuard`] closes the exported
/// fds and returns the surface to the free list on drop, which is the same path a
/// presented frame takes. Returning them rather than dropping them here is what lets
/// the caller count and log before they go.
///
/// Pure over the queue, so the bound is CPU-testable without a device.
fn trim_deliverable(
    queue: &mut std::collections::VecDeque<DmabufFrame>,
    cap: usize,
) -> Vec<DmabufFrame> {
    let mut dropped = Vec::new();
    while queue.len() > cap {
        match queue.pop_front() {
            Some(frame) => dropped.push(frame),
            // Unreachable: `len() > cap >= 0` means the queue is non-empty. Written as
            // a break rather than an `expect` so a bound of 0 on an empty queue could
            // never be a panic in the decode path.
            None => break,
        }
    }
    dropped
}

/// The native VAAPI rung.
pub(crate) struct NativeVaapiDecoder {
    display: Display,
    planner: Planner,
    session: Option<Session>,
    /// Display-ready frames not yet handed to the pump, oldest first.
    ///
    /// [`Self::decode`] is one access unit in, at most one frame out — the pump's
    /// contract — while one access unit can bump SEVERAL pictures out of the DPB. The
    /// surplus waits here for the access units that output nothing, which on a
    /// reordering stream is exactly where the reorder buffer refills. Bounded by
    /// [`max_deliverable`]; empty on every access unit of a punktfunk stream.
    ///
    /// Every frame in here holds a pool surface through its own guard, and survives a
    /// session renegotiation intact for the same reason a consumer-held frame does:
    /// the exported PRIME fds hold their own reference on the underlying buffer
    /// object, so the pixels outlive the `VASurface` (see [`ensure_session`]) and the
    /// stale-generation release token is counted rather than applied.
    deliverable: std::collections::VecDeque<DmabufFrame>,
    health: DecodeHealth,
    /// A concealed AU asks the pump for a re-anchor, through the same one throttle
    /// every other ask uses. Drained by [`Self::take_recovery_request`].
    recovery_request: bool,
    generation: u64,
    release_tx: mpsc::Sender<VaRelease>,
    release_rx: mpsc::Receiver<VaRelease>,
    /// Pool-index releases that arrived for a RETIRED generation, so the count of
    /// what is still outstanding is honest in the log.
    stale_releases: u64,
}

impl NativeVaapiDecoder {
    /// Build the rung, refusing anything this device or this crate cannot decode
    /// BEFORE the ladder commits to it.
    ///
    /// The refusal is at construction on purpose, and it is M3 WP-2's lesson: a
    /// backend that accepts a session and then refuses its first access unit has
    /// already cost the ladder its fall-through — the refusal arrives as a decode
    /// error, burns the demotion streak, and lands the session on a rung far below
    /// the one it would have had. So the negotiated [`StreamFormat`] is probed here,
    /// where "no" simply means the next rung is tried.
    pub(crate) fn new(codec: pf_vaadec::Codec, stream: StreamFormat) -> Result<NativeVaapiDecoder> {
        let depth = stream.bit_depth;
        pf_vaadec::profile_for(codec, stream.chroma_format_idc, depth)
            .map_err(|e| anyhow!("{e}"))
            .context("the negotiated stream shape has no VAAPI decode profile")?;
        let va = Libva::load().context("libva")?;
        let display = Display::open(va)?;
        let planner = match codec {
            pf_vaadec::Codec::H264 => Planner::H264(Box::new(pf_vaadec::H264Planner::new())),
            pf_vaadec::Codec::H265 => Planner::H265(Box::new(pf_vaadec::H265Planner::new())),
            pf_vaadec::Codec::Av1 => Planner::Av1(Box::new(pf_vaadec::Av1Planner::new())),
        };
        let (release_tx, release_rx) = mpsc::channel();
        Ok(NativeVaapiDecoder {
            display,
            planner,
            session: None,
            deliverable: std::collections::VecDeque::new(),
            health: DecodeHealth {
                // VAAPI has no per-picture decode-status query — there is no
                // counterpart to Vulkan's `RESULT_STATUS_ONLY`, exactly as on
                // D3D11VA. Saying so is what keeps "clean" and "unmeasured"
                // distinguishable on the stats line: `failed` is structurally 0
                // here, and `DecodeHealth::note` enforces that rather than trusting
                // this rung to never pass a verdict it cannot have.
                status_queries: false,
                ..DecodeHealth::default()
            },
            recovery_request: false,
            generation: 0,
            release_tx,
            release_rx,
            stale_releases: 0,
        })
    }

    pub(crate) fn name(&self) -> &'static str {
        self.planner.name()
    }

    pub(crate) fn health(&self) -> DecodeHealth {
        self.health
    }

    /// Drain the re-anchor request a concealed AU raised.
    pub(crate) fn take_recovery_request(&mut self) -> bool {
        std::mem::take(&mut self.recovery_request)
    }

    /// Return surfaces the consumer has finished with to the free list.
    fn drain_releases(&mut self) {
        drain_releases_into(
            &self.release_rx,
            self.session.as_mut(),
            &mut self.stale_releases,
        );
    }

    /// Decode one access unit.
    ///
    /// One access unit in, **at most one displayable frame out** — the pump's
    /// contract. An access unit that bumps SEVERAL pictures out of the DPB delivers
    /// the first of them and holds the rest in [`Self::deliverable`] for the access
    /// units that output nothing, which on a reordering stream is exactly where the
    /// reorder buffer refills. Nothing is discarded for want of a return slot; the
    /// only frames that go unshown are the ones a queue past [`max_deliverable`]
    /// drops, and that bound never engages on a punktfunk stream.
    ///
    /// ⚠ Until 2026-08-07 this shipped `outputs.last()` and RETIRED the rest without
    /// ever displaying them, which cost the vendored vectors 25 frames of 250 on
    /// H.264 and 46 of 250 on H.265. It could not bite punktfunk's own streams —
    /// zero-reorder low-delay output never bumps two pictures at once — but it is
    /// exactly the class of defect this program exists to find, and the three
    /// hardware legs measured it.
    ///
    /// `Ok(None)` means "no picture from this AU", and covers four different
    /// things, deliberately none of them errors:
    ///
    /// * the planner output nothing yet and the queue is empty (reordering, or the
    ///   very first AUs);
    /// * the picture was CONCEALED — an integrity warning says a reference was
    ///   substituted, so the output is released unshown, [`DecodeHealth::damaged`]
    ///   records it and a re-anchor is requested through the pump's one throttle.
    ///   Not an error, because three errors in a second demote the rung on exactly
    ///   the lossy links it exists to diagnose — libavcodec concealed the same event
    ///   silently and kept its job;
    /// * an HEVC RASL picture skipped after an open-GOP join. `PlanError::RaslSkipped`
    ///   is the spec's own answer (8.1.3 NOTE) and must NEVER reach the reanchor
    ///   path — mapping it to an error would make every open-GOP join beg the host
    ///   for a keyframe it has no reason to send;
    /// * the whole session was refused before a pool existed.
    pub(crate) fn decode(&mut self, au: &[u8]) -> Result<Option<DmabufFrame>> {
        self.drain_releases();
        let result = match self.planner {
            Planner::H264(_) => self.decode_h264(au),
            Planner::H265(_) => self.decode_h265(au),
            // ⚠ An AV1 "access unit" is a TEMPORAL UNIT and may carry several
            // frames; this arm is the only one whose planner returns a `Vec`.
            Planner::Av1(_) => self.decode_av1(au),
        };
        // ONE verdict per access unit, folded here and nowhere else. Damage is
        // reported by the codec arm rather than counted inside it, so a failure
        // AFTER a clean plan (a submission, an export) is a refusal and only a
        // refusal — not a clean AU that also refused, which would reset the run
        // counter a support engineer reads first.
        match &result {
            Ok((_, damaged)) => self.health.note(*damaged, false, 0),
            Err(_) => self.health.note(false, true, 0),
        }
        // A REFUSED access unit puts nothing on screen, and that has to hold for the
        // frames it had already exported before it failed: the codec arm returns them
        // in its `Err`-free half only, so an error path drops them here by never
        // reaching the queue at all.
        let (fresh, damaged) = result?;
        if damaged {
            // Concealment answers `Ok(None)` and does NOT drain the queue — the same
            // order the Vulkan rung keeps, and it is load-bearing rather than tidy.
            // `clears_demotion_streak(delivered, concealed)` is `delivered || !concealed`:
            // shipping a queued frame here would report `delivered` on a concealed AU
            // and zero the streak, which is exactly the escape hatch that keeps a rung
            // concealing FOREVER from holding a frozen picture with no way down. The
            // queued frames are clean pictures from earlier units and lose nothing by
            // waiting — the pump has just armed a freeze that withholds a non-keyframe
            // anyway — so they ship on the next clean access unit.
            debug_assert!(
                fresh.is_empty(),
                "finish ships nothing from a damaged access unit"
            );
            return Ok(None);
        }
        self.deliverable.extend(fresh);
        Ok(self.take_deliverable())
    }

    /// Hand the pump the oldest display-ready frame and bound what stays behind.
    ///
    /// This access unit's own frame comes off the FRONT first, because the bound is on
    /// the CARRY-OVER (see [`trim_deliverable`]): a unit that produced two outputs
    /// ships the first and holds the second, rather than dropping the first to ship
    /// the second and inverting display order inside one access unit.
    fn take_deliverable(&mut self) -> Option<DmabufFrame> {
        let shipped = self.deliverable.pop_front();
        // No session means no pool, so there is nothing the queue could legitimately
        // still be holding; a cap of 0 is the honest reading of "no surfaces exist"
        // rather than a magic number.
        let cap = self.session.as_ref().map_or(0, max_deliverable);
        // The PRE-trim depth: how far past the bound the queue actually got. Read
        // after the trim it would be the constant `cap` every single time.
        let queued = self.deliverable.len();
        for frame in trim_deliverable(&mut self.deliverable, cap) {
            self.health.note_dropped();
            if self.health.dropped == 1 || self.health.dropped % DROP_WARN_EVERY == 0 {
                tracing::warn!(
                    queued,
                    cap,
                    dropped_total = self.health.dropped,
                    "native VAAPI: more display-ready frames than the pump can take — \
                     dropping the oldest so its surface is not held forever"
                );
            }
            // The guard closes the exported fds and returns the surface; nothing else
            // is owed.
            drop(frame);
        }
        shipped
    }

    /// Drain the DPB: every picture the planner is still buffering becomes
    /// display-ready, in display order, and every id it held is released.
    ///
    /// # What "end of stream" means for this rung
    ///
    /// It has no end-of-stream signal and cannot have one: the pump feeds access units
    /// until the session ends and then drops the decoder, and there is no call after
    /// the last access unit through which a frame could still reach the screen. So the
    /// two callers are the two honest ones, and they are the SAME walk rather than a
    /// production path and an untested teardown path:
    ///
    /// * **Teardown** ([`Drop`]), where nothing can be presented and the job is to
    ///   release — the queue's surfaces AND the DPB's — before the session destroys
    ///   the pool underneath them.
    /// * **A caller that KNOWS the stream ended**, which today is the conformance
    ///   harness. Without this the vendored vectors lose their tail outright — seven
    ///   pictures of 250 on H.264, one on H.265, two of 50 on Main 10, decoded and
    ///   buffered for reorder and never asked for — plus whatever the deliverable
    ///   queue is still carrying, which is why the counts the legs print (7 / 2 / 2)
    ///   are not the DPB's tail alone.
    ///
    /// AV1 has no flush and needs none: it shows at most one frame per temporal unit
    /// and buffers no output between them (`Av1Planner` has no counterpart to the
    /// H.26x planners' `flush`), so its tail is empty by construction — which the
    /// hardware leg's 250 of 250 says out loud.
    ///
    /// Best-effort by design. An export that fails at teardown must not panic and has
    /// nothing to return an error to; it is logged and the picture is dropped, and the
    /// harness sees it as a frame count that does not add up, which is loud enough.
    pub(crate) fn flush(&mut self) -> Vec<DmabufFrame> {
        self.drain_releases();
        let mut out: Vec<DmabufFrame> = std::mem::take(&mut self.deliverable).into();
        let Self {
            display,
            planner,
            session,
            release_tx,
            ..
        } = self;
        let Some(s) = session.as_mut() else {
            return out;
        };
        // The two H.26x planners' `flush` return the same SHAPE under two different
        // types (`h264::DpbUpdate` and `h265::DpbUpdate`), which is why this is two
        // arms and not one generic call.
        let (outputs, removed) = match planner {
            Planner::H264(p) => {
                let update = p.flush();
                (update.outputs, update.removed)
            }
            Planner::H265(p) => {
                let update = p.flush();
                (update.outputs, update.removed)
            }
            Planner::Av1(_) => (Vec::new(), Vec::new()),
        };
        let claimed = settle(s, &outputs, &removed);
        for picture in claimed {
            match ship(display, s, picture, release_tx) {
                Ok(frame) => out.push(frame),
                Err(e) => tracing::warn!(
                    error = %e,
                    id = picture.id,
                    "native VAAPI: a flushed picture could not be exported"
                ),
            }
        }
        // No conversion runs on this path, so this is the only place the planner's
        // releases can reach the ledger — the same reason `show_existing_av1` applies
        // them by hand. Without it a resumed stream finds every slot taken.
        for id in &removed {
            s.slots.release(*id);
        }
        s.sync_slot_bindings();
        out
    }

    fn decode_h264(&mut self, au: &[u8]) -> Result<(Vec<DmabufFrame>, bool)> {
        let plan = match &mut self.planner {
            Planner::H264(p) => p.plan_au(au).map_err(|e| anyhow!("{e:?}"))?,
            _ => unreachable!("dispatched on the planner's own arm"),
        };
        let shape = shape_of(
            plan.picture.coded_width,
            plan.picture.coded_height,
            plan.picture.display_crop,
            plan.picture.max_dpb_frames,
            plan.picture.chroma_format_idc,
            8 + plan.picture.bit_depth_luma_minus8,
        )?;
        let damaged = plan.warnings.iter().any(pf_vaadec::is_integrity_warning);
        if !plan.warnings.is_empty() {
            tracing::debug!(warnings = ?plan.warnings, damaged, "native VAAPI plan warnings");
        }

        let Self {
            display, session, ..
        } = self;
        let s = ensure_session(
            display,
            session,
            pf_vaadec::Codec::H264,
            shape,
            &mut self.generation,
        )?;
        let (free, target, table) = s
            .acquire_target()
            .ok_or_else(|| anyhow!("surface pool exhausted ({} surfaces)", s.surfaces.len()))?;
        let converted = pf_vaadec::plan_to_va(&plan, au, &mut s.slots, &table, target)
            .map_err(|e| anyhow!("{e}"))?;

        // Recorded HERE, with the picture that is decoding, rather than read again at
        // display time: on a reordering stream the access unit that displays this
        // picture is a later one and says something different (see [`PictureFacts`]).
        let facts = PictureFacts {
            keyframe: plan.picture.is_idr,
            color: colour_of(&plan.picture.colour),
            display: (s.shape.display_width, s.shape.display_height),
        };
        bind_setup(s, plan.dpb.stored, Some(free), facts);

        let iq = Some(as_ptr(&converted.iq_matrix));
        let slices = one_record_each(&converted.slices, &converted.slice_data)?;
        submit(
            display,
            s,
            target,
            as_ptr(&converted.pic_params),
            iq,
            &slices,
            au,
        )?;

        let frames = finish(
            display,
            s,
            &plan.dpb.outputs,
            &plan.dpb.removed,
            damaged,
            &mut self.recovery_request,
            &self.release_tx,
        )?;
        Ok((frames, damaged))
    }

    fn decode_h265(&mut self, au: &[u8]) -> Result<(Vec<DmabufFrame>, bool)> {
        let plan = match &mut self.planner {
            Planner::H265(p) => match p.plan_au(au) {
                Ok(plan) => plan,
                // The contract pf-bitstream's h265 module docs record for this
                // wiring: a skipped RASL picture is an Ok-skip, never an error and
                // never a re-anchor. See [`Self::decode`].
                Err(pf_vaadec::PlanErrorH265::RaslSkipped { .. }) => {
                    return Ok((Vec::new(), false))
                }
                Err(e) => return Err(anyhow!("{e:?}")),
            },
            _ => unreachable!("dispatched on the planner's own arm"),
        };
        let shape = shape_of(
            plan.picture.coded_width,
            plan.picture.coded_height,
            plan.picture.display_crop,
            plan.picture.max_dpb_frames,
            plan.picture.chroma_format_idc,
            8 + plan.picture.bit_depth_luma_minus8,
        )?;
        let damaged = plan
            .warnings
            .iter()
            .any(pf_vaadec::is_integrity_warning_h265);
        if !plan.warnings.is_empty() {
            tracing::debug!(warnings = ?plan.warnings, damaged, "native VAAPI plan warnings");
        }

        let Self {
            display, session, ..
        } = self;
        let s = ensure_session(
            display,
            session,
            pf_vaadec::Codec::H265,
            shape,
            &mut self.generation,
        )?;
        let (free, target, table) = s
            .acquire_target()
            .ok_or_else(|| anyhow!("surface pool exhausted ({} surfaces)", s.surfaces.len()))?;
        let converted = pf_vaadec::plan_to_va_h265(&plan, au, &mut s.slots, &table, target)
            .map_err(|e| anyhow!("{e}"))?;

        // This picture's own facts, not the facts of whichever later access unit
        // bumps it out (see [`PictureFacts`]).
        let facts = PictureFacts {
            keyframe: plan.picture.is_idr,
            color: colour_of(&plan.picture.colour),
            display: (s.shape.display_width, s.shape.display_height),
        };
        bind_setup(s, plan.dpb.stored, Some(free), facts);

        // The IQ matrix is submitted ONLY where the sequence codes scaling lists.
        // Handing the driver an all-zero matrix on a "use the defaults" stream is
        // not a harmless extra buffer: the driver must apply what it is given, every
        // residual dequantises to zero, and the picture drifts to flat prediction.
        // (M5's review caught exactly this on the DXVA rung, where the buffer was
        // unconditional. The conversion answers `None` here so the rung cannot.)
        let iq = converted.iq_matrix.as_ref().map(as_ptr);
        let slices = one_record_each(&converted.slices, &converted.slice_data)?;
        submit(
            display,
            s,
            target,
            as_ptr(&converted.pic_params),
            iq,
            &slices,
            au,
        )?;

        let frames = finish(
            display,
            s,
            &plan.dpb.outputs,
            &plan.dpb.removed,
            damaged,
            &mut self.recovery_request,
            &self.release_tx,
        )?;
        Ok((frames, damaged))
    }

    /// One AV1 **temporal unit**: decode every frame in it, present at most one.
    ///
    /// This is the whole of what AV1 adds to this rung's contract, and it is the
    /// SPEC's shape rather than an assumption about punktfunk hosts. A temporal unit
    /// may carry several frame headers; the vendored 250-packet conformance vector
    /// decodes **274 frames** and shows 250, so 24 of its units carry a hidden
    /// picture (an alt-ref later frames predict from) ahead of the one that
    /// displays. Those hidden frames must be DECODED — they are references — and
    /// must never reach the presenter, which would show each of them for a frame and
    /// stutter every time.
    ///
    /// AV1 admits at most one shown frame per temporal unit, so "the last shown
    /// frame wins" cannot silently drop a picture.
    ///
    /// # Concealment is per UNIT here, per picture on the other two codecs
    ///
    /// A damaged frame is still CONVERTED and still SUBMITTED, exactly as the H.264
    /// and H.265 arms above do it. Converting is what assigns its ledger slot, and
    /// skipping that would desynchronise this rung's slot map from the planner's store
    /// and turn every later reference to it into a hard `Err` — a demotion streak
    /// earned by one lost packet. Submitting is what puts a decoded picture in the
    /// surface, which matters because a hidden frame's surface is a REFERENCE for
    /// later frames and can still be exported by a later `show_existing_frame`; a
    /// surface the driver never wrote is uninitialised video memory, not a stale
    /// picture.
    ///
    /// What concealment does instead is withhold the DISPLAY: nothing from the unit
    /// is presented, because a shown frame that predicts from a concealed reference in
    /// the same unit is not fit to display either, and the unit is the smallest thing
    /// this rung can honestly drop.
    ///
    /// ⚠ Submitting a frame whose references were lost needs one thing from the
    /// conversion, and `va_dec_av1.h:352` is where it comes from: *"Driver is not
    /// responsible to validate reference frames' id … If missing frame is identified,
    /// application may choose to perform error recovery by pointing problematic index
    /// to an alternative frame buffer."* So `plan_to_va_av1` points every empty
    /// `ref_frame_map` entry at a live surface and reports which
    /// (`DecodePlanVaAv1::substituted_refs`); no `VA_INVALID_ID` reaches a driver that
    /// says it will not check.
    ///
    /// The one frame that is NOT submitted is the one with nothing to submit: an
    /// access unit whose tile groups were lost. That refusal is handled in
    /// [`Self::frame_av1`] and binds no surface at all, so its picture can be neither
    /// exported nor predicted from.
    fn decode_av1(&mut self, au: &[u8]) -> Result<(Vec<DmabufFrame>, bool)> {
        let plans = match &mut self.planner {
            Planner::Av1(p) => p.plan_au(au).map_err(|e| anyhow!("{e}"))?,
            _ => unreachable!("dispatched on the planner's own arm"),
        };
        let mut shown: Vec<DmabufFrame> = Vec::new();
        let mut damaged_unit = false;
        for plan in &plans {
            let damaged = plan
                .warnings
                .iter()
                .any(pf_vaadec::is_integrity_warning_av1);
            damaged_unit |= damaged;
            if !plan.warnings.is_empty() {
                tracing::debug!(warnings = ?plan.warnings, damaged, "native VAAPI AV1 plan warnings");
            }
            shown.extend(self.frame_av1(au, plan, damaged)?);
        }
        if damaged_unit {
            // A frame may already have been exported before a LATER frame of the
            // same unit turned out to be damaged. Dropping it here is safe rather
            // than merely tolerable: `DmabufFrame`'s guard closes its fds and returns
            // the surface to the free list, which is exactly what an unshown picture
            // should do.
            drop(shown);
            return Ok((Vec::new(), true));
        }
        Ok((shown, false))
    }

    /// One frame of a temporal unit: converted, submitted, and exported only if it is
    /// the frame the unit displays and the unit is clean.
    ///
    /// `damaged` changes two things and neither of them is the submission. It decides
    /// whether the picture may be SHOWN (through [`finish`]), and it decides how a
    /// conversion refusal is answered: a lost tile group on an already-damaged plan is
    /// concealed, the same refusal on a plan that arrived whole is a defect and stays
    /// an error.
    fn frame_av1(
        &mut self,
        au: &[u8],
        plan: &pf_vaadec::AuPlanAv1,
        damaged: bool,
    ) -> Result<Vec<DmabufFrame>> {
        // `show_existing_frame` decodes nothing at all: it re-displays a picture some
        // earlier hidden frame put in a reference slot.
        if plan.dpb.stored.is_none() {
            return self.show_existing_av1(plan, damaged);
        }
        let shape = shape_of_av1(plan);
        let Self {
            display, session, ..
        } = self;
        let s = ensure_session(
            display,
            session,
            pf_vaadec::Codec::Av1,
            shape,
            &mut self.generation,
        )?;
        // AV1's display region is the RENDER size, not the coded size — and it is a
        // per-FRAME value, so it cannot live in the session shape the way a
        // conformance window does. Which is also why it belongs to the PICTURE: a
        // frame held back in the deliverable queue must still be shown at the region
        // ITS header asked for, not the newest one's.
        //
        // ⚠ CLAMPED to the decoded picture. AV1 5.9.6 puts no upper bound on the
        // render size — a stream may legally ask to be shown at more than it coded —
        // and an unclamped crop would hand the presenter a region larger than the
        // surface. The same clamp is in the Vulkan and D3D11 rungs.
        //
        // ⚠ Treated as a CROP, which is what both other native rungs do. libavcodec
        // instead keeps the frame at `upscaled_width` x `frame_height` and expresses
        // the render size as a sample aspect RATIO, so on a stream where the two
        // differ this rung shows less picture than libavcodec would. No
        // punktfunk host emits such a stream; the choice is here so the three native
        // rungs answer alike, not because it is settled.
        let facts = PictureFacts {
            keyframe: plan.picture.is_key,
            color: colour_of(&plan.picture.colour),
            display: (
                plan.picture.render_width.min(plan.picture.upscaled_width),
                plan.picture.render_height.min(plan.picture.frame_height),
            ),
        };
        let (free, target, table) = s
            .acquire_target()
            .ok_or_else(|| anyhow!("surface pool exhausted ({} surfaces)", s.surfaces.len()))?;
        let converted = match pf_vaadec::plan_to_va_av1(plan, au, &mut s.slots, &table, target) {
            Ok(converted) => converted,
            Err(e) => {
                // ⚠ The ledger has already been mutated — the conversion assigns the
                // setup slot before its tile walk, so that a refusal here does not
                // desynchronise it from the planner's store — and the caller's half of
                // that contract is to bind NOTHING (see [`bind_setup`]). Unconditional,
                // because it is also correct for the refusals that fire before any
                // mutation: there is no slot to clear and no surface to bind either
                // way.
                bind_setup(s, plan.dpb.stored, None, facts);
                // A lost tile group on a plan the planner ALREADY called damaged is
                // concealment, not a defect: the access unit simply did not carry the
                // tiles its frame header announced, which is what one dropped packet
                // looks like. Answering with an error instead would burn the demotion
                // streak on exactly the lossy links this rung exists to diagnose. The
                // frame is not submitted (there is nothing to submit), its surface is
                // bound to nothing, and the unit is dropped by the caller.
                if damaged && e.lost_tiles() {
                    tracing::debug!(
                        error = %e,
                        id = plan.dpb.stored,
                        "native VAAPI AV1: concealed a truncated access unit"
                    );
                    finish(
                        display,
                        s,
                        &plan.dpb.outputs,
                        &plan.dpb.removed,
                        true,
                        &mut self.recovery_request,
                        &self.release_tx,
                    )?;
                    return Ok(Vec::new());
                }
                return Err(anyhow!("{e}"));
            }
        };

        // `bind_setup` asks the LEDGER where the picture landed rather than being
        // told, which is what makes it right for the AV1 frame that refreshes no
        // slot: the conversion has already handed that slot back, so nothing binds
        // the surface and only the pending-output claim keeps it out of the free
        // list. (`DecodePlanVaAv1::setup_slot` is `None` there; it is not consulted
        // here for exactly that reason.)
        bind_setup(s, plan.dpb.stored, Some(free), facts);

        if converted.substituted_refs != 0 {
            tracing::debug!(
                slots = format_args!("{:#010b}", converted.substituted_refs),
                "native VAAPI AV1: concealed reference slot(s) with a live surface"
            );
        }
        let mut slices: Vec<SlicePair> = Vec::with_capacity(converted.tile_groups.len());
        for group in &converted.tile_groups {
            slices.push(SlicePair {
                params: group.tiles.as_ptr().cast::<c_void>(),
                record_size: size_of::<pf_vaadec::va_av1::VaSliceParameterBufferAV1>(),
                // ⚠ Several records in ONE buffer — the only place this rung does
                // that, and what libavcodec's `vaapi_av1.c` does per tile group.
                records: group.tiles.len(),
                data: group.data.clone(),
            });
        }
        submit(
            display,
            s,
            target,
            as_ptr(&converted.pic_params),
            // AV1 transmits no quantisation matrix: its matrices are SELECTED by
            // index out of tables the decoder already holds.
            None,
            &slices,
            au,
        )?;

        let frames = finish(
            display,
            s,
            &plan.dpb.outputs,
            &plan.dpb.removed,
            damaged,
            &mut self.recovery_request,
            &self.release_tx,
        )?;

        // A frame that enters no reference slot AND displays nothing is dead the
        // moment it is decoded, and it is the one picture nothing else ever retires:
        // the planner cannot report it removed (it was never stored) and cannot
        // output it, so its pending entry — and therefore its surface — is held for
        // the session's whole life. Seventeen of them exhaust the pool.
        //
        // Legal AV1 syntax that no encoder emits, which is exactly why it is worth a
        // line: a damaged or truncated header can parse to it, and the symptom would
        // be a session that dies of "pool exhausted" some minutes later with nothing
        // pointing back here.
        if converted.setup_slot.is_none() && !plan.dpb.outputs.contains(&converted.setup_id) {
            s.pending.retain(|p| p.id != converted.setup_id);
        }
        Ok(frames)
    }

    /// A `show_existing_frame` access unit: export a surface the pool already holds.
    ///
    /// No conversion and no submission — the picture was decoded by an earlier frame
    /// of an earlier temporal unit and is still in [`Session::pending`], because a
    /// hidden frame is never output when it decodes. [`finish`] resolves the output
    /// id to its surface exactly as it does for any other picture, so this path needs
    /// no per-surface facts table: the plan's own `picture` carries the SHOWN frame's
    /// geometry and type, which the vendored parser restores from the reference
    /// (`load_reference_frame` copies `ref_upscaled_width` / `ref_frame_height` /
    /// `ref_render_*` / `ref_frame_type` into the display-only header).
    ///
    /// ⚠ **Untested.** The vendored conformance vector uses `show_existing_frame`
    /// zero times — pf-bitstream's planner test asserts that count stays 0 — so
    /// nothing in any gate reaches this function.
    fn show_existing_av1(
        &mut self,
        plan: &pf_vaadec::AuPlanAv1,
        damaged: bool,
    ) -> Result<Vec<DmabufFrame>> {
        let Self {
            display, session, ..
        } = self;
        // Nothing has decoded yet: the unit is already concealed (the planner
        // reported `MissingShowExisting`) and there is no session to look in.
        let Some(s) = session.as_mut() else {
            return Ok(Vec::new());
        };
        // Showing a KEY frame this way resets the whole reference store (AV1 7.20),
        // so the plan's removals are real and this rung's ledger has to follow them —
        // or the map fills up and the next assignment fails. No conversion runs on
        // this path, so this is the only place they can be applied.
        for &id in &plan.dpb.removed {
            s.slots.release(id);
        }
        s.sync_slot_bindings();
        // ⚠ No `PictureFacts` are built here, and that is the point of recording them
        // at decode time: the picture this unit displays was decoded by an EARLIER
        // hidden frame and already carries its own keyframe flag, colour description
        // and render region. The display-only header the vendored parser restores
        // from the reference says the same thing, but taking it from the pending
        // entry means `show_existing_frame` needs no per-surface facts table at all.
        finish(
            display,
            s,
            &plan.dpb.outputs,
            &plan.dpb.removed,
            damaged,
            &mut self.recovery_request,
            &self.release_tx,
        )
    }
}

impl Drop for NativeVaapiDecoder {
    fn drop(&mut self) {
        // Teardown is the only end of stream this rung can observe (see
        // [`NativeVaapiDecoder::flush`]). Nothing here can be presented, so the point
        // is to RELEASE: the deliverable queue's surfaces and the DPB's, before
        // `Session::destroy` pulls the pool out from under them. Same walk the
        // conformance harness drives, deliberately — a teardown path nothing exercises
        // is a teardown path nothing checks.
        let tail = self.flush().len();
        if tail > 0 {
            tracing::debug!(
                count = tail,
                "native VAAPI: released frames never shown at teardown"
            );
        }
        if self.stale_releases > 0 {
            // Not an error — a renegotiated session's frames come home to a pool
            // that no longer exists — but a count worth seeing, because the only
            // other thing that produces it is release bookkeeping gone wrong.
            tracing::debug!(
                count = self.stale_releases,
                "native VAAPI: releases for retired surface pools"
            );
        }
        if let Some(s) = self.session.take() {
            s.destroy(&self.display);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared decode plumbing (free functions: the two codec arms differ only in the
// types their conversions produce, and splitting the borrow of `self` here is
// what lets one implementation serve both)
// ---------------------------------------------------------------------------

/// Apply the consumer's finished-with tokens to the pool's holds.
///
/// A free function rather than a method so the rule can be tested without a
/// `Display`: it is pure bookkeeping, and the one thing it must get right — refusing
/// a token from a pool that no longer exists — is precisely what a test can check and
/// hardware cannot.
fn drain_releases_into(
    rx: &mpsc::Receiver<VaRelease>,
    mut session: Option<&mut Session>,
    stale: &mut u64,
) {
    while let Ok(token) = rx.try_recv() {
        let Some(s) = session.as_deref_mut() else {
            *stale += 1;
            continue;
        };
        if token.generation != s.generation {
            // A retired pool's surface. Its whole session is gone, so there is
            // nothing to free — and freeing that index in the CURRENT pool would hand
            // a live surface to the decoder as a spare.
            *stale += 1;
            continue;
        }
        match s.held.get_mut(token.surface) {
            Some(h) => *h = false,
            None => *stale += 1,
        }
    }
}

/// A live struct as a `(pointer, size)` for `vaCreateBuffer`, which COPIES.
fn as_ptr<T>(value: &T) -> (*const c_void, usize) {
    ((value as *const T).cast::<c_void>(), size_of::<T>())
}

/// H.273 code points straight off the picture's ACTIVE SPS/VUI — per frame, never
/// latched, because the Windows host switches an HDR desktop to PQ/BT.2020 IN-BAND
/// with a new SPS while the Welcome still says SDR.
fn colour_of(c: &pf_vaadec::ColourDescription) -> ColorDesc {
    ColorDesc {
        primaries: c.colour_primaries,
        transfer: c.transfer_characteristics,
        matrix: c.matrix_coefficients,
        full_range: c.video_full_range,
    }
}

/// Derive the session shape, refusing what the hand-off cannot express.
fn shape_of(
    coded_width: u32,
    coded_height: u32,
    crop: pf_vaadec::DisplayCrop,
    max_dpb_frames: usize,
    chroma_format_idc: u8,
    bit_depth: u8,
) -> Result<StreamShape> {
    // A non-zero conformance-window ORIGIN would have to shift every plane's offset,
    // and nothing downstream carries one: the dmabuf planes are handed over with the
    // driver's own offsets and the consumer samples from (0,0). Refused rather than
    // cropped from the wrong corner — the same latent gap M5 flagged on the D3D11
    // rung, closed here instead of inherited. Our hosts emit origin (0,0); a stream
    // that does not simply falls through to the next rung.
    if crop.x != 0 || crop.y != 0 {
        bail!(
            "conformance window at ({}, {}) — this rung hands the surface over \
             uncropped and cannot express a non-zero origin",
            crop.x,
            crop.y
        );
    }
    Ok(StreamShape {
        coded_width,
        coded_height,
        display_width: crop.width,
        display_height: crop.height,
        max_dpb_frames,
        chroma_format_idc,
        bit_depth,
    })
}

/// The session shape one AV1 plan implies.
///
/// ⚠ The pool is sized from the SEQUENCE header's **maximum** frame size, not this
/// frame's. AV1 lets every frame pick its own size up to that maximum without a key
/// frame, and sizing the session from the frame would rebuild the config, the
/// surface pool and the ledger — dropping every reference — the first time a stream
/// resized downward. libavcodec does the same (`set_context_with_sequence` calls
/// `ff_set_dimensions(avctx, seq->max_frame_width_minus_1 + 1, …)`).
///
/// The display fields carry the same maximum rather than the render region, for the
/// same reason: the render size is a per-FRAME value and putting it here would make
/// every render-size change a renegotiation. What actually reaches the presenter is
/// [`finish`]'s `display` parameter.
///
/// The DPB depth is a constant of the codec — `NUM_REF_FRAMES` — never anything a
/// sequence header says. There is no conformance window to refuse, so unlike
/// [`shape_of`] this cannot fail.
fn shape_of_av1(plan: &pf_vaadec::AuPlanAv1) -> StreamShape {
    let coded_width = u32::from(plan.sequence.max_frame_width_minus_1) + 1;
    let coded_height = u32::from(plan.sequence.max_frame_height_minus_1) + 1;
    StreamShape {
        coded_width,
        coded_height,
        display_width: coded_width,
        display_height: coded_height,
        max_dpb_frames: pf_vaadec::AV1_MAX_DPB_FRAMES,
        chroma_format_idc: plan.picture.chroma_format_idc,
        // AV1 codes ONE bit depth for all three planes, so there is no luma/chroma
        // pair to reconcile the way H.264 and H.265 need.
        bit_depth: plan.picture.bit_depth,
    }
}

/// The session for this shape, rebuilt whole if the stream renegotiated.
fn ensure_session<'a>(
    d: &Display,
    slot: &'a mut Option<Session>,
    codec: pf_vaadec::Codec,
    shape: StreamShape,
    generation: &mut u64,
) -> Result<&'a mut Session> {
    if slot.as_ref().is_some_and(|s| s.shape == shape) {
        return Ok(slot.as_mut().expect("just matched"));
    }
    if let Some(old) = slot.take() {
        tracing::info!(
            from = ?old.shape,
            to = ?shape,
            "native VAAPI stream renegotiated — rebuilding the session"
        );
        // Dropped BEFORE the replacement is built so the old pool's video memory is
        // released first; a 4K pool is on the order of a hundred megabytes.
        //
        // Surfaces the CONSUMER still holds are destroyed here too, and that is
        // sound: an exported PRIME fd holds its own reference on the underlying
        // buffer object, and the presenter dup'd every fd it imported. The pixels
        // outlive the VASurface — which is the whole mechanism zero-copy rests on.
        old.destroy(d);
    }
    // A NEW generation, always — this is what makes those outstanding frames safe to
    // let go of. Their release tokens name surface indices in a pool that no longer
    // exists, and applying one to the new pool would mark a live surface free and
    // hand it to the decoder as a spare. The bump is here, at the one place a pool is
    // ever replaced, rather than at the call sites.
    *generation += 1;
    let mut built = Session::build(d, codec, shape)?;
    built.generation = *generation;
    Ok(slot.insert(built))
}

/// Record which surface holds the picture just planned — or that NOTHING does.
///
/// The slot bindings are re-derived from the ledger FIRST — the conversion has
/// already applied this AU's removals, so a slot the planner released binds nothing
/// — and only then is the setup picture bound, by asking the ledger where it landed.
/// Asking rather than assuming is what handles the one awkward case: a non-reference
/// picture with no free frame buffer is stored and evicted inside a single plan, so
/// it holds NO slot when the conversion returns. Its surface is kept out of the free
/// list by `pending` instead, until it has been output.
///
/// ⚠ `surface` is `None` on the AV1 refusal path, and that call is not optional. The
/// AV1 conversion assigns the ledger slot BEFORE its tile walk — deliberately, so a
/// lost tile group does not desynchronise the ledger from the planner's store forever
/// (`pf_vaadec::plan_to_va_av1`'s docs) — which means a refusal can leave a slot
/// re-assigned to a picture that never decoded while `slot_surface` still holds the
/// surface of whatever occupied that slot BEFORE. That is not a missing reference, it
/// is a WRONG one, and nothing downstream could tell. Binding `None` makes the slot
/// read back as `VA_INVALID_ID`, which the conversion then substitutes with a live
/// surface. Nothing is pushed to `pending` either: an undecoded surface must never be
/// exportable.
///
/// `facts` travels with the picture from here (see [`PictureFacts`]) and is read back
/// by [`settle`] when the picture is finally displayed — which on a reordering stream
/// is a different access unit saying different things.
fn bind_setup(s: &mut Session, stored: Option<u64>, surface: Option<usize>, facts: PictureFacts) {
    s.sync_slot_bindings();
    let Some(id) = stored else { return };
    if let Some(slot) = s.slots.slot_of(id) {
        s.slot_surface[usize::from(slot)] = surface;
    }
    if let Some(surface) = surface {
        s.pending.push(PendingPicture { id, surface, facts });
    }
}

/// One slice-parameter (AV1: tile-parameter) buffer and the bitstream region its
/// records address.
///
/// The two travel together because `vaRenderPicture` is what establishes which data
/// buffer a record's `slice_data_offset` is relative to — it is handed the pair.
struct SlicePair {
    /// The record array. Borrowed from the caller's converted plan, which outlives
    /// the `submit` call that reads it.
    params: *const c_void,
    /// ONE record's size. `vaCreateBuffer` takes the element size and the element
    /// count separately and they are not interchangeable.
    record_size: usize,
    /// How many records this buffer carries: **1** for H.264 and H.265 — one slice,
    /// one buffer, exactly as libavcodec sends them — and a whole tile group's worth
    /// for AV1, which is the one codec libavcodec packs several records into a single
    /// buffer for.
    records: usize,
    /// The bitstream those records address, in ACCESS-UNIT coordinates.
    data: std::ops::Range<usize>,
}

/// The H.264/H.265 shape of the above: one record per buffer, parallel to its data
/// range.
///
/// ⚠ The length check is not ceremony, even though both conversions build the two
/// vectors in one loop today and cannot produce a mismatch. `zip` would answer a
/// future divergence by SILENTLY TRUNCATING — a picture submitted with some of its
/// slices, which decodes to a partial frame rather than to an error, and which no
/// gate here has hardware to catch. A refusal is the honest answer and costs one
/// comparison per access unit.
fn one_record_each<T>(records: &[T], data: &[std::ops::Range<usize>]) -> Result<Vec<SlicePair>> {
    if records.len() != data.len() {
        bail!(
            "{} slice record(s) for {} data range(s) — the conversion's two halves \
             disagree",
            records.len(),
            data.len()
        );
    }
    Ok(records
        .iter()
        .zip(data)
        .map(|(record, range)| SlicePair {
            params: (record as *const T).cast::<c_void>(),
            record_size: size_of::<T>(),
            records: 1,
            data: range.clone(),
        })
        .collect())
}

/// One picture's buffers, in the order libavcodec's VAAPI path submits them: the
/// parameter buffers in one `vaRenderPicture`, then the interleaved
/// slice-parameter/slice-data pairs in another. Matching the path drivers are
/// validated against is worth more than any tidier arrangement.
fn submit(
    d: &Display,
    s: &Session,
    target: VaSurfaceId,
    pic: (*const c_void, usize),
    iq: Option<(*const c_void, usize)>,
    slices: &[SlicePair],
    au: &[u8],
) -> Result<()> {
    let mut params: Vec<VaBufferId> = Vec::with_capacity(2);
    let mut slice_buffers: Vec<VaBufferId> = Vec::with_capacity(slices.len() * 2);
    // A picture that was BEGUN must be ended even if a step in between failed, or
    // the context stays mid-picture and every later `vaBeginPicture` fails on a
    // stream that was otherwise recoverable. libavcodec's VAAPI path has the same
    // `fail_with_picture` label for the same reason.
    let mut begun = false;
    // Every buffer created below must be destroyed whatever happens next — libva
    // does not reclaim them at `vaEndPicture` (see `Display::destroy_buffers`).
    let result = (|| -> Result<()> {
        params.push(
            d.create_buffer(
                s.context,
                pf_vaadec::va::VA_PICTURE_PARAMETER_BUFFER_TYPE,
                pic.1,
                1,
                pic.0,
            )
            .context("picture parameter buffer")?,
        );
        if let Some((ptr, size)) = iq {
            params.push(
                d.create_buffer(
                    s.context,
                    pf_vaadec::va::VA_IQ_MATRIX_BUFFER_TYPE,
                    size,
                    1,
                    ptr,
                )
                .context("IQ matrix buffer")?,
            );
        }
        for (n, pair) in slices.iter().enumerate() {
            let range = pair.data.clone();
            let data = au.get(range.clone()).ok_or_else(|| {
                anyhow!(
                    "slice {n}: range {range:?} is outside a {}-byte access unit",
                    au.len()
                )
            })?;
            if pair.records == 0 {
                bail!("slice {n}: a parameter buffer with no records");
            }
            slice_buffers.push(
                d.create_buffer(
                    s.context,
                    pf_vaadec::va::VA_SLICE_PARAMETER_BUFFER_TYPE,
                    pair.record_size,
                    pair.records,
                    pair.params,
                )
                .with_context(|| format!("slice {n} parameter buffer"))?,
            );
            slice_buffers.push(
                d.create_buffer(
                    s.context,
                    pf_vaadec::va::VA_SLICE_DATA_BUFFER_TYPE,
                    data.len(),
                    1,
                    data.as_ptr().cast::<c_void>(),
                )
                .with_context(|| format!("slice {n} data buffer"))?,
            );
        }

        // SAFETY: a live display, context and target surface; both buffer arrays are
        // locals that outlive their calls and their counts match their lengths.
        unsafe {
            d.va.check(
                "vaBeginPicture",
                (d.va.begin_picture)(d.display, s.context, target),
            )?;
            begun = true;
            d.va.check(
                "vaRenderPicture(parameters)",
                (d.va.render_picture)(
                    d.display,
                    s.context,
                    params.as_mut_ptr(),
                    params.len() as c_int,
                ),
            )?;
            d.va.check(
                "vaRenderPicture(slices)",
                (d.va.render_picture)(
                    d.display,
                    s.context,
                    slice_buffers.as_mut_ptr(),
                    slice_buffers.len() as c_int,
                ),
            )?;
            begun = false;
            d.va.check("vaEndPicture", (d.va.end_picture)(d.display, s.context))?;
        }
        Ok(())
    })();
    if begun {
        // SAFETY: a live display and context with a picture open; the status is
        // deliberately discarded — the real failure is `result`, and reporting this
        // one would replace the cause with its consequence.
        unsafe { (d.va.end_picture)(d.display, s.context) };
    }
    d.destroy_buffers(&params);
    d.destroy_buffers(&slice_buffers);
    result
}

/// Claim every picture this access unit displays and retire everything it displaced —
/// the PURE half of [`finish`], and the half a test can drive without a device.
///
/// Returns the claimed pictures **in display order**, each carrying the facts recorded
/// when it decoded ([`PictureFacts`]). A claimed picture is no longer in `pending`, so
/// until the caller either ships it (which marks its surface `held`) or drops it, the
/// only thing keeping its surface off the free list is a DPB slot it may no longer
/// have — which is why claiming and shipping happen in one breath.
///
/// Display order, not decode order. `plan.dpb.outputs` is what the planner says is
/// ready to be shown and in what order, and the surface for each is looked up by
/// `PicId` — so a reordering stream presents correctly rather than in the order the
/// pictures happened to decode. (The native D3D11VA rung does present in decode
/// order; that is a known finding on a rung that blits its output away, and there
/// was no reason to inherit it here where the display-order queue costs a lookup.)
///
/// ⚠ **Every output, not the last one.** Until 2026-08-07 this took `outputs.last()`
/// and RETIRED the rest unshown — "newest wins", borrowed from the FFmpeg VAAPI rung's
/// receive loop, where it is a statement about a live stream that has already fallen
/// behind rather than about a decoder's own reorder buffer. Applied here it discarded
/// pictures nobody had yet had the chance to fall behind on: a bump is how a reordering
/// stream delivers, and an IDR draining a full DPB bumps the whole buffer at once. It
/// cost the vendored H.264 vector 18 frames at three access units. The caller queues
/// what it cannot hand over at once ([`NativeVaapiDecoder::deliverable`]); dropping is
/// that queue's decision to make, at its bound, with a counter and a log line.
///
/// The retirement rule is `pf_vkdecode`'s `settle_dpb`, reimplemented here over this
/// rung's flat pending list rather than reasoned out again, because both halves of it
/// are easy to get wrong:
///
/// * **`removed` retires a pending picture too.** A picture can leave the DPB without
///   ever being output (`no_output_of_prior_pics` at an IDR is the everyday case), and
///   a pending list that only shrinks on OUTPUT keeps its surface off the free list
///   for the rest of the session — a slow, silent walk into pool exhaustion.
/// * **An output naming no pending picture is a TRACE, not an error.** Ids planned
///   before this decoder existed, or dropped across a session rebuild, are
///   display-order gaps.
///
/// OUTPUTS FIRST, and they are taken out before anything else runs: a picture is
/// normally output and removed by the SAME access unit — that is what bumping is — so
/// retiring `removed` before claiming would discard the very pictures about to be
/// displayed, on essentially every access unit.
fn settle(s: &mut Session, outputs: &[u64], removed: &[u64]) -> Vec<PendingPicture> {
    let mut claimed = Vec::with_capacity(outputs.len());
    for id in outputs {
        match s.pending.iter().position(|p| p.id == *id) {
            Some(index) => claimed.push(s.pending.remove(index)),
            None => tracing::trace!(id, "output id without a pending picture"),
        }
    }
    // Whatever left the DPB is retired from the pending list whether or not it was
    // ever output. Its SURFACE only becomes free if nothing else holds it — a
    // reference still bound to a slot, or a frame the consumer has, stays put.
    for id in removed {
        s.pending.retain(|p| p.id != *id);
    }
    claimed
}

/// Export one claimed picture as the dmabuf frame the presenter imports, and take the
/// consumer's hold on its surface.
///
/// Split out of [`finish`] so the flush path ships by exactly the same walk rather than
/// by a second one written to match.
fn ship(
    d: &Display,
    s: &mut Session,
    picture: PendingPicture,
    tx: &mpsc::Sender<VaRelease>,
) -> Result<DmabufFrame> {
    let surface_index = picture.surface;
    let surface = s.surfaces[surface_index];

    // OWNED from here. `export` wraps the descriptor's fds the moment the call
    // succeeds, so every refusal below closes them by dropping rather than by
    // remembering to — an earlier draft leaked one fd per refused frame.
    let (exported, fds) = export(d, surface)?;
    if exported.fourcc != s.fourcc {
        // The pool was created with an explicit pixel format; a surface exporting a
        // different one means the driver silently substituted, and the consumer
        // would import the wrong layout.
        bail!(
            "surface exported fourcc {:#010x}, the pool was created as {:#010x}",
            exported.fourcc,
            s.fourcc
        );
    }
    if exported.planes.len() < 2 {
        bail!(
            "a two-plane surface exported {} plane(s) — the chroma is missing",
            exported.planes.len()
        );
    }

    s.held[surface_index] = true;
    let planes = exported
        .planes
        .iter()
        .map(|p| DmabufPlane {
            fd: p.fd,
            offset: p.offset,
            stride: p.stride,
        })
        .collect();
    Ok(DmabufFrame {
        // The DISPLAY region THIS picture asked for. The surface is allocated at the
        // coded size and is taller/wider than the picture; handing over the coded size
        // would show the codec's granule padding.
        width: picture.facts.display.0,
        height: picture.facts.display.1,
        fourcc: exported.fourcc,
        modifier: exported.modifier,
        planes,
        color: picture.facts.color,
        keyframe: picture.facts.keyframe,
        guard: DrmFrameGuard(VaFrameGuard {
            _fds: fds,
            tx: tx.clone(),
            release: VaRelease {
                surface: surface_index,
                generation: s.generation,
            },
        }),
    })
}

/// Turn this access unit's OUTPUT list into shipped frames, in display order.
///
/// [`settle`] does the ledger, [`ship`] does the export; this is the two together plus
/// the concealment rule that decides whether anything is shown at all.
///
/// A refusal part-way through ships nothing: the frames already exported are dropped by
/// the `?`, and their guards close the fds and hand the surfaces straight back. The
/// pictures not yet reached are dropped too — [`settle`] already took them out of
/// `pending`, so nothing claims their surfaces and they return to the free list on the
/// spot. Which is the rule every rung in this program keeps: nothing from a refused
/// access unit reaches the screen.
fn finish(
    d: &Display,
    s: &mut Session,
    outputs: &[u64],
    removed: &[u64],
    damaged: bool,
    recovery_request: &mut bool,
    tx: &mpsc::Sender<VaRelease>,
) -> Result<Vec<DmabufFrame>> {
    let claimed = settle(s, outputs, removed);
    // A concealed picture is not shown: it was decoded from a substitute reference,
    // so shipping it paints the substitution on screen. Nothing this AU output is
    // shown, the pump is asked to re-anchor, and the caller records the damage. The
    // claimed pictures simply drop here — never exported, never held, so their
    // surfaces are free the moment this returns.
    if damaged {
        *recovery_request = true;
        return Ok(Vec::new());
    }
    let mut frames = Vec::with_capacity(claimed.len());
    for picture in claimed {
        frames.push(ship(d, s, picture, tx)?);
    }
    Ok(frames)
}

/// Wait for the decode and export the surface as DRM-PRIME dmabufs.
///
/// The `vaSyncSurface` is what makes the hand-off safe: VAAPI exposes no fence to
/// the importer, so the accepted contract on this path — and what libavcodec's own
/// VAAPI→DRM_PRIME mapping does — is to sync before the fds leave. It is a blocking
/// wait on the pump thread, which is worth naming: at 60 fps against decodes of a
/// millisecond or two it is slack, and the alternative is handing the presenter a
/// surface the GPU has not finished writing.
///
/// Returns the flattened surface AND the fds it owns, together — so that from the
/// instant the export succeeds those fds are RAII-owned and every later refusal
/// closes them by dropping. `ExportedSurface::planes` still carries the raw fds,
/// borrowed from these: several planes routinely name one object, and each object's
/// fd must be closed exactly once.
fn export(d: &Display, surface: VaSurfaceId) -> Result<(pf_vaadec::ExportedSurface, Vec<OwnedFd>)> {
    // SAFETY: a live display and a surface from its own pool.
    d.va.check("vaSyncSurface", unsafe {
        (d.va.sync_surface)(d.display, surface)
    })?;

    let mut desc = pf_vaadec::VaDrmPrimeSurfaceDescriptor::zeroed();
    // SAFETY: a live display and surface; `desc` is a local of exactly the layout
    // `VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2` writes (measured by
    // `pf-vaadec/layout-probe.c` and compile-asserted), and it outlives the call.
    d.va.check("vaExportSurfaceHandle", unsafe {
        (d.va.export_surface_handle)(
            d.display,
            surface,
            VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2,
            pf_vaadec::VA_EXPORT_SURFACE_SEPARATE_LAYERS | pf_vaadec::VA_EXPORT_SURFACE_READ_ONLY,
            (&mut desc as *mut pf_vaadec::VaDrmPrimeSurfaceDescriptor).cast::<c_void>(),
        )
    })?;

    match pf_vaadec::flatten(&desc) {
        Ok(exported) => {
            let fds = exported
                .object_fds
                .iter()
                // SAFETY: each fd came out of a successful `vaExportSurfaceHandle`
                // and is owned by this process exactly once. `flatten` lists one per
                // OBJECT, so no fd is wrapped twice even where planes share it.
                .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
                .collect();
            Ok((exported, fds))
        }
        Err(e) => {
            // The export SUCCEEDED, so its fds belong to this process even though the
            // descriptor cannot be read as a surface. Every writable slot is swept
            // rather than the first `num_objects` — a refusal for a bogus
            // `num_objects` is exactly the case where that count cannot be trusted to
            // bound anything.
            for object in &desc.objects {
                if object.fd >= 0 {
                    // SAFETY: an fd this process owns from the successful export;
                    // wrapping it in an `OwnedFd` that immediately drops closes it once.
                    drop(unsafe { OwnedFd::from_raw_fd(object.fd) });
                }
            }
            Err(anyhow!("{e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session whose libva handles are never used — every field exercised below is
    /// plain bookkeeping, which is exactly why this rule can be tested at all without
    /// a GPU. The pool is deliberately small so an exhausted free list is reachable.
    fn session(surfaces: usize, slots: usize) -> Session {
        Session {
            shape: StreamShape {
                coded_width: 64,
                coded_height: 64,
                display_width: 64,
                display_height: 64,
                max_dpb_frames: slots - 1,
                chroma_format_idc: 1,
                bit_depth: 8,
            },
            config: VA_INVALID_ID,
            context: VA_INVALID_ID,
            surfaces: (0..surfaces as u32).map(|i| 0x100 + i).collect(),
            held: vec![false; surfaces],
            slot_surface: vec![None; slots],
            pending: Vec::new(),
            slots: pf_vaadec::SlotMap::new(slots - 1),
            fourcc: pf_vaadec::VA_FOURCC_NV12,
            generation: 1,
        }
    }

    /// Facts a test does not care about. Everything that DOES care about them builds
    /// its own, so a shared default can never be what makes an assertion pass.
    const PLAIN: PictureFacts = PictureFacts {
        keyframe: false,
        color: ColorDesc {
            primaries: 1,
            transfer: 1,
            matrix: 1,
            full_range: false,
        },
        display: (64, 64),
    };

    fn pending(id: u64, surface: usize) -> PendingPicture {
        PendingPicture {
            id,
            surface,
            facts: PLAIN,
        }
    }

    /// The whole rule, in one test: a surface is free only when NOTHING claims it,
    /// and the three claims end at different moments.
    #[test]
    fn a_surface_is_free_only_when_no_slot_no_output_and_no_consumer_claims_it() {
        let mut s = session(4, 3);
        assert_eq!(
            s.free_surface(),
            Some(0),
            "a fresh pool starts at the front"
        );

        // 0: a live DPB reference. 1: decoded, still owing an output. 2: on screen —
        // or waiting in the deliverable queue, which is the same claim (see
        // [`Session::free_surface`]).
        s.slot_surface[0] = Some(0);
        s.pending.push(pending(7, 1));
        s.held[2] = true;
        assert_eq!(
            s.free_surface(),
            Some(3),
            "the first three are each claimed a different way"
        );

        // Losing ONE claim is not enough when another still stands.
        s.held[3] = true;
        s.slot_surface[1] = Some(1);
        assert_eq!(
            s.free_surface(),
            None,
            "an exhausted pool must say so rather than hand out a claimed surface"
        );

        // Surface 1 is both slot-bound and pending: releasing only the output keeps
        // it out, and only when the slot goes too does it come back.
        s.pending.clear();
        assert_eq!(s.free_surface(), None);
        s.slot_surface[1] = None;
        assert_eq!(s.free_surface(), Some(1));
    }

    /// The consumer's release is what ends the third claim — and it must be matched
    /// to the generation that issued it, or a renegotiation hands a live surface out.
    #[test]
    fn a_release_from_a_retired_pool_never_frees_a_surface_in_the_new_one() {
        let mut s = session(4, 3);
        s.held[2] = true;
        let (tx, rx) = mpsc::channel();
        let mut stale = 0u64;

        // A token from the pool that was retired before this one. Surface index 2
        // exists in BOTH pools, which is what makes this dangerous: the index is
        // valid, and only the generation says it means a different surface.
        tx.send(VaRelease {
            surface: 2,
            generation: 0,
        })
        .expect("the receiver is alive");
        drain_releases_into(&rx, Some(&mut s), &mut stale);
        assert!(
            s.held[2],
            "a stale generation must not clear a hold in the CURRENT pool"
        );
        assert_eq!(stale, 1, "and it must be counted, not silent");

        // The matching generation does free it.
        tx.send(VaRelease {
            surface: 2,
            generation: 1,
        })
        .expect("the receiver is alive");
        drain_releases_into(&rx, Some(&mut s), &mut stale);
        assert!(!s.held[2]);
        assert_eq!(stale, 1);

        // An index the pool does not have is counted, never a panic.
        tx.send(VaRelease {
            surface: 99,
            generation: 1,
        })
        .expect("the receiver is alive");
        drain_releases_into(&rx, Some(&mut s), &mut stale);
        assert_eq!(stale, 2);
    }

    /// The bindings follow the ledger: a slot the planner released binds nothing,
    /// and the surface it held is only free if nothing else claims it.
    #[test]
    fn syncing_bindings_drops_the_slots_the_ledger_no_longer_holds() {
        let mut s = session(4, 3);
        s.slot_surface[0] = Some(0);
        s.slot_surface[1] = Some(1);
        s.slots.assign(11).expect("a free slot");
        s.sync_slot_bindings();
        assert_eq!(
            s.slot_surface,
            vec![Some(0), None, None],
            "slot 0 is held by picture 11; slot 1's picture is gone"
        );
    }

    /// The decode target is never a surface the reference table names — swept over
    /// every binding state a small pool can be in.
    ///
    /// This rung's exemption from the aliasing defect the D3D11VA and Vulkan rungs had
    /// to defer their way out of (module docs), stated as the one thing it actually
    /// rests on. `pf-vaadec` proves the conversion can only name surfaces out of the
    /// table it is handed; this proves the table and the target cannot overlap.
    ///
    /// Swept rather than exemplified because the claim is structural — a free surface
    /// is by definition one no slot binds, and the table is exactly what the slots bind
    /// — so it should hold in states an ordinary run never reaches, and a sweep is what
    /// says so. The `held` and `pending` masks are varied too even though they can only
    /// ever REMOVE candidates from the free list: a future claim that could add one
    /// back is exactly what this would catch.
    #[test]
    fn the_decode_target_can_never_be_a_surface_the_reference_table_names() {
        const SURFACES: usize = 4;
        const SLOTS: usize = 3;
        let choices: Vec<Option<usize>> = std::iter::once(None)
            .chain((0..SURFACES).map(Some))
            .collect();

        let (mut states, mut with_a_target, mut exhausted) = (0usize, 0usize, 0usize);
        for a in &choices {
            for b in &choices {
                for c in &choices {
                    let bound = [*a, *b, *c];
                    // Two slots binding ONE surface is not a state the pool can reach —
                    // `bind_setup` only ever binds a surface nothing else claims — and
                    // asserting about it would be asserting about a defect elsewhere.
                    let mut distinct: Vec<usize> = bound.iter().flatten().copied().collect();
                    let claimed = distinct.len();
                    distinct.sort_unstable();
                    distinct.dedup();
                    if distinct.len() != claimed {
                        continue;
                    }
                    for held_mask in 0..(1u32 << SURFACES) {
                        for pending_mask in 0..(1u32 << SURFACES) {
                            let mut s = session(SURFACES, SLOTS);
                            s.slot_surface = bound.to_vec();
                            s.held = (0..SURFACES).map(|i| held_mask >> i & 1 == 1).collect();
                            s.pending = (0..SURFACES)
                                .filter(|i| pending_mask >> i & 1 == 1)
                                .map(|i| pending(100 + i as u64, i))
                                .collect();
                            states += 1;

                            let Some((index, target, table)) = s.acquire_target() else {
                                exhausted += 1;
                                continue;
                            };
                            with_a_target += 1;
                            assert_eq!(
                                target, s.surfaces[index],
                                "the target must be the pool's surface at the index it \
                                 returned, or the caller binds one and submits another"
                            );
                            assert_eq!(table.len(), SLOTS, "one table entry per slot");
                            assert!(
                                !table.contains(&target),
                                "bindings {bound:?}, held {held_mask:#06b}, pending \
                                 {pending_mask:#06b}: the decode target {target:#x} is \
                                 in the reference table {table:x?} — every submission \
                                 built from that pair decodes into a surface it may be \
                                 predicting from"
                            );
                        }
                    }
                }
            }
        }
        // The sweep has to reach both answers, or it is asserting about one branch.
        assert!(states > 1000, "only {states} states swept");
        assert!(with_a_target > 0 && exhausted > 0);
    }

    /// The order the rung must NOT be written in, and the reason
    /// [`Session::acquire_target`] hands the target and the table back together.
    ///
    /// The exemption above is not a property of the pool alone: it needs the target and
    /// the table to come from ONE snapshot. Split them and this rung acquires the
    /// D3D11VA/Vulkan defect exactly — because the table must be the PRE-removal one
    /// (a reference an access unit names can be a picture the same access unit evicts,
    /// which on a punktfunk host's own low-delay H.264 is 117 access units in 120),
    /// while a free list consulted after those removals offers precisely the displaced
    /// picture's surface.
    #[test]
    fn taking_the_free_surface_after_the_removals_would_hand_out_a_referenced_surface() {
        let mut s = session(4, 3);

        // Two decoded reference pictures, each in its own surface, both already
        // displayed and returned by the presenter — so only the SLOT binding keeps
        // their surfaces off the free list. That is the steady state of a low-delay
        // stream, where a picture is output by its own access unit and evicted by the
        // sliding window several units later.
        s.slots.assign(11).expect("a free slot");
        bind_setup(&mut s, Some(11), Some(0), PLAIN);
        s.slots.assign(12).expect("a free slot");
        bind_setup(&mut s, Some(12), Some(1), PLAIN);
        s.pending.clear();

        // What the conversion resolves its references through, taken BEFORE this access
        // unit's removals — which is not a choice, it is where the references are.
        let table = s.surface_table();
        assert!(
            table.contains(&s.surfaces[0]),
            "picture 11's surface must still be a resolvable reference"
        );

        // The order the rung is written in: one snapshot, and the target cannot be in
        // the table it came with.
        let (_, target, same_table) = s.acquire_target().expect("the pool has spares");
        assert_eq!(
            same_table, table,
            "acquire_target must not re-derive the table"
        );
        assert!(!table.contains(&target));

        // The defect: the conversion applies the removal, the bindings follow it, and
        // only THEN is the free list consulted.
        s.slots.release(11);
        s.sync_slot_bindings();
        let late = s.free_surface().expect("the pool has spares");
        assert_eq!(
            s.surfaces[late], table[0],
            "the late free list offers the surface of the picture this access unit just \
             displaced, and the pre-removal table still names it as a reference — \
             decode into that and the driver predicts from the picture it is writing"
        );
    }

    /// A picture the conversion REFUSED binds no surface — so nothing can show it and
    /// nothing can predict from it.
    ///
    /// Both halves matter and they fail differently. The AV1 conversion assigns its
    /// ledger slot before the tile walk, so a refusal leaves a slot re-assigned to a
    /// picture that never decoded; leaving the slot's PREVIOUS binding in place would
    /// hand the next frame a real, decoded, WRONG picture, which no later check could
    /// notice. And a `pending` entry for it would let a later `show_existing_frame`
    /// claim the surface and ship it — a surface the driver never wrote, which is
    /// uninitialised video memory rather than a stale frame.
    #[test]
    fn a_refused_picture_binds_nothing_and_can_never_be_exported() {
        let mut s = session(4, 3);

        // Picture 11 decoded into surface 0 and took slot 0.
        s.slots.assign(11).expect("a free slot");
        bind_setup(&mut s, Some(11), Some(0), PLAIN);
        assert_eq!(s.slot_surface[0], Some(0));
        assert_eq!(s.surface_table()[0], s.surfaces[0]);
        assert_eq!(s.pending, vec![pending(11, 0)]);

        // Picture 12's access unit lost its tile groups. The conversion released 11,
        // handed 12 the slot it just gave back — the routine case, not a contrived one
        // — and then refused.
        s.slots.release(11);
        assert_eq!(s.slots.assign(12).expect("the slot 11 gave back"), 0);
        bind_setup(&mut s, Some(12), None, PLAIN);

        assert_eq!(
            s.slot_surface[0], None,
            "the slot must not keep picture 11's surface: picture 12 never decoded, \
             and a reference to 12 that reads 11 is a wrong picture, not a missing one"
        );
        assert_eq!(
            s.surface_table()[0],
            VA_INVALID_ID,
            "and the table the conversion reads must say so, so it can substitute"
        );
        assert!(
            !s.pending.iter().any(|p| p.id == 12),
            "an undecoded picture owes no output — a pending entry is what would let \
             a later show_existing_frame export a surface the driver never wrote"
        );

        // The slot is still LIVE in the ledger, which is the whole point of the
        // conversion mutating before it refuses: the next frame resolves picture 12
        // rather than hard-erroring on it.
        assert_eq!(s.slots.slot_of(12), Some(0));
    }

    /// **Every** picture an access unit displays is claimed, in the planner's display
    /// order — the defect this rung carried until 2026-08-07, with the behaviour it
    /// replaced written out beside it.
    ///
    /// [`settle`] is the pure half of [`finish`] precisely so this can be asserted with
    /// no libva, no device and no surfaces: it is a walk over a list.
    #[test]
    fn settle_claims_every_output_in_display_order_not_only_the_last() {
        let mut s = session(8, 5);
        // Four pictures decoded and buffered for reorder, each in its own surface —
        // the state a reordering stream is in when an IDR drains the buffer.
        for (index, id) in [11u64, 12, 13, 14].iter().enumerate() {
            s.pending.push(pending(*id, index));
        }
        // Display order 13, 11, 14, 12: deliberately neither decode order nor sorted,
        // because the planner's list IS the display order and this rung must present
        // in it rather than re-derive one.
        let outputs = [13u64, 11, 14, 12];
        let claimed = settle(&mut s, &outputs, &outputs);

        assert_eq!(
            claimed.iter().map(|p| p.id).collect::<Vec<_>>(),
            outputs,
            "every bumped picture must come back, in the order the planner listed them"
        );
        assert_eq!(
            claimed.iter().map(|p| p.surface).collect::<Vec<_>>(),
            vec![2, 0, 3, 1],
            "and each must resolve to ITS OWN surface, not to its position in the list"
        );
        assert!(
            s.pending.is_empty(),
            "a claimed picture no longer owes an output"
        );

        // ⚠ The counterfactual. What this used to do, in one line, run against the same
        // access unit: ship `outputs.last()` and retire the other three unshown.
        let old_rule: Vec<u64> = outputs.last().copied().into_iter().collect();
        assert_eq!(old_rule, vec![12]);
        assert_eq!(
            claimed.len() - old_rule.len(),
            3,
            "the old rule dropped three of these four pictures — on the vendored H.264 \
             vector that is 18 frames at three access units, and nothing counted them"
        );
    }

    /// The two retirement rules, which are the reason a pool sized for a stream does
    /// not walk into exhaustion anyway.
    #[test]
    fn settle_retires_what_left_the_dpb_unshown_and_traces_an_output_it_cannot_place() {
        let mut s = session(4, 3);
        s.pending.push(pending(11, 0));
        s.pending.push(pending(12, 1));

        // Picture 12 leaves the DPB without ever being output — `no_output_of_prior_pics`
        // at an IDR, the everyday case. A pending list that only shrank on OUTPUT would
        // hold its surface for the rest of the session.
        let claimed = settle(&mut s, &[11], &[11, 12]);
        assert_eq!(claimed.iter().map(|p| p.id).collect::<Vec<_>>(), vec![11]);
        assert!(s.pending.is_empty(), "12 was retired unshown");

        // An output naming no pending picture is a display-order gap, not an error:
        // ids planned before this decoder existed, or dropped across a rebuild.
        assert!(settle(&mut s, &[99], &[]).is_empty());
    }

    /// A displayed picture carries **its own** facts, not those of whichever access
    /// unit happens to bump it out.
    ///
    /// All three fields fail differently and all three were wrong: `keyframe` is the
    /// pump's post-loss re-anchor signal, `color` decides whether PQ content is drawn
    /// as BT.709, and `display` is AV1's per-frame render region.
    #[test]
    fn a_displayed_picture_carries_its_own_facts_not_its_display_units() {
        /// What the rung stamped until 2026-08-07: the ACCESS UNIT's flag, whatever
        /// picture the bump happened to display.
        fn old_label(bumping_au_is_idr: bool) -> bool {
            bumping_au_is_idr
        }

        let mut s = session(4, 3);
        let idr = PictureFacts {
            keyframe: true,
            color: ColorDesc {
                primaries: 9,
                transfer: 16,
                matrix: 9,
                full_range: false,
            },
            display: (1920, 1080),
        };
        let trail = PictureFacts {
            keyframe: false,
            color: ColorDesc {
                primaries: 1,
                transfer: 1,
                matrix: 1,
                full_range: false,
            },
            display: (1280, 720),
        };
        s.pending.push(PendingPicture {
            id: 11,
            surface: 0,
            facts: idr,
        });
        s.pending.push(PendingPicture {
            id: 12,
            surface: 1,
            facts: trail,
        });

        let claimed = settle(&mut s, &[11, 12], &[11, 12]);
        assert_eq!(claimed[0].facts, idr);
        assert_eq!(claimed[1].facts, trail);

        // ⚠ The counterfactual, and it fails BOTH ways round.
        assert_ne!(
            old_label(false),
            claimed[0].facts.keyframe,
            "the IDR is bumped out by an ordinary TRAILING access unit several units \
             later, so the old rule flagged the pump's one re-anchor frame as not a \
             keyframe — measured on all three hardware legs' first delivered frame"
        );
        assert_ne!(
            old_label(true),
            claimed[1].facts.keyframe,
            "and the access unit that DRAINS the DPB at a later IDR flagged every old \
             trailing picture draining with it as a keyframe — a re-anchor on a frame \
             that is not one"
        );
        assert_ne!(
            claimed[0].facts.color, claimed[1].facts.color,
            "the same access unit displays pictures decoded under different SPS/VUIs \
             when the host switches an HDR desktop to PQ in-band"
        );
        assert_ne!(
            claimed[0].facts.display, claimed[1].facts.display,
            "and AV1's render region is a per-FRAME value, so a queued frame shown two \
             units later would be cropped to whatever the newest frame asked for"
        );
    }

    /// A frame with no fds — every field the queue's bound cares about, and nothing
    /// that needs a device. Its guard is real, so dropping it really does release.
    fn queued_frame(tx: &mpsc::Sender<VaRelease>, surface: usize) -> DmabufFrame {
        DmabufFrame {
            width: 64,
            height: 64,
            fourcc: pf_vaadec::VA_FOURCC_NV12,
            modifier: 0,
            planes: Vec::new(),
            color: PLAIN.color,
            keyframe: false,
            guard: DrmFrameGuard(VaFrameGuard {
                _fds: Vec::new(),
                tx: tx.clone(),
                release: VaRelease {
                    surface,
                    generation: 1,
                },
            }),
        }
    }

    /// The queue drops its OLDEST rather than pinning surfaces forever — and a dropped
    /// frame's surface really does come back.
    ///
    /// The second half is what makes this a surface-lifetime test rather than a
    /// bookkeeping one: every frame the queue holds is a `held` surface, so a bound
    /// that dropped frames without releasing them would trade one leak for another.
    #[test]
    fn the_deliverable_queue_drops_its_oldest_and_frees_the_surface_it_held() {
        let (tx, rx) = mpsc::channel();
        let mut s = session(8, 5);
        let mut queue: std::collections::VecDeque<DmabufFrame> =
            (0..5).map(|i| queued_frame(&tx, i)).collect();
        for i in 0..5 {
            s.held[i] = true;
        }

        let dropped = trim_deliverable(&mut queue, 3);
        assert_eq!(
            dropped
                .iter()
                .map(|f| f.guard.0.release.surface)
                .collect::<Vec<_>>(),
            vec![0, 1],
            "the OLDEST two go: dropping the newest would keep the stalest picture and \
             present the stream in ever-lagging order"
        );
        assert_eq!(
            queue
                .iter()
                .map(|f| f.guard.0.release.surface)
                .collect::<Vec<_>>(),
            vec![2, 3, 4],
            "and what survives keeps display order"
        );

        // The surfaces come back only when the dropped frames actually drop.
        let mut stale = 0u64;
        drain_releases_into(&rx, Some(&mut s), &mut stale);
        assert!(
            s.held[0] && s.held[1],
            "a frame still owned holds its surface — the trim returns them so the \
             caller can count them, and the release is the drop"
        );
        drop(dropped);
        drain_releases_into(&rx, Some(&mut s), &mut stale);
        assert!(
            !s.held[0] && !s.held[1],
            "dropping a trimmed frame returns its surface by exactly the path a \
             presented frame takes"
        );
        assert_eq!(stale, 0, "and none of it is a stale-generation token");

        // Idempotent, and a bound of 0 drains rather than loops.
        assert!(trim_deliverable(&mut queue, 3).is_empty());
        assert_eq!(trim_deliverable(&mut queue, 0).len(), 3);
        assert!(trim_deliverable(&mut queue, 0).is_empty());
    }

    /// A conformance window with a non-zero ORIGIN is refused, not cropped from the
    /// wrong corner: nothing downstream carries an origin.
    #[test]
    fn a_non_zero_crop_origin_is_refused() {
        let ok = shape_of(
            1920,
            1088,
            pf_vaadec::DisplayCrop {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            4,
            1,
            8,
        )
        .expect("the ordinary 1088-coded 1080 picture");
        assert_eq!((ok.display_width, ok.display_height), (1920, 1080));
        assert_eq!((ok.coded_width, ok.coded_height), (1920, 1088));

        assert!(shape_of(
            1920,
            1088,
            pf_vaadec::DisplayCrop {
                x: 8,
                y: 0,
                width: 1912,
                height: 1080,
            },
            4,
            1,
            8,
        )
        .is_err());
    }

    /// One synthetic AV1 plan: a sequence that permits `max` and a frame that codes
    /// `frame`, so the two can be told apart.
    fn av1_plan(max: (u16, u16), frame: (u32, u32), render: (u32, u32)) -> pf_vaadec::AuPlanAv1 {
        let sequence = pf_vaadec::ParsedSequenceHeaderAv1 {
            max_frame_width_minus_1: max.0 - 1,
            max_frame_height_minus_1: max.1 - 1,
            ..Default::default()
        };
        pf_vaadec::AuPlanAv1 {
            picture: pf_vaadec::PicturePlanAv1 {
                frame_type: pf_vaadec::FrameTypeAv1::KeyFrame,
                is_key: true,
                // Vacuously true for a key frame: it predicts from nothing. This fixture
                // exists to exercise the SIZING path (sequence max vs coded vs render), so
                // the clean bit is incidental here — but it must state the honest value,
                // because `false` is the answer that withholds a re-anchor.
                references_clean: true,
                show_frame: true,
                showable_frame: false,
                order_hint: 0,
                upscaled_width: frame.0,
                frame_width: frame.0,
                frame_height: frame.1,
                render_width: render.0,
                render_height: render.1,
                bit_depth: 8,
                chroma_format_idc: 1,
                colour: pf_vaadec::ColourDescription {
                    colour_primaries: 1,
                    transfer_characteristics: 1,
                    matrix_coefficients: 1,
                    video_full_range: false,
                },
            },
            tiles: Vec::new(),
            refs: [None; 7],
            dpb: pf_vaadec::DpbUpdateAv1::default(),
            dpb_refs: Vec::new(),
            warnings: Vec::new(),
            sequence: std::rc::Rc::new(sequence),
            header: std::rc::Rc::new(pf_vaadec::ParsedFrameHeaderAv1::default()),
        }
    }

    /// An AV1 session is sized from the SEQUENCE, never from the frame — and its DPB
    /// depth is the codec's constant.
    ///
    /// Both halves are the difference between a stream that survives a mid-GOP resize
    /// and one that rebuilds its pool, drops every reference and conceals its way back
    /// to a keyframe. AV1 permits a frame to code any size up to the sequence maximum
    /// with no key frame in sight, so a shape derived from the frame changes when
    /// nothing renegotiated.
    #[test]
    fn an_av1_session_is_sized_from_the_sequence_maximum_not_the_frame() {
        let big = shape_of_av1(&av1_plan((1920, 1080), (1920, 1080), (1920, 1080)));
        assert_eq!((big.coded_width, big.coded_height), (1920, 1080));
        assert_eq!(
            big.max_dpb_frames, 8,
            "NUM_REF_FRAMES, not a stream property"
        );

        // The same sequence, a frame coded smaller and shown smaller still. Neither
        // may move the shape, or this is a renegotiation.
        let small = shape_of_av1(&av1_plan((1920, 1080), (1280, 720), (960, 540)));
        assert_eq!(
            small, big,
            "a frame that resized itself must not rebuild the session"
        );

        // A genuinely different sequence does move it.
        let other = shape_of_av1(&av1_plan((1280, 720), (1280, 720), (1280, 720)));
        assert_ne!(other, big);
    }

    /// The render size reaches the presenter CLAMPED to the decoded picture.
    ///
    /// AV1 5.9.6 puts no upper bound on the render size, so a stream may legally ask
    /// to be shown at more than it coded; handing that to the presenter as a crop
    /// would address rows the surface does not have. This restates the clamp in
    /// `frame_av1`, which cannot itself be reached without a device.
    #[test]
    fn an_oversized_render_region_is_clamped_to_the_decoded_picture() {
        let plan = av1_plan((1920, 1080), (1280, 720), (4096, 4096));
        let display = (
            plan.picture.render_width.min(plan.picture.upscaled_width),
            plan.picture.render_height.min(plan.picture.frame_height),
        );
        assert_eq!(display, (1280, 720));

        let ordinary = av1_plan((1920, 1080), (1920, 1088), (1920, 1080));
        let display = (
            ordinary
                .picture
                .render_width
                .min(ordinary.picture.upscaled_width),
            ordinary
                .picture
                .render_height
                .min(ordinary.picture.frame_height),
        );
        assert_eq!(display, (1920, 1080), "the ordinary crop still crops");
    }

    /// H.264 and H.265 send ONE record per parameter buffer; AV1 is the exception.
    ///
    /// `vaCreateBuffer` takes an element size and an element count, and getting the
    /// pair backwards is a driver reading `size` records of `count` bytes. This pins
    /// the side every codec but AV1 is on.
    #[test]
    fn a_slice_pair_carries_one_record_unless_av1_says_otherwise() {
        let records = [7u32, 8, 9];
        let ranges = vec![0..4, 4..8, 8..12];
        let pairs = one_record_each(&records, &ranges).expect("parallel lengths");
        assert_eq!(pairs.len(), 3);
        for pair in &pairs {
            assert_eq!(pair.records, 1);
            assert_eq!(pair.record_size, size_of::<u32>());
        }
        assert_eq!(pairs[1].data, 4..8);

        // A record without its data range REFUSES. `zip` would drop it silently and
        // submit a picture missing a slice, which decodes rather than fails.
        assert!(one_record_each(&records, &ranges[..2]).is_err());
        assert!(one_record_each(&records[..1], &ranges).is_err());
    }

    /// A shape this rung cannot decode is refused BEFORE libva is even loaded.
    ///
    /// The ordering is the point, not the refusal. M3 WP-2's review caught the
    /// opposite arrangement on the Vulkan rung: a backend that accepts a session and
    /// then refuses its first access unit has already cost the ladder its
    /// fall-through — the refusal arrives as a decode error, burns the demotion
    /// streak, and lands the session several rungs lower than it would have been.
    /// Asserting on the MESSAGE is what pins the order: this test passes on a machine
    /// with libva and on one without, and only stays passing while the profile probe
    /// comes first.
    #[test]
    fn a_shape_with_no_profile_is_refused_before_libva_is_loaded() {
        let e = NativeVaapiDecoder::new(
            pf_vaadec::Codec::H264,
            StreamFormat {
                chroma_format_idc: 3,
                bit_depth: 8,
            },
        )
        .err()
        .expect("4:4:4 H.264 has no VAAPI profile in this rung's envelope");
        let text = format!("{e:#}");
        assert!(
            text.contains("profile"),
            "the refusal must name the stream shape, not whatever libva said: {text}"
        );
    }

    /// On-glass probe: resolve every entry point against the REAL libva on this
    /// machine, then say what each render node does.
    ///
    /// This is the one thing no gate can check. `dlsym` takes a STRING: a mistyped
    /// entry point compiles, clippies and unit-tests perfectly and fails only on a
    /// machine with libva — so the 19 names are worth exercising once against a real
    /// runtime, and this test is how. It is also the honest report of a box's VAAPI
    /// situation: a node that will not initialise is a legitimate outcome (NVIDIA has
    /// no usable VAAPI driver), printed rather than failed, because the rung's claim
    /// is that such a box REFUSES CLEANLY and lets the ladder fall through.
    ///
    /// `cargo test -p pf-client-core --lib probe_this_machines_libva -- --ignored --nocapture`
    #[test]
    #[ignore = "needs a machine with a libva runtime"]
    fn probe_this_machines_libva() {
        let va = match Libva::load() {
            Ok(va) => {
                eprintln!("libva: every entry point resolved");
                va
            }
            Err(e) => {
                eprintln!("libva: NOT LOADED — {e:#}");
                eprintln!("(this is the clean-refusal path; the ladder falls through here)");
                return;
            }
        };

        let mut nodes: Vec<std::path::PathBuf> = std::fs::read_dir("/dev/dri")
            .expect("/dev/dri")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("renderD"))
            })
            .collect();
        nodes.sort();
        eprintln!("render nodes: {nodes:?}");

        let mut opened = 0;
        for node in &nodes {
            let path = node.to_string_lossy().into_owned();
            match Display::probe(&va, &path) {
                Ok((display, fd, version)) => {
                    opened += 1;
                    eprintln!("  {path}: VA-API {}.{}", version.0, version.1);
                    let d = Display {
                        va: Libva::load().expect("libva loaded once already"),
                        display,
                        node: Some(fd),
                        path: path.clone(),
                        version,
                    };
                    for (name, profile) in [
                        ("H.264 High", pf_vaadec::config::VA_PROFILE_H264_HIGH),
                        ("HEVC Main", pf_vaadec::config::VA_PROFILE_HEVC_MAIN),
                        ("HEVC Main 10", pf_vaadec::config::VA_PROFILE_HEVC_MAIN10),
                        // AV1 was MISSING from this loop until 2026-08-07, which is part
                        // of why the rung's evidence row could say "never decoded a frame"
                        // for so long without anyone noticing what had not been asked.
                        // `profile_for` maps both 8- and 10-bit AV1 4:2:0 onto Profile 0.
                        ("AV1 Profile 0", pf_vaadec::config::VA_PROFILE_AV1_PROFILE0),
                        ("AV1 Profile 1", pf_vaadec::config::VA_PROFILE_AV1_PROFILE1),
                    ] {
                        match d.require_entrypoint(profile) {
                            Ok(()) => eprintln!("    {name}: VLD decode"),
                            Err(e) => eprintln!("    {name}: no ({e})"),
                        }
                    }
                }
                Err(e) => eprintln!("  {path}: {e:#}"),
            }
        }
        eprintln!(
            "{opened} of {} node(s) initialised a VAAPI display",
            nodes.len()
        );
    }

    /// The vendored AV1 vector, as IVF: 320x240 Main 4:2:0 8-bit, 250 temporal units
    /// carrying 274 coded frames (24 units carry two, and those extras are HIDDEN —
    /// decoded, referenced, never shown), so **250 frames are displayed**. The same
    /// file `pf-vkdecode`'s Vulkan parity leg and `video_d3d11_native`'s D3D11VA leg
    /// walk, so a count that disagrees with 250 is this rung's problem, not the
    /// vector's.
    pub(super) const AV1_25FPS: &[u8] = include_bytes!(
        "../../pf-bitstream/vendor/cros-codecs/src/codec/av1/test_data/test-25fps.ivf.av1"
    );

    /// One temporal unit per IVF packet: 32 bytes of `DKIF` header, then
    /// `[u32 size][u64 pts][size bytes]`. Hand-rolled because `pf-client-core` does
    /// not depend on the vendored parser crate — the same reason and the same walk as
    /// `video_d3d11_native`'s `split_ivf`, and kept honest by the unit count asserted
    /// at the top of the test below.
    pub(super) fn split_ivf(stream: &[u8]) -> Vec<&[u8]> {
        assert_eq!(&stream[0..4], b"DKIF", "the AV1 vector must be an IVF file");
        let header = usize::from(u16::from_le_bytes([stream[6], stream[7]]));
        let mut out = Vec::new();
        let mut at = header;
        while at + 12 <= stream.len() {
            let size =
                u32::from_le_bytes(stream[at..at + 4].try_into().expect("four bytes")) as usize;
            at += 12;
            assert!(
                at + size <= stream.len(),
                "an IVF frame header claims {size} bytes past the end of the file"
            );
            out.push(&stream[at..at + size]);
            at += size;
        }
        out
    }

    /// Does this machine's VAAPI actually DECODE AV1 — the question the evidence table
    /// has answered "no hardware has ever tried" since M6.
    ///
    /// A DECODE measurement, not frame-hash parity: it asserts that every temporal unit
    /// is accepted, that the expected number of frames comes back, and that each one is
    /// a real exported surface of the right shape. It says nothing about the PIXELS.
    ///
    /// That used to be all this rung could claim — it hands out a **DRM-PRIME dmabuf**
    /// whose memory the driver tiles, so there was no CPU-readable image to hash. The
    /// `parity` module below adds one, test-only, and
    /// `parity::av1_every_delivered_frame_hashes_bit_identical_to_libavcodec` is the leg
    /// that checks the pixels. This one is kept because it is the cheaper question and
    /// it fails FIRST: a rung that stopped decoding at all should say so without
    /// waiting for 250 hashes.
    ///
    /// Fails loudly rather than skipping when the device has no AV1 entry point: it is
    /// `#[ignore]`d, so it only runs when someone deliberately points it at a box that
    /// is supposed to have one, and a silent pass there is the invisible-failure mode
    /// this whole program exists to end.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an AV1 VLD entry point"]
    fn av1_decodes_the_vendored_vector_on_this_machines_vaapi() {
        let units = split_ivf(AV1_25FPS);
        assert_eq!(
            units.len(),
            250,
            "the vendored AV1 vector is 250 temporal units"
        );

        let mut decoder = NativeVaapiDecoder::new(pf_vaadec::Codec::Av1, StreamFormat::SDR_420_8)
            .expect("this box is supposed to have a VAAPI AV1 decode entry point");
        eprintln!("VAAPI AV1 rung constructed: {}", decoder.name());

        let mut delivered = 0usize;
        let mut first: Option<(u32, u32, u32, u64)> = None;
        for (index, unit) in units.iter().enumerate() {
            match decoder.decode(unit) {
                Ok(Some(frame)) => {
                    assert!(
                        !frame.planes.is_empty(),
                        "unit {index}: a delivered frame exported no dmabuf planes"
                    );
                    if first.is_none() {
                        assert!(
                            frame.keyframe,
                            "the vector opens on a keyframe, so the first delivered \
                             frame must be flagged as one"
                        );
                        first = Some((frame.width, frame.height, frame.fourcc, frame.modifier));
                    }
                    delivered += 1;
                }
                Ok(None) => {}
                Err(e) => panic!("unit {index}: VAAPI AV1 decode failed: {e:#}"),
            }
        }
        // AV1 buffers no output between temporal units — it shows at most one frame per
        // unit and `Av1Planner` has no `flush` to call — so its tail is empty by
        // construction. Asserted rather than assumed, because the same call on the
        // H.26x legs hands back seven frames.
        assert!(
            decoder.flush().is_empty(),
            "AV1 strands nothing in the DPB: every temporal unit's shown frame is \
             delivered by the unit itself"
        );

        let (w, h, fourcc, modifier) = first.expect("not one frame came back");
        eprintln!(
            "VAAPI AV1: {delivered} frames delivered, first {w}x{h} \
             fourcc={:?} modifier={modifier:#x}",
            std::str::from_utf8(&fourcc.to_le_bytes()).unwrap_or("?")
        );
        assert_eq!((w, h), (320, 240), "the vector is 320x240");
        assert_eq!(
            delivered, 250,
            "the vector displays 250 frames (274 coded, 24 hidden)"
        );
    }

    // ---------------------------------------------------------------------
    // H.264 / H.265 — the two legs that had never decoded a frame anywhere
    // ---------------------------------------------------------------------

    /// The vendored H.264 vector: **250 access units** of 320x240 High 4:2:0 8-bit,
    /// TWO slice NALUs per picture (500 slice NALs over 250 AUs, 4 IDRs). The same
    /// file, at the same relative path, that `pf-vkdecode`'s Vulkan legs and
    /// `video_d3d11_native`'s D3D11VA leg decode — so a count that disagrees with
    /// theirs is this rung's problem rather than the vector's.
    pub(super) const H264_25FPS: &[u8] = include_bytes!(
        "../../pf-bitstream/vendor/cros-codecs/src/codec/h264/test_data/test-25fps.h264"
    );

    /// The vendored H.265 twin: 250 access units, 320x240 Main 8-bit 4:2:0, ONE slice
    /// per picture, one `IDR_N_LP` then 249 TRAIL pictures.
    pub(super) const H265_25FPS: &[u8] = include_bytes!(
        "../../pf-bitstream/vendor/cros-codecs/src/codec/h265/test_data/test-25fps.h265"
    );

    /// HEVC **Main 10**: 50 access units of 320x240 4:2:0 ten-bit, from libx265.
    ///
    /// Worth a third leg rather than a variation on the second because ten bits is a
    /// different VAAPI PROFILE (`VAProfileHEVCMain10`), a different render-target
    /// format (`VA_RT_FORMAT_YUV420_10`) and a different surface fourcc (**P010**, not
    /// NV12) — three branches of `Session::build` that no 8-bit leg reaches, on the
    /// path every HDR session takes. `finish` refuses a surface whose exported fourcc
    /// is not the one the pool was created with, so this leg is also the only thing
    /// that would catch a driver quietly handing back NV12 for a ten-bit stream.
    pub(super) const MAIN10_H265: &[u8] =
        include_bytes!("../../pf-vkdecode/tests/data/test-main10.h265");

    /// Both 8-bit vectors are 250 access units.
    const H26X_AU_COUNT: usize = 250;
    /// The Main 10 vector is 50.
    const MAIN10_AU_COUNT: usize = 50;

    /// How many frames each vector yields THROUGH THIS RUNG: **every picture it
    /// displays**, which is what the vectors contain and what the Vulkan and D3D11VA
    /// legs have always delivered.
    ///
    /// Three things have to hold together for these to be the frame counts rather than
    /// something smaller, and until 2026-08-07 none of them did:
    ///
    /// * [`settle`] claims **every** output, not `outputs.last()`. An access unit that
    ///   bumps several pictures out of the DPB — what an IDR with
    ///   `no_output_of_prior_pics_flag` clear does, and what ordinary reordering does
    ///   whenever the buffer drains — used to display the last and retire the rest.
    /// * [`NativeVaapiDecoder::deliverable`] carries the surplus to the access units
    ///   that output nothing, since the pump takes one frame per call. On a reordering
    ///   stream those units are exactly where the reorder buffer refills, which is why
    ///   the queue drains: the vendored H.264 vector's three seven-picture drains are
    ///   each followed by precisely six output-less access units.
    /// * [`NativeVaapiDecoder::flush`] drains the DPB at the end, or the tail the
    ///   planner is still buffering never comes out at all.
    ///
    /// Derived, not recorded, by [`the_planner_already_says_how_many_frames_these_legs_can_deliver`],
    /// which simulates all three over the real vectors on any CPU with no libva:
    ///
    /// | vector | AUs | pictures the planner outputs | stranded in the DPB | delivered |
    /// |---|---|---|---|---|
    /// | H.264 | 250 | 243 (25 units output none, 222 one, 3 seven) | 7 | **250** |
    /// | H.265 | 250 | 249 (46 none, 159 one, 45 two) | 1 | **250** |
    /// | Main 10 | 50 | 48 (5 none, 42 one, 3 two) | 2 | **50** |
    ///
    /// ⚠ The "flushed" count each leg prints is NOT the stranded column: a flush hands
    /// back the deliverable queue's leftovers as well as the DPB's tail. Measured on
    /// `.25`, H.264 flushes 7 (nothing left queued), H.265 flushes 2 (one still queued
    /// plus its one stranded picture) and Main 10 flushes 2. The totals are what these
    /// constants pin, because the split between the two is a property of where the
    /// output-less access units happen to fall.
    ///
    /// ⚠ What this REPLACED, kept as [`H264_LAST_ONLY`] and asserted as a
    /// counterfactual rather than described: one frame per access unit and no flush
    /// delivered 225 / 204 / 45. That defect could not bite punktfunk's own streams —
    /// hosts emit zero-reorder low-delay output with no B pictures, so `outputs` never
    /// holds more than one picture and the queue is empty on every access unit — which
    /// is exactly why it survived until a conformance vector was pointed at the rung.
    const H264_DELIVERED: usize = 250;
    const H265_DELIVERED: usize = 250;
    const MAIN10_DELIVERED: usize = 50;

    /// What the rung delivered until 2026-08-07: `outputs.last()` per access unit and
    /// no end-of-stream flush.
    ///
    /// Kept as constants because a counterfactual with no expected value is a
    /// counterfactual that cannot fail. These are what
    /// [`the_planner_already_says_how_many_frames_these_legs_can_deliver`] reproduces
    /// when it runs the simulation with a queue bound of zero and no flush — the two
    /// halves of the old behaviour — and they are the numbers the three hardware legs
    /// asserted when they were written.
    const H264_LAST_ONLY: usize = 225;
    const H265_LAST_ONLY: usize = 204;
    const MAIN10_LAST_ONLY: usize = 45;

    /// Byte offsets of every Annex-B NAL header in `stream`, in order.
    ///
    /// Emulation prevention guarantees `00 00 01` cannot appear inside a NAL payload,
    /// so scanning for it finds start codes and nothing else; the header begins on the
    /// byte after. Hand-rolled for the same reason [`split_ivf`] is — `pf-client-core`
    /// does not depend on the vendored parser crate — and a VERBATIM port of
    /// `video_d3d11_native`'s, so the two platform rungs are driven over the same
    /// access units rather than over two splitters free to disagree. Kept honest by
    /// the AU counts [`the_annex_b_splitters_still_cut_the_vendored_vectors`] asserts
    /// on every ordinary Linux test run, which no plausible splitter bug survives.
    fn nal_headers(stream: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i + 3 <= stream.len() {
            if stream[i..i + 3] == [0x00, 0x00, 0x01] {
                out.push(i + 3);
                i += 3;
            } else {
                i += 1;
            }
        }
        out
    }

    /// Split `stream` into access units, given a per-NAL `(is_slice, starts_a_picture)`
    /// rule. A new AU begins at a non-VCL NALU following slices, or at a slice that
    /// declares itself the first of a picture when the current AU already has slices —
    /// the same rule pf-bitstream applies, spelled once for both codecs.
    fn split_aus(stream: &[u8], classify: impl Fn(&[u8], usize) -> (bool, bool)) -> Vec<&[u8]> {
        let mut aus = Vec::new();
        let mut au_start = 0usize;
        let mut au_has_slice = false;
        for header in nal_headers(stream) {
            let (is_slice, first_in_picture) = classify(stream, header);
            // The start code owning this header: three bytes, plus the optional
            // leading zero byte of the four-byte form.
            let mut start = header - 3;
            if start > 0 && stream[start - 1] == 0x00 {
                start -= 1;
            }
            if au_has_slice && (!is_slice || first_in_picture) {
                aus.push(&stream[au_start..start]);
                au_start = start;
                au_has_slice = false;
            }
            au_has_slice |= is_slice;
        }
        aus.push(&stream[au_start..]);
        aus
    }

    /// H.264: one-byte NAL header, `nal_unit_type` in the low 5 bits (1 = non-IDR
    /// slice, 5 = IDR slice), and `first_mb_in_slice == 0` is the top bit of the byte
    /// after it. Load-bearing rather than decorative on this vector: it codes two
    /// slices per picture, so without the flag every picture would be split in two.
    pub(super) fn split_h264_aus(stream: &[u8]) -> Vec<&[u8]> {
        split_aus(stream, |s, h| {
            let is_slice = matches!(s[h] & 0x1f, 1 | 5);
            let first = is_slice && s.get(h + 1).is_some_and(|b| b & 0x80 != 0);
            (is_slice, first)
        })
    }

    /// H.265: TWO-byte NAL header, `nal_unit_type` in bits 1..7 of the first byte and
    /// "is a slice" the numeric range `< 32`, so `first_slice_segment_in_pic_flag` is
    /// the top bit of the byte at `+2` where H.264 reads `+1`. Getting either wrong
    /// silently merges or splits AUs, which surfaces as a frame-count mismatch a long
    /// way from its cause.
    pub(super) fn split_h265_aus(stream: &[u8]) -> Vec<&[u8]> {
        split_aus(stream, |s, h| {
            let is_slice = (s[h] >> 1) & 0x3f < 32;
            let first = is_slice && s.get(h + 2).is_some_and(|b| b & 0x80 != 0);
            (is_slice, first)
        })
    }

    /// The splitters cut both vendored vectors into the access units every other rung's
    /// legs count, and the Main 10 vector really is ten-bit.
    ///
    /// NOT `#[ignore]`d, unlike everything below it: the splitters are pure CPU, they
    /// are a hand-rolled copy of code that lives in two other crates, and a drift in
    /// them would reach the hardware legs as a frame-count mismatch on a box someone
    /// had to walk to. Ordinary `cargo test -p pf-client-core --lib` catches it here
    /// instead.
    ///
    /// The ten-bit check is the same guard `video_d3d11_native` carries and for the
    /// same reason: a regenerated vector that came out 8-bit would turn
    /// [`hevc_main10_decodes_the_ten_bit_vector_on_this_machines_vaapi`] into a second
    /// run of the 8-bit path wearing a ten-bit name, and it would pass.
    #[test]
    fn the_annex_b_splitters_still_cut_the_vendored_vectors() {
        assert_eq!(
            split_h264_aus(H264_25FPS).len(),
            H26X_AU_COUNT,
            "H.264 vector access units"
        );
        assert_eq!(
            split_h265_aus(H265_25FPS).len(),
            H26X_AU_COUNT,
            "H.265 vector access units"
        );

        let main10 = split_h265_aus(MAIN10_H265);
        assert_eq!(main10.len(), MAIN10_AU_COUNT, "Main 10 vector access units");

        let mut planner = pf_vaadec::H265Planner::new();
        let plan = planner
            .plan_au(main10[0])
            .expect("the Main 10 vector's first access unit must plan");
        assert_eq!(
            (
                plan.picture.chroma_format_idc,
                plan.picture.bit_depth_luma_minus8
            ),
            (1, 2),
            "the Main 10 vector must be 4:2:0 at ten bits"
        );
    }

    /// One access unit's whole effect on the DPB, as the planner reports it — enough
    /// to simulate both the DELIVERY and the SURFACE CLAIMS with no device.
    ///
    /// `stored` is a LIST rather than an `Option` because an AV1 access unit is a
    /// temporal unit and may decode several pictures; H.264 and H.265 fill it with the
    /// nought or one their planners report.
    #[derive(Debug, Default, Clone)]
    struct AuEffect {
        stored: Vec<u64>,
        outputs: Vec<u64>,
        removed: Vec<u64>,
    }

    /// A whole vector, as this rung's model of it: every access unit's effect, the
    /// end-of-stream flush's, and the DPB depth the session would be built for — which
    /// is also the queue bound [`max_deliverable`] derives.
    struct VectorEffects {
        aus: Vec<AuEffect>,
        flush: AuEffect,
        /// `plan.picture.max_dpb_frames`, read from the stream rather than assumed.
        max_dpb_frames: usize,
    }

    /// [`VectorEffects`] for an H.264 vector.
    ///
    /// Two small walks rather than one generic one because the two planners share no
    /// trait: `AuPlan` and `AuPlanH265` are different types with the same `dpb` fields,
    /// which is exactly the shape a macro would obscure for six saved lines.
    fn effects_h264(aus: &[&[u8]]) -> VectorEffects {
        let mut planner = pf_vaadec::H264Planner::new();
        let mut max_dpb_frames = 0usize;
        let walked = aus
            .iter()
            .map(|au| {
                let plan = planner
                    .plan_au(au)
                    .expect("the vendored H.264 vector plans");
                max_dpb_frames = max_dpb_frames.max(plan.picture.max_dpb_frames);
                AuEffect {
                    stored: plan.dpb.stored.into_iter().collect(),
                    outputs: plan.dpb.outputs.clone(),
                    removed: plan.dpb.removed.clone(),
                }
            })
            .collect();
        let update = planner.flush();
        VectorEffects {
            aus: walked,
            flush: AuEffect {
                stored: Vec::new(),
                outputs: update.outputs,
                removed: update.removed,
            },
            max_dpb_frames,
        }
    }

    /// [`effects_h264`] for HEVC. A skipped RASL picture is an access unit with no
    /// effect at all, which is what the rung does with it too
    /// ([`NativeVaapiDecoder::decode_h265`]).
    fn effects_h265(aus: &[&[u8]]) -> VectorEffects {
        let mut planner = pf_vaadec::H265Planner::new();
        let mut max_dpb_frames = 0usize;
        let walked = aus
            .iter()
            .map(|au| match planner.plan_au(au) {
                Ok(plan) => {
                    max_dpb_frames = max_dpb_frames.max(plan.picture.max_dpb_frames);
                    AuEffect {
                        stored: plan.dpb.stored.into_iter().collect(),
                        outputs: plan.dpb.outputs.clone(),
                        removed: plan.dpb.removed.clone(),
                    }
                }
                Err(pf_vaadec::PlanErrorH265::RaslSkipped { .. }) => AuEffect::default(),
                Err(e) => panic!("the vendored HEVC vector must plan: {e:?}"),
            })
            .collect();
        let update = planner.flush();
        VectorEffects {
            aus: walked,
            flush: AuEffect {
                stored: Vec::new(),
                outputs: update.outputs,
                removed: update.removed,
            },
            max_dpb_frames,
        }
    }

    /// What a whole vector does to this rung.
    #[derive(Debug, PartialEq, Eq)]
    struct Delivery {
        /// Frames the pump receives, flush included.
        delivered: usize,
        /// Frames decoded correctly and discarded because the queue hit its bound.
        dropped: usize,
        /// The most surfaces claimed at once, at the moment [`Session::acquire_target`]
        /// looks for a free one — a live slot, a pending output, a queued frame or the
        /// frame the consumer was just handed.
        peak_claim: usize,
    }

    /// Drive one vector through this rung's DELIVERY MODEL — the ledger, the deliverable
    /// queue, the one-frame-per-access-unit hand-off and the end-of-stream flush — with
    /// no libva, no device and no surfaces.
    ///
    /// A faithful re-walk of [`NativeVaapiDecoder::decode`] in the order it does things,
    /// because the order is where the defects were: the decode target is taken BEFORE
    /// this unit's removals settle, outputs are claimed BEFORE `removed` retires them,
    /// and the trim runs AFTER this unit's own frame has been shipped.
    ///
    /// `flush` is `None` for the counterfactual that reproduces the old behaviour.
    fn simulate(effects: &[AuEffect], flush: Option<&AuEffect>, cap: usize) -> Delivery {
        let mut live: std::collections::BTreeSet<u64> = Default::default();
        let mut pending: Vec<u64> = Vec::new();
        let mut queue: std::collections::VecDeque<u64> = Default::default();
        let (mut delivered, mut dropped, mut peak_claim) = (0usize, 0usize, 0usize);
        let mut consumer = 0usize;

        /// [`settle`] itself, over ids: outputs claimed into the queue in display
        /// order, THEN whatever left the DPB retired whether it was output or not.
        fn settle_ids(
            effect: &AuEffect,
            live: &mut std::collections::BTreeSet<u64>,
            pending: &mut Vec<u64>,
            queue: &mut std::collections::VecDeque<u64>,
        ) {
            for id in &effect.outputs {
                if let Some(index) = pending.iter().position(|p| p == id) {
                    queue.push_back(pending.remove(index));
                }
            }
            for id in &effect.removed {
                live.remove(id);
                pending.retain(|p| p != id);
            }
        }

        for effect in effects {
            // `acquire_target` runs first and needs one free surface on top of
            // everything already claimed — plus the frame the consumer was handed last
            // access unit, which it has not necessarily let go of.
            let claimed =
                live.len() + pending.iter().filter(|p| !live.contains(p)).count() + queue.len();
            peak_claim = peak_claim.max(claimed + consumer + 1);

            // The conversion applies this unit's removals to the slot ledger, then
            // `bind_setup` binds the picture it decoded.
            for id in &effect.removed {
                live.remove(id);
            }
            for id in &effect.stored {
                live.insert(*id);
                pending.push(*id);
            }
            settle_ids(effect, &mut live, &mut pending, &mut queue);

            // `take_deliverable`: this unit's own frame off the front, then the bound.
            consumer = usize::from(queue.pop_front().is_some());
            delivered += consumer;
            while queue.len() > cap {
                queue.pop_front();
                dropped += 1;
            }
        }

        if let Some(effect) = flush {
            // `flush` hands back the queue AND everything the planner was still
            // buffering, all at once — it is not bounded by the pump's one-per-call
            // contract, because there is no next call.
            settle_ids(effect, &mut live, &mut pending, &mut queue);
            delivered += queue.len();
            queue.clear();
            assert!(
                pending.is_empty(),
                "a flush leaves nothing owing an output: {pending:?}"
            );
        }
        Delivery {
            delivered,
            dropped,
            peak_claim,
        }
    }

    /// The three delivered-frame counts the hardware legs assert are what the PLANNER
    /// implies, not what a hardware run happened to print — **and** the old behaviour
    /// beside them, so the fix is a difference rather than an assertion.
    ///
    /// This is the difference between a number that explains itself and a number
    /// somebody wrote down: it runs on any Linux box, with no GPU and no libva, and it
    /// fails the moment a vector is regenerated or the planner's bumping changes —
    /// which would otherwise show up as three mysterious hardware failures on a machine
    /// somebody had to walk to.
    #[test]
    fn the_planner_already_says_how_many_frames_these_legs_can_deliver() {
        let vectors = [
            (
                "H.264",
                effects_h264(&split_h264_aus(H264_25FPS)),
                H264_DELIVERED,
                H264_LAST_ONLY,
            ),
            (
                "H.265",
                effects_h265(&split_h265_aus(H265_25FPS)),
                H265_DELIVERED,
                H265_LAST_ONLY,
            ),
            (
                "Main 10",
                effects_h265(&split_h265_aus(MAIN10_H265)),
                MAIN10_DELIVERED,
                MAIN10_LAST_ONLY,
            ),
        ];

        for (label, vector, expected, last_only) in &vectors {
            // The bound the rung would actually run with, read off the stream rather
            // than chosen here — `max_deliverable` is `max_dpb_frames`.
            let cap = vector.max_dpb_frames;
            let run = simulate(&vector.aus, Some(&vector.flush), cap);
            assert_eq!(
                run.delivered, *expected,
                "{label}: every displayed picture must reach the pump (cap {cap}, \
                 {run:?})"
            );
            assert_eq!(
                run.dropped, 0,
                "{label}: and none of them may be dropped for want of queue depth"
            );

            // ⚠ The counterfactual: the two halves of the old behaviour, together. A
            // queue bound of 0 is "one picture per access unit, the rest retired
            // unshown"; no flush is "the tail never comes out". That is what the rung
            // did until 2026-08-07, and it is what these three legs asserted.
            let old = simulate(&vector.aus, None, 0);
            assert_eq!(
                old.delivered, *last_only,
                "{label}: the pre-fix model must still reproduce the number the \
                 hardware legs measured, or this is not the defect that was fixed"
            );
            assert!(
                old.delivered < run.delivered,
                "{label}: and it must be SHORT — a counterfactual that delivers \
                 everything is not a counterfactual"
            );
        }
    }

    /// The deliverable queue never asks the pool for a surface it does not have.
    ///
    /// This is [`max_deliverable`]'s surface-lifetime argument run over the real
    /// vectors rather than asserted. A queued frame INHERITS the claim its picture had
    /// as a DPB reference — [`settle`] takes it out of `pending` in the same breath the
    /// bump released its slot — so the queue's marginal cost is **at most one surface**,
    /// measured at exactly zero on the H.264 vector, whose three seven-picture drains
    /// are the deepest bursts any of these vectors produce.
    ///
    /// The counterfactual is the bound itself: an UNBOUNDED queue on a stream that
    /// bumps two pictures on every access unit grows by one per unit until the pool
    /// runs out, which is the failure `max_deliverable` exists to prevent and the one
    /// no log would explain.
    #[test]
    fn the_queue_never_needs_a_surface_the_pool_does_not_have() {
        // The peaks are pinned, not merely bounded: a change that quietly claimed two
        // more surfaces would still fit the pool and would still be a change worth
        // seeing. `without` is the same walk with no carry-over at all — the rung as it
        // stood before the queue existed.
        for (label, vector, peak, without) in [
            ("H.264", effects_h264(&split_h264_aus(H264_25FPS)), 9, 9),
            ("H.265", effects_h265(&split_h265_aus(H265_25FPS)), 8, 7),
            ("Main 10", effects_h265(&split_h265_aus(MAIN10_H265)), 8, 7),
        ] {
            let dpb = vector.max_dpb_frames;
            let pool = pf_vaadec::surface_count(dpb);
            let run = simulate(&vector.aus, Some(&vector.flush), dpb);
            let queueless = simulate(&vector.aus, Some(&vector.flush), 0);

            // The claim counted here is the DECODER's: live slots, pictures owing an
            // output, queued frames, the frame just handed over and the target about to
            // be taken. Everything the pool holds beyond it is the presenter's.
            assert_eq!(
                (run.peak_claim, queueless.peak_claim),
                (peak, without),
                "{label}: peak surfaces claimed at once, with the queue and without it \
                 (dpb {dpb}, pool {pool})"
            );
            assert!(
                run.peak_claim <= queueless.peak_claim + 1,
                "{label}: the queue must INHERIT the DPB's claim, not add to it — \
                 {} against {}",
                run.peak_claim,
                queueless.peak_claim
            );
            assert!(
                pool - run.peak_claim >= pf_vaadec::config::PRESENTER_HEADROOM - 2,
                "{label}: {} of a {pool}-surface pool claimed, leaving {} of the \
                 {}-surface presenter headroom — a session that cannot find a free \
                 surface refuses the access unit and demotes the rung",
                run.peak_claim,
                pool - run.peak_claim,
                pf_vaadec::config::PRESENTER_HEADROOM,
            );
        }

        // ⚠ On H.264 and H.265 the queue is SELF-limiting and the bound never has to
        // engage: an access unit decodes at most one picture, so it can only ever
        // output what earlier units decoded, and the queue sheds one per unit. That is
        // why the three vectors above drop nothing at any depth — and it is exactly
        // why a bound is still needed, because the property is a fact about those
        // codecs rather than about this rung. An AV1 temporal unit may decode SEVERAL
        // pictures, and a non-conformant one that showed two per unit would grow the
        // queue by one per unit until the pool ran out: every access unit after that
        // refuses with "surface pool exhausted", three in a second demote the rung,
        // and nothing in the log would name a queue that could never drain.
        let relentless: Vec<AuEffect> = (0..64u64)
            .map(|i| AuEffect {
                stored: vec![i * 2, i * 2 + 1],
                outputs: vec![i * 2, i * 2 + 1],
                removed: vec![i * 2, i * 2 + 1],
            })
            .collect();
        let bounded = simulate(&relentless, None, 4);
        assert!(
            bounded.dropped > 0,
            "the bound must engage on a temporal unit shape that never lets the queue \
             drain"
        );
        assert!(
            bounded.peak_claim <= 4 + 4,
            "and hold the claim flat: peak {}",
            bounded.peak_claim
        );
        let unbounded = simulate(&relentless, None, usize::MAX);
        assert_eq!(
            unbounded.dropped, 0,
            "unbounded drops nothing — it just grows"
        );
        assert!(
            unbounded.peak_claim > bounded.peak_claim * 2,
            "without the bound the same stream grows a queue nothing can drain — peak \
             {} against {}",
            unbounded.peak_claim,
            bounded.peak_claim
        );
    }

    /// The first frame a leg got back — enough to say the rung exported a real surface
    /// of the right shape and pixel format, which is the most it can honestly claim.
    #[derive(Clone, Copy)]
    struct FirstFrame {
        width: u32,
        height: u32,
        fourcc: u32,
        modifier: u64,
        keyframe: bool,
    }

    /// Drive one Annex-B vector's access units through a freshly built rung and report
    /// how many frames came back and what the first one was.
    ///
    /// Shared by all three H.26x legs so that "the H.265 leg proves the same thing the
    /// H.264 leg does" is a fact about one function rather than a claim about three
    /// hand-copied ones — the same reasoning `pf-vkdecode`'s `common` module records
    /// for binding its three decoders to one driver.
    ///
    /// # What these legs prove, and what they do not
    ///
    /// A DECODE measurement, not frame-hash parity: every access unit is accepted, the
    /// expected number of frames comes back, and each one is a real exported surface of
    /// the right shape and fourcc. Nothing here looks at a PIXEL.
    ///
    /// That used to be all this rung could claim, because it hands out a **DRM-PRIME
    /// dmabuf** whose memory the driver tiles and there was no CPU-readable image to
    /// hash. The `parity` module below adds one, test-only, and its legs are what check
    /// the pixels against libavcodec's goldens — the same goldens the Vulkan and
    /// D3D11VA rungs are held to. These legs stay because they are the cheaper question
    /// and they fail FIRST: a rung that stopped decoding at all should say so without
    /// waiting for 250 hashes.
    ///
    /// Fails loudly rather than skipping when the device has no entry point for the
    /// profile: these legs are `#[ignore]`d, so they only run when someone deliberately
    /// points them at a box that is supposed to have one, and a silent pass there is
    /// the invisible-failure mode this whole program exists to end.
    fn run_annex_b(
        codec: pf_vaadec::Codec,
        stream: StreamFormat,
        aus: &[&[u8]],
        label: &str,
    ) -> (usize, FirstFrame) {
        let mut decoder = NativeVaapiDecoder::new(codec, stream).unwrap_or_else(|e| {
            panic!(
                "{label}: this box is supposed to have a VAAPI {label} decode entry point: {e:#}"
            )
        });
        eprintln!("VAAPI {label} rung constructed: {}", decoder.name());

        let mut delivered = 0usize;
        let mut first: Option<FirstFrame> = None;
        let mut record = |frame: &DmabufFrame, where_: &str| {
            assert!(
                !frame.planes.is_empty(),
                "{label} {where_}: a delivered frame exported no dmabuf planes"
            );
            if first.is_none() {
                first = Some(FirstFrame {
                    width: frame.width,
                    height: frame.height,
                    fourcc: frame.fourcc,
                    modifier: frame.modifier,
                    keyframe: frame.keyframe,
                });
            }
        };
        for (index, au) in aus.iter().enumerate() {
            match decoder.decode(au) {
                Ok(Some(frame)) => {
                    record(&frame, &format!("AU {index}"));
                    delivered += 1;
                }
                Ok(None) => {}
                Err(e) => panic!("{label} AU {index}: VAAPI decode failed: {e:#}"),
            }
        }
        // The tail: pictures the planner was still buffering for reorder when the
        // vector ran out. Seven of 250 on H.264, one on H.265, two of 50 on Main 10 —
        // decoded, never asked for, and lost outright until this rung had a flush.
        let flushed = decoder.flush();
        for (index, frame) in flushed.iter().enumerate() {
            record(frame, &format!("flushed frame {index}"));
        }
        let tail = flushed.len();
        delivered += tail;

        let first = first.unwrap_or_else(|| panic!("{label}: not one frame came back"));
        let FirstFrame {
            width,
            height,
            fourcc,
            modifier,
            keyframe,
        } = first;
        eprintln!(
            "VAAPI {label}: {delivered} frames from {} access units ({tail} of them \
             flushed at end of stream), first {width}x{height} fourcc={:?} \
             modifier={modifier:#x} keyframe={keyframe}",
            aus.len(),
            std::str::from_utf8(&fourcc.to_le_bytes()).unwrap_or("?"),
        );
        (delivered, first)
    }

    /// Does this machine's VAAPI actually DECODE H.264 — the question the evidence
    /// table has answered "no hardware has ever tried" since M6.
    ///
    /// See [`run_annex_b`] for what this proves and, more importantly, what it does
    /// not: it is a decode measurement. The pixels are
    /// `parity::h264_every_frame_hashes_bit_identical_to_libavcodec`'s business.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an H.264 VLD entry point"]
    fn h264_decodes_the_vendored_vector_on_this_machines_vaapi() {
        let aus = split_h264_aus(H264_25FPS);
        assert_eq!(aus.len(), H26X_AU_COUNT, "the H.264 vector is 250 AUs");

        let (delivered, first) = run_annex_b(
            pf_vaadec::Codec::H264,
            StreamFormat::SDR_420_8,
            &aus,
            "H.264",
        );
        assert_eq!((first.width, first.height), (320, 240), "320x240");
        assert_eq!(
            first.fourcc,
            pf_vaadec::VA_FOURCC_NV12,
            "an 8-bit pool exports NV12"
        );
        assert_eq!(
            delivered, H264_DELIVERED,
            "every picture the vector displays must reach the pump — see \
             H264_DELIVERED, and the_planner_already_says_how_many_frames_these_legs_\
             can_deliver for the same number derived without a device"
        );

        // The first frame delivered IS the IDR, bumped out several access units after
        // it decoded — so this is the label travelling with the PICTURE rather than
        // with whatever access unit displaced it. It is `DecodedImage::is_keyframe`,
        // the pump's post-loss re-anchor signal: mislabelled (as it was until
        // 2026-08-07) the pump re-anchors on the wrong frame and keeps asking for a
        // keyframe it has already been sent.
        assert!(
            first.keyframe,
            "the vector opens on an IDR, so the first delivered frame must be flagged \
             as a keyframe"
        );
    }

    /// The same question for H.265, whose leg has never decoded a frame either.
    ///
    /// Not a redundant copy of the H.264 leg: HEVC reaches an entirely different
    /// conversion in `pf-vaadec` (its own picture parameters, its own reference-picture
    /// set, its own slice header) and a different arm of [`NativeVaapiDecoder::decode`]
    /// — including the `RaslSkipped` Ok-skip no other codec has.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an HEVC Main VLD entry point"]
    fn h265_decodes_the_vendored_vector_on_this_machines_vaapi() {
        let aus = split_h265_aus(H265_25FPS);
        assert_eq!(aus.len(), H26X_AU_COUNT, "the H.265 vector is 250 AUs");

        let (delivered, first) = run_annex_b(
            pf_vaadec::Codec::H265,
            StreamFormat::SDR_420_8,
            &aus,
            "H.265",
        );
        assert_eq!((first.width, first.height), (320, 240), "320x240");
        assert_eq!(
            first.fourcc,
            pf_vaadec::VA_FOURCC_NV12,
            "an 8-bit pool exports NV12"
        );
        assert_eq!(
            delivered, H265_DELIVERED,
            "every picture the vector displays must reach the pump"
        );
        assert!(
            first.keyframe,
            "the vector opens on an IDR_N_LP — the same picture-not-access-unit label \
             the H.264 leg documents"
        );
    }

    /// And the ten-bit leg, which is the one every HDR session lands on.
    ///
    /// The fourcc assertion is the point of running it at all: `Session::build` picks
    /// P010 from the SPS's bit depth, and a pool that came out NV12 would be a ten-bit
    /// stream decoded into an 8-bit surface.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an HEVC Main 10 VLD entry point"]
    fn hevc_main10_decodes_the_ten_bit_vector_on_this_machines_vaapi() {
        let aus = split_h265_aus(MAIN10_H265);
        assert_eq!(aus.len(), MAIN10_AU_COUNT, "the Main 10 vector is 50 AUs");

        let (delivered, first) = run_annex_b(
            pf_vaadec::Codec::H265,
            StreamFormat {
                bit_depth: 10,
                ..StreamFormat::SDR_420_8
            },
            &aus,
            "HEVC Main 10",
        );
        assert_eq!((first.width, first.height), (320, 240), "320x240");
        assert_eq!(
            first.fourcc,
            pf_vaadec::VA_FOURCC_P010,
            "a ten-bit stream must build a P010 pool, not an 8-bit one"
        );
        assert_eq!(
            delivered, MAIN10_DELIVERED,
            "every picture the vector displays must reach the pump"
        );
        assert!(
            first.keyframe,
            "the same picture-not-access-unit label the H.264 leg documents"
        );
    }
}

#[cfg(test)]
mod parity {
    //! Frame-hash parity for this rung — the evidence M6 and M7 shipped without, and
    //! the last rung of the ladder that had none.
    //!
    //! `#[ignore]`d: every leg needs a real VAAPI device. Run them on a box with
    //!
    //! ```text
    //! cargo test -p pf-client-core --lib video_vaapi_native -- --include-ignored --nocapture
    //! ```
    //!
    //! and pin a GPU on a multi-GPU box with `YUNHUAN_VAAPI_DEVICE=/dev/dri/renderD…`
    //! (the same pin the rung itself honours).
    //!
    //! # What it proves, and against what
    //!
    //! Exactly what `pf-vkdecode`'s `gpu_parity` proves for the Vulkan rung and
    //! `video_d3d11_native`'s `parity` for the D3D11VA one, against the same reference
    //! and — deliberately — the SAME GOLDEN FILES, read across the crate boundary
    //! rather than copied: H.264, H.265 and AV1 decoding are exactly specified, so a
    //! conformant decoder must reproduce libavcodec's SOFTWARE output bit for bit. One
    //! golden set for three rungs is what makes their verdicts directly comparable;
    //! three copies would be three measurements.
    //!
    //! Until this module existed the VAAPI rung's four legs could only claim that every
    //! access unit was ACCEPTED and that a surface of the right shape came back. That
    //! is a much weaker claim than it reads as, and this program has now been shown
    //! exactly how much weaker: the D3D11VA AV1 rung streamed 4K60 for five clean
    //! minutes while producing wrong pixels for 186 of 250 frames on one GPU and 245 of
    //! 250 on another. Nothing but a golden caught it.
    //!
    //! # Measured
    //!
    //! **All seven legs, 2026-08-08, on `.25`** — Radeon 780M (RDNA3), radeonsi, Mesa
    //! 26.0.3, VA-API 1.23, `/dev/dri/renderD128`:
    //!
    //! | leg | frames | flush tail | verdict |
    //! |---|---|---|---|
    //! | H.264, vendored vector | 250 | 7 | bit-identical |
    //! | H.264, our host's low-delay 640x480 | 120 | 3 | bit-identical |
    //! | H.265, vendored vector | 250 | 2 | bit-identical |
    //! | H.265, our host's low-delay 640x480 | 120 | 0 | bit-identical |
    //! | HEVC Main 10, P010 | 50 | 2 | bit-identical |
    //! | AV1, vendored vector | 250 delivered of 274 decoded | 0 | bit-identical, and display frame 0 byte-identical to libavcodec's own PIXELS |
    //! | AV1, our host's 4K two-tile | 60 | 0 | bit-identical |
    //!
    //! `vaDeriveImage` answers on radeonsi and is the route every leg took. `vaGetImage`
    //! also answers; the two agreed byte for byte on every leg's first frame, and
    //! `PF_VAAPI_READBACK=getimage` reproduces the H.264 leg's 250/250 through the
    //! copying route alone — so the fallback is exercised rather than merely written.
    //!
    //! ⚠ ONE vendor. This is AMD/radeonsi only; Intel's iHD driver has a different
    //! surface layout and a different `vaDeriveImage` answer, and no Intel box has run
    //! these legs. The D3D11VA AV1 defect was invisible on NVIDIA for 64 frames and
    //! structural on Intel from frame 4 — one driver passing is evidence about that
    //! driver.
    //!
    //! # ⚠ The readback is TEST-ONLY, and that is structural rather than a promise
    //!
    //! The production path exports a DRM-PRIME dmabuf and the presenter samples it.
    //! Nothing on it maps a surface, and nothing may: a per-frame CPU readback on the
    //! live path would cost exactly the copy zero-copy exists to avoid. Four things
    //! keep this module off it, and the first is the one that matters:
    //!
    //! 1. **The entry points are resolved HERE, in `#[cfg(test)]` code.** [`ImageApi`]
    //!    dlopens `libva.so.2` itself and stores the image function pointers in a type
    //!    that does not exist outside `cargo test`. In a shipped build there is no
    //!    `vaMapBuffer` pointer to call, so no production path can reach one however
    //!    wrong it becomes.
    //! 2. **The production [`Libva`] gains no field.** Its list of entry points is
    //!    unchanged by this module, which is the one-screen check a reviewer can do.
    //! 3. [`the_readback_entry_points_are_resolved_only_inside_this_module`] asserts
    //!    (1) and (2) mechanically, by scanning this file's own source: every `dlsym`
    //!    of an image entry point must sit after this module's header. It is a CPU
    //!    test, so ordinary `cargo test` enforces it on every platform.
    //! 4. `sha2` is a DEV dependency, so nothing shipped links the hashing either.
    //!
    //! # Two routes, because derive is not guaranteed
    //!
    //! libva offers two ways to read a surface, and a driver need only implement one:
    //!
    //! * **`vaDeriveImage`** maps the surface's own memory. Cheap, and refused outright
    //!   by drivers whose decode surfaces are tiled or otherwise not linearly
    //!   addressable.
    //! * **`vaCreateImage` + `vaGetImage`** asks the driver to copy — and detile — the
    //!   region into an image of a format it declares it can produce.
    //!
    //! [`Readback`] tries derive first, falls back to create+get, and **fails loudly
    //! naming what the driver gave it** if neither yields the pool's own fourcc. A
    //! parity test that quietly passed because it could not read anything is the
    //! failure mode this program has been bitten by three times; there is no skip path
    //! here. `PF_VAAPI_READBACK=derive|getimage` forces one route, and the first frame
    //! of every leg is read through BOTH when both work and the two must agree — which
    //! is the only check that can catch a derive that "succeeds" onto tiled bytes.
    //!
    //! # It hashes what the rung DELIVERS, in the order it delivers it
    //!
    //! The goldens are one hash per DISPLAY frame. Since the delivery fix this rung
    //! hands back every displayed picture in display order — `settle` claims every
    //! output rather than only the last, and [`NativeVaapiDecoder::flush`] drains the
    //! tail the DPB is still holding — so delivery order IS golden order and the
    //! comparison is a straight zip. Three things follow, and all three are why this
    //! shape was chosen over hashing decoded pictures by `PicId`:
    //!
    //! * a frame's surface comes from its OWN release token, so the harness never has
    //!   to infer which surface holds which picture — an inference that was subtly
    //!   wrong in an earlier draft of this file, because a surface freed at the top of
    //!   an access unit can be taken as that same unit's decode target and so never
    //!   looks newly held;
    //! * the DELIVERY path is under test too. A rung that decoded perfectly and
    //!   presented in the wrong order, or dropped a picture, fails here — and dropping
    //!   pictures is precisely what this rung did until 2026-08-08;
    //! * the frame carries its own display region and keyframe flag
    //!   ([`PictureFacts`]), so the harness reads geometry from the same place the
    //!   presenter does rather than from a second guess.
    //!
    //! ⚠ What this shape does NOT cover: AV1's **hidden frames**. 24 of the vendored
    //! vector's 274 decoded pictures are never displayed, so they are never delivered
    //! and never hashed here. They are not unverified — every shown frame after one
    //! predicts from it, so a hidden picture decoded wrong shows up as a wrong hash on
    //! the frames that reference it — but a defect confined to a hidden frame's own
    //! pixels would be seen one frame late rather than at once.
    //!
    //! # The crop, and the ten-bit trap
    //!
    //! Surfaces are allocated at the CODED size and are taller than the picture, so the
    //! chroma plane starts at the driver's own `offsets[1]` and never at
    //! `pitch * display_height` — the 1088-row smear this project has already paid for.
    //! That walk is [`pf_vaadec::pack_two_plane`], and it is unit-tested with no device
    //! at all. Main 10's goldens are **P010**, two bytes per sample with the ten bits in
    //! the HIGH end of each little-endian word; a driver handing back LSB-aligned
    //! samples produces a buffer of exactly the right length and the wrong content,
    //! which [`Divergence::low_bits_set`] is here to name.

    use sha2::Digest;

    use super::tests::split_h264_aus;
    use super::tests::split_h265_aus;
    use super::tests::split_ivf;
    use super::tests::AV1_25FPS;
    use super::tests::H264_25FPS;
    use super::tests::H265_25FPS;
    use super::tests::MAIN10_H265;
    use super::*;

    // -----------------------------------------------------------------------
    // The vectors and their goldens — the same files the other two rungs use
    // -----------------------------------------------------------------------

    /// libavcodec's per-display-frame NV12 hashes for the vendored H.264 vector.
    /// Read across the crate boundary rather than copied — see the module docs.
    const GOLDENS_H264: &str = include_str!("../../pf-vkdecode/tests/data/test-25fps.nv12.sha256");
    const GOLDENS_H265: &str =
        include_str!("../../pf-vkdecode/tests/data/test-25fps-h265.nv12.sha256");
    const GOLDENS_MAIN10: &str =
        include_str!("../../pf-vkdecode/tests/data/test-main10.p010.sha256");
    const GOLDENS_AV1: &str =
        include_str!("../../pf-vkdecode/tests/data/test-25fps-av1.nv12.sha256");

    /// **Our own host's low-delay H.264** and its goldens — the stream shape a
    /// conformance vector cannot be, and the one that caught the D3D11VA rung's
    /// release-ordering defect. 120 pictures of 640x480 IPPP with
    /// `max_num_reorder_frames = 0` and a DPB exactly as deep as its three references.
    ///
    /// This rung is argued EXEMPT from that defect for a reason that is a property of
    /// the interface rather than of any stream (this file's module docs): a slot is not
    /// a surface here, and [`Session::acquire_target`] takes the target and the
    /// reference table from one snapshot. That argument is good; it had never been
    /// checked in PIXELS on the stream it is about, and "we reasoned it cannot happen"
    /// is what the other two rungs also believed.
    const LOWDELAY_H264: &[u8] =
        include_bytes!("../../pf-vkdecode/tests/data/lowdelay-640x480.h264");
    const GOLDENS_LOWDELAY_H264: &str =
        include_str!("../../pf-vkdecode/tests/data/lowdelay-640x480.nv12.sha256");

    /// The HEVC twin of [`LOWDELAY_H264`]: 120 pictures of 640x480 IPPP,
    /// `sps_max_num_reorder_pics = 0`, 115 of the 120 access units retiring a picture.
    const LOWDELAY_H265: &[u8] =
        include_bytes!("../../pf-vkdecode/tests/data/lowdelay-640x480.h265");
    const GOLDENS_LOWDELAY_H265: &str =
        include_str!("../../pf-vkdecode/tests/data/lowdelay-640x480-h265.nv12.sha256");

    /// **Our own host's AV1**, and the only stream this rung decodes with more than ONE
    /// TILE: at 4K the split encode emits `tile_cols = 1, tile_rows = 2` with both tiles
    /// in a single Tile Group OBU. 1440p and below measured single-tile, so 4K is the
    /// only shape that has the property.
    ///
    /// ⚠ A file fixture is not the wire path, and on AV1 that distinction has already
    /// cost a release: "250/250 delivered frames bit-identical" was true for the whole
    /// period the host was shipping only the first tile of every 4K frame, because the
    /// truncation lived in packetisation. This leg gives the multi-tile shape pixel
    /// coverage on the DECODE rung and proves nothing about fragmentation or loss.
    const LOWDELAY_AV1: &[u8] =
        include_bytes!("../../pf-vkdecode/tests/data/lowdelay-3840x2160.ivf.av1");
    const GOLDENS_LOWDELAY_AV1: &str =
        include_str!("../../pf-vkdecode/tests/data/lowdelay-3840x2160-av1.nv12.sha256");

    /// libavcodec's decode of the AV1 vector's FIRST display frame, as raw NV12 —
    /// 115200 bytes, and the only golden in this program that is pixels rather than a
    /// hash.
    ///
    /// It buys the one thing a hash cannot: when display frame 0 diverges, this says
    /// WHERE. Frame 0 of that vector is a key frame with no references at all, so a
    /// divergence there is readback geometry (pitch, crop, plane offset) or the tile
    /// records — never reference handling — and [`localise`] separates those by naming
    /// the plane, the bounding box and the magnitude.
    const AV1_FRAME0_NV12: &[u8] =
        include_bytes!("../../pf-vkdecode/tests/data/test-25fps-av1.frame0.nv12");

    /// The vendored vectors' access-unit / temporal-unit counts.
    const H26X_AU_COUNT: usize = 250;
    const MAIN10_AU_COUNT: usize = 50;
    const AV1_UNIT_COUNT: usize = 250;
    /// 250 temporal units carrying **274 frames**, of which 250 are shown.
    const AV1_DECODED_COUNT: usize = 274;
    const AV1_SHOWN_COUNT: usize = 250;
    const DISPLAY_AV1: (u32, u32) = (320, 240);

    /// Our host's streams. Three separate constants per AV1 stream, never derived from
    /// one another: the vendored vector is 250 / 274 / 250 and this one is 60 / 60 / 60,
    /// and a harness that computed "hidden = 0" from either would stop checking the
    /// other.
    const LOWDELAY_H264_AU_COUNT: usize = 120;
    const LOWDELAY_H265_AU_COUNT: usize = 120;
    const LOWDELAY_AV1_UNIT_COUNT: usize = 60;
    const LOWDELAY_AV1_DECODED_COUNT: usize = 60;
    const LOWDELAY_AV1_SHOWN_COUNT: usize = 60;
    const DISPLAY_LOWDELAY_AV1: (u32, u32) = (3840, 2160);

    /// The golden file's hash lines (comments and blanks skipped).
    fn golden_hashes(file: &'static str) -> Vec<&'static str> {
        file.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    }

    fn sha256_hex(data: &[u8]) -> String {
        use std::fmt::Write as _;
        sha2::Sha256::digest(data)
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    // -----------------------------------------------------------------------
    // The readback — libva's image entry points, resolved ONLY here
    // -----------------------------------------------------------------------

    /// The image half of libva, dlopen'd by the harness itself.
    ///
    /// Deliberately NOT fields on the production [`Libva`]: keeping them in a
    /// `#[cfg(test)]` type is what makes "the readback cannot reach the production
    /// path" a fact about what is COMPILED rather than a claim about what is called
    /// (module docs). `dlopen` is reference-counted, so resolving these out of a second
    /// handle on `libva.so.2` reaches the same mapped library and the same
    /// per-`VADisplay` driver state as the rung's own handle — the display pointer they
    /// are handed is the rung's.
    struct ImageApi {
        _va: libloading::Library,
        derive_image:
            unsafe extern "C" fn(VaDisplay, VaSurfaceId, *mut pf_vaadec::VaImage) -> VaStatus,
        create_image: unsafe extern "C" fn(
            VaDisplay,
            *mut pf_vaadec::VaImageFormat,
            c_int,
            c_int,
            *mut pf_vaadec::VaImage,
        ) -> VaStatus,
        get_image: unsafe extern "C" fn(
            VaDisplay,
            VaSurfaceId,
            c_int,
            c_int,
            c_uint,
            c_uint,
            c_uint,
        ) -> VaStatus,
        destroy_image: unsafe extern "C" fn(VaDisplay, c_uint) -> VaStatus,
        map_buffer: unsafe extern "C" fn(VaDisplay, VaBufferId, *mut *mut c_void) -> VaStatus,
        unmap_buffer: unsafe extern "C" fn(VaDisplay, VaBufferId) -> VaStatus,
        max_image_formats: unsafe extern "C" fn(VaDisplay) -> c_int,
        query_image_formats:
            unsafe extern "C" fn(VaDisplay, *mut pf_vaadec::VaImageFormat, *mut c_int) -> VaStatus,
    }

    impl ImageApi {
        fn load() -> Result<ImageApi> {
            // SAFETY: the same contract `Libva::load` documents — `Library::new` runs
            // the trusted system libva's initialisers (already loaded by the rung, so
            // this is a refcount bump), and each `lib.get` resolves a documented libva
            // symbol AT the field's own type, transcribed from `va.h`. The `Library`
            // handle is stored beside the pointers, so every one outlives its uses.
            unsafe {
                let va = libloading::Library::new("libva.so.2")
                    .map_err(|e| anyhow!("libva.so.2 (no VAAPI runtime on this system): {e}"))?;
                macro_rules! get {
                    ($lib:expr, $name:literal) => {
                        *$lib
                            .get(concat!($name, "\0").as_bytes())
                            .map_err(|e| anyhow!(concat!("dlsym ", $name, ": {}"), e))?
                    };
                }
                let derive_image = get!(va, "vaDeriveImage");
                let create_image = get!(va, "vaCreateImage");
                let get_image = get!(va, "vaGetImage");
                let destroy_image = get!(va, "vaDestroyImage");
                let map_buffer = get!(va, "vaMapBuffer");
                let unmap_buffer = get!(va, "vaUnmapBuffer");
                let max_image_formats = get!(va, "vaMaxNumImageFormats");
                let query_image_formats = get!(va, "vaQueryImageFormats");
                Ok(ImageApi {
                    derive_image,
                    create_image,
                    get_image,
                    destroy_image,
                    map_buffer,
                    unmap_buffer,
                    max_image_formats,
                    query_image_formats,
                    _va: va,
                })
            }
        }
    }

    /// Which libva call read the surface.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Route {
        Derive,
        GetImage,
    }

    /// A `vaCreateImage`d image, reused for every frame of a leg.
    struct Staging {
        image: pf_vaadec::VaImage,
        size: (u32, u32),
        fourcc: u32,
    }

    /// GPU→CPU readback of one decoded surface, cropped to the picture and packed
    /// tightly as NV12/P010 — byte for byte the layout the goldens hash.
    struct Readback {
        api: ImageApi,
        /// Every `VAImageFormat` this driver offers, from `vaQueryImageFormats`. The
        /// descriptor `vaCreateImage` is handed is the driver's OWN rather than one
        /// this file guessed a `bits_per_pixel` for.
        formats: Vec<pf_vaadec::VaImageFormat>,
        staging: Option<Staging>,
        /// `PF_VAAPI_READBACK`, if it pinned a route.
        forced: Option<Route>,
        /// The route that worked, once one has. Latched so a driver that refuses derive
        /// pays for that refusal once rather than once per frame.
        route: Option<Route>,
        /// The image size `vaGetImage` accepted — the picture, or the whole surface on
        /// a driver that refuses a sub-region.
        get_size: Option<(u32, u32)>,
        derived: u64,
        fetched: u64,
    }

    impl Readback {
        fn new(d: &Display) -> Readback {
            let api = ImageApi::load().expect("libva's image entry points must resolve");
            // SAFETY: a live display; the vector is allocated to the size libva itself
            // reports and `count` is a local written through by the call.
            let formats = unsafe {
                let max = (api.max_image_formats)(d.display);
                if max <= 0 {
                    Vec::new()
                } else {
                    let mut formats =
                        vec![pf_vaadec::VaImageFormat::default(); max.unsigned_abs() as usize];
                    let mut count: c_int = 0;
                    let status =
                        (api.query_image_formats)(d.display, formats.as_mut_ptr(), &mut count);
                    if status == VA_STATUS_SUCCESS {
                        formats.truncate(count.clamp(0, max) as usize);
                        formats
                    } else {
                        Vec::new()
                    }
                }
            };
            let forced = match std::env::var("PF_VAAPI_READBACK").ok().as_deref() {
                Some("derive") => Some(Route::Derive),
                Some("getimage") => Some(Route::GetImage),
                Some(other) => panic!("PF_VAAPI_READBACK={other} — expected derive or getimage"),
                None => None,
            };
            Readback {
                api,
                formats,
                staging: None,
                forced,
                route: None,
                get_size: None,
                derived: 0,
                fetched: 0,
            }
        }

        /// The fourccs this driver says it can produce, for a refusal that names them.
        fn offered(&self) -> String {
            self.formats
                .iter()
                .map(|f| {
                    let b = f.fourcc.to_le_bytes();
                    std::str::from_utf8(&b)
                        .map(str::to_string)
                        .unwrap_or_else(|_| format!("{:#010x}", f.fourcc))
                })
                .collect::<Vec<_>>()
                .join(" ")
        }

        /// Map an image, pack the picture out of it, unmap. The only place a raw
        /// pointer becomes a slice.
        fn read_mapped(
            &self,
            d: &Display,
            image: &pf_vaadec::VaImage,
            display: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<Vec<u8>, String> {
            let mut base: *mut c_void = std::ptr::null_mut();
            // SAFETY: a live display and an image id this call site owns; `base` is a
            // local written through.
            let status = unsafe { (self.api.map_buffer)(d.display, image.buf, &mut base) };
            if status != VA_STATUS_SUCCESS {
                return Err(format!("{:#}", d.va.err("vaMapBuffer", status)));
            }
            if base.is_null() {
                // SAFETY: pairing the successful map above.
                unsafe { (self.api.unmap_buffer)(d.display, image.buf) };
                return Err("vaMapBuffer succeeded and returned a null pointer".to_string());
            }
            // SAFETY: `vaMapBuffer` returned a pointer to `data_size` readable bytes —
            // that is what the field means — and the mapping stays valid until the
            // `vaUnmapBuffer` below, which is after the last read. `pack_two_plane`
            // bounds-checks every row it takes against this length, so a descriptor
            // that disagrees with its own buffer is a refusal rather than a read past
            // the end.
            let mapped =
                unsafe { std::slice::from_raw_parts(base.cast::<u8>(), image.data_size as usize) };
            let packed = pf_vaadec::pack_two_plane(image, mapped, display, fourcc).map_err(|e| {
                format!(
                    "{e} — the driver's image is {}x{}, {} plane(s), pitches {:?}, \
                     offsets {:?}, data_size {}",
                    image.width,
                    image.height,
                    image.num_planes,
                    image.pitches,
                    image.offsets,
                    image.data_size
                )
            });
            // SAFETY: pairing the successful map above; nothing reads `mapped` after.
            unsafe { (self.api.unmap_buffer)(d.display, image.buf) };
            packed
        }

        /// What a derived image says about the surface's real layout, for the probe.
        ///
        /// Worth printing rather than assuming, and this is not idle: on `.25`'s
        /// radeonsi the decode surfaces for every fixture here turned out to have NO
        /// vertical padding — `offsets[1]` is exactly `pitch * height` — so the
        /// chroma-plane trap that walk exists to avoid is not exercised by ANY hardware
        /// leg on this driver. That is why `pf-vaadec`'s
        /// `reading_chroma_at_the_display_height_would_have_been_caught` drives a
        /// deliberately padded surface on the CPU: it is the only place that geometry is
        /// checked at all, and a reader who assumed the hardware legs covered it would
        /// be wrong.
        fn describe(&self, d: &Display, surface: VaSurfaceId) -> String {
            let mut image = pf_vaadec::VaImage::zeroed();
            // SAFETY: a live display and a surface from its own pool; `image` is a
            // zeroed local of the measured layout that outlives the call.
            let status = unsafe { (self.api.derive_image)(d.display, surface, &mut image) };
            if status != VA_STATUS_SUCCESS {
                return format!("vaDeriveImage: {:#}", d.va.err("vaDeriveImage", status));
            }
            let text = format!(
                "{}x{}, {} plane(s), pitches {:?}, offsets {:?}, data_size {} — chroma \
                 at pitch*height would be {}, so this surface is {}",
                image.width,
                image.height,
                image.num_planes,
                image.pitches,
                image.offsets,
                image.data_size,
                image.pitches[0] * u32::from(image.height),
                if image.offsets[1] == image.pitches[0] * u32::from(image.height) {
                    "NOT vertically padded (the crop trap is untested here)"
                } else {
                    "vertically PADDED (the crop trap is live here)"
                }
            );
            // SAFETY: destroying the image this call derived, exactly once.
            unsafe { (self.api.destroy_image)(d.display, image.image_id) };
            text
        }

        /// `vaDeriveImage` — the surface's own memory, when the driver can address it
        /// linearly.
        fn read_via_derive(
            &self,
            d: &Display,
            surface: VaSurfaceId,
            display: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<Vec<u8>, String> {
            let mut image = pf_vaadec::VaImage::zeroed();
            // SAFETY: a live display and a surface from its own pool; `image` is a
            // zeroed local of the measured layout that outlives the call.
            let status = unsafe { (self.api.derive_image)(d.display, surface, &mut image) };
            if status != VA_STATUS_SUCCESS {
                return Err(format!("{:#}", d.va.err("vaDeriveImage", status)));
            }
            let out = self.read_mapped(d, &image, display, fourcc);
            // SAFETY: destroying the image this call derived, exactly once. Required
            // even on the failure path — the derive succeeded, so the image exists.
            unsafe { (self.api.destroy_image)(d.display, image.image_id) };
            out
        }

        /// Ensure the staging image is `size` in `fourcc`, creating or recreating it.
        fn ensure_staging(
            &mut self,
            d: &Display,
            size: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<(), String> {
            if self
                .staging
                .as_ref()
                .is_some_and(|s| s.size == size && s.fourcc == fourcc)
            {
                return Ok(());
            }
            self.destroy_staging(d);
            let mut format = *self
                .formats
                .iter()
                .find(|f| f.fourcc == fourcc)
                .ok_or_else(|| {
                    format!(
                        "this driver offers no VAImageFormat for the surface pool's own \
                         fourcc; it offers [{}]",
                        self.offered()
                    )
                })?;
            let mut image = pf_vaadec::VaImage::zeroed();
            // SAFETY: a live display; `format` and `image` are locals of the measured
            // layouts that outlive the call, and libva copies the format it is handed.
            let status = unsafe {
                (self.api.create_image)(
                    d.display,
                    &mut format,
                    size.0 as c_int,
                    size.1 as c_int,
                    &mut image,
                )
            };
            if status != VA_STATUS_SUCCESS {
                return Err(format!("{:#}", d.va.err("vaCreateImage", status)));
            }
            self.staging = Some(Staging {
                image,
                size,
                fourcc,
            });
            Ok(())
        }

        fn destroy_staging(&mut self, d: &Display) {
            if let Some(s) = self.staging.take() {
                // SAFETY: an image this type created on this display, destroyed once.
                unsafe { (self.api.destroy_image)(d.display, s.image.image_id) };
            }
        }

        /// `vaCreateImage` + `vaGetImage` at one image size.
        fn get_into(
            &mut self,
            d: &Display,
            surface: VaSurfaceId,
            size: (u32, u32),
            display: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<Vec<u8>, String> {
            self.ensure_staging(d, size, fourcc)?;
            let image = self.staging.as_ref().expect("just ensured").image;
            // SAFETY: a live display, a surface from its own pool and an image this
            // type created on it. The region is inside the surface: `size` is either
            // the picture (which the surface contains) or the surface itself.
            let status = unsafe {
                (self.api.get_image)(
                    d.display,
                    surface,
                    0,
                    0,
                    size.0 as c_uint,
                    size.1 as c_uint,
                    image.image_id,
                )
            };
            if status != VA_STATUS_SUCCESS {
                return Err(format!(
                    "{:#} (image {}x{})",
                    d.va.err("vaGetImage", status),
                    size.0,
                    size.1
                ));
            }
            self.read_mapped(d, &image, display, fourcc)
        }

        /// `vaGetImage`, trying the picture-sized region first and the whole surface
        /// second — a driver that refuses a sub-region still answers, and the crop then
        /// happens in [`pf_vaadec::pack_two_plane`] instead.
        fn read_via_get_image(
            &mut self,
            d: &Display,
            surface: VaSurfaceId,
            display: (u32, u32),
            coded: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<Vec<u8>, String> {
            if let Some(size) = self.get_size {
                return self.get_into(d, surface, size, display, fourcc);
            }
            let mut sizes = vec![display];
            if coded != display {
                sizes.push(coded);
            }
            let mut why = Vec::new();
            for size in sizes {
                match self.get_into(d, surface, size, display, fourcc) {
                    Ok(bytes) => {
                        self.get_size = Some(size);
                        return Ok(bytes);
                    }
                    Err(e) => why.push(e),
                }
            }
            Err(why.join("; "))
        }

        fn read_route(
            &mut self,
            route: Route,
            d: &Display,
            surface: VaSurfaceId,
            display: (u32, u32),
            coded: (u32, u32),
            fourcc: u32,
        ) -> std::result::Result<Vec<u8>, String> {
            match route {
                Route::Derive => {
                    let out = self.read_via_derive(d, surface, display, fourcc);
                    if out.is_ok() {
                        self.derived += 1;
                    }
                    out
                }
                Route::GetImage => {
                    let out = self.read_via_get_image(d, surface, display, coded, fourcc);
                    if out.is_ok() {
                        self.fetched += 1;
                    }
                    out
                }
            }
        }

        /// The picture in `surface`, by whichever route this driver supports.
        ///
        /// Panics — loudly, with what every route said — when none of them can read it.
        /// There is deliberately no skip: a leg that could not read a surface must
        /// fail, not pass quietly (module docs).
        fn read(
            &mut self,
            d: &Display,
            surface: VaSurfaceId,
            display: (u32, u32),
            coded: (u32, u32),
            fourcc: u32,
            what: &str,
        ) -> Vec<u8> {
            // The surface must be finished before it is read. The production export
            // does exactly this before the fds leave, and for the same reason: VAAPI
            // exposes no fence to the consumer.
            //
            // SAFETY: a live display and a surface from its own pool.
            let status = unsafe { (d.va.sync_surface)(d.display, surface) };
            if status != VA_STATUS_SUCCESS {
                panic!("{what}: {:#}", d.va.err("vaSyncSurface", status));
            }
            if let Some(route) = self.route {
                return match self.read_route(route, d, surface, display, coded, fourcc) {
                    Ok(bytes) => bytes,
                    Err(e) => panic!(
                        "{what}: the {route:?} readback stopped working part-way through \
                         a run — {e}"
                    ),
                };
            }
            let order = match self.forced {
                Some(r) => vec![r],
                None => vec![Route::Derive, Route::GetImage],
            };
            let mut why = Vec::new();
            for route in order {
                match self.read_route(route, d, surface, display, coded, fourcc) {
                    Ok(bytes) => {
                        eprintln!("readback route: {route:?}");
                        self.route = Some(route);
                        return bytes;
                    }
                    Err(e) => why.push(format!("{route:?}: {e}")),
                }
            }
            panic!(
                "{what}: NO readback route could read the decoded surface, so this leg \
                 can prove nothing and refuses to pass — {}. The driver offers image \
                 formats [{}]",
                why.join(" | "),
                self.offered()
            );
        }

        /// Read one surface through BOTH routes and require them to agree.
        ///
        /// The only check that can catch a `vaDeriveImage` which "succeeds" onto tiled
        /// bytes: the descriptor looks ordinary, the walk reads it happily, and the
        /// pixels are a permutation of the picture. `vaGetImage` asks the driver to
        /// detile, so where both answer, agreement is evidence that derive's mapping
        /// really is linear.
        ///
        /// A route that refuses is reported, not failed: that is exactly the case
        /// [`Self::read`] is written to survive.
        fn cross_check(
            &mut self,
            d: &Display,
            surface: VaSurfaceId,
            display: (u32, u32),
            coded: (u32, u32),
            fourcc: u32,
            what: &str,
        ) {
            let derived = self.read_via_derive(d, surface, display, fourcc);
            let fetched = self.read_via_get_image(d, surface, display, coded, fourcc);
            match (&derived, &fetched) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(
                        a.len(),
                        b.len(),
                        "{what}: the two readback routes disagree on the picture's size"
                    );
                    if a != b {
                        let diff = localise(a, b, display, fourcc);
                        panic!(
                            "{what}: vaDeriveImage and vaGetImage read DIFFERENT pixels \
                             out of one surface — {diff}. Derive is handing back memory \
                             this walk cannot address linearly (tiled or swizzled), so \
                             every hash taken through it is meaningless. Re-run with \
                             PF_VAAPI_READBACK=getimage"
                        );
                    }
                    eprintln!("{what}: both readback routes agree ({} bytes)", a.len());
                }
                (Ok(a), Err(e)) => eprintln!(
                    "{what}: vaDeriveImage answers ({} bytes); vaGetImage does not — {e}",
                    a.len()
                ),
                (Err(e), Ok(b)) => eprintln!(
                    "{what}: vaGetImage answers ({} bytes); vaDeriveImage does not — {e}",
                    b.len()
                ),
                (Err(a), Err(b)) => panic!(
                    "{what}: NEITHER readback route can read this surface — derive: {a} \
                     | getimage: {b}. The driver offers image formats [{}]",
                    self.offered()
                ),
            }
        }

        /// One line naming which route answered and how often, so a run says it rather
        /// than leaving it to be inferred from a passing test.
        fn summary(&self) -> String {
            format!(
                "readback via {:?} ({} derived, {} vaGetImage)",
                self.route, self.derived, self.fetched
            )
        }
    }

    // -----------------------------------------------------------------------
    // Divergence: what a hash mismatch will not tell you
    // -----------------------------------------------------------------------

    /// Where two same-shaped pictures differ.
    ///
    /// "N frames differ" is not a lead; "first divergence at frame 3, one 16x24 luma
    /// block, chroma clean" is what solved the last two defects in this program. This
    /// is what turns the former into the latter wherever a reference picture exists —
    /// [`AV1_FRAME0_NV12`] for AV1 display frame 0, the two readback routes against
    /// each other, and the harness's own bytes in the counterfactual that proves the
    /// comparison can fail.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Divergence {
        luma_samples: usize,
        chroma_samples: usize,
        /// Inclusive bounding box of the differing LUMA samples, in picture
        /// coordinates.
        luma_box: Option<(u32, u32, u32, u32)>,
        max_delta: u32,
        /// Ten-bit only: samples whose low six bits are set. P010 puts the ten
        /// meaningful bits in the HIGH end of each 16-bit word, so a non-zero count
        /// here means the driver handed back LSB-aligned samples and the divergence is
        /// a format misunderstanding rather than a decode fault.
        low_bits_set: usize,
    }

    impl std::fmt::Display for Divergence {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if self.luma_samples == 0 && self.chroma_samples == 0 {
                return write!(f, "identical");
            }
            write!(
                f,
                "{} luma sample(s), {} chroma sample(s), max |delta| {}",
                self.luma_samples, self.chroma_samples, self.max_delta
            )?;
            if let Some((x0, y0, x1, y1)) = self.luma_box {
                write!(
                    f,
                    ", luma bounding box ({x0},{y0})..({x1},{y1}) = {}x{}",
                    x1 - x0 + 1,
                    y1 - y0 + 1
                )?;
            }
            if self.chroma_samples == 0 {
                write!(f, ", chroma CLEAN")?;
            }
            if self.low_bits_set > 0 {
                write!(
                    f,
                    ", and {} sample(s) have their low six bits set — P010's ten bits \
                     belong in the HIGH end of each word, so suspect the FORMAT before \
                     the decode",
                    self.low_bits_set
                )?;
            }
            Ok(())
        }
    }

    /// Compare two tightly packed pictures of the same shape.
    fn localise(got: &[u8], want: &[u8], display: (u32, u32), fourcc: u32) -> Divergence {
        let stride = if fourcc == pf_vaadec::VA_FOURCC_P010 {
            2usize
        } else {
            1
        };
        let (width, height) = (display.0 as usize, display.1 as usize);
        let luma_bytes = width * height * stride;
        let sample = |buf: &[u8], at: usize| -> u32 {
            if stride == 2 {
                u32::from(u16::from_le_bytes([buf[at], buf[at + 1]]))
            } else {
                u32::from(buf[at])
            }
        };
        let mut d = Divergence {
            luma_samples: 0,
            chroma_samples: 0,
            luma_box: None,
            max_delta: 0,
            low_bits_set: 0,
        };
        let end = got.len().min(want.len());
        let mut at = 0usize;
        while at + stride <= end {
            let (a, b) = (sample(got, at), sample(want, at));
            if stride == 2 && a & 0x3f != 0 {
                d.low_bits_set += 1;
            }
            if a != b {
                d.max_delta = d.max_delta.max(a.abs_diff(b));
                if at < luma_bytes {
                    d.luma_samples += 1;
                    let index = at / stride;
                    let (x, y) = ((index % width) as u32, (index / width) as u32);
                    d.luma_box = Some(match d.luma_box {
                        None => (x, y, x, y),
                        Some((x0, y0, x1, y1)) => (x0.min(x), y0.min(y), x1.max(x), y1.max(y)),
                    });
                } else {
                    d.chroma_samples += 1;
                }
            }
            at += stride;
        }
        d
    }

    // -----------------------------------------------------------------------
    // Decode and display order, from a planner run alongside the decoder's own
    // -----------------------------------------------------------------------

    /// The decode order and the display order of a stream's pictures, as `PicId`s.
    ///
    /// Both come from a planner run ALONGSIDE the rung's own, over the same access
    /// units: the planner is deterministic, so the ids it hands this walk are the ids
    /// it hands the rung, and no production code has to grow a test accessor.
    ///
    /// The hardware legs do not USE this to find surfaces — they hash what the rung
    /// delivers, in delivery order (module docs). It is what the CPU guards check the
    /// golden files and the frame counts against, so a regenerated vector fails on a
    /// laptop rather than on the one box with a VAAPI driver.
    struct Order {
        /// Every DECODED picture in submission order — one per access unit on
        /// H.264/H.265, one per FRAME on AV1 where a unit may carry several.
        decode: Vec<u64>,
        /// The same ids in the planner's output (bumping) order, flush included.
        display: Vec<u64>,
        /// The ids each ACCESS UNIT decodes, in submission order. An access unit that
        /// decodes nothing — an HEVC RASL skipped after an open-GOP join — contributes
        /// an EMPTY entry rather than none, so the index stays the unit's own.
        per_unit: Vec<Vec<u64>>,
    }

    impl Order {
        fn empty() -> Order {
            Order {
                decode: Vec::new(),
                display: Vec::new(),
                per_unit: Vec::new(),
            }
        }
    }

    fn order_h264(aus: &[&[u8]]) -> Order {
        let mut planner = pf_vaadec::H264Planner::new();
        let mut order = Order::empty();
        for (index, au) in aus.iter().enumerate() {
            let plan = planner
                .plan_au(au)
                .unwrap_or_else(|e| panic!("AU {index}: the clean vector must plan, got {e:?}"));
            assert_eq!(
                (plan.picture.display_crop.x, plan.picture.display_crop.y),
                (0, 0),
                "AU {index}: this rung REFUSES a non-zero conformance-window origin \
                 (`shape_of`), so a vector that had one could not be decoded here at all"
            );
            let id = plan
                .dpb
                .stored
                .unwrap_or_else(|| panic!("AU {index}: every picture of this vector is stored"));
            order.decode.push(id);
            order.per_unit.push(vec![id]);
            order.display.extend(plan.dpb.outputs.iter().copied());
        }
        order.display.extend(planner.flush().outputs);
        order
    }

    /// [`order_h264`] for HEVC, with the one thing H.264 has no counterpart to: a
    /// **RASL picture skipped after an open-GOP join** decodes nothing.
    ///
    /// `PlanErrorH265::RaslSkipped` is the spec's own answer (8.1.3 NOTE) and the rung
    /// treats it as an Ok-skip, so such an access unit contributes no picture and no
    /// output.
    fn order_h265(aus: &[&[u8]]) -> Order {
        let mut planner = pf_vaadec::H265Planner::new();
        let mut order = Order::empty();
        for (index, au) in aus.iter().enumerate() {
            let plan = match planner.plan_au(au) {
                Ok(plan) => plan,
                Err(pf_vaadec::PlanErrorH265::RaslSkipped { .. }) => {
                    order.per_unit.push(Vec::new());
                    continue;
                }
                Err(e) => panic!("AU {index}: the clean vector must plan, got {e:?}"),
            };
            assert_eq!(
                (plan.picture.display_crop.x, plan.picture.display_crop.y),
                (0, 0),
                "AU {index}: this rung refuses a non-zero conformance-window origin"
            );
            let id = plan
                .dpb
                .stored
                .unwrap_or_else(|| panic!("AU {index}: every picture of this vector is stored"));
            order.decode.push(id);
            order.per_unit.push(vec![id]);
            order.display.extend(plan.dpb.outputs.iter().copied());
        }
        order.display.extend(planner.flush().outputs);
        order
    }

    /// The AV1 stream's decode and display orders.
    ///
    /// Where the H.264/H.265 walks push one decoded picture per access unit, this one
    /// pushes one per FRAME and a unit may carry several — which is the whole
    /// difference. `display` is still the planner's own output list; AV1 has no bumping
    /// process, so a picture is output by the unit that shows it and there is no flush
    /// to drain at the end.
    fn order_av1(units: &[&[u8]], render: (u32, u32)) -> Order {
        let mut planner = pf_vaadec::Av1Planner::new();
        let mut order = Order::empty();
        for (index, unit) in units.iter().enumerate() {
            let plans = planner
                .plan_au(unit)
                .unwrap_or_else(|e| panic!("unit {index}: the clean vector must plan, got {e}"));
            let mut this_unit = Vec::new();
            for plan in &plans {
                assert!(
                    plan.warnings.is_empty(),
                    "unit {index}: a clean vector must plan without warnings, got {:?}",
                    plan.warnings
                );
                assert_eq!(
                    (plan.picture.render_width, plan.picture.render_height),
                    render,
                    "unit {index}: the goldens are the {render:?} render region"
                );
                if let Some(id) = plan.dpb.stored {
                    order.decode.push(id);
                    this_unit.push(id);
                }
                order.display.extend(plan.dpb.outputs.iter().copied());
            }
            order.per_unit.push(this_unit);
        }
        order
    }

    // -----------------------------------------------------------------------
    // The runs
    // -----------------------------------------------------------------------

    /// Read back the picture a delivered frame carries, packed as the goldens hash it.
    ///
    /// The frame names its own surface — [`VaRelease::surface`], stamped when `finish`
    /// exported it — so nothing here has to work out which pool entry holds which
    /// picture. It also carries its own display region and fourcc, recorded when the
    /// picture DECODED (`PictureFacts`), which is the same pair the presenter is handed;
    /// reading them from anywhere else would be a second guess that could differ.
    fn read_frame(
        decoder: &NativeVaapiDecoder,
        readback: &mut Readback,
        frame: &DmabufFrame,
        what: &str,
    ) -> Vec<u8> {
        let release = frame.guard.0.release;
        let (surface, coded, fourcc) = {
            let s = decoder
                .session
                .as_ref()
                .unwrap_or_else(|| panic!("{what}: a frame came back with no session behind it"));
            assert_eq!(
                release.generation, s.generation,
                "{what}: this frame names a RETIRED surface pool, so its pixels are not \
                 this session's — nothing in these vectors renegotiates, so a mismatch \
                 here is a bookkeeping defect rather than a stream that resized"
            );
            (
                s.surfaces[release.surface],
                (s.shape.coded_width, s.shape.coded_height),
                s.fourcc,
            )
        };
        assert_eq!(
            frame.fourcc, fourcc,
            "{what}: the frame's fourcc is not the pool's — `finish` is supposed to \
             refuse that before it ships"
        );
        let display = (frame.width, frame.height);
        // The first frame of a leg is read through BOTH routes, and they must agree.
        // Skipped when a route was PINNED: the pin exists precisely for a box where one
        // of them is wrong, and failing the run because it is wrong would defeat it.
        if readback.route.is_none() && readback.forced.is_none() {
            readback.cross_check(&decoder.display, surface, display, coded, fourcc, what);
        }
        let bytes = readback.read(&decoder.display, surface, display, coded, fourcc, what);
        assert_eq!(
            bytes.len(),
            pf_vaadec::packed_len(display, fourcc).expect("the pool's fourcc is one of ours"),
            "{what}: the readback is not the golden's own layout"
        );
        bytes
    }

    /// Compare the hash of every DELIVERED frame against the goldens, in order,
    /// printing the first ten divergences and returning how many there were and where
    /// the first one is.
    ///
    /// A separate function from the run that produces the hashes so it can be driven
    /// from a CPU test with a deliberately corrupted list —
    /// [`the_comparison_catches_a_corrupted_frame`] is that counterfactual, and it is
    /// the answer to "prove this harness can fail".
    fn compare(hashes: &[String], goldens: &[&str], label: &str) -> (usize, Option<usize>) {
        let mut mismatches = 0usize;
        let mut first = None;
        for (n, (got, golden)) in hashes.iter().zip(goldens.iter()).enumerate() {
            if got != golden {
                if mismatches < 10 {
                    eprintln!("{label}: display frame {n}: {got} != {golden}");
                }
                if first.is_none() {
                    first = Some(n);
                }
                mismatches += 1;
            }
        }
        (mismatches, first)
    }

    /// The verdict, spelled the way the last two defects were localised from.
    fn verdict(
        mismatches: usize,
        first: Option<usize>,
        total: usize,
        label: &str,
        readback: &str,
        opening: &str,
    ) {
        assert_eq!(
            mismatches, 0,
            "{label}: {mismatches}/{total} frames diverge from libavcodec's software \
             decode (first ten above; first divergence at display frame {first:?}). \
             {opening} Read the signature as evidence about WHERE, not about WHAT — the \
             D3D11VA AV1 defect had two unlike signatures on two vendors and was ONE \
             bug. Readback was {readback}; PF_VAAPI_READBACK=getimage forces the copying \
             route, and PF_VAAPI_DUMP=<tag> writes the raw planes"
        );
        eprintln!(
            "{label}: {total} frames bit-identical to libavcodec software decode ({readback})"
        );
    }

    /// Write one frame's raw planes to the temp directory when `PF_VAAPI_DUMP` is set —
    /// the lever that turned "186 frames differ" into a located defect on the D3D11VA
    /// rung, by giving `ffmpeg -f rawvideo` something to compare against.
    fn dump(tag: &Option<String>, label: &str, what: &str, bytes: &[u8]) {
        let Some(tag) = tag else { return };
        let path = std::env::temp_dir().join(format!(
            "pf-vaapi-{tag}-{}-{what}.bin",
            label.replace([' ', '(', ')', ',', '.'], "")
        ));
        std::fs::write(&path, bytes).expect("write the dump");
        eprintln!("dumped {what} -> {}", path.display());
    }

    /// Everything a run collects, so the two drivers below can share the assertions
    /// that matter rather than two hand-copied sets.
    struct Delivered {
        hashes: Vec<String>,
        /// The first delivered frame's keyframe flag — a fact about the DELIVERY path
        /// that used to be wrong on every reordering stream.
        first_keyframe: bool,
        /// The first delivered frame's pixels, for the one leg that has libavcodec's.
        first_bytes: Vec<u8>,
        /// How many frames the deliverable queue had to DROP. Anything but zero is a
        /// golden that can never be checked.
        dropped: u64,
    }

    /// Drive one stream's access units through a real rung, hashing every frame it
    /// hands back, then drain the tail.
    ///
    /// The tail is not optional and not bookkeeping: `flush` is where the pictures the
    /// DPB is still buffering for reorder come from — seven of the H.264 vector's 250,
    /// two of the HEVC vector's, two of Main 10's — and a run that stopped at the last
    /// access unit would be exactly that many frames short of the goldens, which reads
    /// like missing pictures rather than like a harness that never asked.
    fn drive(
        decoder: &mut NativeVaapiDecoder,
        readback: &mut Readback,
        units: &[&[u8]],
        label: &str,
    ) -> Delivered {
        let mut hashes = Vec::new();
        let mut first_keyframe = false;
        let mut first_bytes = Vec::new();
        for (index, unit) in units.iter().enumerate() {
            let frame = decoder
                .decode(unit)
                .unwrap_or_else(|e| panic!("{label} AU {index}: decode failed — {e:#}"));
            if let Some(frame) = frame {
                let what = format!("{label} AU {index} -> display frame {}", hashes.len());
                let bytes = read_frame(decoder, readback, &frame, &what);
                if hashes.is_empty() {
                    first_keyframe = frame.keyframe;
                    first_bytes = bytes.clone();
                }
                hashes.push(sha256_hex(&bytes));
            }
        }
        let tail = decoder.flush();
        eprintln!("{label}: {} frame(s) came out of the flush", tail.len());
        for frame in &tail {
            let what = format!("{label} flush -> display frame {}", hashes.len());
            let bytes = read_frame(decoder, readback, frame, &what);
            if hashes.is_empty() {
                first_keyframe = frame.keyframe;
                first_bytes = bytes.clone();
            }
            hashes.push(sha256_hex(&bytes));
        }
        Delivered {
            hashes,
            first_keyframe,
            first_bytes,
            dropped: decoder.health().dropped,
        }
    }

    /// The assertions every leg makes about what came back, before a single hash is
    /// compared.
    fn check_delivery(d: &Delivered, goldens: &[&str], label: &str) {
        assert_eq!(
            d.dropped, 0,
            "{label}: the rung DROPPED {} display-ready frame(s) because its deliverable \
             queue overflowed. Every one of them is a golden that can never be checked, \
             so the comparison below would be measuring a shorter stream than the \
             goldens describe",
            d.dropped
        );
        assert_eq!(
            d.hashes.len(),
            goldens.len(),
            "{label}: the rung delivered {} frames and the goldens carry {}. This is the \
             delivery path, not the decode: the rung must hand back every picture the \
             planner outputs, `flush` included",
            d.hashes.len(),
            goldens.len()
        );
        assert!(
            d.first_keyframe,
            "{label}: the FIRST delivered frame is not flagged as a keyframe. Every one \
             of these streams opens on an IDR or an AV1 key frame, and that frame is the \
             first thing displayed — a rung that labels the access unit rather than the \
             picture it displays gets this wrong on any stream that reorders, and \
             `DecodedImage::is_keyframe` is the pump's post-loss re-anchor signal"
        );
    }

    /// Decode `aus` through a real [`NativeVaapiDecoder`] and compare every delivered
    /// frame against libavcodec's goldens.
    fn parity_run(
        codec: pf_vaadec::Codec,
        stream: StreamFormat,
        aus: &[&[u8]],
        order: &Order,
        goldens: &[&str],
        expected_aus: usize,
        label: &str,
    ) {
        assert_eq!(
            aus.len(),
            expected_aus,
            "{label}: the vector must split into {expected_aus} access units — a \
             different count means this file's splitter disagrees with pf-bitstream's, \
             and nothing below it is meaningful"
        );
        assert_eq!(
            order.display.len(),
            goldens.len(),
            "{label}: the planner outputs {} pictures, the goldens carry {}",
            order.display.len(),
            goldens.len()
        );

        let mut decoder = NativeVaapiDecoder::new(codec, stream)
            .unwrap_or_else(|e| panic!("{label}: this box must host this profile — {e:#}"));
        let mut readback = Readback::new(&decoder.display);
        let dump_tag = std::env::var("PF_VAAPI_DUMP").ok();

        let delivered = drive(&mut decoder, &mut readback, aus, label);
        dump(&dump_tag, label, "display0", &delivered.first_bytes);
        check_delivery(&delivered, goldens, label);

        let (mismatches, first) = compare(&delivered.hashes, goldens, label);
        let readback_note = readback.summary();
        readback.destroy_staging(&decoder.display);
        verdict(
            mismatches,
            first,
            goldens.len(),
            label,
            &readback_note,
            "Display frame 0 is intra-only — if IT diverges suspect the readback \
             geometry (pitch, crop, plane offset) or the surface format rather than the \
             decode.",
        );
    }

    /// The AV1 leg of [`parity_run`].
    ///
    /// It drives the same production entry point — [`NativeVaapiDecoder::decode`] takes
    /// a whole temporal unit, exactly as the stream does — so the unit loop,
    /// `frame_av1`'s slot bookkeeping and the `show` suppression are all under test. Two
    /// things make it a separate function rather than a parameter:
    ///
    /// * a temporal unit is not a picture. 24 of the vendored vector's 250 units carry a
    ///   HIDDEN frame as well as the shown one, so 274 pictures decode and 250 display,
    ///   and this leg asserts that gap from the planner rather than assuming it;
    /// * it has libavcodec's actual PIXELS for display frame 0 ([`AV1_FRAME0_NV12`]),
    ///   which is the only place in this program a divergence can be localised without
    ///   a second GPU to compare against.
    #[allow(clippy::too_many_arguments)]
    fn av1_parity_run(
        units: &[&[u8]],
        order: &Order,
        goldens: &[&str],
        unit_count: usize,
        decoded_count: usize,
        shown_count: usize,
        frame0_golden: Option<&[u8]>,
        label: &str,
    ) {
        assert_eq!(
            units.len(),
            unit_count,
            "{label}: the IVF reader disagrees with the stream's temporal-unit count"
        );
        assert_eq!(order.decode.len(), decoded_count);
        assert_eq!(order.per_unit.len(), units.len());
        assert_eq!(order.display.len(), goldens.len());
        assert_eq!(order.display.len(), shown_count);

        let mut decoder = NativeVaapiDecoder::new(pf_vaadec::Codec::Av1, StreamFormat::SDR_420_8)
            .unwrap_or_else(|e| panic!("{label}: this box must host AV1 Profile 0 — {e:#}"));
        let mut readback = Readback::new(&decoder.display);
        let dump_tag = std::env::var("PF_VAAPI_DUMP").ok();

        let delivered = drive(&mut decoder, &mut readback, units, label);
        dump(&dump_tag, label, "display0", &delivered.first_bytes);
        check_delivery(&delivered, goldens, label);

        let hidden = decoded_count - shown_count;
        assert_eq!(
            delivered.hashes.len(),
            shown_count,
            "{label}: {decoded_count} pictures decode and {shown_count} display, so \
             {hidden} must have been decoded and WITHHELD. On a stream with no hidden \
             frames both sides are equal and this is a tautology — deliberately, so one \
             harness serves both shapes"
        );

        // The one place in this program where a divergence can be localised without a
        // second GPU to compare against: libavcodec's own first frame, as pixels.
        if let Some(golden) = frame0_golden {
            if delivered.first_bytes.as_slice() != golden {
                let diff = localise(
                    &delivered.first_bytes,
                    golden,
                    DISPLAY_AV1,
                    pf_vaadec::VA_FOURCC_NV12,
                );
                panic!(
                    "{label}: display frame 0 does not match libavcodec's own pixels — \
                     {diff}. It is a KEY frame with no references, so this is readback \
                     geometry, the surface format, or the tile records — never reference \
                     handling"
                );
            }
            eprintln!("{label}: display frame 0 is byte-identical to libavcodec's pixels");
        }

        let (mismatches, first) = compare(&delivered.hashes, goldens, label);
        let readback_note = readback.summary();
        readback.destroy_staging(&decoder.display);
        verdict(
            mismatches,
            first,
            goldens.len(),
            label,
            &readback_note,
            &format!(
                "{hidden} hidden frame(s) were decoded and withheld. Display frame 0 is a \
                 key frame — if IT diverges suspect the readback geometry or the tile \
                 records rather than the reference handling."
            ),
        );
    }

    // -----------------------------------------------------------------------
    // The legs
    // -----------------------------------------------------------------------

    #[test]
    #[ignore = "needs a machine with a libva runtime and an H.264 VLD entry point"]
    fn h264_every_frame_hashes_bit_identical_to_libavcodec() {
        let aus = split_h264_aus(H264_25FPS);
        let order = order_h264(&aus);
        parity_run(
            pf_vaadec::Codec::H264,
            StreamFormat::SDR_420_8,
            &aus,
            &order,
            &golden_hashes(GOLDENS_H264),
            H26X_AU_COUNT,
            "H.264",
        );
    }

    /// **Our own host's output** rather than a conformance vector — the shape that
    /// caught the D3D11VA rung's release-ordering defect after the vector had passed
    /// 250/250 on four GPUs across two milestones.
    ///
    /// See [`LOWDELAY_H264`] for why this rung is argued exempt from that defect, and
    /// why the argument being good is not the same as its having been checked.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an H.264 VLD entry point"]
    fn low_delay_host_h264_every_frame_hashes_bit_identical_to_libavcodec() {
        let aus = split_h264_aus(LOWDELAY_H264);
        let order = order_h264(&aus);
        parity_run(
            pf_vaadec::Codec::H264,
            StreamFormat::SDR_420_8,
            &aus,
            &order,
            &golden_hashes(GOLDENS_LOWDELAY_H264),
            LOWDELAY_H264_AU_COUNT,
            "H.264 (low-delay host stream)",
        );
    }

    #[test]
    #[ignore = "needs a machine with a libva runtime and an HEVC Main VLD entry point"]
    fn h265_every_frame_hashes_bit_identical_to_libavcodec() {
        let aus = split_h265_aus(H265_25FPS);
        let order = order_h265(&aus);
        parity_run(
            pf_vaadec::Codec::H265,
            StreamFormat::SDR_420_8,
            &aus,
            &order,
            &golden_hashes(GOLDENS_H265),
            H26X_AU_COUNT,
            "H.265",
        );
    }

    #[test]
    #[ignore = "needs a machine with a libva runtime and an HEVC Main VLD entry point"]
    fn low_delay_host_h265_every_frame_hashes_bit_identical_to_libavcodec() {
        let aus = split_h265_aus(LOWDELAY_H265);
        let order = order_h265(&aus);
        parity_run(
            pf_vaadec::Codec::H265,
            StreamFormat::SDR_420_8,
            &aus,
            &order,
            &golden_hashes(GOLDENS_LOWDELAY_H265),
            LOWDELAY_H265_AU_COUNT,
            "H.265 (low-delay host stream)",
        );
    }

    /// The ten-bit path, which every HDR session lands on.
    ///
    /// It exercises geometry the 8-bit legs cannot: **P010 samples are two bytes**, so a
    /// row is `width * 2`, and HEVC's granule pads a 240-line picture to a 256-line
    /// surface — the chroma plane therefore starts a long way from where the display
    /// height would put it. And it is the only leg that can tell a Main 10 session that
    /// BUILDS from one that decodes correctly: VAAPI has no per-picture decode status
    /// query, so a stream decoding to garbage logs exactly as cleanly.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an HEVC Main 10 VLD entry point"]
    fn main10_every_frame_hashes_bit_identical_to_libavcodec() {
        let aus = split_h265_aus(MAIN10_H265);
        let order = order_h265(&aus);
        parity_run(
            pf_vaadec::Codec::H265,
            StreamFormat {
                bit_depth: 10,
                ..StreamFormat::SDR_420_8
            },
            &aus,
            &order,
            &golden_hashes(GOLDENS_MAIN10),
            MAIN10_AU_COUNT,
            "HEVC Main 10",
        );
    }

    #[test]
    #[ignore = "needs a machine with a libva runtime and an AV1 VLD entry point"]
    fn av1_every_delivered_frame_hashes_bit_identical_to_libavcodec() {
        let units = split_ivf(AV1_25FPS);
        let order = order_av1(&units, DISPLAY_AV1);
        av1_parity_run(
            &units,
            &order,
            &golden_hashes(GOLDENS_AV1),
            AV1_UNIT_COUNT,
            AV1_DECODED_COUNT,
            AV1_SHOWN_COUNT,
            Some(AV1_FRAME0_NV12),
            "AV1",
        );
    }

    /// **Our own host's AV1, at the only resolution where it emits more than one tile.**
    /// The leg above runs a vector whose every frame is `tile_cols = tile_rows = 1`, so
    /// every tile field `plan_to_va_av1` fills is the degenerate case. This stream is
    /// `tile_rows = 2` on all 60 frames with both tiles in one Tile Group OBU — and it
    /// is 4K, so the readback moves 12.4 MB per frame.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an AV1 VLD entry point"]
    fn low_delay_host_av1_every_frame_hashes_bit_identical_to_libavcodec() {
        let units = split_ivf(LOWDELAY_AV1);
        let order = order_av1(&units, DISPLAY_LOWDELAY_AV1);
        av1_parity_run(
            &units,
            &order,
            &golden_hashes(GOLDENS_LOWDELAY_AV1),
            LOWDELAY_AV1_UNIT_COUNT,
            LOWDELAY_AV1_DECODED_COUNT,
            LOWDELAY_AV1_SHOWN_COUNT,
            // The raw golden is the vendored vector's frame 0, at 320x240. This stream
            // is 4K, so there is nothing to compare pixels against.
            None,
            "AV1 (low-delay host stream, 4K two-tile)",
        );
    }

    // -----------------------------------------------------------------------
    // The harness's own evidence: that it reads real pixels and CAN fail
    // -----------------------------------------------------------------------

    /// Which readback routes this machine's driver supports, on a real decoded surface,
    /// and what they hand back.
    ///
    /// A diagnostic, not a gate — but it FAILS rather than skips if neither route works,
    /// because a box someone deliberately pointed this at is a box that is supposed to
    /// be able to answer.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an H.264 VLD entry point"]
    fn probe_this_machines_readback_routes() {
        let aus = split_h264_aus(H264_25FPS);
        let mut decoder = NativeVaapiDecoder::new(pf_vaadec::Codec::H264, StreamFormat::SDR_420_8)
            .expect("this box is supposed to have a VAAPI H.264 decode entry point");
        let mut frame = None;
        for (index, au) in aus.iter().enumerate() {
            frame = decoder
                .decode(au)
                .unwrap_or_else(|e| panic!("AU {index}: decode failed — {e:#}"));
            if frame.is_some() {
                break;
            }
        }
        let frame = frame.expect("some access unit of the vendored vector must deliver a frame");
        let release = frame.guard.0.release;
        let (surface, display, coded, fourcc) = {
            let s = decoder.session.as_ref().expect("a session");
            (
                s.surfaces[release.surface],
                (frame.width, frame.height),
                (s.shape.coded_width, s.shape.coded_height),
                s.fourcc,
            )
        };
        let mut readback = Readback::new(&decoder.display);
        eprintln!("driver image formats: [{}]", readback.offered());
        eprintln!("surface {surface:#x}: picture {display:?} in a {coded:?} pool");
        eprintln!(
            "derived layout: {}",
            readback.describe(&decoder.display, surface)
        );
        // SAFETY: a live display and a surface from its own pool.
        let status = unsafe { (decoder.display.va.sync_surface)(decoder.display.display, surface) };
        assert_eq!(status, VA_STATUS_SUCCESS, "vaSyncSurface");
        for route in [Route::Derive, Route::GetImage] {
            match readback.read_route(route, &decoder.display, surface, display, coded, fourcc) {
                Ok(bytes) => eprintln!("  {route:?}: {} bytes", bytes.len()),
                Err(e) => eprintln!("  {route:?}: NO — {e}"),
            }
        }
        readback.cross_check(
            &decoder.display,
            surface,
            display,
            coded,
            fourcc,
            "readback probe",
        );
        assert!(
            readback.derived > 0 || readback.fetched > 0,
            "neither readback route works on this device — parity is impossible here, \
             and saying so is the point of this probe"
        );
        readback.destroy_staging(&decoder.display);
    }

    /// **The counterfactual on hardware**: the readback reads real, distinct pixels, and
    /// the comparison the legs use catches a frame that is wrong by one byte.
    ///
    /// Three tests in this program have been found asserting nothing, so the parity legs
    /// owe a proof that they can fail. This is it, driven through the same [`Readback`],
    /// the same [`sha256_hex`], the same [`localise`] and the same [`compare`] the legs
    /// use:
    ///
    /// * a readback that returned zeros, or the same surface every time, would make
    ///   every hash equal — so two different pictures must hash differently;
    /// * a readback that returned a constant would still have the right LENGTH — so the
    ///   picture must not be one repeated byte;
    /// * and one flipped byte must be caught, and LOCALISED to the pixel.
    #[test]
    #[ignore = "needs a machine with a libva runtime and an H.264 VLD entry point"]
    fn the_readback_reads_real_pixels_and_the_comparison_can_fail() {
        let aus = split_h264_aus(H264_25FPS);
        let goldens = golden_hashes(GOLDENS_H264);
        let mut decoder = NativeVaapiDecoder::new(pf_vaadec::Codec::H264, StreamFormat::SDR_420_8)
            .expect("this box is supposed to have a VAAPI H.264 decode entry point");
        let mut readback = Readback::new(&decoder.display);

        let mut frames: Vec<Vec<u8>> = Vec::new();
        for (index, au) in aus.iter().take(20).enumerate() {
            let frame = decoder.decode(au).expect("the clean vector decodes");
            let Some(frame) = frame else { continue };
            let what = format!("counterfactual AU {index}");
            let bytes = read_frame(&decoder, &mut readback, &frame, &what);
            assert!(
                bytes.iter().any(|b| *b != bytes[0]),
                "{what}: the readback handed back {} identical bytes — that is an \
                 unwritten or unmapped surface, not a picture",
                bytes.len()
            );
            frames.push(bytes);
        }
        readback.destroy_staging(&decoder.display);
        assert!(
            frames.len() >= 2,
            "the first twenty access units must deliver at least two pictures"
        );

        let hashes: Vec<String> = frames.iter().map(|b| sha256_hex(b)).collect();
        let distinct: std::collections::HashSet<&String> = hashes.iter().collect();
        assert!(
            distinct.len() > 1,
            "{} decoded pictures produced ONE hash — the readback is reading the same \
             surface, or the same bytes, every time",
            hashes.len()
        );
        let here: Vec<&str> = goldens[..hashes.len()].to_vec();
        assert_eq!(
            compare(&hashes, &here, "counterfactual"),
            (0, None),
            "the first {} display frames must already agree with libavcodec, or this \
             test is measuring a defect rather than its own falsifiability",
            hashes.len()
        );

        // Now the corruption. One luma byte in the LAST frame checked, and the
        // comparison must name that frame and only that frame.
        let victim = hashes.len() - 1;
        let mut corrupted = frames[victim].clone();
        // The luma sample at the dead centre of this vector's 320x240 picture, so the
        // bounding box is a statement about a PIXEL rather than about the first byte of
        // the buffer or the edge of a plane.
        let at = 120 * 320 + 160;
        corrupted[at] ^= 0x01;
        let diff = localise(
            &corrupted,
            &frames[victim],
            (320, 240),
            pf_vaadec::VA_FOURCC_NV12,
        );
        assert_eq!(
            diff.luma_samples, 1,
            "one flipped luma byte, one differing sample"
        );
        assert_eq!(diff.chroma_samples, 0, "chroma must read CLEAN");
        assert_eq!(diff.max_delta, 1);
        assert_eq!(
            diff.luma_box,
            Some((160, 120, 160, 120)),
            "the divergence must be localised to the pixel that was flipped"
        );

        let mut dirty = hashes.clone();
        dirty[victim] = sha256_hex(&corrupted);
        assert_eq!(
            compare(&dirty, &here, "counterfactual"),
            (1, Some(victim)),
            "the comparison every leg uses must catch a one-byte corruption, and name \
             which display frame carries it"
        );
    }

    // -----------------------------------------------------------------------
    // CPU guards — NOT `#[ignore]`d, so ordinary CI notices drift
    // -----------------------------------------------------------------------

    /// The invariant the module docs rest on, asserted mechanically: **the surface
    /// readback's libva entry points are resolved only inside this test module.**
    ///
    /// Not a stylistic preference. A per-frame `vaMapBuffer` on the production video
    /// path would be exactly the copy zero-copy exists to avoid, and this project has a
    /// standing rule against it. Reading this file's own source is what turns "we were
    /// careful" into something a refactor cannot quietly undo: the production [`Libva`]
    /// must resolve none of these, and this module must resolve all of them.
    ///
    /// Doc comments elsewhere in the file name the same calls in prose; the scan looks
    /// for the QUOTED symbol strings a `dlsym` needs, which prose never contains.
    #[test]
    fn the_readback_entry_points_are_resolved_only_inside_this_module() {
        const SOURCE: &str = include_str!("video_vaapi_native.rs");
        const MARKER: &str = "mod parity {";
        let at = SOURCE
            .find(MARKER)
            .expect("this module's own header is in this module's own file");
        let (production, harness) = SOURCE.split_at(at);
        for symbol in [
            "\"vaDeriveImage\"",
            "\"vaCreateImage\"",
            "\"vaGetImage\"",
            "\"vaDestroyImage\"",
            "\"vaMapBuffer\"",
            "\"vaUnmapBuffer\"",
            "\"vaQueryImageFormats\"",
            "\"vaMaxNumImageFormats\"",
        ] {
            assert!(
                !production.contains(symbol),
                "{symbol} is resolved OUTSIDE the `#[cfg(test)] mod parity` block. The \
                 surface readback is a test-only facility: a shipped build must not be \
                 able to map a decode surface at all, which is what keeps the zero-copy \
                 guarantee structural rather than a promise"
            );
            assert!(
                harness.contains(symbol),
                "{symbol} is no longer resolved by the parity harness — if the readback \
                 moved, this guard has to move with it or it protects nothing"
            );
        }
    }

    /// The planners' display orders match the golden sets, on every one of the seven
    /// streams these legs decode — checked on CPU so a regenerated vector or a change in
    /// the bumping process fails here rather than as a mysterious hardware failure on a
    /// machine somebody had to walk to.
    #[test]
    fn every_golden_set_matches_its_planners_display_order() {
        for (label, order, goldens) in [
            (
                "H.264",
                order_h264(&split_h264_aus(H264_25FPS)),
                golden_hashes(GOLDENS_H264),
            ),
            (
                "H.264 low-delay",
                order_h264(&split_h264_aus(LOWDELAY_H264)),
                golden_hashes(GOLDENS_LOWDELAY_H264),
            ),
            (
                "H.265",
                order_h265(&split_h265_aus(H265_25FPS)),
                golden_hashes(GOLDENS_H265),
            ),
            (
                "H.265 low-delay",
                order_h265(&split_h265_aus(LOWDELAY_H265)),
                golden_hashes(GOLDENS_LOWDELAY_H265),
            ),
            (
                "HEVC Main 10",
                order_h265(&split_h265_aus(MAIN10_H265)),
                golden_hashes(GOLDENS_MAIN10),
            ),
            (
                "AV1",
                order_av1(&split_ivf(AV1_25FPS), DISPLAY_AV1),
                golden_hashes(GOLDENS_AV1),
            ),
            (
                "AV1 low-delay 4K",
                order_av1(&split_ivf(LOWDELAY_AV1), DISPLAY_LOWDELAY_AV1),
                golden_hashes(GOLDENS_LOWDELAY_AV1),
            ),
        ] {
            assert_eq!(
                order.display.len(),
                goldens.len(),
                "{label}: the planner outputs {} pictures and the golden file carries {}",
                order.display.len(),
                goldens.len()
            );
            assert!(
                order.decode.len() >= order.display.len(),
                "{label}: a picture cannot be displayed without being decoded"
            );
            for id in &order.display {
                assert!(
                    order.decode.contains(id),
                    "{label}: display order names PicId {id}, which nothing decodes — the \
                     hardware legs would fail on this with a message about the rung"
                );
            }
            assert_eq!(
                goldens.len(),
                goldens
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                "{label}: two display frames carry the SAME golden hash. That is not \
                 impossible in principle, but on these vectors it would mean the golden \
                 file was generated from a stream that repeated a frame — and a parity \
                 leg cannot tell a correctly repeated frame from a rung that delivered \
                 one picture twice"
            );
        }
    }

    /// The counts the AV1 legs assert are what the PLANNER implies, and the two AV1
    /// streams really are the opposite shapes their constants claim.
    #[test]
    fn the_two_av1_streams_are_the_opposite_shapes_the_legs_claim() {
        let vendored = order_av1(&split_ivf(AV1_25FPS), DISPLAY_AV1);
        assert_eq!(vendored.per_unit.len(), AV1_UNIT_COUNT);
        assert_eq!(vendored.decode.len(), AV1_DECODED_COUNT);
        assert_eq!(vendored.display.len(), AV1_SHOWN_COUNT);
        assert_eq!(
            vendored.per_unit.iter().filter(|u| u.len() > 1).count(),
            AV1_DECODED_COUNT - AV1_SHOWN_COUNT,
            "24 units must carry a hidden frame as well as the shown one — without them \
             the AV1 leg proves nothing the H.264 leg does not already prove"
        );

        let ours = order_av1(&split_ivf(LOWDELAY_AV1), DISPLAY_LOWDELAY_AV1);
        assert_eq!(ours.per_unit.len(), LOWDELAY_AV1_UNIT_COUNT);
        assert_eq!(ours.decode.len(), LOWDELAY_AV1_DECODED_COUNT);
        assert_eq!(ours.display.len(), LOWDELAY_AV1_SHOWN_COUNT);
        assert!(
            ours.per_unit.iter().all(|u| u.len() == 1),
            "our host emits one frame per temporal unit and no hidden frames — the \
             OPPOSITE shape to the vendored vector, which is why both legs exist"
        );
    }

    /// Both vendored H.26x vectors REORDER, and our own streams do not.
    ///
    /// The first half is why the legs need `flush` and why delivery order is a claim
    /// worth checking at all; the second is why our fixtures represent what punktfunk
    /// actually streams. Asserted so neither claim can go stale.
    #[test]
    fn the_vendored_vectors_reorder_and_our_own_streams_do_not() {
        for (label, order) in [
            ("H.264", order_h264(&split_h264_aus(H264_25FPS))),
            ("H.265", order_h265(&split_h265_aus(H265_25FPS))),
        ] {
            assert_ne!(
                order.decode, order.display,
                "{label}: this vector no longer reorders — the tail `flush` drains would \
                 then be empty and these legs would stop covering the reordering path"
            );
        }
        for (label, order) in [
            (
                "H.264 low-delay",
                order_h264(&split_h264_aus(LOWDELAY_H264)),
            ),
            (
                "H.265 low-delay",
                order_h265(&split_h265_aus(LOWDELAY_H265)),
            ),
        ] {
            assert_eq!(
                order.decode, order.display,
                "{label}: our host emits zero-reorder output, so decode order IS display \
                 order — if that stops being true these fixtures no longer represent \
                 what punktfunk streams"
            );
        }
    }

    /// **The counterfactual, on CPU**: the comparison every leg's verdict rests on
    /// catches a wrong frame and names it.
    ///
    /// Runs on macOS and in the container with no device, so the falsifiability of the
    /// parity legs is checked by ordinary CI rather than only on the one box that has a
    /// VAAPI driver.
    #[test]
    fn the_comparison_catches_a_corrupted_frame() {
        let goldens = ["aa", "bb", "cc"];
        let clean: Vec<String> = goldens.iter().map(|g| (*g).to_string()).collect();
        assert_eq!(
            compare(&clean, &goldens, "cpu"),
            (0, None),
            "an agreeing set must report no divergence"
        );

        let mut one = clean.clone();
        one[1] = "beef".to_string();
        assert_eq!(
            compare(&one, &goldens, "cpu"),
            (1, Some(1)),
            "one wrong frame must be reported once, at its DISPLAY index"
        );

        let mut two = one.clone();
        two[0] = "dead".to_string();
        assert_eq!(
            compare(&two, &goldens, "cpu"),
            (2, Some(0)),
            "the first divergence must be the FIRST one, not the last seen"
        );
    }

    /// [`localise`] separates the plane, the region and the magnitude — the three things
    /// a hash cannot say and the three that located the last two defects.
    #[test]
    fn a_divergence_names_the_plane_the_box_and_the_magnitude() {
        let (w, h) = (320u32, 240u32);
        let clean = vec![0x40u8; (w * h + w * h / 2) as usize];

        // One luma block, chroma clean — the NVIDIA signature.
        let mut one_block = clean.clone();
        for y in 24..48u32 {
            for x in 16..32u32 {
                one_block[(y * w + x) as usize] = 0x48;
            }
        }
        let d = localise(&one_block, &clean, (w, h), pf_vaadec::VA_FOURCC_NV12);
        assert_eq!(d.luma_samples, 16 * 24);
        assert_eq!(d.chroma_samples, 0);
        assert_eq!(d.luma_box, Some((16, 24, 31, 47)));
        assert_eq!(d.max_delta, 8);
        assert!(format!("{d}").contains("chroma CLEAN"));
        assert!(format!("{d}").contains("16x24"));

        // Chroma too, and badly — the Intel signature.
        let structural = vec![0xffu8; clean.len()];
        let d = localise(&structural, &clean, (w, h), pf_vaadec::VA_FOURCC_NV12);
        assert_eq!(d.luma_samples, (w * h) as usize);
        assert_eq!(d.chroma_samples, (w * h / 2) as usize);
        assert_eq!(d.max_delta, 0xff - 0x40);
        assert!(!format!("{d}").contains("chroma CLEAN"));

        assert_eq!(
            localise(&clean, &clean, (w, h), pf_vaadec::VA_FOURCC_NV12).luma_samples,
            0
        );
        assert_eq!(
            format!(
                "{}",
                localise(&clean, &clean, (w, h), pf_vaadec::VA_FOURCC_NV12)
            ),
            "identical"
        );
    }

    /// Ten-bit samples read as LSB-aligned are NAMED as a format problem rather than
    /// reported as a decode divergence.
    ///
    /// The trap the Main 10 golden's header warns about, and the one thing about that
    /// leg a reader would otherwise have to re-derive from 50 wrong hashes: P010 puts
    /// the ten bits in the HIGH end of each 16-bit word, so a driver handing back
    /// `yuv420p10le` produces a buffer of exactly the right LENGTH and entirely the
    /// wrong content.
    #[test]
    fn lsb_aligned_ten_bit_samples_are_called_out_as_a_format_problem() {
        let (w, h) = (16u32, 16u32);
        let samples = (w * h + w * h / 2) as usize;
        // MSB-aligned: 0x0200 is 8 << 6, and its low six bits are clear.
        let msb: Vec<u8> = (0..samples).flat_map(|_| 0x0200u16.to_le_bytes()).collect();
        // LSB-aligned: the same ten-bit value, 8, unshifted.
        let lsb: Vec<u8> = (0..samples).flat_map(|_| 0x0008u16.to_le_bytes()).collect();

        let d = localise(&lsb, &msb, (w, h), pf_vaadec::VA_FOURCC_P010);
        assert_eq!(d.low_bits_set, samples, "every sample carries low bits");
        assert!(
            format!("{d}").contains("low six bits"),
            "the report must point at the FORMAT: {d}"
        );

        let d = localise(&msb, &msb, (w, h), pf_vaadec::VA_FOURCC_P010);
        assert_eq!(d.low_bits_set, 0);
        assert_eq!(format!("{d}"), "identical");
    }
}
