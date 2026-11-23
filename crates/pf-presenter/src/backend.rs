use crate::overlay::{OverlayFrame, SharedDevice};
use crate::vk::{FrameInput, PresentPref};
use anyhow::Result;

pub enum Presenter {
    Vulkan(crate::vk::Presenter),
    #[cfg(windows)]
    D3d11(crate::d3d11_fallback::D3d11Presenter),
}

impl Presenter {
    pub fn new_vulkan(window: &sdl3::video::Window, pref: PresentPref) -> Result<Presenter> {
        let extensions = window
            .vulkan_instance_extensions()
            .map_err(|e| anyhow::anyhow!("vulkan instance extensions: {e}"))?;
        crate::vk::Presenter::new(window, &extensions, pref).map(Presenter::Vulkan)
    }

    #[cfg(windows)]
    pub fn new_d3d11(window: &sdl3::video::Window, vsync: bool) -> Result<Presenter> {
        crate::d3d11_fallback::D3d11Presenter::new(window, vsync).map(Presenter::D3d11)
    }

    pub fn is_compatibility(&self) -> bool {
        match self {
            Presenter::Vulkan(_) => false,
            #[cfg(windows)]
            Presenter::D3d11(_) => true,
        }
    }

    pub fn present(
        &mut self,
        window: &sdl3::video::Window,
        input: FrameInput,
        overlay: Option<&OverlayFrame>,
    ) -> Result<bool> {
        match self {
            Presenter::Vulkan(p) => p.present(window, input, overlay),
            #[cfg(windows)]
            Presenter::D3d11(p) => match input {
                FrameInput::Redraw => p.present(window, None),
                FrameInput::Cpu(frame) => p.present(window, Some(frame)),
                _ => anyhow::bail!("D3D11 compatibility mode accepts software frames only"),
            },
        }
    }

    pub fn recreate_swapchain(&mut self, window: &sdl3::video::Window) -> Result<()> {
        match self {
            Presenter::Vulkan(p) => p.recreate_swapchain(window),
            #[cfg(windows)]
            Presenter::D3d11(p) => p.recreate_swapchain(window),
        }
    }

    pub fn vulkan_decode(&self) -> Option<pf_client_core::video::VulkanDecodeDevice> {
        match self {
            Presenter::Vulkan(p) => p.vulkan_decode(),
            #[cfg(windows)]
            Presenter::D3d11(_) => None,
        }
    }

    pub fn shared_device(&self) -> Option<SharedDevice> {
        match self {
            Presenter::Vulkan(p) => Some(p.shared_device()),
            #[cfg(windows)]
            Presenter::D3d11(_) => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn supports_dmabuf(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Presenter::Vulkan(p) = self {
            return p.supports_dmabuf();
        }
        false
    }

    pub fn supports_d3d11(&self) -> bool {
        match self {
            Presenter::Vulkan(p) => {
                #[cfg(windows)]
                {
                    return p.supports_d3d11();
                }
                #[allow(unreachable_code)]
                false
            }
            #[cfg(windows)]
            Presenter::D3d11(_) => false,
        }
    }

    pub fn wait_idle(&self) {
        match self {
            Presenter::Vulkan(p) => p.wait_idle(),
            #[cfg(windows)]
            Presenter::D3d11(p) => p.wait_idle(),
        }
    }

    pub fn present_timing_active(&self) -> bool {
        match self {
            Presenter::Vulkan(p) => p.present_timing_active(),
            #[cfg(windows)]
            Presenter::D3d11(_) => false,
        }
    }

    pub fn note_presented(&mut self, pts_ns: u64, decoded_ns: u64) {
        match self {
            Presenter::Vulkan(p) => p.note_presented(pts_ns, decoded_ns),
            #[cfg(windows)]
            Presenter::D3d11(_) => {}
        }
    }

    pub fn presents_outstanding(&self) -> usize {
        match self {
            Presenter::Vulkan(p) => p.presents_outstanding(),
            #[cfg(windows)]
            Presenter::D3d11(_) => 0,
        }
    }

    pub fn set_present_wake(&self, cb: Box<dyn Fn() + Send>) {
        match self {
            Presenter::Vulkan(p) => p.set_present_wake(cb),
            #[cfg(windows)]
            Presenter::D3d11(_) => {}
        }
    }

    pub fn present_mode_name(&self) -> &'static str {
        match self {
            Presenter::Vulkan(p) => p.present_mode_name(),
            #[cfg(windows)]
            Presenter::D3d11(_) => "d3d11",
        }
    }

    pub fn needs_glass_gate(&self) -> bool {
        match self {
            Presenter::Vulkan(p) => p.needs_glass_gate(),
            #[cfg(windows)]
            Presenter::D3d11(_) => false,
        }
    }

    pub fn vblank_locked(&self) -> bool {
        match self {
            Presenter::Vulkan(p) => p.vblank_locked(),
            #[cfg(windows)]
            Presenter::D3d11(_) => true,
        }
    }

    pub fn take_presented_samples(&self) -> Vec<crate::vk::present_timing::PresentedSample> {
        match self {
            Presenter::Vulkan(p) => p.take_presented_samples(),
            #[cfg(windows)]
            Presenter::D3d11(_) => Vec::new(),
        }
    }

    pub fn hdr_active(&self) -> bool {
        match self {
            Presenter::Vulkan(p) => p.hdr_active(),
            #[cfg(windows)]
            Presenter::D3d11(_) => false,
        }
    }

    pub fn leave_hdr(&mut self, window: &sdl3::video::Window) -> Result<()> {
        match self {
            Presenter::Vulkan(p) => p.leave_hdr(window),
            #[cfg(windows)]
            Presenter::D3d11(_) => Ok(()),
        }
    }

    pub fn set_hdr_metadata(&mut self, meta: yunhuan_core::quic::HdrMeta) {
        match self {
            Presenter::Vulkan(p) => p.set_hdr_metadata(meta),
            #[cfg(windows)]
            Presenter::D3d11(_) => {}
        }
    }
}
