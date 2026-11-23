use anyhow::{Context, Result};
use pf_client_core::video::{csc_rows, CpuPlanarFrame};
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE, D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDeviceAndSwapChain, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGISwapChain, DXGI_PRESENT, DXGI_SWAP_CHAIN_DESC, DXGI_SWAP_CHAIN_FLAG,
    DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};

pub struct D3d11Presenter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    swapchain: IDXGISwapChain,
    back_buffer: Option<ID3D11Texture2D>,
    upload: Option<ID3D11Texture2D>,
    pixels: Vec<u8>,
    width: u32,
    height: u32,
    vsync: bool,
}

impl D3d11Presenter {
    pub fn new(window: &sdl3::video::Window, vsync: bool) -> Result<D3d11Presenter> {
        let (width, height) = window.size_in_pixels();
        let hwnd = HWND(unsafe {
            // SAFETY: SDL owns a live Win32 window for this borrow; the property is its HWND.
            sdl3::sys::properties::SDL_GetPointerProperty(
                sdl3::sys::video::SDL_GetWindowProperties(window.raw()),
                sdl3::sys::video::SDL_PROP_WINDOW_WIN32_HWND_POINTER,
                std::ptr::null_mut(),
            )
        });
        anyhow::ensure!(!hwnd.0.is_null(), "SDL returned no Win32 HWND");
        match Self::create(hwnd, width, height, vsync, D3D_DRIVER_TYPE_HARDWARE) {
            Ok(p) => Ok(p),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "D3D11 hardware presenter failed — trying WARP");
                Self::create(hwnd, width, height, vsync, D3D_DRIVER_TYPE_WARP)
                    .context("D3D11 WARP presenter")
            }
        }
    }

    fn create(
        hwnd: HWND,
        width: u32,
        height: u32,
        vsync: bool,
        driver: D3D_DRIVER_TYPE,
    ) -> Result<D3d11Presenter> {
        let desc = DXGI_SWAP_CHAIN_DESC {
            BufferDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_MODE_DESC {
                Width: width.max(1),
                Height: height.max(1),
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                ..Default::default()
            },
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            OutputWindow: hwnd,
            Windowed: true.into(),
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
            Flags: 0,
        };
        let mut swapchain = None;
        let mut device = None;
        let mut context = None;
        unsafe {
            // SAFETY: all out-parameters are live Options written by D3D11; the swap-chain
            // description and HWND remain valid for this synchronous creation call.
            D3D11CreateDeviceAndSwapChain(
                None::<&IDXGIAdapter>,
                driver,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&desc),
                Some(&mut swapchain),
                Some(&mut device),
                None,
                Some(&mut context),
            )
        }
        .with_context(|| format!("D3D11CreateDeviceAndSwapChain ({driver:?})"))?;
        let mut p = D3d11Presenter {
            device: device.context("null D3D11 device")?,
            context: context.context("null D3D11 context")?,
            swapchain: swapchain.context("null DXGI swap chain")?,
            back_buffer: None,
            upload: None,
            pixels: Vec::new(),
            width: 0,
            height: 0,
            vsync,
        };
        p.resize_buffers(width, height)?;
        tracing::info!(driver = ?driver, "D3D11 compatibility presenter active");
        Ok(p)
    }

    fn resize_buffers(&mut self, width: u32, height: u32) -> Result<()> {
        self.back_buffer = None;
        self.upload = None;
        self.width = width;
        self.height = height;
        self.pixels.resize(width as usize * height as usize * 4, 0);
        self.pixels.fill(0);
        unsafe {
            // SAFETY: the old back-buffer reference was released above; the live swap chain
            // owns its underlying native object and the requested dimensions are nonzero.
            self.swapchain.ResizeBuffers(
                2,
                width.max(1),
                height.max(1),
                DXGI_FORMAT_B8G8R8A8_UNORM,
                DXGI_SWAP_CHAIN_FLAG(0),
            )
        }
        .context("DXGI ResizeBuffers")?;
        self.back_buffer = Some(unsafe {
            // SAFETY: buffer zero is the swap chain's back buffer; the requested COM type
            // matches the resource created with the BGRA swap-chain description.
            self.swapchain.GetBuffer::<ID3D11Texture2D>(0)
        }?);
        Ok(())
    }

    pub fn recreate_swapchain(&mut self, window: &sdl3::video::Window) -> Result<()> {
        let (width, height) = window.size_in_pixels();
        self.resize_buffers(width, height)
    }

    fn ensure_upload(&mut self) -> Result<&ID3D11Texture2D> {
        if self.upload.is_none() {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: self.width.max(1),
                Height: self.height.max(1),
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: 0,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut texture = None;
            unsafe {
                // SAFETY: the device is live, the descriptor is valid for this call, and
                // texture is a live out-parameter that receives the new COM resource.
                self.device.CreateTexture2D(&desc, None, Some(&mut texture))
            }
            .context("D3D11 upload texture")?;
            self.upload = Some(texture.context("null D3D11 upload texture")?);
        }
        Ok(self.upload.as_ref().unwrap())
    }

    pub fn present(
        &mut self,
        window: &sdl3::video::Window,
        frame: Option<&CpuPlanarFrame>,
    ) -> Result<bool> {
        let (width, height) = window.size_in_pixels();
        if width != self.width || height != self.height {
            self.resize_buffers(width, height)?;
        }
        if self.width == 0 || self.height == 0 {
            return Ok(true);
        }
        if let Some(frame) = frame {
            convert_frame(frame, &mut self.pixels, self.width, self.height);
        }
        let upload = self.ensure_upload()?.clone();
        unsafe {
            // SAFETY: the upload texture matches the pixel dimensions and format; pixels
            // remains allocated for the call and its row pitch is exactly width * 4.
            self.context.UpdateSubresource(
                &upload,
                0,
                None,
                self.pixels.as_ptr().cast(),
                self.width * 4,
                self.pixels.len() as u32,
            );
            if let Some(back) = &self.back_buffer {
                // SAFETY: both textures are live BGRA resources with identical dimensions.
                self.context.CopyResource(back, &upload);
            }
        }
        unsafe {
            // SAFETY: the swap chain and its back buffer are live; flags zero presents the
            // next image normally, with sync interval selected by the user's V-Sync setting.
            self.swapchain
                .Present(u32::from(self.vsync), DXGI_PRESENT(0))
        }
        .ok()
        .context("DXGI Present")?;
        Ok(true)
    }

    pub fn wait_idle(&self) {
        unsafe {
            // SAFETY: the immediate context is live; Flush is valid at teardown.
            self.context.Flush();
        }
    }
}

fn convert_frame(frame: &CpuPlanarFrame, out: &mut [u8], width: u32, height: u32) {
    convert_i420(
        frame.width,
        frame.height,
        [frame.plane(0), frame.plane(1), frame.plane(2)],
        frame.color,
        out,
        width,
        height,
    );
}

fn convert_i420(
    source_width: u32,
    source_height: u32,
    planes: [&[u8]; 3],
    color: pf_client_core::video::ColorDesc,
    out: &mut [u8],
    width: u32,
    height: u32,
) {
    for px in out.chunks_exact_mut(4) {
        px.copy_from_slice(&[0, 0, 0, 255]);
    }
    if width == 0 || height == 0 || source_width == 0 || source_height == 0 {
        return;
    }
    let scale = (width as f64 / source_width as f64).min(height as f64 / source_height as f64);
    let dw = ((source_width as f64 * scale).floor() as u32)
        .max(1)
        .min(width);
    let dh = ((source_height as f64 * scale).floor() as u32)
        .max(1)
        .min(height);
    let dx = (width - dw) / 2;
    let dy = (height - dh) / 2;
    let rows = csc_rows(color, 8, false);
    let [y_plane, u_plane, v_plane] = planes;
    let (cw, _) = CpuPlanarFrame::chroma_dims(source_width, source_height);
    for y in 0..dh {
        let sy = (y as u64 * source_height as u64 / dh as u64) as usize;
        let cy = sy / 2;
        for x in 0..dw {
            let sx = (x as u64 * source_width as u64 / dw as u64) as usize;
            let cx = sx / 2;
            let uv = [
                y_plane[sy * source_width as usize + sx] as f32 / 255.0,
                u_plane[cy * cw as usize + cx] as f32 / 255.0,
                v_plane[cy * cw as usize + cx] as f32 / 255.0,
            ];
            let mut rgb = [0u8; 3];
            for (channel, value) in rgb.iter_mut().enumerate() {
                let r = rows[channel];
                *value = ((r[0] * uv[0] + r[1] * uv[1] + r[2] * uv[2] + r[3]).clamp(0.0, 1.0)
                    * 255.0)
                    .round() as u8;
            }
            let at = ((y + dy) * width + (x + dx)) as usize * 4;
            out[at..at + 4].copy_from_slice(&[rgb[2], rgb[1], rgb[0], 255]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_client_core::video::ColorDesc;

    fn color() -> ColorDesc {
        ColorDesc {
            primaries: 1,
            transfer: 1,
            matrix: 1,
            full_range: false,
        }
    }

    #[test]
    fn planar_white_is_bgra_white() {
        let mut out = vec![0; 2 * 2 * 4];
        convert_i420(2, 2, [&[235; 4], &[128], &[128]], color(), &mut out, 2, 2);
        assert_eq!(&out[..4], &[255, 255, 255, 255]);
    }

    #[test]
    fn widescreen_frame_is_letterboxed() {
        let mut out = vec![0; 8 * 8 * 4];
        convert_i420(
            4,
            2,
            [&[235; 8], &[128; 2], &[128; 2]],
            color(),
            &mut out,
            8,
            8,
        );
        assert_eq!(&out[..4], &[0, 0, 0, 255]);
        assert_eq!(&out[(3 * 8) * 4..][..4], &[255, 255, 255, 255]);
    }
}
