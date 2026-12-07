//! GM200 (Maxwell 2) ACR WPR1 image composition and `flcn_acr_desc` patch.
//!
//! Sources: nouveau `nvkm/subdev/acr/gm200.c` (`gm200_acr_wpr_layout`,
//! `gm200_acr_wpr_build`, `gm200_acr_wpr_build_lsb_tail`, `gm200_acr_load_setup`),
//! `nvkm/engine/gr/gm200.c` (`gm200_gr_acr_bld_write`) and the `nvfw/{acr,flcn}.h`
//! structure layouts, together with the original 580.178.04 driver's GM20x ACR
//! records (`_nv016827rm` HS image bundle `0x11432b8`). This module composes
//! bytes only: it does not allocate the region, authenticate anything, or
//! establish Falcon readiness.

/// `sizeof(struct wpr_header)` (WPR header V0).
pub const WPR_HEADER_BYTES: usize = 20;
/// `MAX_LSF` in the original layout: the header table is sized for 11 entries.
pub const MAX_LSF: usize = 11;
/// `sizeof(struct lsb_header)` = 76-byte signature + 48-byte tail.
pub const LSB_HEADER_BYTES: usize = 124;
/// `sizeof(struct lsf_signature)`.
pub const LSF_SIGNATURE_BYTES: usize = 76;
/// `sizeof(struct flcn_bl_dmem_desc_v1)` (packed).
pub const BL_DMEM_DESC_V1_BYTES: usize = 76;
/// `sizeof(struct flcn_acr_desc)` prefix the original driver writes.
pub const ACR_DESC_BYTES: usize = 0x260;
/// `WPR_HEADER_V0_FALCON_ID_INVALID`.
pub const WPR_HEADER_TERMINATOR: u32 = 0xffff_ffff;
/// `WPR_HEADER_V0_STATUS_COPY`: the LS falcon's image is already in the region.
pub const WPR_STATUS_COPY: u32 = 1;
/// `NVKM_ACR_LSF_FORCE_PRIV_LOAD` (the GPCCS LSB flag).
pub const FLAG_FORCE_PRIV_LOAD: u32 = 0x8;
/// `FALCON_DMAIDX_UCODE`, the DMA index of the FECS/GPCCS boot descriptors.
pub const FALCON_DMAIDX_UCODE: u32 = 2;

pub const WPR_ALIGN_BYTES: u64 = 0x4_0000;
pub const LSB_ALIGN: u32 = 256;
pub const UCODE_ALIGN: u32 = 4096;
pub const BLOCK: u32 = 256;

/// Field offsets of the `flcn_acr_desc` prefix the original fills.
pub const DESC_WPR_REGION_ID: usize = 0x200;
pub const DESC_WPR_OFFSET: usize = 0x204;
pub const DESC_MMU_MEMORY_RANGE: usize = 0x208;
pub const DESC_NO_REGIONS: usize = 0x20c;
pub const DESC_REGION_PROPS: usize = 0x210;
pub const DESC_REGION_0_START: usize = 0x210;
pub const DESC_REGION_0_END: usize = 0x214;
pub const DESC_REGION_0_ID: usize = 0x218;
pub const DESC_REGION_0_READ_MASK: usize = 0x21c;
pub const DESC_REGION_0_WRITE_MASK: usize = 0x220;
pub const DESC_REGION_0_CLIENT_MASK: usize = 0x224;
/// WPR1 access masks the original writes: read by 0xf, written by clients 2
/// and 3, owned by client 2 (FECS).
pub const WPR_READ_MASK: u32 = 0xf;
pub const WPR_WRITE_MASK: u32 = 0xc;
pub const WPR_CLIENT_MASK: u32 = 0x2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No falcon, more falcons than header slots, a duplicate id, or an empty
    /// instruction/data region.
    Falcons,
    /// The signature is not exactly 76 bytes.
    Signature,
    /// The output buffer is smaller than the composed image.
    Buffer,
    /// A size does not fit or a span wraps.
    Overflow,
    /// The descriptor source or the WPR bounds are not usable.
    Region,
}

/// One LS falcon's assets, as `nvkm_acr_lsfw` carries them after
/// `nvkm_acr_lsfw_load_bl_inst_data_sig`.
#[derive(Clone, Copy)]
pub struct Falcon<'a> {
    pub id: u32,
    pub bootloader: &'a [u8],
    pub inst: &'a [u8],
    pub data: &'a [u8],
    /// The 76-byte `lsf_signature` record.
    pub signature: &'a [u8],
    pub bootloader_imem_offset: u32,
    pub flags: u32,
}

/// Offsets of one falcon inside the WPR image.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    pub lsb: u32,
    pub image: u32,
    /// `ALIGN(bootloader, 256)`; the app code starts here.
    pub bootloader: u32,
    pub code: u32,
    pub data: u32,
    pub bld: u32,
    pub bl_data_size: u32,
}

/// Result of [`compose`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composed {
    /// Bytes used by headers, images and descriptors (not aligned to 256 KiB).
    pub size: u32,
    pub placements: [Option<Placement>; MAX_LSF],
}

fn align(value: u32, to: u32) -> Result<u32, Error> {
    value
        .checked_add(to - 1)
        .map(|v| v & !(to - 1))
        .ok_or(Error::Overflow)
}

fn len32(bytes: &[u8]) -> Result<u32, Error> {
    u32::try_from(bytes.len()).map_err(|_| Error::Overflow)
}

fn put_u32(out: &mut [u8], off: usize, value: u32) -> Result<(), Error> {
    out.get_mut(off..off + 4)
        .ok_or(Error::Buffer)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u64(out: &mut [u8], off: usize, value: u64) -> Result<(), Error> {
    out.get_mut(off..off + 8)
        .ok_or(Error::Buffer)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn copy_at(out: &mut [u8], at: u32, source: &[u8]) -> Result<(), Error> {
    let at = at as usize;
    let target = out
        .get_mut(at..at.checked_add(source.len()).ok_or(Error::Overflow)?)
        .ok_or(Error::Buffer)?;
    // Byte loop with opaque values: a kernel build must not call memcpy.
    for (destination, value) in target.iter_mut().zip(source) {
        *destination = core::hint::black_box(*value);
    }
    Ok(())
}

fn zero(out: &mut [u8]) {
    for byte in out.iter_mut() {
        *byte = core::hint::black_box(0);
    }
}

/// Places `[bootloader][inst aligned 256][data aligned 256]` for every falcon and
/// writes the WPR header table, LSB headers, images and `flcn_bl_dmem_desc_v1`
/// boot descriptors into `out`.
///
/// `wpr_start` is the GPU physical address of the region: the boot descriptor's
/// code and data bases are absolute WPR addresses, as `gm200_acr_wpr_patch` makes
/// them on the first run (`wpr_prev` zero).
pub fn compose(out: &mut [u8], wpr_start: u64, falcons: &[Falcon<'_>]) -> Result<Composed, Error> {
    if falcons.is_empty() || falcons.len() > MAX_LSF {
        return Err(Error::Falcons);
    }
    for (index, falcon) in falcons.iter().enumerate() {
        if falcon.signature.len() != LSF_SIGNATURE_BYTES {
            return Err(Error::Signature);
        }
        if falcon.inst.is_empty()
            || falcon.data.is_empty()
            || falcons[..index].iter().any(|other| other.id == falcon.id)
        {
            return Err(Error::Falcons);
        }
    }
    // Layout pass: header table, then per falcon LSB, image and boot descriptor.
    let mut cursor = u32::try_from(MAX_LSF * WPR_HEADER_BYTES).map_err(|_| Error::Overflow)?;
    let mut placements = [None; MAX_LSF];
    for (slot, falcon) in falcons.iter().enumerate() {
        let lsb = align(cursor, LSB_ALIGN)?;
        let after_lsb = lsb
            .checked_add(LSB_HEADER_BYTES as u32)
            .ok_or(Error::Overflow)?;
        let image = align(after_lsb, UCODE_ALIGN)?;
        let bootloader = align(len32(falcon.bootloader)?, BLOCK)?;
        let code = align(len32(falcon.inst)?, BLOCK)?;
        let data = align(len32(falcon.data)?, BLOCK)?;
        let image_size = bootloader
            .checked_add(code)
            .and_then(|n| n.checked_add(data))
            .ok_or(Error::Overflow)?;
        let bld = align(image.checked_add(image_size).ok_or(Error::Overflow)?, BLOCK)?;
        let bl_data_size = align(BL_DMEM_DESC_V1_BYTES as u32, BLOCK)?;
        placements[slot] = Some(Placement {
            lsb,
            image,
            bootloader,
            code,
            data,
            bld,
            bl_data_size,
        });
        cursor = bld.checked_add(bl_data_size).ok_or(Error::Overflow)?;
    }
    let size = cursor;
    if out.len() < size as usize {
        return Err(Error::Buffer);
    }
    zero(&mut out[..size as usize]);
    for (slot, (falcon, placement)) in falcons.iter().zip(placements).enumerate() {
        let Some(p) = placement else {
            return Err(Error::Falcons);
        };
        // wpr_header: id, LSB offset, bootstrap owner PMU, lazy 0, status COPY.
        let header = slot * WPR_HEADER_BYTES;
        put_u32(out, header, falcon.id)?;
        put_u32(out, header + 4, p.lsb)?;
        put_u32(out, header + 8, 0)?;
        put_u32(out, header + 12, 0)?;
        put_u32(out, header + 16, WPR_STATUS_COPY)?;
        // lsb_header: the 76-byte signature, then the 12-word tail.
        copy_at(out, p.lsb, falcon.signature)?;
        let tail = p.lsb as usize + LSF_SIGNATURE_BYTES;
        let app_data_off = p.bootloader.checked_add(p.code).ok_or(Error::Overflow)?;
        let ucode_size = app_data_off;
        let words = [
            p.image,
            ucode_size,
            p.data,
            p.bootloader,
            falcon.bootloader_imem_offset,
            p.bld,
            p.bl_data_size,
            p.bootloader,
            p.code,
            app_data_off,
            p.data,
            falcon.flags,
        ];
        for (index, value) in words.into_iter().enumerate() {
            put_u32(out, tail + index * 4, value)?;
        }
        // The image: bootloader, app code, app data.
        copy_at(out, p.image, falcon.bootloader)?;
        copy_at(out, p.image + p.bootloader, falcon.inst)?;
        copy_at(out, p.image + app_data_off, falcon.data)?;
        // flcn_bl_dmem_desc_v1: ctx_dma UCODE, absolute code/data bases, entry 0.
        let code_base = wpr_start
            .checked_add(u64::from(p.image))
            .and_then(|n| n.checked_add(u64::from(p.bootloader)))
            .ok_or(Error::Overflow)?;
        let data_base = code_base
            .checked_add(u64::from(p.code))
            .ok_or(Error::Overflow)?;
        let bld = p.bld as usize;
        put_u32(out, bld + 0x20, FALCON_DMAIDX_UCODE)?;
        put_u64(out, bld + 0x24, code_base)?;
        put_u32(out, bld + 0x2c, 0)?;
        put_u32(out, bld + 0x30, p.code)?;
        put_u32(out, bld + 0x34, 0)?;
        put_u32(out, bld + 0x38, 0)?;
        put_u32(out, bld + 0x3c, 0)?;
        put_u64(out, bld + 0x40, data_base)?;
        put_u32(out, bld + 0x48, p.data)?;
    }
    put_u32(
        out,
        falcons.len() * WPR_HEADER_BYTES,
        WPR_HEADER_TERMINATOR,
    )?;
    Ok(Composed { size, placements })
}

/// Writes the WPR1 descriptor the HS ACR reads from its DMEM data image
/// (`gm200_acr_load_setup`): region id 1 at offset 0, two region entries, the
/// first WPR1 with the original's access masks and the second zero.
pub fn patch_acr_desc(desc: &mut [u8], wpr_start: u64, wpr_end: u64) -> Result<(), Error> {    if desc.len() < ACR_DESC_BYTES || wpr_start == 0 || wpr_end <= wpr_start {
        return Err(Error::Region);
    }
    let start = u32::try_from(wpr_start >> 8).map_err(|_| Error::Overflow)?;
    let end = u32::try_from(wpr_end >> 8).map_err(|_| Error::Overflow)?;
    put_u32(desc, DESC_WPR_REGION_ID, 1)?;
    put_u32(desc, DESC_WPR_OFFSET, 0)?;
    put_u32(desc, DESC_MMU_MEMORY_RANGE, 0)?;
    put_u32(desc, DESC_NO_REGIONS, 2)?;
    put_u32(desc, DESC_REGION_0_START, start)?;
    put_u32(desc, DESC_REGION_0_END, end)?;
    put_u32(desc, DESC_REGION_0_ID, 1)?;
    put_u32(desc, DESC_REGION_0_READ_MASK, WPR_READ_MASK)?;
    put_u32(desc, DESC_REGION_0_WRITE_MASK, WPR_WRITE_MASK)?;
    put_u32(desc, DESC_REGION_0_CLIENT_MASK, WPR_CLIENT_MASK)?;
    Ok(())
}

/// Pages of one instance block: the root dual-PDE page and one small-PTE page.
pub const INSTANCE_PAGES: usize = 2;
pub const PAGE_BYTES: usize = 0x1000;
/// A full small-PTE table for one 64 MiB PDE window: 16 Ki entries of 8 bytes.
pub const SMALL_PTE_TABLE_BYTES: usize = 0x2_0000;

/// One PMU instance block: a 4 KiB root dual-PDE page and one 128 KiB
/// small-PTE table. Ranges are identity-mapped through the small aperture
/// (`gm200_pmu_flcn_bind_inst`); all of them must share one PDE window.
pub struct Instance<'a> {
    root: &'a mut [u8],
    pte: &'a mut [u8],
    pde_index: Option<usize>,
}

impl<'a> Instance<'a> {
    pub fn new(root: &'a mut [u8], pte: &'a mut [u8]) -> Result<Self, Error> {
        if root.len() < PAGE_BYTES || pte.len() < SMALL_PTE_TABLE_BYTES {
            return Err(Error::Region);
        }
        zero(&mut root[..PAGE_BYTES]);
        zero(&mut pte[..SMALL_PTE_TABLE_BYTES]);
        Ok(Self {
            root,
            pte,
            pde_index: None,
        })
    }

    /// Maps `bytes` of VRAM at `start` to the same virtual address.
    pub fn map(&mut self, start: u64, bytes: u64) -> Result<(), Error> {
        use super::legacy_hal::mmu_v1::{self, PteAperture, PteParams};
        if start & 0xfff != 0 || bytes == 0 || bytes & 0xfff != 0 {
            return Err(Error::Region);
        }
        for page in 0..(bytes >> 12) {
            let address = start + (page << 12);
            let (pde, pte_index) = mmu_v1::walk_index_4k(address, 16).ok_or(Error::Region)?;
            if *self.pde_index.get_or_insert(pde) != pde {
                // One PTE page covers a single 64 MiB PDE window.
                return Err(Error::Region);
            }
            let entry = mmu_v1::encode_pte(PteParams {
                valid: true,
                privilege: false,
                read_only: false,
                encrypted: false,
                phys_addr: address,
                peer_id: 0,
                volatile: false,
                aperture: PteAperture::VideoMemory,
                lock: false,
                kind: mmu_v1::NV_MMU_PTE_KIND_PITCH,
                comptagline: 0,
                read_disable: false,
                write_disable: false,
            });
            put_u64(self.pte, pte_index * 8, entry)?;
        }
        Ok(())
    }

    /// Writes the root PDE for the mapped ranges. `pte_page_addr` is the GPU
    /// address of the small-PTE table.
    pub fn finish(self, pte_page_addr: u64) -> Result<(), Error> {
        use super::legacy_hal::mmu_v1::{self, PdeAperture, PdeMultiParams, PdeSize};
        if pte_page_addr & 0xfff != 0 {
            return Err(Error::Region);
        }
        let pde = mmu_v1::encode_pde_multi(PdeMultiParams {
            aperture_big: PdeAperture::Invalid,
            size: PdeSize::Full,
            addr_big: 0,
            vol_big: false,
            aperture_small: PdeAperture::VideoMemory,
            vol_small: false,
            addr_small: pte_page_addr,
        });
        put_u64(self.root, self.pde_index.ok_or(Error::Region)? * 8, pde)
    }
}

#[cfg(test)]
#[path = "gm200_acr_tests.rs"]
mod tests;
