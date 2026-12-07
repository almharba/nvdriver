use super::*;

const SIG_FECS: [u8; LSF_SIGNATURE_BYTES] = [0x11; LSF_SIGNATURE_BYTES];
const SIG_GPCCS: [u8; LSF_SIGNATURE_BYTES] = [0x22; LSF_SIGNATURE_BYTES];
const BL: [u8; 0x40] = [0x5a; 0x40];

fn falcons<'a>(
    fecs_inst: &'a [u8],
    fecs_data: &'a [u8],
    gpccs_inst: &'a [u8],
    gpccs_data: &'a [u8],
) -> [Falcon<'a>; 2] {
    [
        Falcon {
            id: 2,
            bootloader: &BL,
            inst: fecs_inst,
            data: fecs_data,
            signature: &SIG_FECS,
            bootloader_imem_offset: 0,
            flags: 0,
        },
        Falcon {
            id: 3,
            bootloader: &BL,
            inst: gpccs_inst,
            data: gpccs_data,
            signature: &SIG_GPCCS,
            bootloader_imem_offset: 0,
            flags: FLAG_FORCE_PRIV_LOAD,
        },
    ]
}

fn word(out: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(out[off..off + 4].try_into().unwrap())
}

fn qword(out: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(out[off..off + 8].try_into().unwrap())
}

#[test]
fn instance_block_identity_maps_the_wpr() {
    use crate::gpu::legacy_hal::mmu_v1;
    let wpr_start = 0x2fe0_0000u64;
    let wpr_bytes = 0x4_0000u64;
    let image_start = wpr_start - 0x1_0000;
    let image_bytes = 0x4000u64;
    let pte_page = 0x2fdf_e000u64;
    let mut root = [0u8; PAGE_BYTES];
    let mut pte = [0u8; SMALL_PTE_TABLE_BYTES];
    let mut instance = Instance::new(&mut root, &mut pte).unwrap();
    instance.map(wpr_start, wpr_bytes).unwrap();
    instance.map(image_start, image_bytes).unwrap();
    instance.finish(pte_page).unwrap();
    let (pde_index, pte_index) = mmu_v1::walk_index_4k(wpr_start, 16).unwrap();
    let pde = qword(&root, pde_index * 8);
    let params = mmu_v1::decode_pde_multi(pde);
    assert_eq!(params.aperture_small, mmu_v1::PdeAperture::VideoMemory);
    assert_eq!(params.addr_small, pte_page);
    for (start, bytes) in [(wpr_start, wpr_bytes), (image_start, image_bytes)] {
        for page in 0..(bytes / 0x1000) {
            let address = start + page * 0x1000;
            let (_, index) = mmu_v1::walk_index_4k(address, 16).unwrap();
            let entry = qword(&pte, index * 8);
            assert_eq!(entry & 1, 1, "{address:#x} valid");
            assert_eq!((entry >> 4) & 0x1ff_ffff, (address >> 12) & 0x1ff_ffff);
        }
    }
    // Pages beyond the mapped ranges stay invalid.
    assert_eq!(qword(&pte, (pte_index + wpr_bytes as usize / 0x1000) * 8), 0);
    // Ranges in two different 64 MiB PDE windows are refused.
    let mut root = [0u8; PAGE_BYTES];
    let mut pte = [0u8; SMALL_PTE_TABLE_BYTES];
    let mut instance = Instance::new(&mut root, &mut pte).unwrap();
    instance.map(0x1000_0000, 0x1000).unwrap();
    assert_eq!(instance.map(0x2000_0000, 0x1000), Err(Error::Region));
}

#[test]
fn layout_follows_nouveau_gm200_wpr_layout() {
    let fecs_inst = [0xa1u8; 0x123];
    let fecs_data = [0xa2u8; 0x77];
    let gpccs_inst = [0xb1u8; 0x201];
    let gpccs_data = [0xb2u8; 0x55];
    let assets = falcons(&fecs_inst, &fecs_data, &gpccs_inst, &gpccs_data);
    let mut out = [0u8; 0x10000];
    let composed = compose(&mut out, 0x2fe0_0000, &assets).unwrap();
    let fecs = composed.placements[0].unwrap();
    let gpccs = composed.placements[1].unwrap();
    // 11 headers (0xdc), FECS LSB at 0x100, image at 0x1000.
    assert_eq!(fecs.lsb, 0x100);
    assert_eq!(fecs.image, 0x1000);
    assert_eq!(fecs.bootloader, 0x100);
    assert_eq!(fecs.code, 0x200);
    assert_eq!(fecs.data, 0x100);
    // The GPCCS LSB follows the FECS boot descriptor.
    assert_eq!(gpccs.lsb & 0xff, 0);
    assert_eq!(gpccs.image & 0xfff, 0);
    assert!(gpccs.lsb > fecs.bld);
    assert_eq!(composed.size, gpccs.bld + gpccs.bl_data_size);
}

#[test]
fn headers_images_and_boot_descriptors_are_written() {
    let fecs_inst = [0xa1u8; 0x123];
    let fecs_data = [0xa2u8; 0x77];
    let gpccs_inst = [0xb1u8; 0x201];
    let gpccs_data = [0xb2u8; 0x55];
    let assets = falcons(&fecs_inst, &fecs_data, &gpccs_inst, &gpccs_data);
    let mut out = [0u8; 0x10000];
    let composed = compose(&mut out, 0x2fe0_0000, &assets).unwrap();
    let fecs = composed.placements[0].unwrap();
    let gpccs = composed.placements[1].unwrap();

    // wpr_header table.
    assert_eq!(word(&out, 0), 2);
    assert_eq!(word(&out, 4), fecs.lsb);
    assert_eq!(word(&out, 8), 0);
    assert_eq!(word(&out, 12), 0);
    assert_eq!(word(&out, 16), WPR_STATUS_COPY);
    assert_eq!(word(&out, WPR_HEADER_BYTES), 3);
    assert_eq!(word(&out, WPR_HEADER_BYTES + 4), gpccs.lsb);
    assert_eq!(word(&out, 2 * WPR_HEADER_BYTES), WPR_HEADER_TERMINATOR);

    // LSB signature and tail.
    let lsb = fecs.lsb as usize;
    assert_eq!(&out[lsb..lsb + LSF_SIGNATURE_BYTES], &SIG_FECS);
    let tail = lsb + LSF_SIGNATURE_BYTES;
    assert_eq!(word(&out, tail), fecs.image);
    assert_eq!(word(&out, tail + 4), fecs.bootloader + fecs.code);
    assert_eq!(word(&out, tail + 8), fecs.data);
    assert_eq!(word(&out, tail + 12), fecs.bootloader);
    assert_eq!(word(&out, tail + 16), 0);
    assert_eq!(word(&out, tail + 20), fecs.bld);
    assert_eq!(word(&out, tail + 24), 0x100);
    assert_eq!(word(&out, tail + 28), fecs.bootloader);
    assert_eq!(word(&out, tail + 32), fecs.code);
    assert_eq!(word(&out, tail + 36), fecs.bootloader + fecs.code);
    assert_eq!(word(&out, tail + 40), fecs.data);
    assert_eq!(word(&out, tail + 44), 0);
    let gpccs_lsb = gpccs.lsb as usize + LSF_SIGNATURE_BYTES;
    assert_eq!(word(&out, gpccs_lsb + 44), FLAG_FORCE_PRIV_LOAD);

    // Images.
    assert_eq!(&out[fecs.image as usize..fecs.image as usize + 0x40], &BL);
    assert_eq!(
        &out[fecs.image as usize + fecs.bootloader as usize
            ..fecs.image as usize + fecs.bootloader as usize + fecs_inst.len()],
        &fecs_inst
    );
    assert_eq!(
        &out[fecs.image as usize + fecs.bootloader as usize + fecs.code as usize
            ..fecs.image as usize + fecs.bootloader as usize + fecs.code as usize + fecs_data.len()],
        &fecs_data
    );

    // Boot descriptor: UCODE DMA index, absolute WPR code/data bases, sizes.
    let bld = fecs.bld as usize;
    assert_eq!(word(&out, bld + 0x20), FALCON_DMAIDX_UCODE);
    assert_eq!(
        qword(&out, bld + 0x24),
        0x2fe0_0000 + u64::from(fecs.image + fecs.bootloader)
    );
    assert_eq!(word(&out, bld + 0x30), fecs.code);
    assert_eq!(word(&out, bld + 0x3c), 0);
    assert_eq!(
        qword(&out, bld + 0x40),
        0x2fe0_0000 + u64::from(fecs.image + fecs.bootloader + fecs.code)
    );
    assert_eq!(word(&out, bld + 0x48), fecs.data);
}

#[test]
fn rejects_unusable_asset_sets() {
    let inst = [1u8; 16];
    let data = [2u8; 16];
    let mut out = [0u8; 0x10000];
    let mut one = falcons(&inst, &data, &inst, &data);
    // Signature length is fixed at 76 bytes.
    let short_sig = [0u8; 75];
    one[0].signature = &short_sig;
    assert_eq!(compose(&mut out, 0, &one[..1]), Err(Error::Signature));
    // Duplicate ids.
    let mut two = falcons(&inst, &data, &inst, &data);
    two[1].id = two[0].id;
    assert_eq!(compose(&mut out, 0, &two), Err(Error::Falcons));
    // Empty regions.
    let mut empty = falcons(&inst, &data, &inst, &data);
    empty[0].inst = &[];
    assert_eq!(compose(&mut out, 0, &empty), Err(Error::Falcons));
    // Too small an output buffer.
    let two = falcons(&inst, &data, &inst, &data);
    assert_eq!(compose(&mut out[..0x200], 0, &two), Err(Error::Buffer));
    // No falcons.
    assert_eq!(compose(&mut out, 0, &[]), Err(Error::Falcons));
}

#[test]
fn acr_desc_matches_gm200_acr_load_setup() {
    let mut desc = [0u8; ACR_DESC_BYTES];
    patch_acr_desc(&mut desc, 0x2fe0_0000, 0x2fe4_0000).unwrap();
    assert_eq!(word(&desc, DESC_WPR_REGION_ID), 1);
    assert_eq!(word(&desc, DESC_WPR_OFFSET), 0);
    assert_eq!(word(&desc, DESC_MMU_MEMORY_RANGE), 0);
    assert_eq!(word(&desc, DESC_NO_REGIONS), 2);
    assert_eq!(word(&desc, DESC_REGION_0_START), 0x2fe0_00);
    assert_eq!(word(&desc, DESC_REGION_0_END), 0x2fe4_00);
    assert_eq!(word(&desc, DESC_REGION_0_ID), 1);
    assert_eq!(word(&desc, DESC_REGION_0_READ_MASK), 0xf);
    assert_eq!(word(&desc, DESC_REGION_0_WRITE_MASK), 0xc);
    assert_eq!(word(&desc, DESC_REGION_0_CLIENT_MASK), 0x2);
    // The second region entry stays zero.
    for off in DESC_REGION_PROPS + 24..ACR_DESC_BYTES {
        assert_eq!(desc[off], 0);
    }
}

#[test]
fn acr_desc_rejects_empty_bounds() {
    let mut desc = [0u8; ACR_DESC_BYTES];
    assert_eq!(patch_acr_desc(&mut desc, 0, 0x40000), Err(Error::Region));
    assert_eq!(patch_acr_desc(&mut desc, 0x1000, 0x1000), Err(Error::Region));
    assert_eq!(patch_acr_desc(&mut desc[..0x100], 0x1000, 0x2000), Err(Error::Region));
    // A region whose byte address does not fit in the 40-bit >> 8 field.
    assert_eq!(
        patch_acr_desc(&mut desc, 1 << 40, 2 << 40),
        Err(Error::Overflow)
    );
}
