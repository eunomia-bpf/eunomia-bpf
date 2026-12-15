//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!

use anyhow::{anyhow, bail, Result};
use btf::types::{BtfConst, BtfIntEncoding, BtfRestrict, BtfType, BtfTypedef, BtfVolatile};
use faerie::{ArtifactBuilder, Decl, SectionKind};
use object::{File as ElfFile, Object, ObjectSection};
use std::str::FromStr;
use target_lexicon::triple;

/// Currently, btfdump doesn't support load BTF from a btf archive
/// So if we want to use btf archive, we have to wrap that into an ELF..
pub(crate) fn create_elf_with_btf_section(btf_data: &[u8], is_64: bool) -> Result<Vec<u8>> {
    let mut obj = ArtifactBuilder::new(if is_64 {
        triple!("x86_64-unknown-unknown-unknown-elf")
    } else {
        triple!("i386-unknown-unknown-unknown-elf")
    })
    .name("btf-archive.bpf.o".into())
    .finish();
    obj.declare(".BTF", Decl::section(SectionKind::Data))?;
    obj.define(".BTF", btf_data.to_vec())?;
    Ok(obj.emit()?)
}

/// Tell whether a BPF object carries CO-RE relocations, that is whether
/// libbpf needs the running kernel's BTF to load it.
///
/// It reads the header of the `.BTF.ext` section. An object without that
/// section, or whose header has no CO-RE relocation part, has none.
pub(crate) fn has_core_relocations(elf: &ElfFile) -> Result<bool> {
    match elf.section_by_name(".BTF.ext") {
        Some(section) => btf_ext_has_core_relocations(
            section
                .data()
                .map_err(|e| anyhow!("Failed to read .BTF.ext: {}", e))?,
        ),
        None => Ok(false),
    }
}

/// Parse a `.BTF.ext` header (see `struct btf_ext_header` in libbpf's
/// `libbpf_internal.h`) and return whether `core_relo_len` is non-zero.
pub(crate) fn btf_ext_has_core_relocations(data: &[u8]) -> Result<bool> {
    const BTF_EXT_MAGIC_LE: [u8; 2] = [0x9f, 0xeb];
    const BTF_EXT_MAGIC_BE: [u8; 2] = [0xeb, 0x9f];
    // magic (2), version, flags, hdr_len (4), func_info_off/len and line_info_off/len (4 each),
    // core_relo_off (4), then core_relo_len (4) ends a 32-byte header
    const CORE_RELO_LEN_OFF: usize = 28;
    const CORE_RELO_HDR_LEN: usize = 32;
    if data.len() < 8 {
        bail!(".BTF.ext section is too short: {} bytes", data.len());
    }
    let little_endian = match [data[0], data[1]] {
        BTF_EXT_MAGIC_LE => true,
        BTF_EXT_MAGIC_BE => false,
        other => bail!("Invalid .BTF.ext magic: {:02x?}", other),
    };
    let read_u32 = |off: usize| -> Result<u32> {
        let bytes: [u8; 4] = data
            .get(off..off + 4)
            .ok_or_else(|| anyhow!(".BTF.ext header is truncated at offset {}", off))?
            .try_into()
            .unwrap();
        Ok(if little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let hdr_len = read_u32(4)? as usize;
    // Headers written before CO-RE relocations existed stop after line_info
    if hdr_len < CORE_RELO_HDR_LEN {
        return Ok(false);
    }
    let core_relo_len = read_u32(CORE_RELO_LEN_OFF)?;
    Ok(core_relo_len != 0)
}

pub(crate) trait BtfHelper {
    fn resolve_real_type(&self, ty: u32) -> Result<u32>;
    fn is_char(&self, ty: u32) -> Result<bool>;
    fn is_char_array(&self, ty: u32) -> Result<bool>;
}

impl<'a> BtfHelper for btf::types::Btf<'a> {
    fn resolve_real_type(&self, ty: u32) -> Result<u32> {
        let btf_ty = self
            .types()
            .get(ty as usize)
            .ok_or_else(|| anyhow!("Invalid type: {}", ty))?;

        Ok(match btf_ty {
            BtfType::Typedef(BtfTypedef { type_id, .. })
            | BtfType::Volatile(BtfVolatile { type_id })
            | BtfType::Const(BtfConst { type_id })
            | BtfType::Restrict(BtfRestrict { type_id }) => self.resolve_real_type(*type_id)?,
            _ => ty,
        })
    }
    fn is_char(&self, ty: u32) -> Result<bool> {
        let ty = self.resolve_real_type(ty)?;
        #[allow(clippy::match_like_matches_macro)]
        Ok(match self.type_by_id(ty) {
            BtfType::Int(btf_int)
                if matches!(btf_int.encoding, BtfIntEncoding::Char) || btf_int.name == "char" =>
            {
                true
            }
            _ => false,
        })
    }
    fn is_char_array(&self, ty: u32) -> Result<bool> {
        let ty = self.resolve_real_type(ty)?;
        Ok(
            matches!(self.type_by_id(ty), BtfType::Array(arr) if self.is_char(self.resolve_real_type(arr.val_type_id)?)?),
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{btf_container::BtfContainer, tests::get_assets_dir};

    use super::{btf_ext_has_core_relocations, create_elf_with_btf_section, has_core_relocations};
    use crate::elf_container::ElfContainer;

    fn btf_ext_header(hdr_len: u32, core_relo_len: u32) -> Vec<u8> {
        let mut data = vec![0x9f, 0xeb, 1, 0];
        data.extend_from_slice(&hdr_len.to_le_bytes());
        // func_info_off, func_info_len, line_info_off, line_info_len
        data.extend_from_slice(&[0u8; 16]);
        if hdr_len >= 32 {
            // core_relo_off, core_relo_len
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&core_relo_len.to_le_bytes());
        }
        data
    }

    #[test]
    fn test_btf_ext_core_relocation_header() {
        assert!(btf_ext_has_core_relocations(&btf_ext_header(32, 48)).unwrap());
        assert!(!btf_ext_has_core_relocations(&btf_ext_header(32, 0)).unwrap());
        // A header from before CO-RE relocations existed
        assert!(!btf_ext_has_core_relocations(&btf_ext_header(24, 0)).unwrap());
        // Big-endian object
        let mut be = vec![0xeb, 0x9f, 1, 0];
        be.extend_from_slice(&32u32.to_be_bytes());
        be.extend_from_slice(&[0u8; 20]);
        be.extend_from_slice(&16u32.to_be_bytes());
        assert!(btf_ext_has_core_relocations(&be).unwrap());
        assert!(btf_ext_has_core_relocations(&[0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(btf_ext_has_core_relocations(&btf_ext_header(32, 1)[..30]).is_err());
    }

    #[test]
    fn test_has_core_relocations_on_objects() {
        let assets_dir = get_assets_dir();
        let check = |path: &[&str]| {
            let mut file = assets_dir.clone();
            for p in path {
                file = file.join(p);
            }
            let elf = ElfContainer::new_from_binary(&std::fs::read(file).unwrap()).unwrap();
            has_core_relocations(elf.borrow_elf()).unwrap()
        };
        // Uses BPF_CORE_READ, so it has CO-RE relocations
        assert!(check(&["multiple_export_ringbuf", "multiple.bpf.o"]));
        // Has a .BTF.ext section, but no CO-RE relocations in it
        assert!(!check(&["simple_prog_3", "simple_prog_3.bpf.o"]));
        // Has no .BTF.ext section at all
        assert!(!check(&["simple_prog", "simple_prog.bpf.o"]));
    }

    #[test]
    fn test_create_elf_with_btf_section() {
        let assets_dir = get_assets_dir();
        let btf_from_elf = BtfContainer::new_from_binary(
            &std::fs::read(assets_dir.join("simple_prog").join("simple_prog.bpf.o")).unwrap(),
        )
        .unwrap();
        let btf_from_archive = BtfContainer::new_from_binary(
            &create_elf_with_btf_section(
                &std::fs::read(assets_dir.join("simple_prog").join("simple_prog.btf")).unwrap(),
                true,
            )
            .unwrap(),
        )
        .unwrap();
        let elf_btf = btf_from_elf.borrow_btf().types();
        let archive_btf = btf_from_archive.borrow_btf().types();
        assert_eq!(elf_btf.len(), archive_btf.len());
        for (a, b) in elf_btf.iter().zip(archive_btf.iter()) {
            assert_eq!(a.to_string(), b.to_string());
        }
    }
}
