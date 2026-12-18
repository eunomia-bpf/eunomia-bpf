//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!

//! Build a [`BpfSkeletonMeta`] directly from a compiled eBPF object file.
//!
//! This produces the same skeleton description that `bpftool gen skeleton -j`
//! of the eunomia bpftool fork emits (`third_party/bpftool/src/gen.c`), using
//! the libbpf that `libbpf-rs` already links, so no external bpftool binary is
//! needed.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

use anyhow::{anyhow, bail, Result};
use libbpf_rs::libbpf_sys;
use serde_json::json;

use super::{
    BpfSkeletonMeta, BufferValueInterpreter, DataSectionMeta, DataSectionVariableMeta,
    MapExportConfig, MapMeta, ProgMeta, VariableCommandArgument,
};

extern "C" {
    fn vasprintf(
        strp: *mut *mut c_char,
        fmt: *const c_char,
        ap: *mut libbpf_sys::__va_list_tag,
    ) -> c_int;
    fn free(ptr: *mut c_void);
}

/// Same as bpftool's `sanitize_identifier`
fn sanitize_identifier(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Same as bpftool's `get_map_ident`
fn map_ident(name: &str, is_internal: bool) -> Option<String> {
    if !is_internal {
        return Some(name.to_string());
    }
    [".data", ".rodata", ".bss", ".kconfig"]
        .iter()
        .find_map(|sfx| name.find(sfx).map(|p| sanitize_identifier(&name[p + 1..])))
}

/// Same as bpftool's `get_datasec_ident`
fn datasec_ident(sec_name: &str) -> Option<String> {
    if sec_name == ".addr_space.1" {
        return Some("arena".to_string());
    }
    [".data", ".rodata", ".bss", ".kconfig"]
        .iter()
        .any(|pfx| sec_name.starts_with(pfx))
        .then(|| sanitize_identifier(&sec_name[1..]))
}

unsafe fn c_str(p: *const c_char) -> String {
    if p.is_null() {
        String::default()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

unsafe fn btf_kind(t: *const libbpf_sys::btf_type) -> u32 {
    ((*t).info >> 24) & 0x1f
}

unsafe fn btf_vlen(t: *const libbpf_sys::btf_type) -> u32 {
    (*t).info & 0xffff
}

unsafe fn map_name(map: *const libbpf_sys::bpf_map) -> String {
    c_str(libbpf_sys::bpf_map__name(map))
}

/// Same as bpftool's `is_mmapable_map`
unsafe fn mmapable_map_ident(map: *const libbpf_sys::bpf_map) -> Option<String> {
    let mut sz = 0;
    if libbpf_sys::bpf_map__type(map) == libbpf_sys::BPF_MAP_TYPE_ARENA
        && !libbpf_sys::bpf_map__initial_value(map, &mut sz).is_null()
    {
        return Some("arena".to_string());
    }
    if !libbpf_sys::bpf_map__is_internal(map)
        || libbpf_sys::bpf_map__map_flags(map) & libbpf_sys::BPF_F_MMAPABLE == 0
    {
        return None;
    }
    map_ident(&map_name(map), true)
}

unsafe extern "C" fn btf_dump_printf(
    ctx: *mut c_void,
    fmt: *const c_char,
    args: *mut libbpf_sys::__va_list_tag,
) {
    let out = &mut *(ctx as *mut String);
    let mut buf: *mut c_char = ptr::null_mut();
    if vasprintf(&mut buf, fmt, args) >= 0 && !buf.is_null() {
        out.push_str(&CStr::from_ptr(buf).to_string_lossy());
        free(buf as *mut c_void);
    }
}

/// Owns the libbpf handles used while walking an object
struct OpenedObject {
    obj: *mut libbpf_sys::bpf_object,
    dump: *mut libbpf_sys::btf_dump,
    /// Output buffer of `dump`, passed to libbpf as the printf context
    dump_out: *mut String,
}

impl Drop for OpenedObject {
    fn drop(&mut self) {
        unsafe {
            if !self.dump.is_null() {
                libbpf_sys::btf_dump__free(self.dump);
            }
            libbpf_sys::bpf_object__close(self.obj);
            drop(Box::from_raw(self.dump_out));
        }
    }
}

impl OpenedObject {
    /// Emit the C declaration of a type, as bpftool does for data section variables
    unsafe fn type_decl(&mut self, type_id: u32) -> Result<String> {
        (*self.dump_out).clear();
        let opts = libbpf_sys::btf_dump_emit_type_decl_opts {
            sz: std::mem::size_of::<libbpf_sys::btf_dump_emit_type_decl_opts>() as _,
            field_name: c"".as_ptr(),
            indent_level: 2,
            strip_mods: true,
            ..Default::default()
        };
        let err = libbpf_sys::btf_dump__emit_type_decl(self.dump, type_id, &opts);
        if err != 0 {
            bail!(
                "Failed to emit type declaration of type {}: {}",
                type_id,
                err
            );
        }
        Ok((*self.dump_out).clone())
    }

    /// Same as bpftool's `codegen_datasec_def`
    unsafe fn datasec(&mut self, sec: *const libbpf_sys::btf_type) -> Result<DataSectionMeta> {
        let btf = libbpf_sys::bpf_object__btf(self.obj);
        let sec_name = c_str(libbpf_sys::btf__name_by_offset(btf, (*sec).name_off));
        let infos = sec.add(1) as *const libbpf_sys::btf_var_secinfo;
        let mut variables = vec![];
        let mut off = 0u32;
        for i in 0..btf_vlen(sec) as usize {
            let info = &*infos.add(i);
            let var = libbpf_sys::btf__type_by_id(btf, info.type_);
            let var_name = c_str(libbpf_sys::btf__name_by_offset(btf, (*var).name_off));
            let linkage = (*(var.add(1) as *const libbpf_sys::btf_var)).linkage;
            // static variables are not exposed through BPF skeleton
            if linkage == libbpf_sys::BTF_VAR_STATIC {
                continue;
            }
            let need_off = info.offset;
            if off > need_off {
                bail!(
                    "Something is wrong for {}'s variable #{}: need offset {}, already at {}",
                    sec_name,
                    i,
                    need_off,
                    off
                );
            }
            let var_type_id = (*var).__bindgen_anon_1.type_;
            let align = libbpf_sys::btf__align_of(btf, var_type_id);
            if align <= 0 {
                bail!(
                    "Failed to determine alignment of variable '{}': {}",
                    var_name,
                    align
                );
            }
            // bpftool assumes a 32-bit host when laying out data sections
            let align = align.min(4) as u32;
            let align_off = off.div_ceil(align) * align;
            let others = if align_off != need_off {
                json!({ "size": need_off - off })
            } else {
                json!({})
            };
            variables.push(DataSectionVariableMeta {
                name: var_name,
                ty: self.type_decl(var_type_id)?,
                value: None,
                description: None,
                cmdarg: VariableCommandArgument::default(),
                others,
            });
            off = info.offset + info.size;
        }
        Ok(DataSectionMeta {
            name: sec_name,
            variables,
        })
    }

    /// Same as bpftool's `find_type_for_map`
    unsafe fn find_datasec(&self, ident: &str) -> Option<*const libbpf_sys::btf_type> {
        let btf = libbpf_sys::bpf_object__btf(self.obj);
        (1..libbpf_sys::btf__type_cnt(btf)).find_map(|i| {
            let t = libbpf_sys::btf__type_by_id(btf, i);
            if btf_kind(t) != libbpf_sys::BTF_KIND_DATASEC {
                return None;
            }
            let name = c_str(libbpf_sys::btf__name_by_offset(btf, (*t).name_off));
            (datasec_ident(&name).as_deref() == Some(ident)).then_some(t)
        })
    }
}

/// Generate the skeleton description of an eBPF object file.
///
/// `obj_name` is the skeleton object name. `bpftool gen skeleton` derives it
/// from the file name (`foo.bpf.o` -> `foo_bpf`); it is also used as the libbpf
/// object name, which prefixes the names of internal maps such as `.rodata`.
///
/// The result matches the output of `bpftool gen skeleton <obj> -j` from the
/// eunomia bpftool fork, except that a memory-mapped internal map without a
/// corresponding `DATASEC` BTF type gets no data section here (bpftool crashes
/// on such objects in JSON mode).
pub fn skeleton_meta_from_object(obj: &[u8], obj_name: &str) -> Result<BpfSkeletonMeta> {
    let c_obj_name = CString::new(obj_name)?;
    let open_opts = libbpf_sys::bpf_object_open_opts {
        sz: std::mem::size_of::<libbpf_sys::bpf_object_open_opts>() as _,
        object_name: c_obj_name.as_ptr(),
        ..Default::default()
    };
    let raw_obj = unsafe {
        libbpf_sys::bpf_object__open_mem(obj.as_ptr() as *const c_void, obj.len() as _, &open_opts)
    };
    if raw_obj.is_null() || unsafe { libbpf_sys::libbpf_get_error(raw_obj as *const c_void) } != 0 {
        bail!("Failed to open bpf object `{}`", obj_name);
    }
    let mut opened = OpenedObject {
        obj: raw_obj,
        dump: ptr::null_mut(),
        dump_out: Box::into_raw(Box::default()),
    };

    unsafe {
        let mut data_sections = vec![];
        let btf = libbpf_sys::bpf_object__btf(opened.obj);
        if !btf.is_null() {
            opened.dump = libbpf_sys::btf_dump__new(
                btf,
                Some(btf_dump_printf),
                opened.dump_out as *mut c_void,
                ptr::null(),
            );
            if opened.dump.is_null()
                || libbpf_sys::libbpf_get_error(opened.dump as *const c_void) != 0
            {
                opened.dump = ptr::null_mut();
                return Err(anyhow!("Failed to create btf dumper"));
            }
            let mut map = libbpf_sys::bpf_object__next_map(opened.obj, ptr::null());
            while !map.is_null() {
                if let Some(ident) = mmapable_map_ident(map) {
                    if let Some(sec) = opened.find_datasec(&ident) {
                        data_sections.push(opened.datasec(sec)?);
                    }
                }
                map = libbpf_sys::bpf_object__next_map(opened.obj, map);
            }
        }

        let mut maps = vec![];
        let mut map = libbpf_sys::bpf_object__next_map(opened.obj, ptr::null());
        while !map.is_null() {
            let name = map_name(map);
            if let Some(ident) = map_ident(&name, libbpf_sys::bpf_map__is_internal(map)) {
                maps.push(MapMeta {
                    name,
                    ident,
                    mmaped: mmapable_map_ident(map).is_some(),
                    sample: None,
                    export_config: MapExportConfig::default(),
                    intepreter: BufferValueInterpreter::default(),
                });
            }
            map = libbpf_sys::bpf_object__next_map(opened.obj, map);
        }

        let mut progs = vec![];
        let mut prog = libbpf_sys::bpf_object__next_program(opened.obj, ptr::null_mut());
        while !prog.is_null() {
            progs.push(ProgMeta {
                name: c_str(libbpf_sys::bpf_program__name(prog)),
                attach: c_str(libbpf_sys::bpf_program__section_name(prog)),
                link: true,
                others: json!({}),
            });
            prog = libbpf_sys::bpf_object__next_program(opened.obj, prog);
        }

        Ok(BpfSkeletonMeta {
            data_sections,
            maps,
            progs,
            obj_name: obj_name.to_string(),
            doc: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::skeleton_meta_from_object;
    use crate::{meta::BpfSkeletonMeta, tests::get_assets_dir};

    /// Keep only the fields that `bpftool gen skeleton -j` produces
    fn bpftool_fields(skel: &BpfSkeletonMeta) -> Value {
        serde_json::json!({
            "obj_name": skel.obj_name,
            "progs": skel.progs.iter().map(|p| (&p.name, &p.attach, p.link)).collect::<Vec<_>>(),
            "maps": skel.maps.iter().map(|m| (&m.name, &m.ident, m.mmaped)).collect::<Vec<_>>(),
            "data_sections": skel.data_sections.iter().map(|s| (
                &s.name,
                s.variables.iter().map(|v| (&v.name, &v.ty, v.others.get("size"))).collect::<Vec<_>>(),
            )).collect::<Vec<_>>(),
        })
    }

    #[test]
    fn test_matches_bpftool_skeleton() {
        let assets = get_assets_dir();
        for (obj, golden) in [
            (
                "simple_prog/simple_prog.bpf.o",
                "simple_prog/simple_prog.skel.json",
            ),
            (
                "simple_prog_2/simple_prog_2.bpf.o",
                "simple_prog_2/simple_prog_2.skel.json",
            ),
            (
                "simple_prog_3/simple_prog_3.bpf.o",
                "simple_prog_3/simple_prog_3.skel.json",
            ),
            ("simple_prog_4/test.bpf.o", "simple_prog_4/test.skel.json"),
            ("simple_prog_5/test.bpf.o", "simple_prog_5/test.skel.json"),
            ("simple_prog_6/test.bpf.o", "simple_prog_6/test.skel.json"),
            ("int128_test/prog.bpf.o", "int128_test/prog.skel.json"),
            (
                "profile_test/profile.bpf.o",
                "profile_test/profile.skel.json",
            ),
            (
                "multiple_export_ringbuf/multiple.bpf.o",
                "multiple_export_ringbuf/multiple.skel.json",
            ),
            (
                "multiple_export_sample_map/multiple.bpf.o",
                "multiple_export_sample_map/multiple.skel.json",
            ),
            // Raw `bpftool gen skeleton mixed.bpf.o -j` output
            ("skeleton_meta/mixed.bpf.o", "skeleton_meta/mixed.skel.json"),
        ] {
            let golden: Value =
                serde_json::from_slice(&std::fs::read(assets.join(golden)).unwrap()).unwrap();
            let golden = golden.get("bpf_skel").unwrap_or(&golden).clone();
            let expected: BpfSkeletonMeta = serde_json::from_value(golden).unwrap();
            let actual = skeleton_meta_from_object(
                &std::fs::read(assets.join(obj)).unwrap(),
                &expected.obj_name,
            )
            .unwrap();
            assert_eq!(
                bpftool_fields(&actual),
                bpftool_fields(&expected),
                "skeleton of {obj} differs"
            );
        }
    }

    #[test]
    fn test_invalid_object() {
        assert!(skeleton_meta_from_object(b"not an elf", "bad").is_err());
    }
}
