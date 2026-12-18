//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!

use std::os::fd::{self, FromRawFd};

use anyhow::{anyhow, bail, Context, Result};
use libbpf_rs::{
    libbpf_sys::{bpf_tc_hook, bpf_tc_hook_destroy, bpf_xdp_attach_opts, bpf_xdp_detach},
    Link, Program,
};
use log::{debug, error};

pub(crate) mod cgroup;
mod cpus;
pub(crate) mod perf;
pub(crate) mod tc;
pub(crate) mod xdp;

pub(crate) use cgroup::{attach_cgroup, is_cgroup_section};
pub(crate) use perf::attach_perf_event;
pub(crate) use tc::attach_tc;
pub(crate) use xdp::attach_xdp;

use crate::meta::ProgMeta;

/// Attach a program that libbpf cannot auto-attach, by its section
pub(crate) fn attach_manually(program: &mut Program, meta: &ProgMeta) -> Result<Vec<AttachLink>> {
    // Owned, so the cgroup arm below can borrow the program mutably
    let section = program.section().to_owned();
    let links = match section.as_str() {
        "tc" => vec![attach_tc(program, meta)
            .with_context(|| anyhow!("Failed to attach tc program `{}`", meta.name))?],
        "xdp" => vec![attach_xdp(program, meta)
            .with_context(|| anyhow!("Failed to attach xdp program `{}`", meta.name))?],
        "perf_event" => attach_perf_event(program, meta)
            .with_context(|| anyhow!("Failed to attach perf event program `{}`", meta.name))?,
        s if is_cgroup_section(s) => vec![attach_cgroup(program, meta)
            .with_context(|| anyhow!("Failed to attach cgroup program `{}`", meta.name))?],
        s => bail!("Unsupported attach type: {}", s),
    };
    Ok(links)
}

pub(crate) enum AttachLink {
    BpfLink(Link),
    TCAttach(Box<bpf_tc_hook>),
    XDPAttach(i32, u32, Box<bpf_xdp_attach_opts>),
    PerfEventAttachWithFd(Link, i32),
}

impl Drop for AttachLink {
    fn drop(&mut self) {
        match self {
            AttachLink::BpfLink(_link) => {}
            AttachLink::TCAttach(hook) => {
                let err = unsafe { bpf_tc_hook_destroy(&mut **hook) };
                if err != 0 {
                    error!("Failed to destroy tc hook: \n{:?}", err);
                }
            }
            AttachLink::XDPAttach(ifindex, flags, opts) => {
                let err = unsafe { bpf_xdp_detach(*ifindex, *flags, &**opts) };
                if err != 0 {
                    error!("Failed to detach xdp: \n{:?}", err);
                }
            }
            AttachLink::PerfEventAttachWithFd(_link, fd) => {
                debug!("Closing pefd {}", fd);
                // SAFETY: fds are created by us, they are gurateended to be correct
                let _ = unsafe { fd::OwnedFd::from_raw_fd(*fd as _) };
            }
        }
    }
}
