//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!
use std::{fs::File, os::fd::AsRawFd};

use anyhow::{anyhow, Context, Result};
use libbpf_rs::Program;

use crate::meta::{CgroupProgExtraMeta, ProgMeta};

use super::AttachLink;

/// Returns whether a program in this section attaches to a cgroup.
/// libbpf cannot auto-attach these, because it needs a cgroup to attach to.
pub(crate) fn is_cgroup_section(section: &str) -> bool {
    section.starts_with("cgroup/") || section.starts_with("cgroup_skb/") || section == "sockops"
}

pub(crate) fn attach_cgroup(program: &mut Program, meta: &ProgMeta) -> Result<AttachLink> {
    let cgroup_extra_meta = serde_json::from_value::<CgroupProgExtraMeta>(meta.others.clone())
        .with_context(|| anyhow!("Failed to deserialize cgroup extra meta"))?;
    let cgroup_path = &cgroup_extra_meta.cgroup_path;
    // The link keeps its own reference to the cgroup, so the directory fd
    // only has to live until the attach call returns.
    let cgroup = File::open(cgroup_path)
        .with_context(|| anyhow!("Failed to open cgroup `{}`", cgroup_path))?;
    let link = program
        .attach_cgroup(cgroup.as_raw_fd())
        .with_context(|| anyhow!("Failed to attach to cgroup `{}`", cgroup_path))?;
    Ok(AttachLink::BpfLink(link))
}

#[cfg(test)]
mod tests {
    use super::is_cgroup_section;

    #[test]
    fn test_is_cgroup_section() {
        for section in [
            "cgroup/connect4",
            "cgroup/sendmsg6",
            "cgroup/sock_create",
            "cgroup/sysctl",
            "cgroup_skb/ingress",
            "cgroup_skb/egress",
            "sockops",
        ] {
            assert!(is_cgroup_section(section), "{section}");
        }
        for section in [
            "tc",
            "xdp",
            "perf_event",
            "kprobe/do_unlinkat",
            "lsm/cred_prepare",
        ] {
            assert!(!is_cgroup_section(section), "{section}");
        }
    }
}
