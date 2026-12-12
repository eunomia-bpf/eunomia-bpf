//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2023, eunomia-bpf
//! All rights reserved.
//!

use std::os::fd::{FromRawFd, OwnedFd};

use anyhow::{anyhow, bail, Context, Result};
use libbpf_rs::Program;
use log::debug;
use perf_event_open_sys::{
    bindings::{
        perf_event_attr, perf_event_attr__bindgen_ty_1, PERF_COUNT_HW_CPU_CYCLES,
        PERF_COUNT_SW_CPU_CLOCK, PERF_FLAG_FD_CLOEXEC, PERF_TYPE_HARDWARE, PERF_TYPE_SOFTWARE,
    },
    perf_event_open,
};

use crate::meta::ProgMeta;

use super::{cpus::online_cpus, AttachLink};

fn init_perf_monitor(freq: u64) -> Result<Vec<i32>> {
    let cpus = online_cpus()?;

    let mut attrs = perf_event_attr {
        size: std::mem::size_of::<perf_event_attr>() as u32,
        type_: PERF_TYPE_HARDWARE,
        config: PERF_COUNT_HW_CPU_CYCLES as u64,
        ..Default::default()
    };

    attrs.set_freq(1);
    // This fiels stands for
    //  union {
    //      __u64		sample_period;
    //      __u64		sample_freq;
    // };
    attrs.__bindgen_anon_1 = perf_event_attr__bindgen_ty_1 { sample_freq: freq };

    let mut pefds = vec![];
    for cpu in cpus {
        // SAFETY: attrs is valid during the call
        let mut pefd =
            unsafe { perf_event_open(&mut attrs, -1, cpu as i32, -1, PERF_FLAG_FD_CLOEXEC as u64) };
        // Without a hardware PMU, as in many VMs, there is no cycle counter.
        // Sample on the CPU clock instead, like `perf record` does.
        if pefd < 0
            && attrs.type_ == PERF_TYPE_HARDWARE
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
        {
            debug!("No hardware cycle counter, sampling on the software CPU clock");
            attrs.type_ = PERF_TYPE_SOFTWARE;
            attrs.config = PERF_COUNT_SW_CPU_CLOCK as u64;
            // SAFETY: attrs is valid during the call
            pefd = unsafe {
                perf_event_open(&mut attrs, -1, cpu as i32, -1, PERF_FLAG_FD_CLOEXEC as u64)
            };
        }
        if pefd < 0 {
            let err = errno::errno();
            // Close the events already opened on the CPUs before this one.
            for fd in pefds {
                // SAFETY: the fd was opened above and nothing else owns it
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            bail!(
                "Failed to call `perf_event_open`, pefd={}, errno={}",
                pefd,
                err
            );
        }
        pefds.push(pefd);
    }
    Ok(pefds)
}

pub(crate) fn attach_perf_event(
    program: &mut Program,
    _meta: &ProgMeta,
) -> Result<Vec<AttachLink>> {
    debug!("Attaching perf event: {:?}", program);

    let pefds = init_perf_monitor(1).with_context(|| anyhow!("Failed to init perf monitor"))?;
    debug!("Loaded pefds: {:?}", pefds);
    let mut links = vec![];
    for pefd in pefds.iter() {
        links.push(AttachLink::PerfEventAttachWithFd(
            program.attach_perf_event(*pefd).unwrap(),
            *pefd,
        ))
    }
    Ok(links)
}

#[cfg(test)]
#[cfg(not(feature = "no-load-bpf-tests"))]
mod tests {
    use std::os::fd::{FromRawFd, OwnedFd};

    use super::init_perf_monitor;

    // Needs root, like the other tests that load programs.
    #[test]
    fn test_init_perf_monitor() {
        for fd in init_perf_monitor(1).unwrap() {
            // SAFETY: the fd was just opened and nothing else owns it
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
}
