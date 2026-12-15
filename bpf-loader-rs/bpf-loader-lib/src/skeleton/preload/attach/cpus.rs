//!  SPDX-License-Identifier: MIT
//!
//! Copyright (c) 2026, eunomia-bpf
//! All rights reserved.
//!

use anyhow::{anyhow, Context, Result};

const ONLINE_CPUS: &str = "/sys/devices/system/cpu/online";

/// The CPUs that are online. Their numbers can have gaps, so this is not the same
/// as counting up to the number of possible CPUs.
pub(crate) fn online_cpus() -> Result<Vec<usize>> {
    let list = std::fs::read_to_string(ONLINE_CPUS)
        .with_context(|| anyhow!("Failed to read {}", ONLINE_CPUS))?;
    parse_cpu_list(&list).with_context(|| anyhow!("Failed to parse {}: {:?}", ONLINE_CPUS, list))
}

/// Parses a kernel CPU list such as `0,2-3`.
fn parse_cpu_list(list: &str) -> Result<Vec<usize>> {
    let mut cpus = vec![];
    for range in list.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        cpus.extend(first.parse::<usize>()?..=last.parse()?);
    }
    Ok(cpus)
}

#[cfg(test)]
mod tests {
    use super::parse_cpu_list;

    #[test]
    fn test_parse_cpu_list() {
        assert_eq!(parse_cpu_list("0\n").unwrap(), [0]);
        assert_eq!(parse_cpu_list("0-3\n").unwrap(), [0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0,2-3\n").unwrap(), [0, 2, 3]);
        assert!(parse_cpu_list("\n").is_err());
    }
}
