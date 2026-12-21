//! The process budget is an RSS limit; a cgroup limit applies to the entire
//! group. Comparing their utilization (not their byte counts) preserves both.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Sample {
    pub rss_bytes: Option<u64>,
    pub cgroup: Option<Group>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Group {
    pub current_bytes: u64,
    pub limit_bytes: u64,
}

impl Group {
    fn percent(self) -> u8 {
        ((u128::from(self.current_bytes) * 100 / u128::from(self.limit_bytes)).min(100)) as u8
    }
}

impl Sample {
    pub(super) fn collect() -> Self {
        Self {
            rss_bytes: mahoro_net::memory::process_memory(std::process::id())
                .ok()
                .map(|memory| memory.rss),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            cgroup: linux::read(),
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            cgroup: None,
        }
    }

    pub(super) fn percent(self, budget: Option<u64>) -> Option<u8> {
        let process = self
            .rss_bytes
            .zip(budget)
            .map(|(current_bytes, limit_bytes)| Group {
                current_bytes,
                limit_bytes,
            });
        process
            .into_iter()
            .chain(self.cgroup)
            .map(Group::percent)
            .max()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::fs;
    use std::path::{Component, Path};

    use super::Group;

    pub(super) fn read() -> Option<Group> {
        let membership = fs::read_to_string("/proc/self/cgroup").ok()?;
        groups(&membership, Path::new("/sys/fs/cgroup"))
    }

    fn groups(membership: &str, root: &Path) -> Option<Group> {
        let mut busiest: Option<Group> = None;
        for line in membership.lines() {
            let mut fields = line.splitn(3, ':');
            let (Some(id), Some(controllers), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let v2 = controllers.is_empty() && id == "0";
            if !v2 && !controllers.split(',').any(|name| name == "memory") {
                continue;
            }
            let mount = if v2 {
                root.to_path_buf()
            } else {
                root.join("memory")
            };
            // A cgroup namespace can expose only a suffix of the hierarchy.
            // Never follow '..' outside the native cgroup mount.
            let mut dir = mount.clone();
            let relative = Path::new(path.trim_start_matches('/'));
            if relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
            {
                dir.push(relative);
            }
            loop {
                if let Some(group) = group(&dir, v2)
                    && busiest.is_none_or(|other| group.percent() > other.percent())
                {
                    busiest = Some(group);
                }
                if dir == mount || !dir.pop() {
                    break;
                }
            }
        }
        busiest
    }

    fn group(dir: &Path, v2: bool) -> Option<Group> {
        let (limit, usage) = if v2 {
            ("memory.max", "memory.current")
        } else {
            ("memory.limit_in_bytes", "memory.usage_in_bytes")
        };
        let read = |name: &str| {
            fs::read_to_string(dir.join(name))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        };
        // v2's `max` fails numeric parsing. v1 returns LONG_MAX rounded
        // down to a page boundary, which is not a real byte budget.
        let limit_bytes = read(limit)?;
        if limit_bytes == 0 || (!v2 && limit_bytes >= (i64::MAX as u64 & !65535)) {
            return None;
        }
        Some(Group {
            current_bytes: read(usage)?,
            limit_bytes,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn unlimited_missing_and_nested_group_budgets() {
            let root = tempfile::tempdir().unwrap();
            let path = root.path();
            let child = path.join("worker");
            fs::create_dir(&child).unwrap();
            fs::write(child.join("memory.max"), "max\n").unwrap();
            fs::write(child.join("memory.current"), "13").unwrap();
            let read = || groups("0::/worker", path);
            assert_eq!(read(), None);
            fs::write(path.join("memory.max"), "100").unwrap();
            assert_eq!(read(), None);
            fs::write(path.join("memory.current"), "80").unwrap();
            fs::write(child.join("memory.max"), "50").unwrap();
            assert_eq!(read().unwrap().current_bytes, 80);
            fs::write(child.join("memory.current"), "49").unwrap();
            assert_eq!(read().unwrap().current_bytes, 49);
            let v1 = path.join("memory");
            fs::create_dir(&v1).unwrap();
            fs::write(v1.join("memory.limit_in_bytes"), "9223372036854771712").unwrap();
            fs::write(v1.join("memory.usage_in_bytes"), "5").unwrap();
            assert_eq!(groups("2:memory:/", path), None);
            fs::write(v1.join("memory.limit_in_bytes"), "8").unwrap();
            assert_eq!(groups("2:memory:/", path).unwrap().limit_bytes, 8);
        }
    }
}
