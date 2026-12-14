//! Android user and package selectors for the Linux routing policy database.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::ops::RangeInclusive;

use crate::process::android_packages::{self, USER_RANGE};

/// Additional UID ranges and diagnostics computed at TUN creation time.
#[derive(Default)]
pub struct AndroidSelectors {
    pub include: Vec<RangeInclusive<u32>>,
    pub exclude: Vec<RangeInclusive<u32>>,
    pub diagnostics: Vec<String>,
}

impl AndroidSelectors {
    /// Reads the platform package list and enumerates Android user profiles.
    /// Run this from a blocking worker.
    pub fn load(users: &[i64], include: &[String], exclude: &[String]) -> io::Result<Self> {
        let packages = android_packages::current()?;
        let profiles = || {
            fs::read_dir("/data/user")
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .collect()
        };
        Ok(Self::build(users, profiles, include, exclude, |name| {
            packages.id(name)
        }))
    }

    fn build(
        selected: &[i64],
        available: impl FnOnce() -> Vec<u32>,
        include: &[String],
        exclude: &[String],
        resolve: impl Fn(&str) -> Option<u32>,
    ) -> Self {
        let mut rules = Self::default();
        let mut users = if selected.is_empty() {
            available()
        } else {
            selected.iter().map(|&user| user as u32).collect()
        };
        if users.is_empty() {
            users.push(0);
        }
        users.sort_unstable();
        users.dedup();
        if !selected.is_empty() {
            let allowed = users
                .iter()
                .map(|user| {
                    let first = user.wrapping_mul(USER_RANGE);
                    first..=first.wrapping_add(USER_RANGE - 1)
                })
                .collect::<Vec<_>>();
            rules.exclude = super::uid::bypass_ranges(&allowed, &[]);
        }
        for (action, names, ranges) in [
            ("include", include, &mut rules.include),
            ("exclude", exclude, &mut rules.exclude),
        ] {
            let mut seen = HashSet::new();
            for name in names.iter().filter(|name| seen.insert(name.as_str())) {
                let Some(id) = resolve(name) else {
                    rules
                        .diagnostics
                        .push(format!("package to {action} not found: {name}"));
                    continue;
                };
                for user in &users {
                    let uid = user.wrapping_mul(USER_RANGE).wrapping_add(id);
                    ranges.push(uid..=uid);
                }
            }
        }
        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_users_exclude_other_profiles_and_expand_both_package_lists() {
        let rules = AndroidSelectors::build(
            &[2, 0, 2],
            || panic!("explicit profiles must not enumerate users"),
            &["app".into(), "app".into(), "missing".into()],
            &["shared".into()],
            |name| match name {
                "app" => Some(10001),
                "shared" => Some(1000),
                _ => None,
            },
        );
        assert_eq!(rules.include, [10001..=10001, 210001..=210001]);
        assert_eq!(
            rules.exclude,
            [
                100000..=199999,
                300000..=u32::MAX - 1,
                1000..=1000,
                201000..=201000
            ]
        );
        assert_eq!(rules.diagnostics, ["package to include not found: missing"]);
    }

    #[test]
    fn discovered_profiles_only_expand_packages_and_default_to_owner() {
        let discovered =
            AndroidSelectors::build(&[], || vec![10, 0], &["app".into()], &[], |_| Some(11000));
        assert_eq!(discovered.include, [11000..=11000, 1011000..=1011000]);
        assert!(discovered.exclude.is_empty());
        let owner = AndroidSelectors::build(&[], Vec::new, &[], &["app".into()], |_| Some(11000));
        assert_eq!(owner.exclude.len(), 1);
        assert_eq!(owner.exclude[0], 11000..=11000);
    }
}
