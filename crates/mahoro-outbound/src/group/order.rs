//! Proxy groups depend on their static members. Provider names, empty fallback
//! and unknown proxy references are checked later, when the registry is known.

use std::collections::{HashMap, VecDeque};

/// Mihomo removes parents first, then builds the groups in reverse order.
/// Use reverse declaration order for ties, keeping unrelated groups stable.
pub(super) fn dependency_order<'a>(
    names: &HashMap<&'a str, usize>,
    members: impl Iterator<Item = &'a [String]>,
) -> Result<Vec<usize>, String> {
    let mut incoming = vec![0; names.len()];
    let edges: Vec<Vec<usize>> = members
        .map(|list| {
            list.iter()
                .filter_map(|member| names.get(member.as_str()).copied())
                .inspect(|&child| incoming[child] += 1)
                .collect()
        })
        .collect();
    let mut queue: VecDeque<_> = (0..names.len())
        .rev()
        .filter(|&i| incoming[i] == 0)
        .collect();
    let mut order = Vec::with_capacity(names.len());
    while let Some(parent) = queue.pop_front() {
        order.push(parent);
        for &child in &edges[parent] {
            incoming[child] -= 1;
            if incoming[child] == 0 {
                queue.push_back(child);
            }
        }
    }
    if order.len() == names.len() {
        order.reverse();
        return Ok(order);
    }

    // An unvisited group may just be a leaf below a cycle. Prune sinks using
    // reverse edges, counting repeated references in both passes.
    let mut parents = vec![Vec::new(); names.len()];
    let mut outgoing = vec![0; names.len()];
    for (id, children) in edges.iter().enumerate() {
        if incoming[id] == 0 {
            continue;
        }
        outgoing[id] = children.len();
        if children.is_empty() {
            queue.push_back(id);
        }
        for &child in children {
            parents[child].push(id);
        }
    }
    while let Some(child) = queue.pop_front() {
        for &parent in &parents[child] {
            outgoing[parent] -= 1;
            if outgoing[parent] == 0 {
                queue.push_back(parent);
            }
        }
    }
    let mut cycle: Vec<_> = names
        .iter()
        .filter_map(|(&name, &index)| (outgoing[index] != 0).then_some((index, name)))
        .collect();
    cycle.sort_unstable_by_key(|&(index, _)| index);
    let names: Vec<_> = cycle.iter().map(|&(_, name)| name).collect();
    Err(format!(
        "loop is detected in ProxyGroup, please check following ProxyGroups: [{}]",
        names.join(" ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(groups: &[(&str, &[&str])]) -> Result<Vec<usize>, String> {
        let names = groups
            .iter()
            .enumerate()
            .map(|(i, &(name, _))| (name, i))
            .collect();
        let members: Vec<Vec<String>> = groups
            .iter()
            .map(|(_, list)| list.iter().map(|name| (*name).to_owned()).collect())
            .collect();
        dependency_order(&names, members.iter().map(Vec::as_slice))
    }

    #[test]
    fn shared_and_duplicate_members_are_built_once_before_parents() {
        let groups: &[(&str, &[&str])] = &[
            ("first", &["second", "second", "leaf"]),
            ("second", &["leaf", "unresolved"]),
            ("third", &["leaf"]),
            ("leaf", &["DIRECT"]),
        ];
        assert_eq!(order(groups).unwrap(), [3, 1, 0, 2]);
    }

    #[test]
    fn loop_report_excludes_both_ancestors_and_descendant_branches() {
        let groups: &[(&str, &[&str])] = &[
            ("parent", &["left"]),
            ("left", &["right", "child", "child"]),
            ("right", &["left", "DIRECT"]),
            ("child", &["leaf"]),
            ("leaf", &["missing"]),
            ("unrelated", &["child"]),
        ];
        assert_eq!(
            order(groups).unwrap_err(),
            "loop is detected in ProxyGroup, please check following ProxyGroups: [left right]"
        );
    }
}
