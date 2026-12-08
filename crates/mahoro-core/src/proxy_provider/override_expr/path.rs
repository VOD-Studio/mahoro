use std::fmt;

use mahoro_common::structure::DynValue;

use super::{Definition, Result, TargetStage, truthy};

#[derive(Clone)]
pub(super) enum Segment {
    Field(String),
    Index(i64),
    Wildcard,
}

#[derive(Clone, Default)]
pub(super) struct Path(pub(super) Vec<Segment>);

impl fmt::Display for Path {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(".")?;
        for (index, segment) in self.0.iter().enumerate() {
            match segment {
                Segment::Field(key) => {
                    if index != 0 {
                        formatter.write_str(".")?;
                    }
                    formatter.write_str(key)?;
                }
                Segment::Index(index) => write!(formatter, "[{index}]")?,
                Segment::Wildcard => formatter.write_str("[]")?,
            }
        }
        Ok(())
    }
}

impl Path {
    pub(super) fn read(&self, input: &DynValue) -> Vec<DynValue> {
        let mut result = Vec::new();
        read(input, &self.0, &mut result);
        result
    }

    pub(super) fn update(
        &self,
        root: &mut DynValue,
        apply: &impl Fn(&DynValue) -> Result<DynValue>,
    ) -> Result<()> {
        update(root, &self.0, apply)
    }
}

fn read(input: &DynValue, path: &[Segment], out: &mut Vec<DynValue>) {
    let Some((segment, tail)) = path.split_first() else {
        out.push(input.clone());
        return;
    };
    match (segment, input) {
        (Segment::Field(key), DynValue::Map(map)) => {
            read(map.get(key).unwrap_or(&DynValue::Null), tail, out);
        }
        (Segment::Index(i), DynValue::Seq(array)) => {
            let value = index(*i, array.len()).and_then(|i| array.get(i));
            read(value.unwrap_or(&DynValue::Null), tail, out);
        }
        (Segment::Wildcard, DynValue::Seq(array)) => {
            for value in array {
                read(value, tail, out);
            }
        }
        (Segment::Wildcard, DynValue::Map(map)) => {
            for (_, value) in sorted_entries(map) {
                read(value, tail, out);
            }
        }
        (Segment::Wildcard, _) => (),
        _ => out.push(DynValue::Null),
    }
}

fn update(
    node: &mut DynValue,
    path: &[Segment],
    apply: &impl Fn(&DynValue) -> Result<DynValue>,
) -> Result<()> {
    let Some((segment, tail)) = path.split_first() else {
        *node = apply(node)?;
        return Ok(());
    };
    match segment {
        Segment::Field(key) => {
            if matches!(node, DynValue::Null) {
                *node = DynValue::Map(Definition::new());
            }
            if let DynValue::Map(map) = node {
                update(
                    map.entry(key.clone()).or_insert(DynValue::Null),
                    tail,
                    apply,
                )?;
            }
        }
        Segment::Index(i) => {
            if matches!(node, DynValue::Null) {
                *node = DynValue::Seq(Vec::new());
            }
            if let DynValue::Seq(array) = node {
                let position = index(*i, array.len())
                    .ok_or_else(|| format!("array index {i} is out of range"))?;
                if position >= array.len() {
                    let length = position
                        .checked_add(1)
                        .ok_or_else(|| format!("array index {i} is out of range"))?;
                    array
                        .try_reserve(length - array.len())
                        .map_err(|_| format!("array index {i} is out of range"))?;
                    array.resize(length, DynValue::Null);
                }
                update(&mut array[position], tail, apply)?;
            }
        }
        Segment::Wildcard => match node {
            DynValue::Map(map) => {
                for value in map.values_mut() {
                    update(value, tail, apply)?;
                }
            }
            DynValue::Seq(array) => {
                for value in array {
                    update(value, tail, apply)?;
                }
            }
            _ => {}
        },
    }
    Ok(())
}

pub(super) fn delete(node: &mut DynValue, paths: &[&[Segment]]) {
    fn remove(
        child: &mut DynValue,
        paths: &[&[Segment]],
        matches: impl Fn(&Segment) -> bool,
    ) -> bool {
        let mut remaining = Vec::new();
        for path in paths {
            if let Some((segment, tail)) = path.split_first()
                && matches(segment)
            {
                if tail.is_empty() {
                    return true;
                }
                remaining.push(tail);
            }
        }
        if !remaining.is_empty() {
            delete(child, &remaining);
        }
        false
    }

    match node {
        DynValue::Map(map) => map.retain(|key, child| {
            !remove(child, paths, |segment| {
                matches!(segment, Segment::Wildcard)
                    || matches!(segment, Segment::Field(field) if field == key)
            })
        }),
        DynValue::Seq(array) => {
            let length = array.len();
            let mut position = 0;
            array.retain_mut(|child| {
                let remove = remove(child, paths, |segment| match segment {
                    Segment::Wildcard => true,
                    Segment::Index(i) => index(*i, length) == Some(position),
                    Segment::Field(_) => false,
                });
                position += 1;
                !remove
            });
        }
        _ => {}
    }
}

pub(super) fn select_targets(input: &DynValue, stages: &[TargetStage]) -> Result<Vec<Path>> {
    let mut paths = vec![(Path::default(), input)];
    for stage in stages {
        let mut selected = Vec::new();
        for (path, value) in paths {
            match stage {
                TargetStage::Path(next) => expand(value, &next.0, path, &mut selected),
                TargetStage::Condition(condition) => {
                    if condition.evaluate(value)?.iter().any(truthy) {
                        selected.push((path, value));
                    }
                }
            }
        }
        paths = selected;
    }
    Ok(paths.into_iter().map(|(path, _)| path).collect())
}

fn expand<'a>(
    input: &'a DynValue,
    segments: &[Segment],
    mut path: Path,
    out: &mut Vec<(Path, &'a DynValue)>,
) {
    let Some((segment, tail)) = segments.split_first() else {
        out.push((path, input));
        return;
    };
    let descend = |mut path: Path, segment, value, out: &mut Vec<_>| {
        path.0.push(segment);
        expand(value, tail, path, out);
    };
    match (segment, input) {
        (Segment::Field(key), DynValue::Map(map)) => {
            path.0.push(segment.clone());
            expand(map.get(key).unwrap_or(&DynValue::Null), tail, path, out);
        }
        (Segment::Index(i), DynValue::Seq(array)) => {
            if let Some(position) = index(*i, array.len()) {
                descend(
                    path,
                    Segment::Index(position as i64),
                    array.get(position).unwrap_or(&DynValue::Null),
                    out,
                );
            }
        }
        (Segment::Wildcard, DynValue::Seq(array)) => {
            for (position, value) in array.iter().enumerate() {
                descend(path.clone(), Segment::Index(position as i64), value, out);
            }
        }
        (Segment::Wildcard, DynValue::Map(map)) => {
            for (key, value) in sorted_entries(map) {
                descend(path.clone(), Segment::Field(key.clone()), value, out);
            }
        }
        (Segment::Field(_) | Segment::Index(_), DynValue::Null) => {
            descend(path, segment.clone(), &DynValue::Null, out);
        }
        _ => {}
    }
}

pub(super) fn sorted_entries(map: &Definition) -> Vec<(&String, &DynValue)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| *key);
    entries
}

pub(super) fn index(i: i64, length: usize) -> Option<usize> {
    if i < 0 {
        length.checked_sub(usize::try_from(i.unsigned_abs()).ok()?)
    } else {
        usize::try_from(i).ok()
    }
}
