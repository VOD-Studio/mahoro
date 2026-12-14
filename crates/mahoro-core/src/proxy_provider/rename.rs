//! Proxy renaming uses the replacement syntax of Mihomo's regexp2 engine.

use super::{Definition, StructureDecoder, string};
use fancy_regex::Regex;
use mahoro_outbound::provider::provider_regex;

pub(super) struct Rename {
    regex: Regex,
    // The reference validates the replacement when the first node is processed.
    replacement: Result<Vec<Part>, String>,
}

enum Part {
    Text(String),
    Group(usize),
    Left,
    Right,
    Input,
}

impl Rename {
    pub(super) fn parse(index: usize, fields: &Definition) -> Result<Self, String> {
        let rule = StructureDecoder::new_weak(fields);
        let missing: Vec<_> = ["pattern", "target"]
            .into_iter()
            .filter(|key| rule.get(key).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "'override.proxy-name[{index}]' has unset fields: {}",
                missing.join(", ")
            ));
        }
        let pattern = rule.get_string("pattern").map_err(|err| err.to_string())?;
        let regex = provider_regex(&pattern).map_err(|err| {
            format!("cannot parse 'override.proxy-name[{index}].pattern' as regexp2.Regexp: {err}")
        })?;
        let replacement = compile(&regex, &string(&rule, "target")?);
        Ok(Self { regex, replacement })
    }

    pub(super) fn apply(&self, name: &str) -> Result<String, String> {
        let parts = self.replacement.as_ref().map_err(Clone::clone)?;
        let mut result = String::with_capacity(name.len());
        let mut copied = 0;
        let mut pos = 0;
        while let Some(captures) = self
            .regex
            .captures_from_pos(name, pos)
            .map_err(|e| e.to_string())?
        {
            let matched = captures.get(0).expect("group zero is the full match");
            result.push_str(&name[copied..matched.start()]);
            for part in parts {
                result.push_str(match part {
                    Part::Text(text) => text,
                    Part::Group(index) => captures.get(*index).map_or("", |m| m.as_str()),
                    Part::Left => &name[..matched.start()],
                    Part::Right => &name[matched.end()..],
                    Part::Input => name,
                });
            }
            copied = matched.end();
            pos = copied;
            // regexp2 allows an empty match immediately after a nonempty match.
            // Only a zero-width match advances the search by an additional rune.
            if matched.start() == matched.end() {
                let Some(ch) = name[pos..].chars().next() else {
                    break;
                };
                pos += ch.len_utf8();
            }
        }
        result.push_str(&name[copied..]);
        Ok(result)
    }
}

fn compile(regex: &Regex, target: &str) -> Result<Vec<Part>, String> {
    // .NET assigns numeric slots to all unnamed captures before the named captures.
    let mut slots: Vec<_> = regex.capture_names().enumerate().collect();
    slots.sort_by_key(|(_, name)| name.is_some());
    let mut parts = Vec::new();
    let mut rest = target;
    while let Some((text, after)) = rest.split_once('$') {
        if !text.is_empty() {
            parts.push(Part::Text(text.to_owned()));
        }
        let mut consumed = 1;
        let part = match after.as_bytes().first() {
            Some(b'$') => Part::Text("$".into()),
            Some(b'&') => Part::Group(0),
            Some(b'+') => Part::Group(slots.last().expect("group zero exists").0),
            Some(b'`') => Part::Left,
            Some(b'\'') => Part::Right,
            Some(b'_') => Part::Input,
            _ => {
                let braced = after.strip_prefix('{');
                let token = braced
                    .and_then(|value| value.split_once('}').map(|(key, _)| key))
                    .unwrap_or_else(|| {
                        &after[..after.bytes().take_while(u8::is_ascii_digit).count()]
                    });
                let slot = if !token.is_empty() && token.bytes().all(|ch| ch.is_ascii_digit()) {
                    let number = token.parse::<i32>().map_err(|_| {
                        format!(
                            "error parsing regexp: capture group number out of range in `{target}`"
                        )
                    })?;
                    slots.get(number as usize)
                } else {
                    slots.iter().find(|(_, name)| *name == Some(token))
                };
                if let Some(&(index, _)) = slot {
                    consumed = token.len() + if braced.is_some() { 2 } else { 0 };
                    Part::Group(index)
                } else {
                    // Unknown references keep both the dollar and their original spelling.
                    consumed = 0;
                    Part::Text("$".into())
                }
            }
        };
        parts.push(part);
        rest = &after[consumed..];
    }
    if !rest.is_empty() {
        parts.push(Part::Text(rest.to_owned()));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rename(pattern: &str, target: &str, name: &str) -> String {
        let fields = serde_json::from_value(serde_json::json!({
            "pattern": pattern, "target": target
        }))
        .unwrap();
        Rename::parse(0, &fields).unwrap().apply(name).unwrap()
    }

    #[test]
    fn replacement_uses_unnamed_then_named_capture_slots() {
        assert_eq!(
            rename(
                "(?<abc>x)(y)(z)",
                "$0|$1|$2|$3|$4|$01|$+|${abc}|${2}|$abc|$&|$_|$`|$'|$$",
                "東京xyz香港"
            ),
            "東京xyz|y|z|x|$4|y|x|x|z|$abc|xyz|東京xyz香港|東京|香港|$香港"
        );
        assert_eq!(rename("x(y)(z)?", "$1,$2,$+", "xy"), "y,,");
        assert_eq!(rename("x", "$+", "xyz"), "xyz");
    }

    #[test]
    fn empty_matches_advance_by_one_unicode_character() {
        assert_eq!(rename("a*", "!", "ab東"), "!!b!東!");
        assert_eq!(
            rename("(?=x)|(?<=x)|$", "[$&]", "東京xyz香港"),
            "東京[]x[]yz香港[]"
        );
    }
}
