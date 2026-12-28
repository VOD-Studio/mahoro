use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use rand::RngExt;

const DEFAULT: &str = "250?100<1,350~100<1,600~100,300~200,300~100";

#[derive(Clone, Copy)]
pub(super) enum Command {
    None,
    Response(u8),
}

impl Command {
    pub(super) fn bytes(self) -> [u8; 2] {
        match self {
            Self::None => [0, 0],
            Self::Response(count) => [1, count],
        }
    }

    pub(super) fn decode(bytes: [u8; 2]) -> Option<Self> {
        match bytes {
            [0, _] => Some(Self::None),
            [1, count] => Some(Self::Response(count)),
            _ => None,
        }
    }

    pub(super) fn responses(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Response(count) => count,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Line {
    base: usize,
    spread: usize,
    pub(super) command: Command,
}

impl Line {
    pub(super) fn length(self) -> usize {
        self.base
            + if self.spread == 0 {
                0
            } else {
                rand::rng().random_range(0..self.spread)
            }
    }
}

// A '?' length is shared by concurrent listeners and their live relays. The
// registry must not own every configuration seen since the daemon started.
type Scripts = HashMap<Arc<str>, Weak<ServerScript>>;
static SCRIPTS: LazyLock<Mutex<Scripts>> = LazyLock::new(Mutex::default);

pub(super) struct ServerScript {
    key: Arc<str>,
    pub(super) lines: Box<[Line]>,
}

impl Drop for ServerScript {
    fn drop(&mut self) {
        let mut scripts = SCRIPTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A new owner may already have replaced this dying weak reference.
        if scripts
            .get(&self.key)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            scripts.remove(&self.key);
        }
    }
}

pub(super) fn client_script(script: &str) -> Result<Arc<[Line]>, String> {
    parse_script(if script.is_empty() { DEFAULT } else { script }).map(Into::into)
}

pub(super) fn server_script(script: &str) -> Result<Arc<ServerScript>, String> {
    let script = if script.is_empty() { DEFAULT } else { script };
    let registry = || {
        SCRIPTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some(active) = registry().get(script).and_then(Weak::upgrade) {
        return Ok(active);
    }
    let lines = parse_script(script)?.into_boxed_slice();
    let mut scripts = registry();
    if let Some(active) = scripts.get(script).and_then(Weak::upgrade) {
        return Ok(active);
    }
    let active = Arc::new(ServerScript {
        key: script.into(),
        lines,
    });
    scripts.insert(active.key.clone(), Arc::downgrade(&active));
    Ok(active)
}

fn parse_script(script: &str) -> Result<Vec<Line>, String> {
    script
        .replace(' ', "")
        .split(',')
        .filter(|line| !line.is_empty())
        .map(|line| parse_line(line).map_err(|error| format!("invalid script {line:?}: {error}")))
        .collect()
}

fn integer(input: &mut &str) -> Result<usize, String> {
    let end = input.bytes().take_while(u8::is_ascii_digit).count();
    let digits = &input[..end];
    *input = &input[end..];
    if digits.is_empty() {
        return Ok(0);
    }
    digits
        .parse::<usize>()
        .ok()
        .filter(|value| *value <= 32_768)
        .ok_or_else(|| "target len > 32768".to_owned())
}

fn parse_line(mut input: &str) -> Result<Line, String> {
    let base = integer(&mut input)?;
    if base > 32_767 {
        return Err("target len > 32767".to_owned());
    }
    let mut line = Line {
        base,
        spread: 0,
        command: Command::None,
    };
    if matches!(input.as_bytes().first(), Some(b'?' | b'~')) {
        let freeze = input.starts_with('?');
        input = &input[1..];
        line.spread = integer(&mut input)?;
        if line.spread > 32_767 {
            return Err("random target range > 32767".to_owned());
        }
        if line.base + line.spread > 32_768 {
            return Err("random target len > 32768".to_owned());
        }
        if freeze {
            line.base = line.length();
            line.spread = 0;
        }
    }
    if let Some(rest) = input.strip_prefix('<') {
        input = rest;
        let count = integer(&mut input)?;
        if !input.is_empty() {
            return Err(format!("unexpected content {input:?}"));
        }
        if count >= 255 {
            return Err(format!(
                "too many response in restls script, expect < 255, actual {count}"
            ));
        }
        line.command = Command::Response(count as u8);
    }
    if !input.is_empty() {
        return Err(format!("unexpected content {input:?}"));
    }
    Ok(line)
}

#[test]
fn reload_releases_retired_scripts_without_changing_live_frozen_lengths() {
    let active = server_script("987?100<1,123").unwrap();
    for index in 0..2048 {
        let key = format!("719?50,581,{index}");
        let listener = server_script(&key).unwrap();
        let relay = server_script(&key).unwrap();
        assert!(Arc::ptr_eq(&listener, &relay));
        drop(listener);
        assert!(Arc::ptr_eq(&relay, &server_script(&key).unwrap()));
        drop(relay);
        assert!(!SCRIPTS.lock().unwrap().contains_key(key.as_str()));
    }
    assert!(Arc::ptr_eq(
        &active,
        &server_script("987?100<1,123").unwrap()
    ));
}
