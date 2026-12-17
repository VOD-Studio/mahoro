// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Binary entries in the escaped line-based dictionary used by network controllers.

use crate::Result;
use std::collections::{HashMap, hash_map::Entry};

pub const INVALID: &str = "invalid ZeroTier dictionary";

#[derive(Default)]
pub struct Dictionary(HashMap<Vec<u8>, Vec<u8>>);

impl Dictionary {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut entries = HashMap::new();
        let data = data.split(|&b| b == 0).next().unwrap();
        for line in data
            .split(|&b| matches!(b, b'\r' | b'\n'))
            .filter(|line| !line.is_empty())
        {
            let pos = line
                .iter()
                .position(|&b| b == b'=')
                .filter(|&i| i != 0)
                .ok_or(INVALID)?;
            let Entry::Vacant(entry) = entries.entry(line[..pos].to_vec()) else {
                continue;
            };
            let mut value = Vec::with_capacity(line.len() - pos - 1);
            let mut iter = line[pos + 1..].iter().copied();
            while let Some(b) = iter.next() {
                value.push(if b != b'\\' {
                    b
                } else {
                    match iter.next().ok_or(INVALID)? {
                        b'0' => 0,
                        b'r' => b'\r',
                        b'n' => b'\n',
                        b'e' => b'=',
                        other => other,
                    }
                });
            }
            entry.insert(value);
        }
        Ok(Self(entries))
    }
    pub fn get(&self, key: &str) -> &[u8] {
        self.0.get(key.as_bytes()).map_or(&[], Vec::as_slice)
    }
    pub fn uint(&self, key: &str, fallback: u64) -> u64 {
        let value = self.get(key);
        if value.is_empty() || !value.iter().all(u8::is_ascii_hexdigit) {
            return fallback;
        }
        u64::from_str_radix(std::str::from_utf8(value).unwrap(), 16).unwrap_or(fallback)
    }
    pub fn boolean(&self, key: &str, fallback: bool) -> bool {
        match self.get(key).first() {
            None => fallback,
            Some(b'1' | b't' | b'T') => true,
            _ => false,
        }
    }
}

#[derive(Default)]
pub struct Writer(Vec<u8>);
impl Writer {
    pub fn write(&mut self, key: &str, value: &[u8]) -> Result<()> {
        if key.is_empty() || key.contains(['=', '\r', '\n', '\0']) {
            return Err(INVALID.into());
        }
        if !self.0.is_empty() {
            self.0.push(b'\n');
        }
        self.0.extend_from_slice(key.as_bytes());
        self.0.push(b'=');
        for &b in value {
            match b {
                0 => self.0.extend_from_slice(br"\0"),
                b'\r' => self.0.extend_from_slice(br"\r"),
                b'\n' => self.0.extend_from_slice(br"\n"),
                b'=' => self.0.extend_from_slice(br"\e"),
                b'\\' => self.0.extend_from_slice(br"\\"),
                _ => self.0.push(b),
            }
        }
        Ok(())
    }
    pub fn uint(&mut self, key: &str, value: u64) -> Result<()> {
        self.write(key, format!("{value:016x}").as_bytes())
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_round_trip_and_first_entry_precedence() {
        let bytes: Vec<_> = (0..=255).collect();
        let mut writer = Writer::default();
        writer.write("B", &bytes).unwrap();
        writer.uint("N", u64::MAX).unwrap();
        assert!(writer.write("a=b", b"").is_err());
        let mut data = writer.finish();
        data.extend_from_slice(b"\n\rB=\\\rT=True\nX=+1\nY=\\y\0\ninvalid");
        let dictionary = Dictionary::parse(&data).unwrap();
        assert_eq!(dictionary.get("B"), bytes);
        assert_eq!(dictionary.uint("N", 0), u64::MAX);
        assert!(dictionary.boolean("T", false));
        assert_eq!(dictionary.uint("X", 42), 42);
        assert_eq!(dictionary.get("Y"), b"y");
        for malformed in [b"a=\\".as_slice(), b"a", b"=a"] {
            assert!(Dictionary::parse(malformed).is_err());
        }
    }
}
