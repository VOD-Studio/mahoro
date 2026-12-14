// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

pub struct Oracle {
    child: Child,
    out: BufReader<ChildStdout>,
    count: usize,
}

impl Oracle {
    pub fn new() -> Self {
        let mut child = Command::new(
            std::env::var_os("MAHORO_ZEROTIER_BONDING").expect("run zerotier-bonding-parity.py"),
        )
        .args(["-test.run", "^TestMahoroBondingOracle$"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            out,
            count: 0,
        }
    }
    pub fn check(&mut self, request: Value, actual: Value) {
        let expected = self.exchange(&request);
        self.compare(request, actual, expected)
    }
    pub fn exchange(&mut self, request: &Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("Go oracle failed on {request}: {line}"))
    }
    pub fn compare(&mut self, request: Value, actual: Value, expected: Value) {
        assert_eq!(actual, expected, "request {request}");
        self.count += 1;
    }
    pub fn finish(mut self) {
        self.child.stdin.take();
        assert!(self.child.wait().unwrap().success());
        println!(
            "{} matched {}/{} pinned Go comparisons",
            std::thread::current().name().unwrap(),
            self.count,
            self.count
        );
    }
}
