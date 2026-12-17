#!/usr/bin/env python3
"""Exercise process capture and lifecycle hooks against the pinned Go implementation."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "reference/mihomo"
CONTROLLER = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))

GO_PROBE = r'''package main

import (
    "fmt"
    "os"
    "github.com/metacubex/mihomo/common/cmd"
)

func main() {
    run := cmd.ExecCmd
    if os.Args[1] == "shell" {
        run = cmd.ExecShell
    }
    output, err := run(os.Args[2]);
    if err != nil {
        fmt.Print("error\x00", err)
    } else {
        fmt.Print("output\x00", output)
    }
}
'''

RUST_PROBE = r'''
#[path = "COMMAND_SOURCE"]
mod command;

fn main() -> std::io::Result<()> {
    use std::io::Write;
    let args: Vec<_> = std::env::args().collect();
    let run = if args[1] == "shell" { command::exec_shell } else { command::exec_cmd };
    match run(&args[2]) {
        Ok(output) => {
            print!("output\0");
            std::io::stdout().write_all(&output)
        }
        Err(error) => {
            print!("error\0");
            std::io::stdout().write_all(error.as_bytes())
        }
    }
}
'''


def commands(directory):
    go_source, go_probe = (directory / name for name in ("probe.go", "go-probe"))
    rust_source, rust_probe = (directory / name for name in ("probe.rs", "rust-probe"))
    go_source.write_text(GO_PROBE)
    rust_source.write_text(RUST_PROBE.replace(
        "COMMAND_SOURCE", str(ROOT / "crates/mahoro-cli/src/command.rs")))
    subprocess.run(["go", "build", "-o", go_probe, go_source], cwd=REFERENCE, check=True)
    subprocess.run(["rustc", "--edition", "2024", "-D", "warnings", "-o", rust_probe, rust_source],
                   check=True)
    cases = [
        ("direct", "printf %s,%s A B"),
        ("direct", "printf [%s]  A"),
        ("direct", "sh -c printf hello | cat"),
        ("direct", "sh -c exit 17"),
        ("direct", "command-never-installed-mahoro-parity"),
        ("direct", ""),
        ("shell", "printf a; printf b >&2; printf c; printf d >&2"),
        ("shell", "printf a; printf b >&2; exit 17"),
        ("shell", "kill -TERM $$"),
        ("shell", "printf '%0140000d' 0; printf end >&2"),
        ("shell", "read -r text || printf eof"),
        ("shell", r"printf '\377\000\200'"),
    ]
    for mode, line in cases:
        expected = subprocess.check_output([go_probe, mode, line], timeout=5)
        actual = subprocess.check_output([rust_probe, mode, line], timeout=5)
        assert actual == expected, (mode, line, expected[:200], actual[:200])
    return len(cases)


def lifecycle(binary, directory, name, *, up, down, ready):
    home = directory / name
    home.mkdir()
    port, = CONTROLLER["free_ports"](1)
    config = home / "config.yaml"
    config.write_text(f"mode: direct\nexternal-controller: 127.0.0.1:{port}\n")
    fallback = home / "fallback.log"
    with open(home / "process.log", "w+") as log:
        with subprocess.Popen(
            [binary, "-d", home, "-f", config, "-post-up", up, "-post-down", down],
            stdout=log, stderr=subprocess.STDOUT, cwd=home,
            env={**os.environ, "TZ": "UTC", "RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
        ) as process:
            try:
                if ready:
                    for _ in range(200):
                        if (home / "started").exists():
                            # The reference installs its signal handlers after post-up returns.
                            time.sleep(0.1)
                            assert CONTROLLER["request"](port, "GET", "/version")[0] == 200
                            process.terminate()
                            break
                        assert process.poll() is None
                        time.sleep(0.025)
                    else:
                        raise RuntimeError("post-up hook did not create its marker")
                code = process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
    output = (home / "process.log").read_text()
    assert not fallback.exists() or not fallback.read_text(), (binary, fallback)
    return code, (home / "stopped").exists(), output


def hooks(binary, directory):
    up = "printf post_up_hidden; printf post_up_hidden_err >&2; touch started"
    down = "printf post_down_hidden; touch stopped"
    code, stopped, output = lifecycle(binary, directory, "success", up=up, down=down, ready=True)
    assert (code, stopped) == (0, True) and "_hidden" not in output, output
    code, stopped, output = lifecycle(
        binary, directory, "startup-failure", up="printf one; printf two >&2; exit 17",
        down=down, ready=False)
    assert (code, stopped) == (1, False), output
    assert 'level=fatal msg="post-up script error: exit status 17, onetwo"' in output, output
    code, stopped, output = lifecycle(
        binary, directory, "shutdown-failure", up=up,
        down="touch stopped; printf one; printf two >&2; exit 23", ready=True)
    assert (code, stopped) == (0, True), output
    assert 'level=error msg="post-down script error: exit status 23, onetwo"' in output, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", type=Path, default=REFERENCE / "bin/mihomo")
    parser.add_argument("--mahoro", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-lifecycle-command-") as directory:
        directory = Path(directory)
        total = commands(directory)
        print(f"pinned Go command capture: {total}/{total} exact")
        for name, binary in (("mihomo", args.ref), ("mahoro", args.mahoro),
                             ("front door", args.front_door)):
            if binary is not None:
                home = directory / name
                home.mkdir()
                hooks(binary.resolve(), home)
                print(f"{name} lifecycle hooks: 3/3")


if __name__ == "__main__":
    main()
