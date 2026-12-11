//! Text console output shared by the daemon and its controller.

use std::io::{IsTerminal, stdout};
use std::sync::OnceLock;

use mahoro_core::config::quote_diagnostic;

/// Prints a console log using Mihomo's text formatter.
pub fn print_log(level: &str, message: &str) {
    static TERMINAL: OnceLock<bool> = OnceLock::new();
    let color = match std::env::var_os("CLICOLOR_FORCE") {
        Some(value) => value != "0",
        None if std::env::var_os("CLICOLOR").is_some_and(|value| value == "0") => false,
        None => !cfg!(windows) && *TERMINAL.get_or_init(|| stdout().is_terminal()),
    };
    let time = mahoro_common::local_time::log_now();
    println!("{}", format_line(&time, level, message, color));
}

fn format_line(time: &str, level: &str, message: &str, color: bool) -> String {
    if color {
        let (color, label) = match level {
            "debug" => (37, "DEBU"),
            "warning" => (33, "WARN"),
            "error" => (31, "ERRO"),
            "fatal" => (31, "FATA"),
            _ => (36, "INFO"),
        };
        let message = message.strip_suffix('\n').unwrap_or(message);
        return format!("\x1b[{color}m{label}\x1b[0m[{time}] {message:<44} ");
    }

    let line = format!("time=\"{time}\" level={level}");
    if message.is_empty() {
        return line;
    }
    if message
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._/@^+".contains(&byte))
    {
        format!("{line} msg={message}")
    } else {
        format!("{line} msg={}", quote_diagnostic(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_matches_plain_and_colored_logrus_lines() {
        let stamp = "2026-12-11T00:00:00.000000000Z";
        assert_eq!(
            format_line(stamp, "warning", "snow/1", false),
            format!("time=\"{stamp}\" level=warning msg=snow/1")
        );
        assert_eq!(
            format_line(stamp, "warning", "", false),
            format!("time=\"{stamp}\" level=warning")
        );
        assert_eq!(
            format_line(stamp, "error", "雪 \"\n", false),
            format!("time=\"{stamp}\" level=error msg=\"雪 \\\"\\n\"")
        );
        assert_eq!(
            format_line(stamp, "warning", "snow\n", true),
            format!("\x1b[33mWARN\x1b[0m[{stamp}] {:<44} ", "snow")
        );
    }
}
