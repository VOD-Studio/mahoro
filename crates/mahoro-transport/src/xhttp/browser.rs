//! Browser-like default request headers for XHTTP requests.

use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue, USER_AGENT};

const DAY: i64 = 86_400;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// Days from 1970-01-01 to the given UTC date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn year_of(seconds: i64) -> i64 {
    let days = seconds.div_euclid(DAY) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    year_of_era + era * 400 + i64::from(month <= 2)
}

/// `floor(random^power * scale)`, the skew the reference version generators use.
fn skewed(power: i32, scale: f64) -> i64 {
    (rand::random::<f64>().powi(power) * scale).floor() as i64
}

fn chrome_version_at(now_secs: i64, skew: i64) -> i64 {
    const START_VERSION: i64 = 144;
    let start = days_from_civil(2026, 1, 13);
    let difference = (now_secs / DAY - start - 35) - skew;
    (START_VERSION + difference / 35).max(START_VERSION)
}

fn chrome_version() -> i64 {
    chrome_version_at(now(), skewed(2, 105.0))
}

fn curl_version() -> String {
    let start = days_from_civil(2023, 3, 20);
    let difference = (now() / DAY - start - 60) - skewed(2, 165.0);
    format!("8.{}.0", (difference / 57).max(0))
}

fn firefox_version() -> i64 {
    let start = days_from_civil(2024, 7, 29);
    let difference = now() / DAY - start - 25 - skewed(2, 50.0);
    (difference / 30 + 128).max(128)
}

const SAFARI_MINOR: [i64; 25] = [
    0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
];

fn safari_version() -> String {
    let anchored = now();
    let mut year = year_of(anchored);
    let delay = skewed(3, 75.0);
    let mut split = (days_from_civil(year, 9, 23) + delay) * DAY;
    if anchored < split {
        year -= 1;
        split = (days_from_civil(year, 9, 23) + delay) * DAY;
    }
    let index = usize::try_from((anchored - split) / 1_296_000)
        .unwrap_or_default()
        .min(SAFARI_MINOR.len() - 1);
    format!("{}.{}", (year - 1999).max(18), SAFARI_MINOR[index])
}

const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const VERSION_NA: [&str; 3] = ["8", "99", "24"];
const SHUFFLE3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];
const SHUFFLE4: [[usize; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

fn index(seed: i64, length: usize) -> usize {
    usize::try_from(seed.rem_euclid(length as i64)).unwrap_or_default()
}

fn greased_brand_list(major: i64, fork: &str) -> String {
    let mut brands = vec![
        format!(
            "\"Not{}A{}Brand\";v=\"{}\"",
            GREASE_NA[index(major, GREASE_NA.len())],
            GREASE_NA[index(major + 1, GREASE_NA.len())],
            VERSION_NA[index(major, VERSION_NA.len())]
        ),
        format!("\"Chromium\";v=\"{major}\""),
    ];
    match fork {
        "chrome" => brands.push(format!("\"Google Chrome\";v=\"{major}\"")),
        "edge" => brands.push(format!("\"Microsoft Edge\";v=\"{major}\"")),
        _ => {}
    }
    let order: Vec<usize> = match brands.len() {
        1 => vec![0],
        2 => vec![index(major, 2), index(major + 1, 2)],
        3 => SHUFFLE3[index(major, SHUFFLE3.len())].to_vec(),
        _ => SHUFFLE4[index(major, SHUFFLE4.len())].to_vec(),
    };
    let mut shuffled = vec![String::new(); brands.len()];
    for (from, to) in order.into_iter().enumerate() {
        shuffled[to] = brands[from].clone();
    }
    shuffled.join(", ")
}

struct Agents {
    curl: String,
    firefox: String,
    safari: String,
    chrome: String,
    chrome_hints: String,
    edge: String,
    edge_hints: String,
}

/// Versions are chosen once per process, like the reference package variables.
static AGENTS: LazyLock<Agents> = LazyLock::new(|| {
    let chrome_major = chrome_version();
    let firefox = firefox_version();
    let chrome = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_major}.0.0.0 Safari/537.36"
    );
    Agents {
        curl: format!("curl/{}", curl_version()),
        firefox: format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0"
        ),
        safari: format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Safari/605.1.15",
            safari_version()
        ),
        edge: format!("{chrome}Edg/{chrome_major}.0.0.0"),
        chrome,
        chrome_hints: greased_brand_list(chrome_major, "chrome"),
        edge_hints: greased_brand_list(chrome_major, "edge"),
    }
});

fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), value);
    }
}

fn set_if_missing(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if !headers.contains_key(name) {
        set(headers, name, value);
    }
}

fn masquerade(headers: &mut HeaderMap, browser: &str, variant: &str) {
    let agents = &*AGENTS;
    match browser {
        "chrome" | "edge" => {
            let (hints, agent) = if browser == "chrome" {
                (&agents.chrome_hints, &agents.chrome)
            } else {
                (&agents.edge_hints, &agents.edge)
            };
            set(headers, "sec-ch-ua", hints);
            set(headers, "sec-ch-ua-mobile", "?0");
            set(headers, "sec-ch-ua-platform", "\"Windows\"");
            set(headers, "dnt", "1");
            set(headers, "user-agent", agent);
            set(headers, "accept-language", "en-US,en;q=0.9");
        }
        "firefox" => {
            set(headers, "user-agent", &agents.firefox);
            set(headers, "dnt", "1");
            set(headers, "accept-language", "en-US,en;q=0.5");
        }
        "safari" => {
            set(headers, "user-agent", &agents.safari);
            set(headers, "accept-language", "en-US,en;q=0.9");
        }
        "golang" => {
            headers.remove(USER_AGENT);
            return;
        }
        "curl" => {
            set(headers, "user-agent", &agents.curl);
            return;
        }
        _ => {}
    }
    let chromium = matches!(browser, "chrome" | "edge");
    match variant {
        "nav" => {
            if chromium {
                set_if_missing(headers, "cache-control", "max-age=0");
            }
            set(headers, "upgrade-insecure-requests", "1");
            if !headers.contains_key("accept") {
                if chromium {
                    set(
                        headers,
                        "accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                    );
                } else if matches!(browser, "firefox" | "safari") {
                    set(
                        headers,
                        "accept",
                        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    );
                }
            }
            set(headers, "sec-fetch-site", "none");
            set(headers, "sec-fetch-mode", "navigate");
            if browser != "safari" {
                set(headers, "sec-fetch-user", "?1");
            }
            set(headers, "sec-fetch-dest", "document");
            set(headers, "priority", "u=0, i");
        }
        "ws" => {
            set(headers, "sec-fetch-mode", "websocket");
            let destination = if browser == "safari" {
                "websocket"
            } else {
                "empty"
            };
            set(headers, "sec-fetch-dest", destination);
            set(headers, "sec-fetch-site", "same-origin");
            set_if_missing(headers, "cache-control", "no-cache");
            set_if_missing(headers, "pragma", "no-cache");
            set_if_missing(headers, "accept", "*/*");
        }
        "fetch" => {
            set(headers, "sec-fetch-mode", "cors");
            set(headers, "sec-fetch-dest", "empty");
            set(headers, "sec-fetch-site", "same-origin");
            if !headers.contains_key("priority") {
                let priority = match browser {
                    "chrome" | "edge" => Some("u=1, i"),
                    "firefox" => Some("u=4"),
                    "safari" => Some("u=3, i"),
                    _ => None,
                };
                if let Some(priority) = priority {
                    set(headers, "priority", priority);
                }
            }
            set_if_missing(headers, "cache-control", "no-cache");
            set_if_missing(headers, "pragma", "no-cache");
            set_if_missing(headers, "accept", "*/*");
        }
        _ => {}
    }
}

/// Fills browser headers unless `User-Agent` names a custom agent. The values `chrome`,
/// `firefox`, `safari`, `edge`, `curl` and `golang` select a built-in profile.
pub fn apply_default_headers(headers: &mut HeaderMap, variant: &str) {
    let browser = match headers.get(USER_AGENT) {
        None => "chrome",
        Some(agent) => match agent.as_bytes() {
            b"chrome" => "chrome",
            b"firefox" => "firefox",
            b"safari" => "safari",
            b"edge" => "edge",
            b"curl" => "curl",
            b"golang" => "golang",
            _ => return,
        },
    };
    masquerade(headers, browser, variant);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_match_unix_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 1, 13), 20_466);
        assert_eq!(year_of(days_from_civil(2026, 12, 31) * DAY + 3600), 2026);
        assert_eq!(year_of(days_from_civil(2027, 1, 1) * DAY), 2027);
    }

    #[test]
    fn brand_lists_follow_the_chromium_grease_order() {
        assert_eq!(
            greased_brand_list(144, "chrome"),
            r#""Not(A:Brand";v="8", "Chromium";v="144", "Google Chrome";v="144""#
        );
        assert_eq!(
            greased_brand_list(145, "edge"),
            r#""Not:A-Brand";v="99", "Microsoft Edge";v="145", "Chromium";v="145""#
        );
    }

    #[test]
    fn custom_agents_keep_their_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static("custom/1"));
        apply_default_headers(&mut headers, "fetch");
        assert_eq!(headers.len(), 1);

        let mut headers = HeaderMap::new();
        apply_default_headers(&mut headers, "fetch");
        assert_eq!(headers["sec-fetch-mode"], "cors");
        assert_eq!(headers["priority"], "u=1, i");
        assert!(headers["user-agent"].to_str().unwrap().contains("Chrome/"));
    }

    #[test]
    fn chrome_version_clamps_to_baseline_when_clock_is_behind() {
        assert_eq!(chrome_version_at(0, 0), 144);
        assert_eq!(
            chrome_version_at(days_from_civil(2026, 1, 13) * DAY, 105),
            144
        );
        assert!(chrome_version_at(days_from_civil(2027, 1, 1) * DAY, 0) > 144);
    }
}
