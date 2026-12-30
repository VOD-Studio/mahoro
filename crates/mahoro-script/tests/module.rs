use std::collections::BTreeMap;

use mahoro_script::module::{ModuleFormat, compile_module};

#[test]
fn compiles_surge_sgmodule_with_arguments_exclusions_rewrites_map_local_rules_hosts_scripts_and_warnings()
 {
    let sgmodule = r#"
#!name=Demo AdBlock & API Mock
#!desc=Surge module golden test
#!arguments=token:default-tok,env:prod

[General]
force-http-engine-hosts = %APPEND% plain.example.com
unknown-general-opt = true

[MITM]
hostname = %APPEND% api.example.com, -pin.example.com, *.cdn.example.com

[URL Rewrite]
^https://ads\.example\.com/banner _ reject-tinygif
^https://old\.example\.com/(.*) https://new.example.com/$1 302
^https://proxy\.example\.com/(.*) https://origin.example.com/$1 header

[Header Rewrite]
http-request ^https://api\.example\.com/ header-replace X-Token {{{token}}}
http-response ^https://api\.example\.com/ header-add X-Env {{{env}}}
http-response ^https://api\.example\.com/ header-del X-Powered-By

[Body Rewrite]
http-response ^https://api\.example\.com/v1 "ads":true "ads":false

[Map Local]
^https://api\.example\.com/mock data-type=text data="{\"ok\":true}" status-code=201 header="Content-Type: application/json|X-Mock: 1"
^https://api\.example\.com/pixel data-type=tiny-gif

[Rule]
DOMAIN-SUFFIX,track.example.com,REJECT-TINYGIF
IP-CIDR,198.51.100.0/24,DIRECT
UNSUPPORTED-RULE,foo,DIRECT

[Host]
local.example.com = 127.0.0.1

[Script]
rewrite-vip = type=http-response, pattern=^https://api\.example\.com/user, requires-body=1, binary-body-mode=0, max-size=262144, timeout=10, script-path=https://scripts.example.com/vip.js, argument="token={{{token}}},env={{{env}}}"
daily-checkin = type=cron, cronexp="0 8 * * *", timeout=30, script-path=https://scripts.example.com/checkin.js

[Panel]
status-panel = title=Status
"#;

    let mut overrides = BTreeMap::new();
    overrides.insert("token".to_owned(), "user-secret".to_owned());

    let compiled = compile_module(
        "fallback",
        Some("demo.sgmodule"),
        sgmodule,
        None,
        &overrides,
    )
    .expect("compile sgmodule");

    assert_eq!(compiled.format, ModuleFormat::Sgmodule);
    assert_eq!(compiled.name, "Demo AdBlock & API Mock");
    assert_eq!(
        compiled.description.as_deref(),
        Some("Surge module golden test")
    );
    assert_eq!(
        compiled.mitm_hostnames,
        vec!["api.example.com", "-pin.example.com", "*.cdn.example.com"]
    );
    assert_eq!(compiled.force_http_engine_hosts, vec!["plain.example.com"]);

    // 3 URL rewrites + 3 Header rewrites + 1 Body rewrite = 7 rewrites
    assert_eq!(compiled.rewrites.len(), 7);
    assert_eq!(compiled.rewrites[0].action, "reject-tinygif");
    assert_eq!(compiled.rewrites[1].action, "302");
    assert_eq!(
        compiled.rewrites[1].target.as_deref(),
        Some("https://new.example.com/$1")
    );
    assert_eq!(compiled.rewrites[2].action, "header");
    assert_eq!(compiled.rewrites[3].action, "request-header");
    assert_eq!(compiled.rewrites[3].header.as_deref(), Some("X-Token"));
    assert_eq!(compiled.rewrites[3].value.as_deref(), Some("user-secret"));
    assert_eq!(compiled.rewrites[4].value.as_deref(), Some("prod"));
    assert_eq!(compiled.rewrites[5].header_op.as_deref(), Some("del"));
    assert_eq!(compiled.rewrites[6].action, "response-body");
    assert_eq!(
        compiled.rewrites[6].body_pattern.as_deref(),
        Some("\"ads\":true")
    );

    // Map Local
    assert_eq!(compiled.map_locals.len(), 2);
    assert_eq!(compiled.map_locals[0].status, 201);
    assert_eq!(
        compiled.map_locals[0].content_type.as_deref(),
        Some("application/json")
    );
    assert_eq!(
        compiled.map_locals[0]
            .headers
            .get("X-Mock")
            .map(String::as_str),
        Some("1")
    );
    assert!(compiled.map_locals[1].body_base64.is_some());

    // Rules + Hosts
    assert_eq!(
        compiled.rules,
        vec![
            "DOMAIN-SUFFIX,track.example.com,REJECT",
            "IP-CIDR,198.51.100.0/24,DIRECT"
        ]
    );
    assert_eq!(
        compiled.hosts.get("local.example.com").map(String::as_str),
        Some("127.0.0.1")
    );

    // Scripts with argument override interpolation
    assert_eq!(compiled.scripts.len(), 2);
    assert_eq!(compiled.scripts[0].script_type, "http-response");
    assert!(compiled.scripts[0].requires_body);
    assert_eq!(compiled.scripts[0].max_size, Some(262144));
    assert_eq!(compiled.scripts[0].argument, "token=user-secret,env=prod");
    assert_eq!(compiled.scripts[1].script_type, "cron");
    assert_eq!(compiled.scripts[1].cron.as_deref(), Some("0 8 * * *"));

    // Warnings for unsupported [General] option, unsupported rule type, and [Panel] section
    assert!(
        compiled.warnings.len() >= 3,
        "warnings: {:?}",
        compiled.warnings
    );
    assert!(
        compiled
            .warnings
            .iter()
            .any(|w| w.directive.contains("unknown-general-opt"))
    );
    assert!(
        compiled
            .warnings
            .iter()
            .any(|w| w.directive.contains("UNSUPPORTED-RULE"))
    );
    assert!(compiled.warnings.iter().any(|w| w.directive == "[Panel]"));

    let rendered = compiled.render_native_yaml();
    assert!(rendered.contains("mitm:"));
    assert!(rendered.contains("warnings:"));
}

#[test]
fn compiles_loon_plugin_with_single_brace_args_and_loon_script_syntax() {
    let plugin = r#"
#!name=Loon Helper
#!desc=Loon golden fixture
#!arguments=region:us

[Argument]
mode = select, fast, slow, tag=Mode

[MITM]
hostname = loon.example.com, -bypass.example.com

[Rewrite]
^https://ad\.loon\.example\.com/ reject-img
^https://go\.loon\.example\.com/(.*) 302 https://dest.example.com/{region}/$1
^https://api\.loon\.example\.com/ response-body "free":false response-body "free":true

[Rule]
DOMAIN,ad.loon.example.com,REJECT

[Script]
http-response ^https://api\.loon\.example\.com/profile script-path=https://scripts.example.com/loon.js, requires-body=true, binary-body-mode=true, timeout=15, tag=ProfilePatch, enable=true, argument="region={region},mode={mode}"
cron "*/5 * * * * *" script-path=https://scripts.example.com/poll.js, tag=Poller, enable=false
network-changed script-path=https://scripts.example.com/net.js, tag=NetWatch
"#;

    let mut overrides = BTreeMap::new();
    overrides.insert("region".to_owned(), "jp".to_owned());

    let compiled = compile_module("fallback", Some("helper.plugin"), plugin, None, &overrides)
        .expect("compile loon plugin");

    assert_eq!(compiled.format, ModuleFormat::LoonPlugin);
    assert_eq!(compiled.name, "Loon Helper");
    assert_eq!(
        compiled.mitm_hostnames,
        vec!["loon.example.com", "-bypass.example.com"]
    );
    assert_eq!(compiled.rewrites.len(), 3);
    assert_eq!(compiled.rewrites[0].action, "reject-img");
    assert_eq!(compiled.rewrites[1].action, "302");
    assert_eq!(
        compiled.rewrites[1].target.as_deref(),
        Some("https://dest.example.com/jp/$1")
    );
    assert_eq!(compiled.rewrites[2].action, "response-body");

    assert_eq!(compiled.scripts.len(), 3);
    assert_eq!(compiled.scripts[0].name, "loon-helper/ProfilePatch");
    assert!(compiled.scripts[0].requires_body);
    assert!(compiled.scripts[0].binary_body_mode);
    assert_eq!(compiled.scripts[0].argument, "region=jp,mode=fast");
    assert!(!compiled.scripts[1].enabled);
    assert_eq!(compiled.scripts[1].cron.as_deref(), Some("*/5 * * * * *"));
    assert_eq!(compiled.scripts[2].script_type, "event");
    assert_eq!(
        compiled.scripts[2].event.as_deref(),
        Some("network-changed")
    );
}

#[test]
fn compiles_stash_yaml_override_with_script_providers_and_tiles_warning() {
    let stash = r#"
name: Stash Pro Override
desc: Stash YAML golden fixture
tiles:
  - name: status-tile
    title: Status
http:
  mitm:
    - "stash.example.com"
    - "-excluded.example.com"
  force-http-engine:
    - "plain.stash.example.com"
  rewrite:
    - ^https://ad\.stash\.example\.com - reject-dict
    - ^https://old\.stash\.example\.com/(.*) https://new.stash.example.com/$1 307
  script:
    - match: ^https://stash\.example\.com/v2
      name: stash-patch
      type: response
      require-body: true
      max-size: 131072
      binary-mode: true
      timeout: 8
script-providers:
  stash-patch:
    url: https://cdn.example.com/stash-patch.js
    interval: 86400
rules:
  - DOMAIN-SUFFIX,ads.stash.example.com,REJECT
hosts:
  stash-local.example.com: 127.0.0.1
"#;

    let compiled = compile_module(
        "fallback",
        Some("demo.stoverride"),
        stash,
        None,
        &BTreeMap::new(),
    )
    .expect("compile stash override");

    assert_eq!(compiled.format, ModuleFormat::StashOverride);
    assert_eq!(compiled.name, "Stash Pro Override");
    assert_eq!(
        compiled.mitm_hostnames,
        vec!["stash.example.com", "-excluded.example.com"]
    );
    assert_eq!(
        compiled.force_http_engine_hosts,
        vec!["plain.stash.example.com"]
    );
    assert_eq!(compiled.rewrites.len(), 2);
    assert_eq!(compiled.rewrites[0].action, "reject-dict");
    assert_eq!(compiled.rewrites[1].action, "307");
    assert_eq!(compiled.scripts.len(), 1);
    assert_eq!(compiled.scripts[0].script_type, "http-response");
    assert_eq!(
        compiled.scripts[0].script_path.as_deref(),
        Some("https://cdn.example.com/stash-patch.js")
    );
    assert!(compiled.scripts[0].requires_body);
    assert!(compiled.scripts[0].binary_body_mode);
    assert_eq!(compiled.scripts[0].max_size, Some(131072));
    assert_eq!(
        compiled.rules,
        vec!["DOMAIN-SUFFIX,ads.stash.example.com,REJECT"]
    );
    assert_eq!(
        compiled
            .hosts
            .get("stash-local.example.com")
            .map(String::as_str),
        Some("127.0.0.1")
    );
    assert!(
        compiled.warnings.iter().any(|w| w.directive == "tiles"),
        "expected tiles warning, got {:?}",
        compiled.warnings
    );
}

#[test]
fn unquotes_quoted_regex_patterns_in_surge_and_loon_modules() {
    let sgmodule = r#"
#!name=Quoted AdBlock
[URL Rewrite]
"(?i)\b\/ad\/" - reject
"^https://old\.example\.com/(.*)" "https://new.example.com/$1" 302

[Header Rewrite]
http-request "^https://api\.example\.com/v1" header-del "X-Ad-Track"

[Body Rewrite]
http-response "^https://api\.example\.com/feed" "ads":true "ads":false

[Map Local]
"^https://api\.example\.com/splash" data-type=text data="{}" status-code=200
"#;
    let compiled = compile_module(
        "fallback",
        Some("quoted.sgmodule"),
        sgmodule,
        None,
        &BTreeMap::new(),
    )
    .expect("compile quoted sgmodule");
    assert_eq!(compiled.rewrites.len(), 4);
    assert_eq!(compiled.rewrites[0].pattern, r"(?i)\b\/ad\/");
    assert_eq!(
        compiled.rewrites[1].pattern,
        r"^https://old\.example\.com/(.*)"
    );
    assert_eq!(
        compiled.rewrites[1].target.as_deref(),
        Some("https://new.example.com/$1")
    );
    assert_eq!(
        compiled.rewrites[2].pattern,
        r"^https://api\.example\.com/v1"
    );
    assert_eq!(compiled.rewrites[2].header.as_deref(), Some("X-Ad-Track"));
    assert_eq!(
        compiled.rewrites[3].pattern,
        r"^https://api\.example\.com/feed"
    );
    assert_eq!(compiled.map_locals.len(), 1);
    assert_eq!(
        compiled.map_locals[0].pattern,
        r"^https://api\.example\.com/splash"
    );

    let plugin = r#"
#!name=Quoted Loon
[Rewrite]
"(?i)\b\/ad\/" reject-img
"^https://api\.example\.com/item" response-body "ad":true "ad":false

[Script]
http-response "^https://api\.example\.com/item" script-path=https://scripts.example.com/ad.js, tag=StripAd
"#;
    let compiled_loon = compile_module(
        "fallback",
        Some("quoted.plugin"),
        plugin,
        None,
        &BTreeMap::new(),
    )
    .expect("compile quoted loon plugin");
    assert_eq!(compiled_loon.rewrites.len(), 2);
    assert_eq!(compiled_loon.rewrites[0].pattern, r"(?i)\b\/ad\/");
    assert_eq!(
        compiled_loon.rewrites[1].pattern,
        r"^https://api\.example\.com/item"
    );
    assert_eq!(compiled_loon.scripts.len(), 1);
    assert_eq!(
        compiled_loon.scripts[0].url_match,
        r"^https://api\.example\.com/item"
    );
}

#[test]
fn compiles_shadowrocket_srmodule_with_jq_rules_duplicate_scripts_zero_max_size_and_json_args() {
    let srmodule = "\u{feff}#!name=墨鱼去广告模块\n\
#!desc=Shadowrocket & Surge AdBlock compatibility regression\n\
#!arguments=toggle_off:# disabled,dyn_sec:[General],flag_ok:ok\n\
\n\
{{{dyn_sec}}}\n\
force-http-engine-hosts = %APPEND% plain.ads.test\n\
\n\
[MITM]\n\
hostname = %APPEND% api.ads.test:8444, 2402:4e00:1200:ed00:0:9089:6dac:96b6 # comment\n\
\n\
[Body Rewrite]\n\
http-response-jq ^https://api\\.ads\\.test/feed 'if .tag == \"\\\"ad\\\"\" then del(.banner) else . end'\n\
http-request-jq ^https://api\\.ads\\.test/track '.device = \"anon\"'\n\
http-response-jq ^https://api\\.ads\\.test/bad 'if (broken'\n\
\n\
[Map Local]\n\
^https://api\\.ads\\.test/cfg data-type=text data=\"{\"code\": 0, \"msg\": \"ok\"}\" status-code=200 header=\"Content-Type: application/json\"\n\
\n\
[Rule]\n\
DOMAIN-WILDCARD,*-ad-*.example.com,REJECT,extended-matching,pre-matching\n\
DEST-PORT,4480,REJECT-NO-DROP,pre-matching\n\
PROTOCOL,QUIC,REJECT\n\
AND,((DOMAIN,api.pdd.test,extended-matching),(PROTOCOL,QUIC)),REJECT-NO-DROP,pre-matching\n\
AND,((GEOIP,HK),(AND,((PROTOCOL,UDP),(OR,((DEST-PORT,500),(DEST-PORT,16384\u{2013}16403)))))),PROXY\n\
AND,((IP-ASN,13335),(DOMAIN-SUFFIX,cf.test)),DIRECT\n\
AND,((URL-REGEX,\"^http://1\\.2\\.3\\.4/d\"),(USER-AGENT,\"*demo*\")),REJECT\n\
URL-REGEX,\"^https?://api\\.ads\\.test/splash\",REJECT-DROP,extended-matching\n\
\n\
[Script]\n\
{{{toggle_off}}} = type=cron, cronexp=\"0 0 * * *\", script-path=https://scripts.test/off.js\n\
weibo_json.js = type=http-response, pattern=^https://api\\.ads\\.test/a, requires-body=1, max-size=0, script-path=https://scripts.test/wb.js, argument=\"{\"purify\":1,\"mode\":\"{{{flag_ok}}}\"}\"\n\
weibo_json.js = type=http-response, pattern=^https://api\\.ads\\.test/b, requires-body=1, max-size=-1, script-path=https://scripts.test/wb.js, argument=banner\"->moyu\", timeout=15\n\
cron-job = type=cron, cronexpr=\"0 9 * * *\", script-path=https://scripts.test/cron.js\n\
http-response ^https://api\\.ads\\.test/legacy requires-body=1,script-path=https://scripts.test/legacy.js\n";

    assert_eq!(
        ModuleFormat::parse("srmodule").unwrap(),
        ModuleFormat::Sgmodule
    );
    assert_eq!(
        ModuleFormat::parse("shadowrocket").unwrap(),
        ModuleFormat::Sgmodule
    );

    let compiled = compile_module(
        "fallback",
        Some("https://example.com/Adblock.srmodule"),
        srmodule,
        None,
        &BTreeMap::new(),
    )
    .expect("compile srmodule");

    assert_eq!(compiled.format, ModuleFormat::Sgmodule);
    assert_eq!(compiled.force_http_engine_hosts, vec!["plain.ads.test"]);
    assert_eq!(
        compiled.mitm_hostnames,
        vec!["api.ads.test:8444", "2402:4e00:1200:ed00:0:9089:6dac:96b6"]
    );

    // 2 valid jq body rewrites + 1 URL-REGEX reject rule -> 3 rewrites (invalid jq warns cleanly).
    assert_eq!(compiled.rewrites.len(), 3);
    assert_eq!(compiled.rewrites[0].action, "response-body-jq");
    assert_eq!(
        compiled.rewrites[0].body_pattern.as_deref(),
        Some(r#"if .tag == "\"ad\"" then del(.banner) else . end"#)
    );
    assert_eq!(compiled.rewrites[1].action, "request-body-jq");
    assert_eq!(compiled.rewrites[2].action, "reject-drop");
    assert_eq!(
        compiled.rewrites[2].pattern,
        r"^https?://api\.ads\.test/splash"
    );

    // Map Local preserves JSON with spaces and unescaped inner quotes.
    assert_eq!(compiled.map_locals.len(), 1);
    assert_eq!(
        compiled.map_locals[0].body.as_deref(),
        Some(r#"{"code": 0, "msg": "ok"}"#)
    );
    assert_eq!(compiled.map_locals[0].status, 200);
    assert_eq!(
        compiled.map_locals[0].content_type.as_deref(),
        Some("application/json")
    );

    // Normalized routing rules (L7 AND rule warns cleanly instead of emitting unparseable rule).
    assert_eq!(
        compiled.rules,
        vec![
            "DOMAIN-WILDCARD,*-ad-*.example.com,REJECT",
            "DST-PORT,4480,REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "AND,((DOMAIN,api.pdd.test),(NETWORK,UDP),(DST-PORT,443)),REJECT",
            "AND,((GEOIP,HK),(AND,((NETWORK,UDP),(OR,((DST-PORT,500),(DST-PORT,16384-16403)))))),PROXY",
            "AND,((IP-ASN,13335),(DOMAIN-SUFFIX,cf.test)),DIRECT",
        ]
    );

    // 4 active scripts (toggled-off cron skipped; duplicate script names disambiguated).
    assert_eq!(compiled.scripts.len(), 4);
    assert!(compiled.scripts[0].name.ends_with("/weibo_json.js"));
    assert!(compiled.scripts[1].name.ends_with("/weibo_json.js#2"));
    assert_eq!(compiled.scripts[0].max_size, None);
    assert_eq!(compiled.scripts[1].max_size, None);
    assert_eq!(compiled.scripts[0].argument, r#"{"purify":1,"mode":"ok"}"#);
    assert_eq!(compiled.scripts[1].argument, r#"banner"->moyu""#);
    assert_eq!(compiled.scripts[1].timeout_secs, Some(15.0));
    assert_eq!(compiled.scripts[2].cron.as_deref(), Some("0 9 * * *"));
    assert_eq!(compiled.scripts[3].script_type, "http-response");
    assert_eq!(
        compiled.scripts[3].url_match,
        r"^https://api\.ads\.test/legacy"
    );
    assert!(compiled.scripts[3].requires_body);

    // Two distinct pure-Chinese modules must produce distinct non-colliding rule IDs.
    let other = compile_module(
        "fallback",
        Some("weibo.module"),
        "#!name=微博去广告模块\n[URL Rewrite]\n^https://wb\\.test/ad _ reject\n",
        None,
        &BTreeMap::new(),
    )
    .expect("compile second chinese module");
    assert_ne!(compiled.rewrites[0].id, other.rewrites[0].id);
    assert!(
        !compiled.rewrites[0].id.contains("mod::"),
        "non-ASCII module slug must not be empty: {}",
        compiled.rewrites[0].id
    );
}
