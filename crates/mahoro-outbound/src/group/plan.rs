//! Decode proxy groups once before constructing any live adapters.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::diagnostic::format_without_arguments;
use mahoro_common::integer_ranges::parse_unsigned_ranges;
use mahoro_common::structure::fields::{
    collect_error, decode_flag, decode_int, decode_string_list, decode_text, unsigned,
};
use mahoro_common::structure::{DynValue, StructureDecoder};

use super::order::dependency_order;
use super::{Balance, BalanceStrategy, DEFAULT_TEST_TIMEOUT, GroupMeta, NameFilters};

/// The dependency order is separate from the declaration order exposed by GLOBAL.
#[derive(Debug, Default)]
pub struct GroupPlan {
    pub(super) groups: Vec<PlannedGroup>,
    declarations: Vec<usize>,
}

#[derive(Debug)]
pub(super) struct PlannedGroup {
    pub name: String,
    pub kind: Kind,
    pub proxies: Vec<String>,
    pub included: Arc<[String]>,
    pub sources: Vec<String>,
    pub url: String,
    pub interval: Option<Duration>,
    pub timeout: Duration,
    pub max_failures: i64,
    pub chain_health: bool,
    pub fallback: String,
    pub lazy: bool,
    pub disable_udp: bool,
    pub include: Arc<NameFilters>,
    pub exclude: Arc<NameFilters>,
    pub exclude_types: Vec<String>,
    pub expected: Vec<RangeInclusive<u16>>,
    pub meta: GroupMeta,
}

#[derive(Debug)]
pub(super) enum Kind {
    Select(String),
    UrlTest(u16),
    Smart(u16),
    Fallback,
    LoadBalance(BalanceStrategy, bool),
}

// GroupCommonOption is decoded before the graph is sorted. Variant-specific
// options are only decoded once the group's provider and proxy names resolve.
struct Common<'a> {
    name: &'a str,
    fields: StructureDecoder<'a>,
    kind: String,
    proxies: Vec<String>,
    sources: Vec<String>,
    url: String,
    interval: i64,
    timeout: i64,
    max_failures: i64,
    fallback: String,
    lazy: bool,
    disable_udp: bool,
    filter: String,
    exclude: String,
    exclude_types: String,
    expected: String,
    include_proxies: bool,
    include_providers: bool,
    meta: GroupMeta,
}

impl<'a> Common<'a> {
    fn decode(name: &'a str, definition: &'a IndexMap<String, DynValue>) -> Result<Self, String> {
        let fields = StructureDecoder::new_weak(definition);
        let mut errors = Vec::new();
        let text = |key| decode_text(&fields, key, key);
        let kind = collect_error(&mut errors, text("type"));
        let proxies =
            collect_error(&mut errors, decode_string_list(&fields, "proxies")).unwrap_or_default();
        let sources =
            collect_error(&mut errors, decode_string_list(&fields, "use")).unwrap_or_default();
        let url = collect_error(&mut errors, text("url"));
        let interval = collect_error(&mut errors, decode_int(&fields, "interval"));
        let timeout = collect_error(&mut errors, decode_int(&fields, "timeout"));
        let max_failures = collect_error(&mut errors, decode_int(&fields, "max-failed-times"));
        let fallback = collect_error(&mut errors, text("empty-fallback"));
        let lazy = collect_error(&mut errors, decode_flag(&fields, "lazy", true));
        let disable_udp = collect_error(&mut errors, decode_flag(&fields, "disable-udp", false));
        let filter = collect_error(&mut errors, text("filter"));
        let exclude = collect_error(&mut errors, text("exclude-filter"));
        let exclude_types = collect_error(&mut errors, text("exclude-type"));
        let expected = collect_error(&mut errors, text("expected-status"));
        let include_all = collect_error(&mut errors, decode_flag(&fields, "include-all", false));
        let include_proxies = collect_error(
            &mut errors,
            decode_flag(&fields, "include-all-proxies", false),
        );
        let include_providers = collect_error(
            &mut errors,
            decode_flag(&fields, "include-all-providers", false),
        );
        let meta = GroupMeta {
            hidden: collect_error(&mut errors, decode_flag(&fields, "hidden", false)),
            icon: collect_error(&mut errors, text("icon")),
        };
        if fields.get("type").is_none() {
            errors.push("'' has unset fields: type".into());
        }
        if !errors.is_empty() {
            return Err(format!(
                "ProxyGroup {name}: {}",
                format_without_arguments(&errors.join(","))
            ));
        }
        Ok(Self {
            name,
            fields,
            kind,
            proxies,
            sources,
            url,
            interval,
            timeout,
            max_failures,
            fallback,
            lazy,
            disable_udp,
            filter,
            exclude,
            exclude_types,
            expected,
            include_proxies: include_all || include_proxies,
            include_providers: include_all || include_providers,
            meta,
        })
    }

    fn variant(&self) -> Result<Kind, String> {
        let fields = &self.fields;
        let text = |key| decode_text(fields, key, key);
        match self.kind.as_str() {
            "select" => text("default-selected").map(Kind::Select),
            "url-test" => unsigned(fields.get("tolerance"), "tolerance", 16)
                .map(|n| Kind::UrlTest(n as u16))
                .map_err(|error| format_without_arguments(&error).into_owned()),
            "smart" => unsigned(fields.get("tolerance"), "tolerance", 16)
                .map(|n| Kind::Smart(n as u16))
                .map_err(|error| format_without_arguments(&error).into_owned()),
            "fallback" => Ok(Kind::Fallback),
            "load-balance" => {
                let mut errors = Vec::new();
                let strategy = collect_error(&mut errors, text("strategy"));
                let hash_key = collect_error(&mut errors, text("hash-key"));
                if !errors.is_empty() {
                    return Err(errors.join(","));
                }
                let (strategy, user) = Balance::parameters(&strategy, &hash_key)?;
                Ok(Kind::LoadBalance(strategy, user))
            }
            "relay" => Err(format!(
                "unsupported type: The group [{}] with relay type was removed, please using dialer-proxy instead",
                self.name
            )),
            other => Err(format!("unsupported type: {other}")),
        }
    }

    fn resolve(mut self, registry: &mut Registry<'_>) -> Result<PlannedGroup, String> {
        let name = self.name;
        if name.is_empty() || self.kind.is_empty() {
            return Err("format error".into());
        }
        if self.fallback.is_empty() {
            self.fallback = "COMPATIBLE".into();
        }
        // Only concrete adapters can be used as the fallback target.
        if !registry.nodes.contains(self.fallback.as_str())
            && !(self.fallback == "COMPATIBLE" && registry.nodes.contains("DIRECT"))
        {
            return Err(format!(
                "{name}: empty fallback proxy '{}' not found",
                self.fallback
            ));
        }
        let chain_health = match self.kind.as_str() {
            "smart" => true,
            "fallback" | "url-test" => decode_flag(&self.fields, "chain-health", false)?,
            _ => false,
        };
        let filter = GroupFilter::get(&mut registry.filters, std::mem::take(&mut self.filter))?;
        let include = filter.names.clone();
        let included = if self.include_proxies {
            filter.expand(&registry.all_nodes)
        } else {
            Arc::default()
        };
        if self.include_providers {
            self.sources = registry
                .all_providers
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        }
        if self.proxies.is_empty() && included.is_empty() && self.sources.is_empty() {
            if !self.include_proxies || chain_health {
                return Err(format!("{name}: `use` or `proxies` missing"));
            }
            self.proxies.push(self.fallback.clone());
        }
        let expected =
            parse_unsigned_ranges::<u16>(&self.expected).map_err(|e| format!("{name}: {e}"))?;
        for source in &self.sources {
            if registry.compatible.contains(source.as_str()) {
                return Err(format!(
                    "{name}: proxy group {source} can't contains in `use`"
                ));
            }
            if !registry.providers.contains(source.as_str()) {
                return Err(format!("{name}: '{source}' not found"));
            }
        }
        for member in &self.proxies {
            if !registry.nodes.contains(member.as_str())
                && !registry.groups.contains(member.as_str())
            {
                return Err(format!("{name}: '{member}' not found"));
            }
        }
        if (!self.proxies.is_empty() || !included.is_empty()) && registry.providers.contains(name) {
            return Err(format!("{name}: duplicate provider name"));
        }
        let kind = self.variant()?;
        let exclude = GroupFilter::get(&mut registry.filters, self.exclude)?
            .names
            .clone();
        Ok(PlannedGroup {
            chain_health,
            name: name.into(),
            kind,
            proxies: self.proxies,
            included,
            sources: self.sources,
            url: self.url,
            interval: (self.interval != 0).then(|| Duration::from_secs(self.interval as u64)),
            timeout: if self.timeout == 0 {
                DEFAULT_TEST_TIMEOUT
            } else {
                Duration::from_millis(self.timeout as u64)
            },
            max_failures: if self.max_failures == 0 {
                5
            } else {
                self.max_failures
            },
            fallback: self.fallback,
            lazy: self.lazy,
            disable_udp: self.disable_udp,
            include,
            exclude,
            exclude_types: self
                .exclude_types
                .split('|')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            expected,
            meta: self.meta,
        })
    }
}

// 同一份配置内，相同的原始表达式只编译一次。仅缓存从静态节点展开的名称，
// 显式成员与空组回退按组处理，适配器仍从本次构建的注册表中查找。
struct GroupFilter {
    names: Arc<NameFilters>,
    included: Option<Arc<[String]>>,
}

impl GroupFilter {
    fn get(filters: &mut HashMap<String, Self>, pattern: String) -> Result<&mut Self, String> {
        Ok(match filters.entry(pattern) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let names = Arc::new(NameFilters::parse(entry.key())?);
                entry.insert(Self {
                    names,
                    included: None,
                })
            }
        })
    }

    fn expand(&mut self, nodes: &[&str]) -> Arc<[String]> {
        self.included
            .get_or_insert_with(|| {
                if self.names.is_empty() {
                    return nodes.iter().map(|&name| name.to_owned()).collect();
                }
                nodes
                    .iter()
                    .flat_map(|&name| std::iter::repeat_n(name, self.names.match_count(name)))
                    .map(str::to_owned)
                    .collect()
            })
            .clone()
    }
}

struct Registry<'a> {
    nodes: HashSet<&'a str>,
    providers: HashSet<&'a str>,
    all_nodes: Vec<&'a str>,
    all_providers: Vec<&'a str>,
    groups: HashSet<&'a str>,
    compatible: HashSet<&'a str>,
    filters: HashMap<String, GroupFilter>,
}

impl GroupPlan {
    /// Decode and validate all groups without opening sockets or starting health checks.
    pub fn parse<'a>(
        definitions: &'a [IndexMap<String, DynValue>],
        nodes: impl Iterator<Item = &'a str>,
        providers: impl Iterator<Item = &'a str>,
    ) -> Result<Self, String> {
        let names = definitions
            .iter()
            .enumerate()
            .map(|(index, def)| match def.get("name") {
                Some(DynValue::String(name)) => Ok(name.as_str()),
                _ => Err(format!("proxy group {index}: missing name")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut indices = HashMap::with_capacity(names.len());
        let mut common = Vec::with_capacity(names.len());
        for (index, (&name, def)) in names.iter().zip(definitions).enumerate() {
            let group = Common::decode(name, def)?;
            if indices.insert(name, index).is_some() {
                return Err(format!("ProxyGroup {name}: duplicate group name"));
            }
            common.push(Some(group));
        }
        let order = dependency_order(
            &indices,
            common
                .iter()
                .flatten()
                .map(|group| group.proxies.as_slice()),
        )?;
        let providers: HashSet<_> = providers.collect();
        if providers.contains("default") {
            return Err("can not defined a provider called `default`".into());
        }
        if order.is_empty() {
            return Ok(Self::default());
        }
        let nodes: HashSet<_> = nodes.collect();
        let mut all_nodes = Vec::new();
        if common.iter().flatten().any(|group| group.include_proxies) {
            all_nodes.extend(nodes.iter().copied().filter(|name| {
                !matches!(
                    *name,
                    "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
                )
            }));
            all_nodes.sort_unstable();
        }
        let mut all_providers = Vec::new();
        if common.iter().flatten().any(|group| group.include_providers) {
            all_providers.extend(providers.iter().copied());
            all_providers.sort_unstable();
        }
        let mut registry = Registry {
            nodes,
            providers,
            all_nodes,
            all_providers,
            groups: HashSet::with_capacity(order.len()),
            compatible: HashSet::new(),
            filters: HashMap::new(),
        };
        let mut plan = Self {
            groups: Vec::with_capacity(order.len()),
            declarations: vec![0; order.len()],
        };
        for (index, declared) in order.into_iter().enumerate() {
            let name = names[declared];
            let group = common[declared]
                .take()
                .expect("each index is sorted once")
                .resolve(&mut registry)
                .map_err(|error| format!("proxy group[{index}]: {error}"))?;
            if registry.nodes.contains(name) {
                return Err(format!("proxy group {name}: the duplicate name"));
            }
            registry.groups.insert(name);
            if !group.proxies.is_empty() || !group.included.is_empty() {
                registry.compatible.insert(name);
            }
            plan.declarations[declared] = index;
            plan.groups.push(group);
        }
        Ok(plan)
    }

    /// Group names in the original YAML declaration order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.declarations
            .iter()
            .map(|&index| self.groups[index].name.as_str())
    }
}
