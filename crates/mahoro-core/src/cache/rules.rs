//! 只保存由源文件派生的匹配器。索引和内容在同一事务提交，读取不更新时间戳。

use std::sync::{Arc, Weak};

use mahoro_rules::cidr::{IpCidrSet, IpRange};
use mahoro_rules::mrs::{MrsRuleset, RuleBehavior, RuleFormat};
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::trie::DomainSet;
use redb::{ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};

use super::CacheStore;
use crate::resource::ProviderRuntime;

const MATCHERS: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("rule_matchers");
const INDEX: TableDefinition<&[u8; 32], (u64, u32)> = TableDefinition::new("rule_matcher_index");
const MAX_BYTES: usize = 64 << 20;
const MAX_ENTRY: usize = 16 << 20;
const MAX_ENTRIES: usize = 512;
// 小集合直接解析，避免每次少量规则变更都触发持久化事务。
const MIN_RULES: usize = 128;
const HEADER: usize = 32 + 8;

#[derive(Clone)]
pub(crate) struct RuleCache {
    store: Weak<CacheStore>,
    tasks: Weak<ProviderRuntime>,
    behavior: RuleBehavior,
    format: RuleFormat,
}

impl RuleCache {
    pub(crate) fn bind(
        store: Option<&Arc<CacheStore>>,
        tasks: &Arc<ProviderRuntime>,
        behavior: RuleBehavior,
        format: RuleFormat,
    ) -> Option<Self> {
        let store = store?;
        if store.path().is_none()
            || behavior == RuleBehavior::Classical
            || format == RuleFormat::Mrs
        {
            return None;
        }
        Some(Self {
            store: Arc::downgrade(store),
            tasks: Arc::downgrade(tasks),
            behavior,
            format,
        })
    }

    pub(crate) fn load(&self, hash: [u8; 32]) -> Option<ProviderRules> {
        let store = self.store.upgrade()?;
        let key = key(hash, self.behavior, self.format);
        let read = store.db.begin_read().ok()?;
        let table = read.open_table(MATCHERS).ok()?;
        let value = table.get(&key).ok()??;
        let rules = decode(&key, self.behavior, value.value())?;
        store
            .rule_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(ProviderRules::Compiled(rules))
    }

    pub(crate) fn schedule(&self, hash: [u8; 32], snapshot: &Arc<ProviderRules>) {
        if snapshot.count() < MIN_RULES {
            return;
        }
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };
        let rules = Arc::downgrade(snapshot);
        let store = self.store.clone();
        let format = self.format;
        tasks.write_cache(move || {
            // 被替换的快照不延长寿命，也不能覆盖新内容的缓存键。
            if let Some(rules) = rules.upgrade()
                && let ProviderRules::Compiled(set) = rules.as_ref()
                && let Some(store) = store.upgrade()
            {
                store.save_matcher(hash, format, set, MAX_BYTES);
            }
        });
    }
}

// 解析、正规化或二进制表示的语义变更必须提升版本。缓存不取代源文件摘要和独立的格式检查。
fn key(hash: [u8; 32], behavior: RuleBehavior, format: RuleFormat) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"mahoro-rule-v1")
        .chain_update([behavior.wire_byte()])
        .chain_update(format.as_str())
        .chain_update(hash)
        .finalize()
        .into()
}

fn checksum(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(key)
        .chain_update(data)
        .finalize()
        .into()
}

fn decode(key: &[u8; 32], behavior: RuleBehavior, data: &[u8]) -> Option<MrsRuleset> {
    if !(HEADER..=MAX_ENTRY).contains(&data.len()) || checksum(key, &data[32..]) != data[..32] {
        return None;
    }
    let count = usize::try_from(u64::from_be_bytes(data[32..HEADER].try_into().ok()?)).ok()?;
    if count < MIN_RULES {
        return None;
    }
    let mut input = &data[HEADER..];
    let rules = match behavior {
        RuleBehavior::Domain => MrsRuleset::Domain {
            count,
            set: DomainSet::read_bin(&mut input).ok()?,
        },
        RuleBehavior::IpCidr => MrsRuleset::IpCidr {
            count,
            set: IpCidrSet::read_bin(&mut input).ok()?,
        },
        RuleBehavior::Classical => return None,
    };
    input.is_empty().then_some(rules)
}

fn encoded_len(rules: &MrsRuleset) -> Option<usize> {
    let len = match rules {
        MrsRuleset::Domain { set, .. } => set.binary_len(),
        MrsRuleset::IpCidr { set, .. } => {
            // MRS 把 IPv4 映射到 ::ffff:0:0/96。显式 IPv6 映射地址无法无损往返，沿用源解析。
            if set.ranges().iter().any(|range| {
                matches!(range, IpRange::V6(a, b) if a >> 32 == 0xffff || b >> 32 == 0xffff)
            }) {
                return None;
            }
            1 + 8 + 32 * set.len()
        }
    };
    Some(HEADER + len)
}

impl CacheStore {
    /// 本次打开数据库以来从编译缓存加载的集合数，不包含热切换复用的实例。
    pub fn rule_cache_hits(&self) -> usize {
        self.rule_hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 供预下载器在阻塞线程复用已校验的编译结果。必须与同一份原始字节、格式对应。
    pub fn cache_rule_provider(&self, source: &[u8], format: RuleFormat, rules: &MrsRuleset) {
        if self.path().is_some() && format != RuleFormat::Mrs && rules.count() >= MIN_RULES {
            self.save_matcher(Sha256::digest(source).into(), format, rules, MAX_BYTES);
        }
    }

    // 缓存失败不影响源文件提交。索引只读固定长度的元数据，淘汰旧版本无需扫描匹配树。
    fn save_matcher(
        &self,
        hash: [u8; 32],
        format: RuleFormat,
        rules: &MrsRuleset,
        budget: usize,
    ) -> Option<()> {
        if rules.count() < MIN_RULES {
            return None;
        }
        let size = encoded_len(rules)?;
        if size > MAX_ENTRY.min(budget) {
            return None;
        }
        let key = key(hash, rules.behavior(), format);
        let mut write = self.db.begin_write().ok()?;
        write.set_quick_repair(true);
        {
            let mut table = write.open_table(MATCHERS).ok()?;
            let mut index = write.open_table(INDEX).ok()?;
            let mut entries = Vec::new();
            let mut used = size;
            let mut next = 0;
            for item in index.iter().ok()? {
                let (id, meta) = item.ok()?;
                let (age, bytes) = meta.value();
                next = next.max(age.checked_add(1)?);
                if id.value() != &key {
                    used = used.checked_add(bytes as usize)?;
                    entries.push((age, *id.value(), bytes));
                }
            }
            if used > budget || entries.len() >= MAX_ENTRIES {
                entries.sort_unstable();
                let mut remaining = entries.len();
                for (_, id, bytes) in entries {
                    if used <= budget && remaining < MAX_ENTRIES {
                        break;
                    }
                    table.remove(&id).ok()?;
                    index.remove(&id).ok()?;
                    remaining -= 1;
                    used -= bytes as usize;
                }
            }
            index.insert(&key, (next, size as u32)).ok()?;
            let mut value = table.insert_reserve(&key, size).ok()?;
            let (digest, data) = value.as_mut().split_at_mut(32);
            data[..8].copy_from_slice(&(rules.count() as u64).to_be_bytes());
            let mut out = &mut data[8..];
            match rules {
                MrsRuleset::Domain { set, .. } => set.write_bin(&mut out).ok()?,
                MrsRuleset::IpCidr { set, .. } => set.write_bin(&mut out).ok()?,
            }
            if !out.is_empty() {
                return None;
            }
            digest.copy_from_slice(&checksum(&key, data));
        }
        write.commit().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_is_scoped_by_format_and_behavior_and_reclaims_old_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(CacheStore::open_without_selections(dir.path().join("db")).unwrap());
        let tasks = Arc::new(ProviderRuntime::default());
        let reader = |behavior, format| RuleCache::bind(Some(&store), &tasks, behavior, format);
        let source = "first.example\n".repeat(MIN_RULES);
        let first = Sha256::digest(source.as_bytes()).into();
        let rules =
            MrsRuleset::parse(source.as_bytes(), RuleBehavior::Domain, RuleFormat::Text).unwrap();
        store.cache_rule_provider(source.as_bytes(), RuleFormat::Text, &rules);
        let text = reader(RuleBehavior::Domain, RuleFormat::Text).unwrap();
        assert!(
            matches!(text.load(first), Some(ProviderRules::Compiled(set)) if set.match_domain("first.example"))
        );
        assert!(
            reader(RuleBehavior::IpCidr, RuleFormat::Text)
                .unwrap()
                .load(first)
                .is_none()
        );
        assert!(
            reader(RuleBehavior::Domain, RuleFormat::Yaml)
                .unwrap()
                .load(first)
                .is_none()
        );
        assert!(reader(RuleBehavior::Domain, RuleFormat::Mrs).is_none());
        assert!(reader(RuleBehavior::Classical, RuleFormat::Text).is_none());

        let second = "other.example\n".repeat(MIN_RULES);
        let hash = Sha256::digest(second.as_bytes()).into();
        let other =
            MrsRuleset::parse(second.as_bytes(), RuleBehavior::Domain, RuleFormat::Text).unwrap();
        store
            .save_matcher(hash, RuleFormat::Text, &other, encoded_len(&other).unwrap())
            .unwrap();
        assert!(text.load(first).is_none());
        assert!(
            matches!(text.load(hash), Some(ProviderRules::Compiled(set)) if set.match_domain("other.example"))
        );
    }

    #[test]
    fn mapped_ipv6_is_never_narrowed_to_ipv4_on_restart() {
        let data = "::ffff:192.0.2.0/120\n".repeat(MIN_RULES);
        let rules =
            MrsRuleset::parse(data.as_bytes(), RuleBehavior::IpCidr, RuleFormat::Text).unwrap();
        assert!(rules.match_ip("::ffff:192.0.2.1".parse().unwrap()));
        assert!(!rules.match_ip("192.0.2.1".parse().unwrap()));
        assert_eq!(encoded_len(&rules), None);
    }
}
