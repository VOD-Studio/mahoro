//! Ordered upstream selection for `nameserver-policy`.

use std::fmt;
use std::sync::Arc;

use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::trie::{DomainError, DomainTrie};

use crate::resolver::NameServer;

#[derive(Clone, Default)]
pub struct DnsPolicy {
    blocks: Vec<PolicyBlock>,
}

#[derive(Clone)]
enum PolicyBlock {
    Domains(DomainTrie<Arc<[NameServer]>>),
    Matcher(Arc<dyn DomainMatcher>, Arc<[NameServer]>),
}

impl DnsPolicy {
    pub fn add_domain(
        &mut self,
        pattern: &str,
        servers: Arc<[NameServer]>,
    ) -> Result<(), DomainError> {
        if let Some(PolicyBlock::Domains(trie)) = self.blocks.last_mut() {
            return trie.insert(pattern, servers);
        }
        let mut trie = DomainTrie::new();
        trie.insert(pattern, servers)?;
        self.blocks.push(PolicyBlock::Domains(trie));
        Ok(())
    }

    pub fn add_matcher(&mut self, matcher: Arc<dyn DomainMatcher>, servers: Arc<[NameServer]>) {
        self.blocks.push(PolicyBlock::Matcher(matcher, servers));
    }

    pub(crate) fn servers_for(&self, domain: &str) -> Option<&[NameServer]> {
        self.blocks.iter().find_map(|block| match block {
            PolicyBlock::Domains(trie) => trie
                .search(domain)
                .filter(|servers| !servers.is_empty())
                .map(AsRef::as_ref),
            PolicyBlock::Matcher(matcher, servers) => {
                (!servers.is_empty() && matcher.apply_domain(domain)).then_some(servers.as_ref())
            }
        })
    }
}

impl fmt::Debug for DnsPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DnsPolicy")
            .field("blocks", &self.blocks.len())
            .finish()
    }
}
