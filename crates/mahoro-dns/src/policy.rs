//! Local DNS response rules and upstream selection for `nameserver-policy`.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use hickory_proto::rr::{Name, RecordType};
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::trie::{DomainError, DomainTrie};

use crate::resolver::{NameServer, NameServerProtocol};

/// Terminal decisions for client queries only, never for a dial or bootstrap lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseAction {
    NoData,
    Refused,
    Fixed(IpAddr, u32),
    Forward,
    FakeIp,
}

impl ResponseAction {
    /// Implicit type filter when `types` is omitted, also used to reject
    /// incompatible explicit query types before publishing the configuration.
    #[must_use]
    pub fn supports(self, kind: RecordType) -> bool {
        match self {
            Self::Fixed(IpAddr::V4(_), _) => kind == RecordType::A,
            Self::Fixed(IpAddr::V6(_), _) => kind == RecordType::AAAA,
            Self::FakeIp => matches!(kind, RecordType::A | RecordType::AAAA),
            _ => true,
        }
    }
}

/// Keep provider and GeoSite matchers live; never cache their decisions.
pub struct ResponseRule {
    pub matcher: Arc<dyn DomainMatcher>,
    /// An empty slice matches any type accepted by the action.
    pub types: Arc<[RecordType]>,
    pub action: ResponseAction,
}

impl ResponseRule {
    pub(crate) fn matches(&self, domain: &str, kind: RecordType) -> bool {
        self.action.supports(kind)
            && (self.types.is_empty() || self.types.contains(&kind))
            && self.matcher.apply_domain(domain)
    }
}

impl fmt::Debug for ResponseRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponseRule")
            .field("types", &self.types)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default)]
pub struct DnsPolicy {
    blocks: Vec<PolicyBlock>,
    has_rcode: bool,
}

#[derive(Clone)]
enum PolicyBlock {
    Domains(DomainTrie<Arc<[NameServer]>>),
    Matcher(Arc<dyn DomainMatcher>, Arc<[NameServer]>),
}

fn contains_rcode(servers: &[NameServer]) -> bool {
    servers
        .iter()
        .any(|server| matches!(server.protocol, NameServerProtocol::Rcode(_)))
}

impl DnsPolicy {
    pub(crate) fn has_rcode(&self) -> bool {
        self.has_rcode
    }

    pub fn add_domain(
        &mut self,
        pattern: &str,
        servers: Arc<[NameServer]>,
    ) -> Result<(), DomainError> {
        let has_rcode = contains_rcode(&servers);
        if let Some(PolicyBlock::Domains(trie)) = self.blocks.last_mut() {
            trie.insert(pattern, servers)?;
            self.has_rcode |= has_rcode;
            return Ok(());
        }
        let mut trie = DomainTrie::new();
        trie.insert(pattern, servers)?;
        self.blocks.push(PolicyBlock::Domains(trie));
        self.has_rcode |= has_rcode;
        Ok(())
    }

    pub fn add_matcher(&mut self, matcher: Arc<dyn DomainMatcher>, servers: Arc<[NameServer]>) {
        self.has_rcode |= contains_rcode(&servers);
        self.blocks.push(PolicyBlock::Matcher(matcher, servers));
    }

    pub(crate) fn servers_for_domain(&self, domain: &str) -> Option<&[NameServer]> {
        self.match_domain(domain)
    }

    pub(crate) fn servers_for(&self, name: &Name, domain: &str) -> Option<&[NameServer]> {
        if domain.contains('\\')
            && let Some(literal) = ascii_policy_domain(name, domain.len())
            && let Some(servers) = self.match_domain(&literal)
        {
            return Some(servers);
        }
        self.match_domain(domain)
    }

    fn match_domain(&self, domain: &str) -> Option<&[NameServer]> {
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

// The reference DNS decoder leaves printable characters such as '<' literal.
fn ascii_policy_domain(name: &Name, capacity: usize) -> Option<String> {
    let mut domain = String::with_capacity(capacity);
    for label in name.iter() {
        if !domain.is_empty() {
            domain.push('.');
        }
        for &byte in label {
            if !(b' '..=b'~').contains(&byte) {
                return None;
            }
            if b". '@;()\"\\".contains(&byte) {
                domain.push('\\');
            }
            domain.push(char::from(byte));
        }
    }
    Some(domain)
}

impl fmt::Debug for DnsPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DnsPolicy")
            .field("blocks", &self.blocks.len())
            .finish()
    }
}
