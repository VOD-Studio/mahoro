//! Loaded rule providers shared by the tunnel and the controller.

use std::sync::{Arc, RwLock};

use chrono::{DateTime, Local};
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_rules::mrs::{RuleBehavior, RuleFormat};
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::RuleMatchHelper;
use serde::Serialize;

pub type RuleProviders = IndexMap<String, Arc<RuleProvider>>;

pub struct RuleProvider {
    name: String,
    behavior: RuleBehavior,
    payload: Vec<String>,
    state: RwLock<ProviderState>,
}

struct ProviderState {
    rules: Arc<ProviderRules>,
    updated_at: DateTime<Local>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleProviderInfo {
    pub name: String,
    pub behavior: &'static str,
    pub format: &'static str,
    pub rule_count: usize,
    #[serde(rename = "type")]
    pub provider_type: &'static str,
    pub vehicle_type: &'static str,
    pub updated_at: DateTime<Local>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<String>,
}

impl RuleProvider {
    pub fn from_config(name: &str, cfg: &IndexMap<String, DynValue>) -> Result<Self, String> {
        let decoder = StructureDecoder::new_weak(cfg);
        let get = |key| {
            decoder
                .get_string_opt(key)
                .map(|value| value.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let behavior = RuleBehavior::parse(&get("behavior")?).map_err(|error| error.to_string())?;
        let format = get("format")?;
        if !format.is_empty() {
            RuleFormat::parse(&format).map_err(|error| error.to_string())?;
        }
        let vehicle = get("type")?;
        if vehicle != "inline" {
            return Err(format!("unsupported vehicle type: {vehicle}"));
        }
        let payload = decoder
            .get_string_slice_opt("payload")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let rules =
            ProviderRules::from_payload(&payload, behavior).map_err(|error| error.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            behavior,
            payload,
            state: RwLock::new(ProviderState {
                rules: Arc::new(rules),
                updated_at: Local::now(),
            }),
        })
    }

    pub fn info(&self) -> RuleProviderInfo {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        RuleProviderInfo {
            name: self.name.clone(),
            behavior: match self.behavior {
                RuleBehavior::Domain => "Domain",
                RuleBehavior::IpCidr => "IPCIDR",
                RuleBehavior::Classical => "Classical",
            },
            format: "",
            rule_count: state.rules.count(),
            provider_type: "Rule",
            vehicle_type: "Inline",
            updated_at: state.updated_at,
            payload: self.payload.clone(),
        }
    }

    pub async fn update(&self) -> Result<(), String> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .updated_at = Local::now();
        Ok(())
    }

    pub fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> bool {
        let rules = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .clone();
        rules.matches(metadata, helper)
    }
}
