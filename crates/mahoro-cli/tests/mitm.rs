#[path = "mitm/common.rs"]
mod common;

#[cfg(feature = "mitm")]
#[path = "mitm/ca_and_config.rs"]
mod ca_and_config;
#[cfg(all(feature = "mitm", unix))]
#[path = "mitm/capture.rs"]
mod capture;
#[cfg(all(feature = "mitm", unix))]
#[path = "mitm/controller_api.rs"]
mod controller_api;
#[cfg(not(feature = "mitm"))]
#[path = "mitm/disabled.rs"]
mod disabled;
#[cfg(all(feature = "mitm", unix))]
#[path = "mitm/intercept.rs"]
mod intercept;
#[cfg(all(feature = "mitm", unix))]
#[path = "mitm/rewrites.rs"]
mod rewrites;
#[cfg(feature = "mitm-script")]
#[path = "mitm/scripts_and_modules.rs"]
mod scripts_and_modules;
