use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use tracing::info;

use crate::internet_passthrough;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetInternetPassthroughParams {
    pub enabled: bool,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
}

pub async fn get_internet_passthrough() -> Result<Value> {
    Ok(serde_json::to_value(internet_passthrough::status().await)?)
}

/// Starts or stops sharing; the setting is saved only once it has taken
/// effect, so a failed enable never leaves a device that retries it on boot.
pub async fn set_internet_passthrough(params: SetInternetPassthroughParams) -> Result<Value> {
    let mgr = crate::config::get_config_manager();
    let mut cfg = mgr.get().await.internet_passthrough;
    cfg.enabled = params.enabled;
    if let Some(interface) = params.interface {
        cfg.interface = interface;
    }
    if let Some(address) = params.address {
        cfg.address = address;
    }
    cfg.validate()?;

    internet_passthrough::apply(&cfg).await?;
    info!(enabled = cfg.enabled, interface = %cfg.interface, "internet passthrough updated");
    mgr.update(|c| c.internet_passthrough = cfg).await?;
    Ok(serde_json::to_value(internet_passthrough::status().await)?)
}
