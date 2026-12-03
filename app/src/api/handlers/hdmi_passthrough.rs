use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use tracing::info;

use crate::hdmi_passthrough;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetHdmiPassthroughParams {
    pub enabled: bool,
    /// DRM connector id of the output to use; `0` goes back to automatic.
    #[serde(default)]
    pub connector_id: Option<u32>,
}

pub async fn get_hdmi_passthrough() -> Result<Value> {
    Ok(serde_json::to_value(hdmi_passthrough::status().await)?)
}

/// Starts or stops the mirror; the setting is saved only once it was accepted,
/// so a device that cannot do it never retries it on every boot.
pub async fn set_hdmi_passthrough(params: SetHdmiPassthroughParams) -> Result<Value> {
    let mgr = crate::config::get_config_manager();
    let mut cfg = mgr.get().await.hdmi_passthrough;
    cfg.enabled = params.enabled;
    if let Some(id) = params.connector_id {
        cfg.connector_id = (id != 0).then_some(id);
    }

    hdmi_passthrough::apply(&cfg).await?;
    info!(enabled = cfg.enabled, connector = ?cfg.connector_id, "HDMI passthrough updated");
    mgr.update(|c| c.hdmi_passthrough = cfg).await?;
    Ok(serde_json::to_value(hdmi_passthrough::status().await)?)
}
