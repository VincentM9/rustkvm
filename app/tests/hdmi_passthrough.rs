use rustkvm::config::Config;
use rustkvm::hdmi_passthrough;

#[test]
fn off_by_default_and_not_written_out() {
    let cfg = Config::default();
    assert!(!cfg.hdmi_passthrough.enabled);
    assert_eq!(cfg.hdmi_passthrough.connector_id, None);
    let toml = toml::to_string_pretty(&cfg).expect("serialize");
    assert!(!toml.contains("hdmi_passthrough"), "untouched feature must not appear in the file");
}

#[test]
fn settings_round_trip_once_changed() {
    let mut cfg = Config::default();
    cfg.hdmi_passthrough.enabled = true;
    cfg.hdmi_passthrough.connector_id = Some(190);
    let toml = toml::to_string_pretty(&cfg).expect("serialize");
    assert!(toml.contains("hdmi_passthrough"));
    let back: Config = toml::from_str(&toml).expect("round trip");
    assert!(back.hdmi_passthrough.enabled);
    assert_eq!(back.hdmi_passthrough.connector_id, Some(190));
}

#[test]
fn config_without_the_section_still_loads() {
    let toml = toml::to_string_pretty(&Config::default()).expect("serialize");
    let back: Config = toml::from_str(&toml).expect("parse");
    assert!(back.hdmi_passthrough.is_default());
}

#[tokio::test]
async fn disabling_needs_no_hardware_and_never_fails() {
    hdmi_passthrough::apply(&Config::default().hdmi_passthrough)
        .await
        .expect("disabling is always possible");
    hdmi_passthrough::shutdown().await;
}
