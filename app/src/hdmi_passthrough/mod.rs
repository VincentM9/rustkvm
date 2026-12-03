//! Shows the target's picture on a monitor plugged into the board's own HDMI
//! output, next to the remote stream.
//!
//! The capture pipeline never knows about it: a probe on the valve's sink pad
//! hands a reference to each raw frame (no map, no copy) to an `appsrc` in a
//! separate display pipeline, `appsrc ! queue ! kmssink`, with its own bus. A
//! missing monitor, plugin or DRM error therefore stops only this mirror, which
//! retries on its own, and can never restart remote video.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::types::HdmiPassthroughConfig;

const DRM_SYSFS: &str = "/sys/class/drm";
const MIN_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

struct Tap {
    src: gst_app::AppSrc,
    caps: Mutex<Option<gst::Caps>>,
}

/// Read on every captured frame, so the idle cost must stay one relaxed load.
static MIRROR_ON: AtomicBool = AtomicBool::new(false);
static TAP: RwLock<Option<Arc<Tap>>> = RwLock::new(None);
static MIRRORED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static RESTARTS: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

struct Runner {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

static RUNNER: Lazy<tokio::sync::Mutex<Option<Runner>>> =
    Lazy::new(|| tokio::sync::Mutex::new(None));

/// Called from the capture pipeline for every raw frame, before the valve.
pub fn mirror(pad: &gst::Pad, buffer: &gst::BufferRef) {
    if !MIRROR_ON.load(Ordering::Relaxed) {
        return;
    }
    let Some(tap) = TAP.read().clone() else { return };
    let Some(caps) = pad.current_caps() else { return };
    {
        let mut last = tap.caps.lock();
        if last.as_ref() != Some(&caps) {
            tap.src.set_caps(Some(&caps));
            *last = Some(caps);
        }
    }
    // A shallow copy: the memory is shared, only its reference count changes.
    match tap.src.push_buffer(buffer.to_owned()) {
        Ok(_) => MIRRORED.fetch_add(1, Ordering::Relaxed),
        Err(_) => DROPPED.fetch_add(1, Ordering::Relaxed),
    };
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Connector {
    pub name: String,
    pub connector_id: u32,
    pub connected: bool,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub kmssink_present: bool,
    pub connector_id: Option<u32>,
    pub connectors: Vec<Connector>,
    pub frames_mirrored: u64,
    pub frames_dropped: u64,
    pub restarts: u64,
    pub error: Option<String>,
}

pub async fn status() -> Status {
    let cfg = crate::config::get_config_manager().get().await.hdmi_passthrough;
    Status {
        enabled: cfg.enabled,
        running: MIRROR_ON.load(Ordering::Relaxed),
        kmssink_present: kmssink_present(),
        connector_id: cfg.connector_id,
        connectors: list_connectors(Path::new(DRM_SYSFS)),
        frames_mirrored: MIRRORED.load(Ordering::Relaxed),
        frames_dropped: DROPPED.load(Ordering::Relaxed),
        restarts: RESTARTS.load(Ordering::Relaxed),
        error: LAST_ERROR.lock().clone(),
    }
}

/// Reads the DRM connectors the kernel exposes, so the right `connector_id`
/// can be picked without a tool on the device.
pub fn list_connectors(drm_sysfs: &Path) -> Vec<Connector> {
    let Ok(entries) = std::fs::read_dir(drm_sysfs) else { return Vec::new() };
    let mut out: Vec<Connector> = entries
        .flatten()
        .filter_map(|entry| {
            let dir = entry.path();
            let file = entry.file_name().to_string_lossy().into_owned();
            let (_, name) = file.strip_prefix("card")?.split_once('-')?;
            let id = std::fs::read_to_string(dir.join("connector_id")).ok()?.trim().parse().ok()?;
            let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
            Some(Connector {
                name: name.to_string(),
                connector_id: id,
                connected: status.trim() == "connected",
            })
        })
        .collect();
    out.sort_by_key(|c| c.connector_id);
    out
}

fn kmssink_present() -> bool {
    gst::init().is_ok() && gst::ElementFactory::find("kmssink").is_some()
}

/// Why the mirror cannot run here, or `None`; split out so it can be tested.
pub fn unavailable_reason(failsafe: bool, kmssink: bool, drm_node: bool) -> Option<&'static str> {
    if failsafe {
        Some("HDMI passthrough is disabled while the device is in failsafe mode")
    } else if !kmssink {
        Some(
            "the GStreamer kmssink plugin is not installed in this firmware image; \
             flash a firmware built with BR2_PACKAGE_GST1_PLUGINS_BAD_PLUGIN_KMS=y",
        )
    } else if !drm_node {
        Some("no DRM device (/dev/dri/card0); the kernel has no display driver for the HDMI output")
    } else {
        None
    }
}

pub fn next_backoff(current: Duration) -> Duration {
    (current * 2).min(MAX_BACKOFF)
}

/// Brings the mirror in line with `cfg`. Refuses only when it can never work
/// on this device; a missing monitor is reported in the status and retried.
pub async fn apply(cfg: &HdmiPassthroughConfig) -> Result<()> {
    let mut guard = RUNNER.lock().await;
    if let Some(runner) = guard.take() {
        stop(runner).await;
    }
    *LAST_ERROR.lock() = None;
    if !cfg.enabled {
        return Ok(());
    }
    if let Some(reason) = unavailable_reason(
        crate::failsafe::is_active(),
        kmssink_present(),
        Path::new("/dev/dri/card0").exists(),
    ) {
        *LAST_ERROR.lock() = Some(reason.to_string());
        bail!("{reason}");
    }

    let cancel = CancellationToken::new();
    let first = match start_display(cfg).await {
        Ok(display) => Some(display),
        Err(e) => {
            record_error(&e);
            None
        }
    };
    let task = tokio::spawn(supervise(cfg.clone(), first, cancel.clone()));
    *guard = Some(Runner { cancel, task });
    Ok(())
}

/// Startup hook: applies the saved configuration, never failing the boot.
pub async fn start_from_config() {
    let cfg = crate::config::get_config_manager().get().await.hdmi_passthrough;
    if !cfg.enabled {
        return;
    }
    if let Err(e) = apply(&cfg).await {
        warn!("HDMI passthrough not started: {e:#}");
    }
}

pub async fn shutdown() {
    if let Some(runner) = RUNNER.lock().await.take() {
        stop(runner).await;
    }
}

async fn stop(runner: Runner) {
    runner.cancel.cancel();
    if tokio::time::timeout(STOP_TIMEOUT, runner.task).await.is_err() {
        warn!("HDMI passthrough did not stop in time");
    }
    MIRROR_ON.store(false, Ordering::Relaxed);
    *TAP.write() = None;
}

struct Display {
    pipeline: gst::Pipeline,
}

impl Display {
    fn start(cfg: &HdmiPassthroughConfig) -> Result<Self> {
        Self::start_with(cfg, "kmssink")
    }

    fn start_with(cfg: &HdmiPassthroughConfig, sink_factory: &str) -> Result<Self> {
        let pipeline = gst::Pipeline::with_name("hdmi_passthrough");
        let src = gst_app::AppSrc::builder()
            .name("hdmi_mirror_src")
            .is_live(true)
            .format(gst::Format::Time)
            .block(false)
            .build();
        // One frame deep and leaky: the display may fall behind but must never
        // hold more capture buffers than this, or capture starves.
        let queue = gst::ElementFactory::make("queue")
            .property("max-size-buffers", 1u32)
            .property("max-size-bytes", 0u32)
            .property("max-size-time", 0u64)
            .property_from_str("leaky", "downstream")
            .build()
            .context("creating queue")?;
        let mut sink = gst::ElementFactory::make(sink_factory)
            .name("hdmi_mirror_sink")
            .property("sync", false);
        if sink_factory == "kmssink" {
            sink = sink.property("can-scale", true);
            if let Some(id) = cfg.connector_id {
                let id = i32::try_from(id).context("connector_id out of range")?;
                sink = sink.property("connector-id", id);
            }
        }
        let sink = sink.build().with_context(|| format!("creating {sink_factory}"))?;

        pipeline.add_many([src.upcast_ref(), &queue, &sink]).context("building pipeline")?;
        gst::Element::link_many([src.upcast_ref(), &queue, &sink]).context("linking pipeline")?;

        if pipeline.set_state(gst::State::Playing).is_err() {
            let detail = pipeline
                .bus()
                .and_then(|bus| {
                    bus.timed_pop_filtered(gst::ClockTime::ZERO, &[gst::MessageType::Error])
                })
                .map(|msg| match msg.view() {
                    gst::MessageView::Error(e) => {
                        format!("{} ({})", e.error(), e.debug().unwrap_or_default())
                    }
                    _ => String::new(),
                })
                .unwrap_or_default();
            let _ = pipeline.set_state(gst::State::Null);
            bail!("the HDMI output could not be opened: {detail}");
        }

        *TAP.write() = Some(Arc::new(Tap { src, caps: Mutex::new(None) }));
        MIRROR_ON.store(true, Ordering::Relaxed);
        info!(connector = ?cfg.connector_id, "HDMI passthrough running");
        Ok(Self { pipeline })
    }

    /// Waits until the display pipeline fails; `Ok` when cancelled.
    async fn run(&self, cancel: &CancellationToken) -> Result<()> {
        let bus = self.pipeline.bus().context("display pipeline has no bus")?;
        let mut messages = bus.stream();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                msg = messages.next() => match msg {
                    None => bail!("display pipeline bus closed"),
                    Some(msg) => match msg.view() {
                        gst::MessageView::Error(e) => {
                            bail!("{} ({})", e.error(), e.debug().unwrap_or_default())
                        }
                        gst::MessageView::Eos(_) => bail!("display pipeline ended"),
                        gst::MessageView::Warning(w) => {
                            debug!("HDMI passthrough warning: {} ({:?})", w.error(), w.debug());
                        }
                        _ => {}
                    },
                },
            }
        }
    }

    fn stop(self) {
        MIRROR_ON.store(false, Ordering::Relaxed);
        *TAP.write() = None;
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

fn record_error(error: &anyhow::Error) {
    let msg = format!("{error:#}");
    warn!("HDMI passthrough: {msg}");
    *LAST_ERROR.lock() = Some(msg);
}

/// Opening the DRM device can block for a moment, so keep it off the runtime threads.
async fn start_display(cfg: &HdmiPassthroughConfig) -> Result<Display> {
    let cfg = cfg.clone();
    tokio::task::spawn_blocking(move || Display::start(&cfg)).await.context("display start task")?
}

async fn supervise(cfg: HdmiPassthroughConfig, first: Option<Display>, cancel: CancellationToken) {
    let mut backoff = MIN_BACKOFF;
    let mut current = first;
    loop {
        if let Some(display) = current.take() {
            *LAST_ERROR.lock() = None;
            backoff = MIN_BACKOFF;
            let outcome = display.run(&cancel).await;
            display.stop();
            match outcome {
                Ok(()) => return,
                Err(e) => record_error(&e),
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = next_backoff(backoff);
        RESTARTS.fetch_add(1, Ordering::Relaxed);
        match start_display(&cfg).await {
            Ok(display) => current = Some(display),
            Err(e) => record_error(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mirror state is process-wide, so tests that start or stop it take turns.
    static MIRROR_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        MIRROR_STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn fake_drm(dir: &Path, entries: &[(&str, &str, &str)]) {
        for (name, id, status) in entries {
            let d = dir.join(name);
            std::fs::create_dir_all(&d).expect("mkdir");
            std::fs::write(d.join("connector_id"), format!("{id}\n")).expect("id");
            std::fs::write(d.join("status"), format!("{status}\n")).expect("status");
        }
    }

    #[test]
    fn lists_connectors_sorted_with_link_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        fake_drm(
            dir.path(),
            &[
                ("card0-HDMI-A-2", "210", "disconnected"),
                ("card0-HDMI-A-1", "190", "connected"),
                ("card0-DP-1", "230", "disconnected"),
            ],
        );
        std::fs::create_dir_all(dir.path().join("card0")).expect("card node");
        std::fs::create_dir_all(dir.path().join("renderD128")).expect("render node");
        let found = list_connectors(dir.path());
        let summary: Vec<_> =
            found.iter().map(|c| (c.name.as_str(), c.connector_id, c.connected)).collect();
        assert_eq!(
            summary,
            vec![("HDMI-A-1", 190, true), ("HDMI-A-2", 210, false), ("DP-1", 230, false)]
        );
    }

    #[test]
    fn no_drm_directory_lists_nothing() {
        assert!(list_connectors(Path::new("/nonexistent/drm")).is_empty());
    }

    #[test]
    fn unavailable_reasons_name_the_missing_piece() {
        assert_eq!(unavailable_reason(false, true, true), None);
        assert!(unavailable_reason(true, true, true).is_some_and(|r| r.contains("failsafe")));
        assert!(unavailable_reason(false, false, true).is_some_and(|r| r.contains("kmssink")));
        assert!(unavailable_reason(false, true, false).is_some_and(|r| r.contains("/dev/dri")));
        assert!(unavailable_reason(true, false, false).is_some_and(|r| r.contains("failsafe")));
    }

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let mut b = MIN_BACKOFF;
        let mut seen = vec![b];
        for _ in 0..8 {
            b = next_backoff(b);
            seen.push(b);
        }
        assert_eq!(seen[1], Duration::from_secs(4));
        assert_eq!(*seen.last().expect("non-empty"), MAX_BACKOFF);
        assert!(seen.windows(2).all(|w| w[1] >= w[0]));
    }

    #[test]
    fn a_sink_that_cannot_be_created_fails_closed() {
        let _turn = exclusive();
        let cfg = HdmiPassthroughConfig::default();
        assert!(gst::init().is_ok());
        assert!(Display::start_with(&cfg, "no-such-sink-element").is_err());
        assert!(!MIRROR_ON.load(Ordering::Relaxed), "mirror must stay off after a failed start");
        assert!(TAP.read().is_none());
    }

    /// Drives the real tap with a test source in place of the capture pipeline
    /// and `fakesink` in place of `kmssink`. Needs the GStreamer base plugins,
    /// which a bare CI host may lack, so it skips there.
    #[test]
    fn mirrors_frames_without_touching_the_source_pipeline() {
        let _turn = exclusive();
        gst::init().expect("gst init");
        let needed = ["videotestsrc", "capsfilter", "fakesink", "appsrc", "queue"];
        if needed.iter().any(|f| gst::ElementFactory::find(f).is_none()) {
            eprintln!("skipped: GStreamer base plugins not installed");
            return;
        }

        let display = Display::start_with(&HdmiPassthroughConfig::default(), "fakesink")
            .expect("display starts");
        assert!(MIRROR_ON.load(Ordering::Relaxed));
        let before = MIRRORED.load(Ordering::Relaxed);

        let source = gst::parse::launch(
            "videotestsrc num-buffers=30 ! video/x-raw,format=NV12,width=320,height=240,framerate=30/1 ! fakesink name=probe sync=false",
        )
        .expect("source pipeline");
        let source = source.downcast::<gst::Pipeline>().expect("pipeline");
        let probe = source.by_name("probe").expect("probe element");
        probe.static_pad("sink").expect("sink pad").add_probe(
            gst::PadProbeType::BUFFER,
            |pad, info| {
                if let Some(buffer) = info.buffer() {
                    mirror(pad, buffer);
                }
                gst::PadProbeReturn::Ok
            },
        );
        source.set_state(gst::State::Playing).expect("play");
        let bus = source.bus().expect("bus");
        let done = bus.timed_pop_filtered(
            gst::ClockTime::from_seconds(10),
            &[gst::MessageType::Eos, gst::MessageType::Error],
        );
        assert!(matches!(done.as_ref().map(|m| m.view()), Some(gst::MessageView::Eos(_))));
        source.set_state(gst::State::Null).expect("stop source");

        let pushed = MIRRORED.load(Ordering::Relaxed) - before;
        assert!(pushed >= 25, "expected the frames to be mirrored, got {pushed}");

        display.stop();
        assert!(!MIRROR_ON.load(Ordering::Relaxed));
        assert!(TAP.read().is_none());
    }
}
