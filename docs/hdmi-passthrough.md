# HDMI passthrough

Shows the target's picture on a monitor plugged into the **board's own HDMI output**, in
addition to the remote stream. Off by default; nothing changes until you enable it.

```text
target HDMI ──► HDMI-RX ──► capture ──┬──► H.264 ──► WebRTC (browser)
                                      └──► kmssink ──► board HDMI output ──► local monitor
```

This is a mirror of the capture, not a hardware loop-through: the picture is the same frames
the encoder sees, shown a frame or two later, and it needs the KVM powered and running.
Video only for now (no audio on the local output).

## Check the device first

Before building firmware, on the device: `ls /dev/dri /sys/class/drm` and
`zcat /proc/config.gz | grep ^CONFIG_DRM_ROCKCHIP=`. No `/dev/dri/card0` means the kernel has
no display driver for the output and the mirror cannot work.

## Requirements

- A firmware with the GStreamer `kms` plugin (`BR2_PACKAGE_GST1_PLUGINS_BAD_PLUGIN_KMS=y`, added by
  `os/rk3588/patches/buildroot/0003-rustkvm-defconfig-gst-kms.patch`), so a reflash is needed. Without it, enabling fails with
  an error naming the plugin.
- A monitor on the board's HDMI output. If none is connected the mirror keeps retrying
  (every 2 s, backing off to 60 s) and starts by itself when one appears.

## Use

There is no Settings toggle yet; the feature is driven by RPC. In `noPassword` mode leave
the header out; otherwise use an API token, see [api.md](api.md#api-tokens).

```bash
# see the outputs the kernel exposes (connected, connector_id)
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getHdmiPassthrough"}'

# enable on the automatic output
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":2,"method":"setHdmiPassthrough","params":{"enabled":true}}'

# pick a specific output by connector_id (0 goes back to automatic)
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":3,"method":"setHdmiPassthrough","params":{"enabled":true,"connector_id":190}}'

# disable
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":4,"method":"setHdmiPassthrough","params":{"enabled":false}}'
```

`getHdmiPassthrough` reports `running`, `kmssink_present`, the `connectors`, counters
(`frames_mirrored`, `frames_dropped`, `restarts`) and the last `error`.

## Design

A probe on the valve's sink pad hands a reference to each raw frame (no map, no copy) to an
`appsrc` in a **separate** pipeline, `appsrc ! queue (1 buffer, leaky) ! kmssink sync=false`,
with its own bus. The capture and encode pipeline is untouched, so a missing monitor,
missing plugin or a DRM error only stops the mirror (which retries) and can never restart
remote video. It works while nobody is watching the stream, because the probe sits in front
of the valve. When disabled the cost is one atomic load per frame.

The queue is one frame deep and leaky on purpose: holding more capture buffers in the
display path could starve capture. If the remote video ever stalls with the mirror on,
disable it first when diagnosing.

## Cautions

- `kmssink` takes over the HDMI output, so the boot console on it goes away while the mirror runs
  and comes back when it stops.
- `kmssink` may have to copy frames in software if it cannot import the capture buffers;
  watch CPU load and remote frame rate at 4K60 with the mirror on.
- A 4K source on a 1080p monitor relies on the display plane scaling it down; check the
  picture and that remote video stays smooth.
- The section is written to `config.toml` only once you change it. Disable the feature before
  flashing firmware that predates it.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| "kmssink plugin is not installed" | Firmware without the defconfig change; reflash. |
| "no DRM device" | `ls /dev/dri`; the kernel has no display driver for the output. |
| `running` true but black screen | Wrong output: pick another `connector_id` from `connectors`. |
| `error` mentions the HDMI output could not be opened | No monitor connected, or another process holds the display. It retries on its own. |
| Remote video stalls with the mirror on | Disable it and report `frames_dropped` and the video log. |
