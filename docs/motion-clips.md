# Local motion clips

Use `pyezvizapi.streaming.motion.MotionRecorder` to save video on the **host**
when a camera requests motion picture upload information over a
[self-hosted DAS connection](selfhosted.md#passive-camera-events).
The request is a trigger, not the video. The worker copies compressed video
from a **separate, already authorized LAN feed**. It needs neither a picture
upload grant nor a later alarm report, SD recording or cloud clip.

**Already have confirmed HEVC/AAC recording parts?** Use the
[offline native recorder](native-recording.md) instead. It keeps audio and
video from that set without opening a LAN feed. It cannot obtain the parts
from a motion callback or turn a picture request into a video upload.

This is opt-in on current main. Install the `streaming` extra. Use one
recorder, one private directory and one independently owned input per camera
and channel. Verify that the chosen track belongs to that device and channel;
the recorder cannot authenticate a media source from video packets. Do not
share a destructive packet queue with a player or another reader.

## Wiring

Supply the enrolled serial, label code, device-facing LAN address, an absolute
path to an existing private directory and a trusted local source factory.
This example assumes exactly one video track. Use finite open/read timeouts,
for example `av.open(trusted_rtsp_url, format="rtsp", options={"rtsp_transport":
"tcp", "allowed_media_types": "video"}, timeout=(6, 4))`. Do not pass an
untrusted URL or log credentials, input exceptions or private paths.

```python
import asyncio

from pyezvizapi.selfhosted import DeviceCategory, DevicePolicy, SelfHostedServer
from pyezvizapi.streaming.motion import MotionRecorder


async def run(serial, code, address, directory, open_source, on_clip):
    recorder = MotionRecorder(
        serial, directory, channel=1, keep=20,
        pre_roll=5, post_roll=10, max_after=30,
        keyframe_slack=5, startup_quiet=2,
    )
    server = SelfHostedServer(
        {serial: code}, host=address, das_address=address,
        profiles={serial: DevicePolicy(DeviceCategory.CAMERA)},
        on_connection=recorder.on_connection, on_event=recorder.on_event,
    )

    def record():
        with open_source() as source:
            (video,) = source.streams.video
            recorder.record(source, video, on_clip)

    await server.start()
    worker = asyncio.create_task(asyncio.to_thread(record))
    try:
        await asyncio.shield(worker)
    finally:
        recorder.stop()
        await server.stop()
        await worker
```

Use the existing server's callbacks if you already run one. Route **both**
callbacks to the recorder from the beginning. The new synchronous
`on_connection(serial, connected)` runs on the server loop before
`on_update` for a connection change. Each accepted link sends true, even
when replacing another link without an intervening false. Retiring the
current link sends false. Ordinary state updates do not restart recording.
The defaults of the server and the events seen by other consumers are unchanged.

`on_clip(MotionClip)` runs on the **video worker** after publication and
retention. It receives a private `path`, actual `pre_roll` and `post_roll`
in seconds, `triggers` and `capped`. Hand off quickly. Use
`loop.call_soon_threadsafe` for async consumers. A slow callback or filesystem
can stall ingestion. No upload, notification, retry or permanent service
starts automatically.

## Windows and startup

- Only matching provisional motion `upload_request` (2000/4103) and
  `picture_request` (C1C 2000/20747, channel 1) events count. The server
  suppresses repeated sequences within each source on the same link; it does
  not merge different sources into unique incidents. Reports, account push,
  other channels and other cameras cannot create or extend a clip.
- On every login, wait for `startup_quiet` seconds without a matching request
  (default 2, range 0–60). Each suppressed request restarts this initial
  interval. Once quiet, the filter stays open until disconnect or replacement.
  Zero disables the filter. This is a **heuristic**, not a backlog flag:
  genuine motion can be missed, continuous startup activity can postpone
  arming, and delayed old requests can still pass. The separate video warm-up
  always applies. Connection changes drop queued triggers and partial windows.
- The ring starts on a timed keyframe after login. Allow up to eight seconds
  of arriving packets to find one. A hint needs a keyframe at least
  `pre_roll` (1–15) seconds old, with up to `keyframe_slack` (1–8) extra
  seconds for alignment. Inadequate history drops the hint rather than
  pretending to have a full lead-in. Choose slack longer than the keyframe
  interval. All settings are integers; the alarm channel is 1–255.
- A new request at or before the deadline extends the same clip to
  `post_roll` seconds after that request, at most `max_after` seconds after
  the first (1 ≤ post_roll ≤ max_after ≤ 60). A later request starts a new
  clip; adjacent clips can overlap in their pre-roll. No notification cooldown
  applies. Motion ending is not signalled by the timer.
- Times use host monotonic arrival, not exposure or camera wall time.
  The first packet at or beyond the end is excluded. MP4 preserves relative
  source timestamps, so media duration can differ slightly and reordered
  video may have a presentation gap at the tail. Use stable closed GOP
  H.264 or HEVC, usable codec configuration and increasing DTS. No audio.
- The mailbox holds 32 timestamps. `suppressed` counts startup rejections;
  `missed` counts overflow, hints at least one second old at consumption
  and insufficient video history. The buffer allows 4,096 packets, 2 MiB
  per packet and 32 MiB total encoded payload, not a process memory limit.
  Exceeding these limits, a gap over one second, changed format, missing
  mid-stream timestamps or clock drift over one second at completion
  fails the worker. An advancing clock cannot rule out frozen imagery.

## Storage and shutdown

Use a dedicated, trusted owner-only directory (mode 0700) on a local POSIX
filesystem with directory locking and hard links. `keep` is required (1–10,000).
**After each verified publication, older managed clips beyond this count
are deleted**, including across restarts. A sequence in each filename preserves
publication order even if file timestamps tie or the host clock changes.
Do not rename clips or put other writers in that directory. A hidden empty
`.ezviz-<random>` marker scopes the managed filenames
`ezviz-<same random>-<sequence>-<random>.mp4`. Removing the
marker or changing permissions can strand files outside retention. Other
names, symlinks and multiply linked files are not pruned.

A private staging file is synced and checked for a single video track, first
keyframe, packet count and timestamps before linking without overwrite.
This is not full decoding. A failed write does not prune older files. A crash
can leave staging files; a retention failure can leave an already published
clip without a callback. Monitor disk space independently: count is not a
byte limit. Keep footage out of public web roots.

Stop event intake and request `stop()`, then join the worker. Do not close
PyAV from another thread. Cancellation alone cannot interrupt blocking I/O.
An in-progress publication checks for stop or link retirement just before
commit; an already committed file can still finish. EOF discards a partial
clip. Input, storage and callback errors propagate. Use a new recorder and
fresh link for recovery; the caller owns source closure and supervision.

## Home Assistant consumer

[MotionClipWorker](../examples/home_assistant/motion_clips.py) is a development
example for an integration that owns a self-hosted receiver. It is not
automatically installed or enabled in [existing HA integrations](home-assistant.md).
Use it instead of the worker in the example above: construct it with
`(hass, entry.entry_id, recorder, open_source)`, call `worker.async_start()`
on the HA loop before server start and retain both on the entry runtime.
On setup failure or unload stop your server and await `worker.async_stop()`.
A join timeout is a failed shutdown; don't start a second reader.

The HA event `ezviz_motion_clip` has `entry_id` and status `saved`, `error`
or `ended`. A saved event adds the four timing/count/limit fields, not
media, filenames or exception details. Filter on entry and status. If a
consumer needs playback, implement authenticated access separately.

## Evidence

One Air Husky prototype trial used an already enabled LAN RTSP stream
with camera internet access blocked. Two 4103 callbacks 41 and 121 ms into
login were excluded by manual phase gating; their origin was not proven.
A later request armed the worker in 40 ms, **not** a motion-to-detection
measurement. The video-only H.264 MP4 decoded to 256 frames at 1080p
(17.07 s, about 7 s before the callback). Keyframes were about four seconds
apart; the first packet lacked timestamps. This was not a fixed-camera
approach test. Automatic gating, retention, repeated clips, HEVC and the
HA handoff are tested offline, not qualified by that one device trial.

The offline startup test replays those three callback times (41 ms, 121 ms,
8.171 s) with generated 10 fps video, a four-second GOP and the first timed
keyframe arriving 0 to 3.9 seconds after login in 100 ms steps. Both early
requests were filtered for all offsets. A five-second pre-roll saved the
third request for 32 of the 40 offsets; four seconds saved it for all 40.
These are deterministic warm-up boundaries, not hardware success rates.
