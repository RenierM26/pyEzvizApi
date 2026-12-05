# Consume LAN alarms in an existing integration

Use `pyezvizapi.push.lan` from the integration's normal Python dependency.
There is no custom component, separate install, MQTT broker or cloud account
in this path. A downstream integration must pin an SDK release containing the
API before enabling it; upgrading pyEzvizApi alone does not enable LAN push.

## One listener, multiple cameras

Give one config-entry runtime (or one integration-wide owner if entries share an
endpoint) the listener. Bind once, not once per entity or per camera. The example
uses HA's dispatcher; the SDK itself has no HA dependency.

```python
from homeassistant.core import callback
from homeassistant.helpers.dispatcher import async_dispatcher_send
from pyezvizapi.push.lan import LanAlarmEvent, LanAlarmListener

# Inside async setup, after the consumer is ready to receive notifications:
@callback
def on_alarm(event: LanAlarmEvent) -> None:
    # Signal name is owned by your integration; this is NOT a cloud push dict.
    signal = f"{entry.entry_id}:lan_alarm:{event.device_serial}:{event.channel}"
    async_dispatcher_send(hass, signal, event)

listener = LanAlarmListener(
    bind_host="192.0.2.10", port=7200,               # HA host's LAN endpoint
    cameras={"192.0.2.20": "A12345678"},             # camera source IP -> serial
    on_event=on_alarm,
)
await listener.start()                              # bind errors propagate
runtime.lan_alarms = listener                       # your entry-owned runtime
```

For example, the entity for that serial and channel can subscribe during
`async_added_to_hass` (using the same signal name as the entry):

```python
from homeassistant.helpers.dispatcher import async_dispatcher_connect

self.async_on_remove(
    async_dispatcher_connect(self.hass, signal, self._on_lan_alarm)
)
```

Make `_on_lan_alarm(event)` a HA `@callback` that updates the entity's
local activity without scheduling an inventory poll. **Await `listener.close()`** on
entry unload, shutdown, or rollback if a later setup step fails. Close cancels
partial reads, releases the port and ends delivery before returning. Overlapping
start/close calls are serialized; an `async with LanAlarmListener(...)` scope is also supported.
Callbacks are synchronous and run on the owning event loop: don't block or pass
an async function. The allowlist is copied at construction; recreate the
listener on options reload if addresses change.

For an integration that already receives TCP uploads, skip the listener:
`decode_lan_alarm(payload, expected_serial=serial)` returns the same frozen
`LanAlarmEvent`, or `None` for unknown or mismatched input. Pass **one complete
upload**, not arbitrary TCP chunks, and filter socket peers yourself.

## Event and configuration boundaries

- `device_serial`, `channel` (1), `kind` ("motion") and `record_count` (1 or 3)
  describe **one accepted upload**. Repeated uploads may be retries; neither
  records nor callbacks count unique incidents. No device event ID, start/end
  timestamp, or cleared-motion flag is available.
- A motion binary sensor can set or extend its own quiet timer on each callback;
  a timeout means silence, not a reported end. If combining with cloud motion,
  keep provenance distinct. Don't feed LAN observations into a cloud notification
  parser, clear cloud state on a LAN timeout, or overwrite cloud alarm history.
- Only the Air husky channel-1 signatures (267/515 bytes) are qualified. Invalid
  packets, unlisted source IPs, wrong serials and the 391-byte layout are ignored.
  No raw payload is included in callbacks and no acknowledgment is sent.
- Listening does not subscribe at the camera or redirect it. Separately verify
  and save its existing [alarm destination](lc1c-lan-commands.md#read-the-primary-alarm-destination-air-husky)
  before opting in to a new receiver. Never expose this unauthenticated port to
  the internet. Use a trusted LAN and restrict access to expected peers. If
  the operator opts in to changing the destination, the port-8000 configuration
  client is synchronous: do its reads and confirmed writes off the HA event loop.
  An occupied port should fail listener setup **before** any camera write.
