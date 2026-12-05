# Use Air husky LAN motion in Home Assistant

**EZVIZ LAN Alarm** is an experimental custom integration. One entry creates one
motion binary sensor for channel 1. It needs no MQTT broker, cloud account, camera
password, or vendor SDK. It is separate from the built-in EZVIZ integration.

## Install and set up

1. From this repository revision, run `python tools/build_ha_alarm.py ezviz_lan_alarm.zip`
   on your computer (or use the ZIP built from the same revision). Extract it
   into your HA configuration directory: the result should be
   `/config/custom_components/ezviz_lan_alarm/manifest.json`. Back up any previous
   version first. Use the **built ZIP**, not just the example source folder: it
   bundles the two standard-library-only receiver/decoder modules and doesn't
   change Home Assistant's installed pyEzvizApi version. Restart Home Assistant.
2. Under **Settings → Devices & services → Add integration**, choose **EZVIZ LAN
   Alarm**. Enter HA's reachable LAN IPv4 address, a free TCP port (default
   `7200`), the camera IPv4 address and its exact nine-character serial. Use a
   stable address for both hosts. For each additional camera, use a separate
   listener port. The integration does not discover cameras or change them.
3. Once the entry is loaded, check the camera's existing
   [primary alarm destination](lc1c-lan-commands.md#read-the-primary-alarm-destination-air-husky).
   Save it for rollback. **Changing it redirects uploads away from any previous
   receiver.** If intended, set the destination to HA's LAN address and the
   configured port using the documented setter. On a container install, the bind
   address must exist inside the container and the camera must be able to reach
   that listener. Do not forward this port from the internet. Source IP and
   serial filters are **not authentication**; restrict access to the camera on
   a trusted network. No payloads or serials are logged by the receiver.
4. Trigger motion and check the entity in the integration entry. For an
   automation, select the new motion binary sensor and trigger on **off → on**.
   Its generated entity ID can be renamed in HA. To remove, restore the camera's
   previous destination first, then remove the integration entry to close the listener.

## What the sensor means

**On** means a matching channel-1 motion upload was received recently. Both
verified Husky layouts (267 and 515 bytes) count as activity; the three records
inside a 515-byte upload do **not** create three motion triggers. Each matching
upload extends the hold (default 15 seconds; configurable during setup). **Off**
means no accepted upload during the hold, not a camera-reported end of motion.
Two real incidents less than a hold period apart may appear as one. Off does not
prove the camera is online, and a silent camera is not polled.

The listener sends no acknowledgment, so retransmissions can extend the hold.
Wrong source IPs, different serials, partial records, unsupported layouts
(including 391 bytes), and other event signatures don't trigger the sensor.
Reads are size-, concurrency-, and time-limited. Only Air husky channel-one motion
has been qualified; this is not generic EZVIZ alarm or tamper detection.
Use the [one-shot receiver](lc1c-lan-commands.md#receive-a-test-alarm-connection-experimental-tcp-listener)
on a **different port** to investigate an unqualified camera.

### Validation

Tested in an isolated Home Assistant 2026.10.4 instance, including UI setup,
split TCP reads, repeated reports, hold expiry and listener unload. Replaying
ten retained Air husky payloads over loopback to the standalone ZIP produced
motion activity in both bursts. This replay verifies decoding and entity
delivery, not connectivity from your camera to your HA installation. The ZIP
contains source only: no credentials, reference captures or vendor binaries.
