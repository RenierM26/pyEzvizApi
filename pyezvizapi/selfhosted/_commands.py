"""Explicit DAS command routes and their reply decoders, independent of transport."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from . import _cloud_recording, _settings, codec
from ._policy import DeviceCapability, DeviceCategory, DevicePolicy

type Topic = tuple[int, int]
type QueryValue = int | _settings.MotionDetectionArea | None
type Reply = tuple[int, QueryValue]


@dataclass(frozen=True, slots=True)
class Command:
    """One request and its expected response. Reports are not command replies."""

    request: Topic
    reply: Topic
    parse_reply: Callable[[bytes], Reply]
    version: str = "2.0"

    def topic(self, subserial: str) -> str:
        domain, command = self.request
        return f"/{subserial}/{domain}/{command}"


SENSITIVITY_QUERY = Command((1100, 18783), (1100, 18784), _settings.parse_sensitivity_reply)
SENSITIVITY_SET = Command((1100, 18781), (1100, 18782), _settings.parse_ack)
AREA_QUERY = Command((2000, 19201), (2000, 19202), _settings.parse_area_reply)
AREA_SET = Command((2000, 19203), (2000, 19204), _settings.parse_ack)
TONE_SET = Command((2000, 13331), (2000, 13332), _settings.parse_ack)
PICTURE_SET = Command((1001, 18829), (3100, 18830), _settings.parse_ack)
CLOUD_RECORDING_SET = Command(
    _cloud_recording.REQUEST, _cloud_recording.REPLY, _cloud_recording.parse_reply
)

SETTINGS_REPLIES = frozenset(
    command.reply
    for command in (
        SENSITIVITY_QUERY,
        SENSITIVITY_SET,
        AREA_QUERY,
        AREA_SET,
        TONE_SET,
        PICTURE_SET,
        CLOUD_RECORDING_SET,
    )
)


# Switch types reported by ``SWITCHENABLE`` on CS-T30 smart plugs.
SWITCH_RELAY = 14
SWITCH_STATUS_LED = 3

TOPIC_SWITCH_RESULT = (1100, 18700)
_SWITCH_COMMAND_CS_T30 = (1100, 18699)
_SWITCH_COMMAND_CAMERA = (1001, 18699)
# Accept either observed domain without inferring a route from the switch ID.
TRIAL_RESULT = (3100, 18700)
SWITCH_RESULTS = frozenset((domain, 18700) for domain in _settings.SWITCH_DOMAINS)


class DeviceProfile(Enum):
    """Explicit command routing, not model detection or a list of supported devices."""

    CS_T30 = "cs_t30"
    CAMERA = "camera"
    CAMERA_SWITCH_TRIAL = "camera_switch_trial"
    CAMERA_SETTINGS_TRIAL = "camera_settings_trial"

    @property
    def category(self) -> DeviceCategory:
        """The wire category used by this preset."""
        return DeviceCategory.PLUG if self is DeviceProfile.CS_T30 else DeviceCategory.CAMERA

    def switch_topic(self, subserial: str, switch_type: int) -> str:
        """Default topic without any per-device switch routes."""
        return switch_command(self, switch_type, {}).topic(subserial)


type Profile = DeviceProfile | DevicePolicy


def uses_settings_reports(profile: Profile) -> bool:
    """Select the strict camera report dialect independently of write grants."""
    return profile is DeviceProfile.CAMERA_SETTINGS_TRIAL or (
        isinstance(profile, DevicePolicy) and profile.category is DeviceCategory.CAMERA
    )


def uses_strict_switches(profile: Profile) -> bool:
    return profile is DeviceProfile.CAMERA_SWITCH_TRIAL or uses_settings_reports(profile)


def _validate_switch_id(switch_type: int) -> None:
    if type(switch_type) is not int or not 1 <= switch_type <= _settings.MAX_SWITCH_ID:
        raise ValueError("Expected a positive switch ID of at most ten digits")


def _legacy_result(body: bytes) -> tuple[int, None]:
    return codec.parse_result(body), None


def _require_switch(policy: DevicePolicy, switch_type: int, routes: Mapping[int, int]) -> None:
    if switch_type == SWITCH_STATUS_LED:
        policy.require(DeviceCapability.STATUS_LED)
    elif policy.category is DeviceCategory.PLUG:
        if switch_type != SWITCH_RELAY:
            raise ValueError("Unknown plug switch")
        policy.require(DeviceCapability.RELAY)
    elif switch_type not in routes:
        raise ValueError("Camera switch requires an explicit route")
    else:
        policy.require(DeviceCapability.CONFIGURED_SWITCHES)


def switch_command(profile: Profile, switch_type: int, routes: Mapping[int, int]) -> Command:
    """Only the explicitly configured switch routes can override the result domain."""
    strict = uses_strict_switches(profile)
    if strict or isinstance(profile, DevicePolicy):
        _validate_switch_id(switch_type)
    if isinstance(profile, DevicePolicy):
        _require_switch(profile, switch_type, routes)

    reply = TOPIC_SWITCH_RESULT
    if profile.category is DeviceCategory.PLUG:
        request = _SWITCH_COMMAND_CS_T30
    else:
        if uses_settings_reports(profile) and switch_type in routes:
            # The device chooses the module by Type, not by the outbound topic.
            reply = (routes[switch_type], 18700)
        elif profile is not DeviceProfile.CAMERA_SWITCH_TRIAL and switch_type != SWITCH_STATUS_LED:
            raise ValueError("The camera profile supports only the status LED by default")
        request = _SWITCH_COMMAND_CAMERA
    parser = _settings.parse_ack if strict else _legacy_result
    return Command(request, reply, parser, version="1.7")


def validated_switch_routes(
    profile: Profile, switch_routes: Mapping[int, int]
) -> Mapping[int, int]:
    """Validate and detach the per-device reply domains at registration."""
    if not isinstance(profile, (DeviceProfile, DevicePolicy)):
        raise ValueError("Expected a DeviceProfile or DevicePolicy")
    if not isinstance(switch_routes, Mapping):
        raise ValueError("Expected a mapping of switch IDs to result domains")
    routes = dict(switch_routes)
    if routes and isinstance(profile, DevicePolicy):
        profile.require(DeviceCapability.CONFIGURED_SWITCHES)
        if SWITCH_STATUS_LED in routes:
            profile.require(DeviceCapability.STATUS_LED)
    elif routes and profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL:
        raise ValueError("Switch routes require the camera settings trial profile")
    for switch_type, domain in routes.items():
        _validate_switch_id(switch_type)
        if type(domain) is not int or domain not in _settings.SWITCH_DOMAINS:
            raise ValueError("Unknown camera switch result domain")
        if switch_type == SWITCH_STATUS_LED and domain != TOPIC_SWITCH_RESULT[0]:
            raise ValueError("The camera status LED uses domain 1100")
    return MappingProxyType(routes)
