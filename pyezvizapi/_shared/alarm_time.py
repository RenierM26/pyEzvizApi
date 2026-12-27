"""Camera alarm normalization and timezone parsing."""

from __future__ import annotations

import datetime
import re as _re
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MILLISECONDS_THRESHOLD = 1e11


def normalize_alarm_time(
    last_alarm: dict[str, Any], tzinfo: datetime.tzinfo
) -> tuple[datetime.datetime | None, datetime.datetime | None, str | None]:
    """Normalize EZVIZ alarm timestamps.

    Returns a tuple of:
      - alarm_dt_local: datetime in the camera's timezone (for display)
      - alarm_dt_utc: datetime in UTC (for robust delta calculation)
      - alarm_time_str: formatted 'YYYY-MM-DD HH:MM:SS' string in camera tz

    Behavior:
      - Prefer epoch fields (alarmStartTime/alarmTime). Interpret as UTC by default.
      - Reinterpret a local-clock-encoded epoch only when the companion string
        agrees with that wall clock (within 120 seconds), not merely because
        the configured offset and localized string disagree (for example DST).
      - If no epoch, fall back to parsing the string time in the camera tz.
    """
    # Prefer epoch
    epoch = last_alarm.get("alarmStartTime")
    if epoch is None:
        epoch = last_alarm.get("alarmTime")
    raw_time_str = str(last_alarm.get("alarmStartTimeStr") or last_alarm.get("alarmTimeStr") or "")

    alarm_dt_local: datetime.datetime | None = None
    alarm_dt_utc: datetime.datetime | None = None
    alarm_str: str | None = None

    now_local = datetime.datetime.now(tz=tzinfo)

    if epoch is not None:
        try:
            ts = float(epoch if not isinstance(epoch, str) else float(epoch))
            if ts > MILLISECONDS_THRESHOLD:  # milliseconds
                ts /= 1000.0
            event_utc = datetime.datetime.fromtimestamp(ts, tz=datetime.UTC)
            alarm_dt_local = event_utc.astimezone(tzinfo)
            alarm_dt_utc = event_utc

            if raw_time_str:
                raw_norm = raw_time_str.replace("Today", str(now_local.date()))
                try:
                    dt_str_local = datetime.datetime.strptime(
                        raw_norm, "%Y-%m-%d %H:%M:%S"
                    ).replace(tzinfo=tzinfo)
                    diff = abs((event_utc - dt_str_local.astimezone(datetime.UTC)).total_seconds())
                    if diff > 120:
                        # Preserve the legacy local-clock epoch format only with
                        # corroborating wall-clock evidence. A DST-localized
                        # string can disagree with a fixed base offset while the
                        # UTC epoch remains correct; disagreement alone is not
                        # evidence that the epoch needs reinterpretation.
                        naive_utc = datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).replace(
                            tzinfo=None
                        )
                        event_local_reint = naive_utc.replace(tzinfo=tzinfo)
                        wall_clock_diff = abs((event_local_reint - dt_str_local).total_seconds())
                        if wall_clock_diff <= 120:
                            alarm_dt_local = event_local_reint
                            alarm_dt_utc = event_local_reint.astimezone(datetime.UTC)
                except ValueError:
                    # Some firmware returns malformed timestamp strings; keep the
                    # epoch-derived value and allow the normal fallback path.
                    pass

            if alarm_dt_local is not None:
                alarm_str = alarm_dt_local.strftime("%Y-%m-%d %H:%M:%S")
                return alarm_dt_local, alarm_dt_utc, alarm_str
            # If conversion failed unexpectedly, fall through to string parsing
        except (TypeError, ValueError, OverflowError, OSError):
            alarm_dt_local = None

    # Fallback to string parsing
    if raw_time_str:
        raw = raw_time_str.replace("Today", str(now_local.date()))
        try:
            alarm_dt_local = datetime.datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=tzinfo
            )
            alarm_dt_utc = alarm_dt_local.astimezone(datetime.UTC)
            alarm_str = alarm_dt_local.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            # Leave the default empty result when neither epoch nor string parsing
            # can interpret the camera-provided alarm timestamp.
            pass

    return alarm_dt_local, alarm_dt_utc, alarm_str


def compute_motion_from_alarm(
    last_alarm: dict[str, Any], tzinfo: datetime.tzinfo, window_seconds: float = 60.0
) -> tuple[bool, float, str | None]:
    """Compute motion state and seconds-since from an alarm payload.

    Returns (active, seconds_since, last_alarm_time_str).
    - Uses UTC for delta when epoch-derived UTC is available.
    - Falls back to camera local tz deltas when only string times are present.
    - Clamps negative deltas to 0.0 and deactivates motion.
    """
    alarm_dt_local, alarm_dt_utc, alarm_str = normalize_alarm_time(last_alarm, tzinfo)
    if alarm_dt_local is None:
        return False, 0.0, None

    now_local = datetime.datetime.now(tz=tzinfo).replace(microsecond=0)
    now_utc = datetime.datetime.now(tz=datetime.UTC).replace(microsecond=0)

    delta = now_utc - alarm_dt_utc if alarm_dt_utc is not None else now_local - alarm_dt_local

    seconds = float(delta.total_seconds())
    if seconds < 0:
        return False, 0.0, alarm_str

    return seconds < window_seconds, seconds, alarm_str


def parse_camera_timezone(value: object) -> ZoneInfo | datetime.timezone | None:
    """Return the camera's explicit named zone, fixed offset, or None.

    Match the camera status renderer's slash-qualified IANA names and
    EZVIZ offsets. Bare abbreviations (even "UTC") do not prove which clock
    rendered a poll. Unlike parse_timezone_value, never consult the host
    clock. Resolve named zones off the event loop since ZoneInfo may read disk.
    """
    if isinstance(value, str):
        if len(value) > 128:
            return None
    elif type(value) is not int:
        return None
    return _camera_timezone(value, strict=True)


def parse_alarm_timestamp(
    value: object, zone: datetime.tzinfo | None = None
) -> datetime.datetime | None:
    """Parse one push or poll timestamp, without guessing a missing timezone.

    Return UTC for positive Unix seconds, milliseconds (>= 10**12), or
    offset-aware ISO times. A local ISO time stays naive until a camera
    zone is supplied. A previously parsed datetime can be passed back with
    its zone. Invalid values return None. For a complete alarm containing
    both a render string and an epoch, use normalize_alarm_time instead.
    """
    try:
        if isinstance(value, datetime.datetime):
            stamp = value
        elif isinstance(value, str) and not value.isdecimal():
            stamp = datetime.datetime.fromisoformat(value)
        elif type(value) is int or isinstance(value, str):
            epoch = int(value)
            if epoch <= 0:
                return None
            return datetime.datetime.fromtimestamp(
                epoch / 1000 if epoch >= 10**12 else epoch, datetime.UTC
            )
        else:
            return None
        if stamp.tzinfo is None:
            if zone is None:
                return stamp
            stamp = stamp.replace(tzinfo=zone)
        return stamp.astimezone(datetime.UTC)
    except (ValueError, OverflowError, OSError):
        return None


def parse_timezone_value(tz_val: Any) -> datetime.tzinfo:
    """Parse EZVIZ timeZone value into a tzinfo.

    Supports:
      - IANA names like 'Europe/Paris'
      - Offsets like 'UTC+02:00', 'GMT-5', '+0530', or integers (hours/minutes/seconds)
    Falls back to the local system timezone, or UTC if unavailable.
    """
    zone = _camera_timezone(tz_val, strict=False)
    return zone or datetime.datetime.now().astimezone().tzinfo or datetime.UTC


def _camera_timezone(tz_val: object, *, strict: bool) -> ZoneInfo | datetime.timezone | None:
    """Share offset units and zone lookup without assuming a fallback is evidence."""
    # IANA zone name
    if isinstance(tz_val, str) and "/" in tz_val:
        try:
            return ZoneInfo(tz_val)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            return None

    offset_minutes = _offset_minutes(tz_val, strict=strict)
    if offset_minutes is not None and -24 * 60 < offset_minutes < 24 * 60:
        return datetime.timezone(datetime.timedelta(minutes=offset_minutes))

    return None


def _offset_minutes(value: object, *, strict: bool) -> int | None:
    """Interpret the camera's numeric units or a textual hours/minutes offset."""
    if isinstance(value, int) and not isinstance(value, bool):
        if -14 <= value <= 14:
            return value * 60
        if -24 * 60 <= value <= 24 * 60:
            return value
        if -24 * 3600 <= value <= 24 * 3600:
            return int(value / 60)
    elif isinstance(value, str):
        text = value.strip().upper()
        if strict:
            if not text.isascii():
                return None
            if text.startswith(("UTC", "GMT")):
                text = text[3:]
        else:
            # Keep the legacy renderer's tolerant prefix and digit handling.
            text = text.replace("UTC", "").replace("GMT", "")
        match = _re.fullmatch(r"([+-]?)(\d{1,2})(?::?(\d{2}))?", text)
        if match:
            sign, hours, minutes = match.groups()
            if int(hours) < 24 and int(minutes or 0) < 60:
                return (-1 if sign == "-" else 1) * (int(hours) * 60 + int(minutes or 0))
    return None
