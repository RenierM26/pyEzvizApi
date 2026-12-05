"""Package the HA receiver with just the two dependency-free SDK modules it needs."""

import argparse
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "ezviz_lan_alarm"


def build(output: Path) -> None:
    component = ROOT / "examples/home_assistant/custom_components" / DOMAIN
    sdk = ROOT / "pyezvizapi/streaming/local"
    files = {
        name: component / name
        for name in (
            "__init__.py",
            "binary_sensor.py",
            "config_flow.py",
            "manifest.json",
            "strings.json",
            "translations/en.json",
        )
    }
    # The source-tree adapter re-exports the library. Use its actual source in the
    # installable ZIP, so the official EZVIZ integration's pip pin is untouched.
    files.update(
        {
            "_bridge.py": sdk / "alarm_listener.py",
            "alarm_receiver.py": sdk / "alarm_receiver.py",
            "LICENSE.md": ROOT / "LICENSE.md",
        }
    )
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
        for name, source in sorted(files.items()):
            info = zipfile.ZipInfo(f"custom_components/{DOMAIN}/{name}")
            info.external_attr = 0o644 << 16
            archive.writestr(info, source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new ZIP file (will not overwrite)")
    build(parser.parse_args().output)
