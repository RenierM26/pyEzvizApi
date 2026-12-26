"""Check the combined native and cloud acceptance environment against Core."""

from importlib.metadata import version
from importlib.resources import files
import json

from packaging.requirements import Requirement
import pytest


@pytest.mark.parametrize("component", ["bluetooth", "camera", "stream", "ffmpeg"])
def test_component_requirements_match_installed_core(component: str) -> None:
    """pip check cannot see dependencies declared only in component manifests."""
    path = files("homeassistant").joinpath("components", component, "manifest.json")
    for spec in json.loads(path.read_text(encoding="utf-8"))["requirements"]:
        requirement = Requirement(spec)
        if requirement.marker is None or requirement.marker.evaluate():
            installed = version(requirement.name)
            assert installed in requirement.specifier, f"{component}: {spec}, got {installed}"
