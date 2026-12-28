"""Fixtures for every test."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def own_timings(monkeypatch, tmp_path):
    """The times of the tests' stand-in models never reach the user's own measures (~/.cache/vint/timing.json)."""
    from vint import resources
    monkeypatch.setattr(resources, "_timing_path", lambda: str(tmp_path / "timing.json"))


@pytest.fixture(autouse=True)
def no_relay(monkeypatch):
    """The automatic choice never wakes an open model installed on the machine that runs the tests."""
    monkeypatch.setenv("VINT_RELAY", "off")


@pytest.fixture
def own_model(monkeypatch):
    """Astral and Zenith written by Vint's own model, as in their version 1.0: for the tests that script it."""
    for pid in ("ASTRAL", "ZENITH"):
        monkeypatch.setenv(f"VINT_ENGINE_{pid}", "vint-69m")
