"""Detectors supply their own Czech and English sentences (describe())."""
import pytest

import availability_detector
import ha_detector


@pytest.fixture
def ha(tmp_path, monkeypatch):
    monkeypatch.setattr(ha_detector._cfg_mod, "LOG_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(ha_detector._cfg_mod, "HA_THRESHOLDS", {}, raising=False)
    return ha_detector.Detector("ha_detector")


def test_ha_new_and_old_messages(ha):
    assert ha.describe("Low battery (12.0%): Door sensor", "cs") == "Slabá baterie (12.0 %): Door sensor."
    assert ha.describe("Low battery (12.0%): Door sensor", "en") == "Low battery (12.0 %): Door sensor."
    # findings stored before the translation still read well
    assert ha.describe("Dostupna aktualizace: Core", "en") == "Update available: Core."
    assert ha.describe("something else", "cs") is None
    assert ha.popis is not None, "Sentinel up to 2026.12.105 calls popis()"


def test_availability_woke_up():
    d = availability_detector.Detector("availability_detector")
    assert "normally off" in d.describe("Server nas woke up unexpectedly (it is UP).", "en")
    assert "bývá vypnutý" in d.describe("Server nas se necekane probudil (je UP).", "cs")
