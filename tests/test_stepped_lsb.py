"""Automated tests for Stepped LSB Analyzer (Root-Me Scrooge scenario)."""

import os
import pytest
from stegsolve.core.engine import StegoEngine


def test_scrooge_stepped_lsb():
    test_img = os.path.join("testimages", "scrooge_stepped_lsb.png")
    assert os.path.isfile(test_img), f"Test görseli bulunamadı: {test_img}"

    output_dir = os.path.join("reports", "test_scrooge_output")
    engine = StegoEngine()
    summary = engine.analyze(
        file_path=test_img,
        output_dir=output_dir
    )

    flags = [f["flag"] if isinstance(f, dict) else f for f in summary.get("flags", [])]
    # Check that Scrooge flag was recovered
    assert any("LWf07rsMbiA6" in fl for fl in flags), f"Beklenen bayrak bulunamadı: {flags}"
