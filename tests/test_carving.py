"""Automated tests for Binwalk & Steghide Carving (Sandik scenario)."""

import os
import pytest
from stegsolve.core.engine import StegoEngine


def test_sandik_carving():
    test_img = os.path.join("testimages", "sandik.jpg")
    assert os.path.isfile(test_img), f"Test görseli bulunamadı: {test_img}"

    output_dir = os.path.join("reports", "test_sandik_output")
    engine = StegoEngine()
    summary = engine.analyze(
        file_path=test_img,
        output_dir=output_dir
    )

    flags = [f["flag"] if isinstance(f, dict) else f for f in summary.get("flags", [])]
    assert any("define_avcisi" in fl for fl in flags), f"Beklenen bayrak bulunamadı: {flags}"
