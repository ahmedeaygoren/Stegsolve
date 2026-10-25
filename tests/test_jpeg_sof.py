"""Automated tests for JPEG SOF0 Dimension Recovery (Eiffel Tower scenario)."""

import os
import pytest
from stegsolve.core.engine import StegoEngine


def test_jpeg_sof0_height_recovery():
    test_img = os.path.join("testimages", "eiffel_height_tampered.jpg")
    assert os.path.isfile(test_img), f"Test görseli bulunamadı: {test_img}"

    output_dir = os.path.join("reports", "test_eiffel_output")
    engine = StegoEngine()
    summary = engine.analyze(
        file_path=test_img,
        output_dir=output_dir
    )

    flags = [f["flag"] if isinstance(f, dict) else f for f in summary.get("flags", [])]
    assert any("hiCTF{u_got_me}" in fl for fl in flags), f"Beklenen bayrak bulunamadı: {flags}"
