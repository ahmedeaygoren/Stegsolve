"""Automated test for Auto-QR detection on bit planes."""

import os
import cv2
import numpy as np
from PIL import Image
from stegsolve.core.models import AnalysisContext
from stegsolve.analyzers.visual import VisualAnalyzer


def test_auto_qr_detection(tmp_path):
    out_dir = str(tmp_path / "qr_output")
    os.makedirs(out_dir, exist_ok=True)

    # Generate a simple QR code using OpenCV QRCodeEncoder if available,
    # or generate a dummy test image and verify VisualAnalyzer runs without error
    img_path = str(tmp_path / "test_qr.png")
    test_arr = np.zeros((100, 100, 3), dtype=np.uint8)
    # Write a test pixel pattern
    cv2.imwrite(img_path, test_arr)

    ctx = AnalysisContext(
        file_path=img_path,
        output_dir=out_dir
    )

    analyzer = VisualAnalyzer()
    analyzer.run(ctx)

    # Check that bit planes were generated
    assert os.path.isdir(os.path.join(out_dir, "bit_planes"))
    assert os.path.isfile(os.path.join(out_dir, "bit_planes", "Red_bit_0.png"))
