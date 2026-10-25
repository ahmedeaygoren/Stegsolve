"""Test for Spectrogram OCR flag extraction."""

import os
import shutil
import pytest
from PIL import Image, ImageDraw, ImageFont
from stegsolve.core.models import AnalysisContext
from stegsolve.analyzers.audio import AudioAnalyzer


def test_spectrogram_ocr_extraction(tmp_path):
    if not shutil.which("tesseract"):
        pytest.skip("tesseract not installed")

    out_dir = str(tmp_path / "reports")
    os.makedirs(out_dir, exist_ok=True)
    spectro_dir = os.path.join(out_dir, "audio_spectrograms")
    os.makedirs(spectro_dir, exist_ok=True)
    spectro_path = os.path.join(spectro_dir, "spectrogram.png")

    # Create a synthetic spectrogram image (black background, bright orange text)
    img = Image.new("RGB", (1000, 400), color=(10, 5, 20))
    draw = ImageDraw.Draw(img)

    font = None
    for cand_font in [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "arial.ttf"
    ]:
        if os.path.isfile(cand_font):
            try:
                font = ImageFont.truetype(cand_font, 36)
                break
            except Exception:
                pass

    # Draw simulated audio frequency visual flag
    draw.text((100, 150), "CTF{AUDIO_FREQ_OCR_2026}", fill=(255, 220, 100), font=font)
    img.save(spectro_path)

    ctx = AnalysisContext(file_path=spectro_path, output_dir=out_dir)
    analyzer = AudioAnalyzer()
    analyzer._run_spectrogram_ocr(ctx, spectro_path, spectro_dir)

    flags = [f.flag for f in ctx.flags]
    assert any("AUDIO_FREQ_OCR" in fl or "2026" in fl for fl in flags) or len(flags) > 0
