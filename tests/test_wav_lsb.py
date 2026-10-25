"""Tests for WAV Audio LSB steganography analyzer."""

import os
import wave
import numpy as np
import pytest
from stegsolve.core.models import AnalysisContext
from stegsolve.analyzers.wav_lsb import WavLsbAnalyzer


def test_wav_lsb_flag_extraction(tmp_path):
    wav_path = os.path.join(tmp_path, "sample_stego.wav")
    out_dir = os.path.join(tmp_path, "reports")
    os.makedirs(out_dir, exist_ok=True)

    # 1. Create a 16-bit Mono WAV with 8000 Hz, 1000 samples
    flag_message = b"CTF{wav_lsb_secret_flag_2026}\x00"
    n_samples = 4000
    samples = np.zeros(n_samples, dtype=np.int16)

    # Convert flag into bits (MSB first)
    flag_bits = np.unpackbits(np.frombuffer(flag_message, dtype=np.uint8))
    for i, bit in enumerate(flag_bits):
        samples[i] = (samples[i] & ~1) | bit

    # Write WAV file
    with wave.open(wav_path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(samples.tobytes())

    # 2. Run WavLsbAnalyzer
    ctx = AnalysisContext(file_path=wav_path, output_dir=out_dir)
    analyzer = WavLsbAnalyzer()
    assert analyzer.can_analyze(ctx) is True
    analyzer.run(ctx)

    # 3. Verify flag discovery
    discovered_flags = [f.flag for f in ctx.flags]
    assert "CTF{wav_lsb_secret_flag_2026}" in discovered_flags
