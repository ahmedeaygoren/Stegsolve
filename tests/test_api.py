"""Automated tests for FastAPI endpoints and Interactive Lab."""

import os
import io
import json
import pytest
from fastapi.testclient import TestClient
from app import app

client = TestClient(app)


def test_system_status_endpoint():
    res = client.get("/api/system-status")
    assert res.status_code == 200
    data = res.json()
    assert "tools" in data
    assert data["version"] == "2.0.0"


def test_demos_endpoint():
    res = client.get("/api/demos")
    assert res.status_code == 200
    data = res.json()
    assert "demos" in data
    assert len(data["demos"]) > 0


def test_lab_custom_extract():
    # Test custom data extractor on scrooge test image
    res = client.post("/api/lab/extract", json={
        "demo": "scrooge_stepped_lsb.png",
        "channels": ["R", "G", "B"],
        "bits": [0],
        "order": "row_first",
        "bit_order": "msb_first",
        "step": 2,
        "offset": 0
    })
    assert res.status_code == 200
    data = res.json()
    assert "ascii_preview" in data
    assert "16:TFdmMDdyc01iaUE2" in data["ascii_preview"]
    assert "download_token" in data

    # Test downloading raw data
    token = data["download_token"]
    raw_res = client.get(f"/api/lab/download-raw?token={token}")
    assert raw_res.status_code == 200
    assert len(raw_res.content) > 0


def test_analyze_task_start_and_stream():
    res = client.post("/api/analyze-task", data={"demo_filename": "scrooge_stepped_lsb.png"})
    assert res.status_code == 200
    task_id = res.json()["task_id"]

    events = []
    with client.stream("GET", f"/api/stream/{task_id}") as stream:
        for line in stream.iter_lines():
            if line.startswith("data: "):
                data = json.loads(line[6:])
                events.append(data)
                if data.get("stage") in ("complete", "error"):
                    break

    assert len(events) > 0
    final_ev = events[-1]
    assert final_ev.get("stage") == "complete"
    assert "summary" in final_ev
    assert final_ev["summary"]["file_name"] == "scrooge_stepped_lsb.png"
    assert "report_id" in final_ev["summary"]


def test_lab_combiner():
    # Create two 10x10 dummy PNG images
    from PIL import Image
    buf_a = io.BytesIO()
    buf_b = io.BytesIO()
    Image.new("RGB", (10, 10), color="white").save(buf_a, format="PNG")
    Image.new("RGB", (10, 10), color="black").save(buf_b, format="PNG")
    buf_a.seek(0)
    buf_b.seek(0)

    res = client.post(
        "/api/lab/combine",
        files={
            "file_a": ("a.png", buf_a, "image/png"),
            "file_b": ("b.png", buf_b, "image/png"),
        },
        data={"operation": "XOR"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["operation"] == "XOR"
    assert "result_url" in data


def test_lab_audio_lsb(tmp_path):
    # Create dummy WAV in testimages or upload
    import wave
    import numpy as np
    dummy_wav = os.path.join("uploads", "test_audio_lab.wav")
    samples = np.zeros(1000, dtype=np.int16)
    flag_bytes = b"CTF{audio_lab_works}\x00"
    bits = np.unpackbits(np.frombuffer(flag_bytes, dtype=np.uint8))
    for i, b in enumerate(bits):
        samples[i] = b

    with wave.open(dummy_wav, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(samples.tobytes())

    try:
        res = client.post("/api/lab/audio-lsb", json={
            "demo": "test_audio_lab.wav",
            "channel": "left",
            "bit": 0,
            "bit_order": "msb_first",
            "step": 1,
            "offset": 0
        })
        assert res.status_code == 200
        data = res.json()
        assert "ascii_preview" in data
        assert "CTF{audio_lab_works}" in data["ascii_preview"]
        assert "download_token" in data
    finally:
        if os.path.exists(dummy_wav):
            os.remove(dummy_wav)
