"""WAV Audio LSB Steganography Analyzer.

Extracts hidden payload data embedded within least significant bits (LSB)
of uncompressed PCM audio samples across Mono, Stereo Left, and Stereo Right channels.
Detects embedded archives, images, documents, and ASCII/CTF flags.
"""

import os
import wave
import struct
import numpy as np
from typing import List, Optional, Tuple, Dict, Any
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext


class WavLsbAnalyzer(BaseAnalyzer):
    name = "WavLsbAnalyzer"
    description = "WAV PCM ses örneklerinde LSB (En Önemsiz Bit) steganografi analizi ve gömülü dosya/bayrak ayıklama"
    category = "audio_lsb"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".wav", ".wave"]

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with wave.open(ctx.file_path, "rb") as wf:
                n_channels = wf.getnchannels()
                sampwidth = wf.getsampwidth()
                n_frames = wf.getnframes()
                if n_frames == 0:
                    return

                # Read up to first 4,000,000 frames (approx 4MB-16MB of audio)
                read_frames = min(n_frames, 4000000)
                raw_data = wf.readframes(read_frames)
        except Exception as e:
            return

        # Parse samples into numpy array according to sample width
        samples = self._parse_pcm_samples(raw_data, sampwidth)
        if samples is None or len(samples) == 0:
            return

        # Prepare channel streams to test
        channel_streams: List[Tuple[str, np.ndarray]] = []
        if n_channels == 1:
            channel_streams.append(("mono", samples))
        elif n_channels >= 2:
            # Reshape into (n_frames, n_channels)
            usable_len = (len(samples) // n_channels) * n_channels
            multi = samples[:usable_len].reshape(-1, n_channels)
            channel_streams.append(("left_ch0", multi[:, 0]))
            channel_streams.append(("right_ch1", multi[:, 1]))
            channel_streams.append(("interleaved", samples))

        known_signatures = [
            (b"PK\x03\x04", "zip", "ZIP Arşivi"),
            (b"\x89PNG\r\n\x1a\n", "png", "PNG Görseli"),
            (b"\xff\xd8\xff", "jpg", "JPEG Görseli"),
            (b"GIF89a", "gif", "GIF Görseli"),
            (b"GIF87a", "gif", "GIF Görseli"),
            (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip Arşivi"),
            (b"Rar!\x1a\x07", "rar", "RAR Arşivi"),
            (b"%PDF-", "pdf", "PDF Dokümanı"),
            (b"\x7fELF", "elf", "ELF Çalıştırılabilir"),
        ]

        found_any = False
        out_subfolder = os.path.join(ctx.output_dir, "extracted_audio_lsb")
        os.makedirs(out_subfolder, exist_ok=True)

        for ch_name, stream in channel_streams:
            for bit_pos in [0, 1]:
                # Extract bit array
                bits = (stream >> bit_pos) & 1

                for bit_order in ["msb_first", "lsb_first"]:
                    extracted_bytes = self._bits_to_bytes(bits, bit_order=bit_order)
                    if not extracted_bytes or len(extracted_bytes) < 16:
                        continue

                    # 1. Search for flags in extracted stream
                    sample_text = extracted_bytes[:65536].decode("latin-1", errors="replace")
                    found_flags = ctx.search_flags_in_text(f"WAV-LSB:{ch_name}:b{bit_pos}", sample_text)
                    if found_flags:
                        found_any = True

                    # 2. Check for magic signatures in first 512 bytes
                    head = extracted_bytes[:512]
                    for sig, ext_name, desc in known_signatures:
                        idx = head.find(sig)
                        if idx != -1:
                            payload_data = extracted_bytes[idx:]
                            out_fn = f"carved_{ch_name}_bit{bit_pos}_{bit_order}.{ext_name}"
                            out_path = os.path.join(out_subfolder, out_fn)
                            with open(out_path, "wb") as pf:
                                pf.write(payload_data)

                            ctx.add_extracted_file(out_path, source=f"WAV LSB ({desc})", category="file")
                            ctx.emit(
                                self.name,
                                f"🎉 WAV LSB Analizinde Gömülü {desc} Tespit Edildi ({ch_name}, bit={bit_pos}): {out_fn}",
                                "success"
                            )
                            found_any = True
                            break

                    # 3. High ASCII printable text check (if > 75% printable in first 100 bytes)
                    head_sample = extracted_bytes[:200]
                    printable_count = sum(1 for b in head_sample if 32 <= b <= 126 or b in (10, 13, 9))
                    if printable_count / len(head_sample) > 0.85:
                        txt_fn = f"text_{ch_name}_bit{bit_pos}_{bit_order}.txt"
                        txt_path = os.path.join(out_subfolder, txt_fn)
                        with open(txt_path, "wb") as tf:
                            tf.write(extracted_bytes[:100000])
                        ctx.add_extracted_file(txt_path, source="WAV LSB Text", category="text")
                        ctx.emit(
                            self.name,
                            f"📝 WAV LSB İçinden Okunabilir Metin Dizisi Çıkarıldı ({ch_name}, bit={bit_pos})",
                            "info"
                        )
                        found_any = True

        if found_any:
            ctx.reports_generated["audio_lsb"] = out_subfolder

    @staticmethod
    def _parse_pcm_samples(raw_data: bytes, sampwidth: int) -> Optional[np.ndarray]:
        if sampwidth == 1:
            return np.frombuffer(raw_data, dtype=np.uint8)
        elif sampwidth == 2:
            return np.frombuffer(raw_data, dtype=np.int16)
        elif sampwidth == 3:
            # 24-bit PCM: convert 3 bytes per sample to int32
            n_samples = len(raw_data) // 3
            if n_samples == 0:
                return None
            padded = bytearray(n_samples * 4)
            for i in range(n_samples):
                padded[i * 4 + 1 : i * 4 + 4] = raw_data[i * 3 : i * 3 + 3]
            return np.frombuffer(padded, dtype=np.int32) >> 8
        elif sampwidth == 4:
            return np.frombuffer(raw_data, dtype=np.int32)
        return None

    @staticmethod
    def _bits_to_bytes(bits: np.ndarray, bit_order: str = "msb_first") -> bytes:
        usable_bits = (len(bits) // 8) * 8
        if usable_bits == 0:
            return b""
        bits_slice = bits[:usable_bits].astype(np.uint8)

        if bit_order == "msb_first":
            return np.packbits(bits_slice).tobytes()
        else:
            # LSB first: bit 0 is in position 0
            bit_matrix = bits_slice.reshape(-1, 8)
            weights = np.array([1, 2, 4, 8, 16, 32, 64, 128], dtype=np.uint8)
            byte_vals = np.sum(bit_matrix * weights, axis=1, dtype=np.uint8)
            return byte_vals.tobytes()
