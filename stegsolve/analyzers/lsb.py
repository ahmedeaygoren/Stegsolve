"""Sequential and Stepped/Interleaved LSB Steganography Analyzer."""

import os
import re
import base64
import numpy as np
from PIL import Image
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext, DecodedFinding, FLAG_PATTERN


class SteppedLSBAnalyzer(BaseAnalyzer):
    name = "SteppedLSBAnalyzer"
    description = "Piksel aralıklı (step=1..4) LSB bit dizilerini ve uzunluk önekli Base64 payload'ları analiz eder"
    category = "lsb"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".png", ".bmp"]

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with Image.open(ctx.file_path) as img:
                rgb_img = img.convert("RGB")
                arr = np.array(rgb_img, dtype=np.uint8)
        except Exception as e:
            ctx.emit(self.name, f"Görsel açılamadı: {e}", "error")
            return

        h, w, c = arr.shape
        steps_to_test = [1, 2, 3, 4]

        # Channel configs: single channels and full RGB
        channel_configs = [
            ("R", [0]),
            ("G", [1]),
            ("B", [2]),
            ("RGB", [0, 1, 2]),
            ("BGR", [2, 1, 0])
        ]

        length_prefix_pattern = re.compile(r"^(\d+):([A-Za-z0-9+/=_-]+)")

        found_any = False

        for step in steps_to_test:
            # Flatten pixels with step
            # arr[y, x, ch]
            for ch_name, ch_indices in channel_configs:
                # Extract LSB bits
                if len(ch_indices) == 1:
                    ch = ch_indices[0]
                    # Sample pixels along rows with step
                    flat_pixels = arr[::1, ::step, ch].reshape(-1)
                    bits = flat_pixels & 1
                else:
                    sampled = arr[::1, ::step, ch_indices].reshape(-1)
                    bits = sampled & 1

                # We need bits up to reasonable length (e.g., 8192 bytes = 65536 bits)
                n_bits = min(len(bits), 65536)
                # Ensure multiple of 8
                n_bits = (n_bits // 8) * 8
                if n_bits < 64:
                    continue

                sliced_bits = bits[:n_bits].reshape(-1, 8)
                # Pack bits into bytes (MSB first and LSB first)
                # MSB first:
                powers = 2 ** np.arange(7, -1, -1, dtype=np.uint8)
                bytes_msb = np.dot(sliced_bits, powers).tobytes()

                # Test for ASCII printable text
                # We check first 512 bytes
                sample_bytes = bytes_msb[:512]
                try:
                    text = sample_bytes.decode("ascii")
                except UnicodeDecodeError:
                    # Clean non-printables
                    text = "".join(chr(b) if 32 <= b <= 126 else "\x00" for b in sample_bytes)

                first_chunk = text.split("\x00")[0].strip()
                if not first_chunk or len(first_chunk) < 6:
                    continue

                # 1. Direct flag check
                for m in FLAG_PATTERN.finditer(first_chunk):
                    flag = m.group(0)
                    ctx.add_flag(flag=flag, source=f"LSB(step={step}, ch={ch_name})", context=first_chunk)
                    found_any = True

                # 2. Length-prefix check (e.g., "16:TFdmMDdyc01iaUE2")
                lp_match = length_prefix_pattern.match(first_chunk)
                if lp_match:
                    expected_len = int(lp_match.group(1))
                    payload = lp_match.group(2)
                    payload_token = payload[:expected_len]

                    decoded_str = ""
                    # Try Base64 decode
                    try:
                        # Add padding if needed
                        padded = payload_token + "=" * ((4 - len(payload_token) % 4) % 4)
                        b64_dec = base64.b64decode(padded)
                        if b64_dec and all(32 <= b <= 126 for b in b64_dec):
                            decoded_str = b64_dec.decode("ascii", errors="ignore")
                    except Exception:
                        pass

                    finding_text = f"{expected_len}:{payload_token}"
                    if decoded_str:
                        finding_text += f" ➔ [Base64]: {decoded_str}"
                        # Also register decoded string as a finding/flag
                        ctx.add_flag(
                            flag=decoded_str,
                            source=f"Stepped LSB (step={step}, ch={ch_name})",
                            context=f"Orijinal: {expected_len}:{payload_token}"
                        )

                    ctx.decoded_findings.append(DecodedFinding(
                        source=f"Stepped LSB (step={step}, ch={ch_name})",
                        method="Stepped LSB + Base64",
                        original=f"{expected_len}:{payload_token}",
                        decoded_text=decoded_str if decoded_str else payload_token,
                        is_flag=True
                    ))
                    ctx.emit(
                        self.name,
                        f"🎉 Aralıklı LSB Verisi Çıkarıldı [Step={step}, Kanal={ch_name}]: {finding_text}",
                        "success"
                    )
                    found_any = True

        if not found_any:
            ctx.emit(self.name, "Aralıklı LSB taraması tamamlandı (anlamlı payload tespit edilmedi).", "info")
