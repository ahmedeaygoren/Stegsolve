"""PNG IHDR dimension verification, CRC32 brute-force repair, and chunk anomaly carving."""

import os
import struct
import zlib
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext


class PNGChunkAnalyzer(BaseAnalyzer):
    name = "PNGChunkAnalyzer"
    description = "PNG IHDR CRC32 doğrulaması, manipüle edilmiş boyutların onarımı ve IEND overlay ayıklama"
    category = "geometry"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext == ".png"

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with open(ctx.file_path, "rb") as f:
                data = bytearray(f.read())
        except Exception as e:
            ctx.emit(self.name, f"Dosya okunamadı: {e}", "error")
            return

        if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
            return

        # Parse IHDR chunk
        # IHDR length is always 13 (data[8:12] == 0x0000000D)
        # Type is at data[12:16] == b"IHDR"
        if len(data) < 33 or data[12:16] != b"IHDR":
            return

        width, height = struct.unpack(">II", data[16:24])
        bit_depth = data[24]
        color_type = data[25]
        comp_method = data[26]
        filter_method = data[27]
        interlace_method = data[28]
        declared_crc = struct.unpack(">I", data[29:33])[0]

        computed_crc = zlib.crc32(data[12:29]) & 0xFFFFFFFF

        if computed_crc == declared_crc:
            ctx.emit(self.name, f"PNG IHDR CRC32 Doğrulandı ({width}x{height}, CRC: 0x{declared_crc:08X})", "info")
        else:
            ctx.emit(
                self.name,
                f"⚠️ PNG IHDR CRC32 UYUMSUZLUĞU! Bildirilen: 0x{declared_crc:08X}, Hesaplanan: 0x{computed_crc:08X}. Boyut onarımı başlatılıyor...",
                "warning"
            )

            # Brute force height and width (common CTF trick where height is reduced)
            repaired_w, repaired_h = None, None

            # First test: fix height only (width kept constant)
            for test_h in range(1, 5000):
                test_ihdr = data[12:16] + struct.pack(">II", width, test_h) + data[24:29]
                if (zlib.crc32(test_ihdr) & 0xFFFFFFFF) == declared_crc:
                    repaired_w, repaired_h = width, test_h
                    break

            # Second test: if not found, test width only
            if repaired_h is None:
                for test_w in range(1, 5000):
                    test_ihdr = data[12:16] + struct.pack(">II", test_w, height) + data[24:29]
                    if (zlib.crc32(test_ihdr) & 0xFFFFFFFF) == declared_crc:
                        repaired_w, repaired_h = test_w, height
                        break

            # Third test: full 2D search in reasonable bounds
            if repaired_h is None:
                for test_w in range(1, 2048):
                    for test_h in range(1, 2048):
                        test_ihdr = data[12:16] + struct.pack(">II", test_w, test_h) + data[24:29]
                        if (zlib.crc32(test_ihdr) & 0xFFFFFFFF) == declared_crc:
                            repaired_w, repaired_h = test_w, test_h
                            break
                    if repaired_h is not None:
                        break

            if repaired_h is not None and repaired_w is not None:
                repaired_data = bytearray(data)
                repaired_data[16:24] = struct.pack(">II", repaired_w, repaired_h)

                repaired_dir = os.path.join(ctx.output_dir, "extracted_files")
                os.makedirs(repaired_dir, exist_ok=True)
                repaired_file = os.path.join(repaired_dir, "repaired_ihdr_" + os.path.basename(ctx.file_path))
                with open(repaired_file, "wb") as rf:
                    rf.write(repaired_data)

                ctx.add_extracted_file(repaired_file, source="PNG IHDR CRC Fix", category="image")
                ctx.emit(
                    self.name,
                    f"🎉 PNG Boyutları Başarıyla Onarıldı: {width}x{height} ➔ {repaired_w}x{repaired_h} (Dosya: {os.path.basename(repaired_file)})",
                    "success"
                )

        # Check for IEND overlay
        iend_idx = data.find(b"IEND")
        if iend_idx != -1:
            iend_end = iend_idx + 8  # 4 bytes "IEND" + 4 bytes CRC
            if iend_end < len(data):
                trailing = data[iend_end:]
                if len(trailing) > 16:
                    repaired_dir = os.path.join(ctx.output_dir, "extracted_files")
                    os.makedirs(repaired_dir, exist_ok=True)
                    overlay_file = os.path.join(repaired_dir, "png_trailing_overlay.bin")
                    with open(overlay_file, "wb") as f:
                        f.write(trailing)
                    ctx.add_extracted_file(overlay_file, source="PNG Trailing Overlay", category="binary")
                    ctx.emit(
                        self.name,
                        f"⚠️ PNG IEND sonrasında {len(trailing)} bayt gömülü veri (Overlay) tespit edildi ve kaydedildi.",
                        "warning"
                    )
                    try:
                        txt = trailing.decode("latin-1", errors="ignore")
                        ctx.search_flags_in_text("PNG-Overlay", txt)
                    except Exception:
                        pass
