"""Visual analyzers: Bit-planes decomposition, Auto-QR detection, and Visual Morse."""

import os
import cv2
import numpy as np
from PIL import Image
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext, QRCodeFinding


class VisualAnalyzer(BaseAnalyzer):
    name = "VisualAnalyzer"
    description = "33 bit düzlemi ayrıştırması, otomatik QR kod okuyucu ve görsel Mors analizi"
    category = "visual"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".png", ".jpg", ".jpeg", ".bmp", ".webp"]

    def run(self, ctx: AnalysisContext) -> None:
        bit_planes_dir = os.path.join(ctx.output_dir, "bit_planes")
        os.makedirs(bit_planes_dir, exist_ok=True)

        try:
            with Image.open(ctx.file_path) as pil_img:
                has_alpha = pil_img.mode in ("RGBA", "LA") or (pil_img.mode == "P" and "transparency" in pil_img.info)
                if has_alpha:
                    pil_img = pil_img.convert("RGBA")
                else:
                    pil_img = pil_img.convert("RGB")
                img_arr = np.array(pil_img)
        except Exception as e:
            ctx.emit(self.name, f"Görsel açılamadı: {e}", "error")
            return

        h, w, channels = img_arr.shape
        planes = []
        plane_names = []

        channel_labels = ["Red", "Green", "Blue"]
        if channels == 4:
            channel_labels.append("Alpha")

        # 1. Generate Individual Bit Planes
        for c_idx, c_name in enumerate(channel_labels):
            ch_data = img_arr[:, :, c_idx]
            for bit in range(8):
                plane = ((ch_data >> bit) & 1) * 255
                plane_uint8 = plane.astype(np.uint8)
                p_name = f"{c_name}_bit_{bit}"
                plane_names.append(p_name)
                planes.append(plane_uint8)

                if ctx.save_separate:
                    p_file = os.path.join(bit_planes_dir, f"{p_name}.png")
                    cv2.imwrite(p_file, plane_uint8)

        # Inverted and random color planes
        inv_plane = 255 - cv2.cvtColor(img_arr[:, :, :3], cv2.COLOR_RGB2GRAY)
        planes.append(inv_plane)
        plane_names.append("Grayscale_Inverted")
        if ctx.save_separate:
            cv2.imwrite(os.path.join(bit_planes_dir, "Grayscale_Inverted.png"), inv_plane)

        # 2. Automated QR Code Scanning across all bit planes
        qr_detector = cv2.QRCodeDetector()
        qr_found_count = 0

        ctx.emit(self.name, "Bit düzlemlerinde otomatik QR kod taraması başlatılıyor...", "info")

        for idx, (p_name, plane_data) in enumerate(zip(plane_names, planes)):
            try:
                # Direct scan
                data, bbox, _ = qr_detector.detectAndDecode(plane_data)
                if not data and bbox is not None:
                    # Try inverted if detected but decode failed
                    data, _, _ = qr_detector.detectAndDecode(255 - plane_data)

                if data and data.strip():
                    qr_found_count += 1
                    cleaned_data = data.strip()
                    ctx.qr_findings.append(QRCodeFinding(
                        data=cleaned_data,
                        source_plane=p_name,
                        is_flag=False
                    ))
                    ctx.emit(
                        "QRCodeDetector",
                        f"🎉 QR KODU TESPİT EDİLDİ [{p_name}]: {cleaned_data}",
                        "success"
                    )
                    # Check if QR data is or contains a flag
                    ctx.search_flags_in_text(f"QR ({p_name})", cleaned_data)
            except Exception:
                pass

        if qr_found_count == 0:
            ctx.emit(self.name, "Bit düzlemlerinde QR kodu bulunamadı.", "info")

        # 3. Scaled Overview Grid to prevent memory explosion
        try:
            grid_scale = 400.0 / w if w > 800 else 1.0
            grid_w = width = w
            grid_h = height = h
            if w > 800:
                grid_w = 400
                grid_h = max(10, int(h * grid_scale))

            scaled_tiles = []
            for p in planes[:24]:  # First 24 planes (R0-7, G0-7, B0-7)
                if w > 800:
                    tile = cv2.resize(p, (grid_w, grid_h), interpolation=cv2.INTER_AREA)
                else:
                    tile = p
                scaled_tiles.append(tile)

            # Create 3 rows x 8 columns grid
            rows = []
            for r in range(3):
                row_tiles = scaled_tiles[r * 8:(r + 1) * 8]
                if row_tiles:
                    rows.append(np.hstack(row_tiles))

            if rows:
                grid_img = np.vstack(rows)
                grid_path = os.path.join(ctx.output_dir, "bit_planes_overview.png")
                cv2.imwrite(grid_path, grid_img)
                ctx.add_extracted_file(grid_path, source="Bit Planes Overview Grid", category="image")
        except Exception as e:
            ctx.emit(self.name, f"Bit düzlemi ızgara oluşturma hatası: {e}", "warning")

        # 4. Visual Morse Analysis with noise filter
        self._run_morse_analysis(ctx, img_arr)

    def _run_morse_analysis(self, ctx: AnalysisContext, img_arr: np.ndarray) -> None:
        """Vectorized Morse code visual row/column scanner with noise filtration."""
        h, w = img_arr.shape[:2]
        gray = cv2.cvtColor(img_arr[:, :, :3], cv2.COLOR_RGB2GRAY)
        _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)

        morse_table = {
            '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
            '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
            '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
            '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
            '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
            '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
            '...--': '3', '....-': '4', '.....': '5', '-....': '6',
            '--...': '7', '---..': '8', '----.': '9'
        }

        # Check top, bottom, and middle horizontal rows
        test_rows = [0, 1, h // 2, h - 2, h - 1]
        valid_morse_findings = []

        for row_idx in test_rows:
            if row_idx >= h:
                continue
            line = thresh[row_idx, :]
            # Find run lengths of 0 and 255
            diffs = np.diff(line)
            change_points = np.where(diffs != 0)[0] + 1
            split_indices = np.concatenate(([0], change_points, [w]))
            run_lengths = np.diff(split_indices)
            run_values = line[split_indices[:-1]]

            # Filter out tiny noise runs < 2 px
            if len(run_lengths) < 12 or len(run_lengths) > 400:
                continue

            # Check if runs resemble morse timings
            black_runs = [run_lengths[i] for i in range(len(run_lengths)) if run_values[i] == 0]
            if not black_runs:
                continue
            unit = min(black_runs)
            if unit < 2:
                continue

            symbols = []
            for i in range(len(run_lengths)):
                val = run_values[i]
                length = run_lengths[i]
                if val == 0:  # Mark (dot or dash)
                    if length < unit * 2:
                        symbols.append(".")
                    else:
                        symbols.append("-")
                else:  # Space
                    if length >= unit * 5:
                        symbols.append(" / ")
                    elif length >= unit * 2:
                        symbols.append(" ")

            morse_str = "".join(symbols).strip()
            words = morse_str.split(" / ")
            decoded_words = []
            for w_str in words:
                chars = []
                for c in w_str.split():
                    if c in morse_table:
                        chars.append(morse_table[c])
                if chars:
                    decoded_words.append("".join(chars))

            result = " ".join(decoded_words).strip()
            # STRICT FILTER: ignore repetitive single character noise (e.g. "T E T T T")
            if len(result) >= 5:
                unique_chars = set(result.replace(" ", ""))
                if len(unique_chars) >= 4:  # At least 4 distinct characters to be natural language
                    valid_morse_findings.append((row_idx, result))

        for row_idx, res in valid_morse_findings:
            ctx.emit("Morse", f"Row {row_idx}: Çözülen Mors Metni: {res}", "info")
            ctx.search_flags_in_text(f"Visual Morse (Row {row_idx})", res)
