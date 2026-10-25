"""Spatial Entropy and LSB Variance Heatmap Generator for localized steganography detection."""

import os
import math
import cv2
import numpy as np
from PIL import Image
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext


class EntropyHeatmapAnalyzer(BaseAnalyzer):
    name = "EntropyHeatmapAnalyzer"
    description = "16x16 bloklar halinde LSB Shannon Entropisi ve varyans ısı haritasını üretir"
    category = "visual"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".png", ".jpg", ".jpeg", ".bmp", ".webp"]

    def run(self, ctx: AnalysisContext) -> None:
        try:
            with Image.open(ctx.file_path) as pil_img:
                img_rgb = pil_img.convert("RGB")
                arr = np.array(img_rgb, dtype=np.uint8)
        except Exception as e:
            ctx.emit(self.name, f"Görsel açılamadı: {e}", "error")
            return

        h, w, _ = arr.shape
        block_size = 16

        # Calculate number of blocks
        num_by = max(1, h // block_size)
        num_bx = max(1, w // block_size)

        # LSB of RGB channels
        lsb_plane = arr & 1  # shape: (h, w, 3)
        # Sum of 3 channels LSB or pack into values 0..7
        packed_lsb = (lsb_plane[:, :, 0] << 2) | (lsb_plane[:, :, 1] << 1) | lsb_plane[:, :, 2]

        entropy_map = np.zeros((num_by, num_bx), dtype=np.float32)

        for by in range(num_by):
            y_start = by * block_size
            y_end = min(h, y_start + block_size)
            for bx in range(num_bx):
                x_start = bx * block_size
                x_end = min(w, x_start + block_size)

                block = packed_lsb[y_start:y_end, x_start:x_end].flatten()
                if len(block) == 0:
                    continue

                # Shannon entropy calculation on 8 possible states (0..7)
                counts = np.bincount(block, minlength=8)
                probs = counts / float(len(block))
                # H = -sum(p * log2(p))
                ent = 0.0
                for p in probs:
                    if p > 0:
                        ent -= p * math.log2(p)

                # Max entropy for 8 states is log2(8) = 3.0
                entropy_map[by, bx] = ent / 3.0  # Normalized to 0.0 .. 1.0

        # Resize entropy map back to original image size
        norm_map = (entropy_map * 255.0).astype(np.uint8)
        scaled_heatmap = cv2.resize(norm_map, (w, h), interpolation=cv2.INTER_LINEAR)

        # Apply JET colormap (Blue = low entropy, Red = high entropy/hidden data)
        color_heatmap = cv2.applyColorMap(scaled_heatmap, cv2.COLORMAP_JET)

        # Convert original image to grayscale for background blending
        gray = cv2.cvtColor(arr, cv2.COLOR_RGB2GRAY)
        gray_bgr = cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)

        # Blend: 60% heatmap, 40% original image
        blended = cv2.addWeighted(color_heatmap, 0.65, gray_bgr, 0.35, 0)

        heatmap_path = os.path.join(ctx.output_dir, "stego_heatmap.png")
        cv2.imwrite(heatmap_path, blended)

        ctx.add_extracted_file(heatmap_path, source="LSB Entropy Heatmap", category="image")

        # Calculate average entropy
        avg_ent = float(np.mean(entropy_map))
        ctx.stats["avg_lsb_entropy"] = round(avg_ent, 4)

        if avg_ent > 0.9:
            ctx.emit(
                self.name,
                f"🔥 Yüksek LSB Entropisi Tespit Edildi ({avg_ent:.3f}/1.0)! Görselde şifreli/sıkıştırılmış veri gömülü olabilir. Isı haritası kaydedildi.",
                "warning"
            )
        else:
            ctx.emit(self.name, f"LSB Entropi Isı Haritası üretildi (Ortalama Entropi: {avg_ent:.3f}/1.0).", "info")
