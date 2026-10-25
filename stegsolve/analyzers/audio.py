"""Audio spectrogram generator and DTMF (touch-tone) frequency analyzer."""

import os
import re
import shutil
import wave
import numpy as np
from PIL import Image
from typing import List, Tuple
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext
from .external import run_command_with_timeout


class AudioAnalyzer(BaseAnalyzer):
    name = "AudioAnalyzer"
    description = "Ses spektrogramı oluşturma ve DTMF (telefon tuş sesleri) frekans analizi"
    category = "audio"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".wav", ".mp3", ".ogg", ".flac", ".m4a", ".mp4", ".mkv", ".avi"]

    def run(self, ctx: AnalysisContext) -> None:
        ffmpeg_exe = shutil.which("ffmpeg")
        if not ffmpeg_exe:
            ctx.emit(self.name, "ffmpeg bulunamadı, ses analizi atlanıyor.", "warning")
            return

        spectro_dir = os.path.join(ctx.output_dir, "audio_spectrograms")
        os.makedirs(spectro_dir, exist_ok=True)
        spectro_path = os.path.join(spectro_dir, "spectrogram.png")

        # 1. Generate High-Res Spectrogram with ffmpeg showspectrumpic
        cmd = [
            ffmpeg_exe, "-y", "-i", ctx.file_path,
            "-lavfi", "showspectrumpic=s=1280x600:mode=combined:color=magma:legend=1",
            spectro_path
        ]
        ret, out, err = run_command_with_timeout(cmd, timeout=15)
        if ret == 0 and os.path.isfile(spectro_path):
            ctx.add_extracted_file(spectro_path, source="Audio Spectrogram", category="image")
            ctx.emit(self.name, f"🎵 Ses frekans spektrogramı oluşturuldu: {os.path.basename(spectro_path)}", "success")

            # 2. Spektrogram OCR Analizi (Görsel Ses Bayraklarını Okuma)
            self._run_spectrogram_ocr(ctx, spectro_path, spectro_dir)

        # 3. If file is wav or can be converted to temporary wav, run DTMF analysis
        wav_target = None
        ext = os.path.splitext(ctx.file_path)[1].lower()
        if ext == ".wav":
            wav_target = ctx.file_path
        else:
            temp_wav = os.path.join(spectro_dir, "temp_audio_for_dtmf.wav")
            conv_cmd = [ffmpeg_exe, "-y", "-i", ctx.file_path, "-ac", "1", "-ar", "8000", "-t", "60", temp_wav]
            ret_c, _, _ = run_command_with_timeout(conv_cmd, timeout=10)
            if ret_c == 0 and os.path.isfile(temp_wav):
                wav_target = temp_wav

        if wav_target:
            self._decode_dtmf(ctx, wav_target)
            if wav_target != ctx.file_path and os.path.exists(wav_target):
                try:
                    os.remove(wav_target)
                except Exception:
                    pass

    def _decode_dtmf(self, ctx: AnalysisContext, wav_path: str) -> None:
        """FFT-based DTMF tone frequency detector."""
        dtmf_low = [697, 770, 852, 941]
        dtmf_high = [1209, 1336, 1477, 1633]
        dtmf_matrix = {
            (697, 1209): '1', (697, 1336): '2', (697, 1477): '3', (697, 1633): 'A',
            (770, 1209): '4', (770, 1336): '5', (770, 1477): '6', (770, 1633): 'B',
            (852, 1209): '7', (852, 1336): '8', (852, 1477): '9', (852, 1633): 'C',
            (941, 1209): '*', (941, 1336): '0', (941, 1477): '#', (941, 1633): 'D',
        }

        try:
            with wave.open(wav_path, 'r') as wf:
                sample_rate = wf.getframerate()
                n_frames = wf.getnframes()
                if n_frames == 0 or sample_rate < 4000:
                    return
                raw_bytes = wf.readframes(min(n_frames, sample_rate * 30))
                # 16-bit PCM
                samples = np.frombuffer(raw_bytes, dtype=np.int16)
        except Exception:
            return

        window_size = int(sample_rate * 0.05)  # 50ms windows
        if len(samples) < window_size:
            return

        detected_keys = []
        last_key = None

        freqs = np.fft.rfftfreq(window_size, d=1.0 / sample_rate)

        for start in range(0, len(samples) - window_size, window_size):
            chunk = samples[start:start + window_size] * np.hamming(window_size)
            fft_mag = np.abs(np.fft.rfft(chunk))

            # Find matching low frequency
            best_low = None
            best_low_val = 0
            for lf in dtmf_low:
                idx = np.argmin(np.abs(freqs - lf))
                if fft_mag[idx] > best_low_val and fft_mag[idx] > 1e5:
                    best_low_val = fft_mag[idx]
                    best_low = lf

            # Find matching high frequency
            best_high = None
            best_high_val = 0
            for hf in dtmf_high:
                idx = np.argmin(np.abs(freqs - hf))
                if fft_mag[idx] > best_high_val and fft_mag[idx] > 1e5:
                    best_high_val = fft_mag[idx]
                    best_high = hf

            if best_low and best_high:
                pair = (best_low, best_high)
                if pair in dtmf_matrix:
                    key = dtmf_matrix[pair]
                    if key != last_key:
                        detected_keys.append(key)
                        last_key = key
            else:
                last_key = None

        if len(detected_keys) >= 3:
            result_str = "".join(detected_keys)
            ctx.emit("DTMF", f"☎️ DTMF Tuş Tonları Çözümlendi: {result_str}", "success")
            ctx.search_flags_in_text("DTMF", result_str)

    def _run_spectrogram_ocr(self, ctx: AnalysisContext, spectro_path: str, spectro_dir: str) -> None:
        """Spektrogram görseli üzerinde kontrast/inversiyon ön işleminden sonra Tesseract OCR çalıştırır."""
        tess_exe = shutil.which("tesseract")
        if not tess_exe or not os.path.isfile(spectro_path):
            return

        try:
            with Image.open(spectro_path) as img:
                w, h = img.size
                # Sağ ve alttaki frekans/lejant cetvelini kırp
                crop_w = max(50, w - 85)
                crop_h = max(50, h - 35)
                cropped = img.crop((0, 0, crop_w, crop_h)).convert("L")

                # İnversiyon & yüksek kontrast (parlak frekanslar beyaz arka planda siyah metne dönüşür)
                arr = np.array(cropped)
                p75 = np.percentile(arr, 75)
                binary_inv = np.where(arr > max(50, p75), 0, 255).astype(np.uint8)

                ocr_prep_img = Image.fromarray(binary_inv)
                if crop_h < 800:
                    ocr_prep_img = ocr_prep_img.resize((crop_w * 2, crop_h * 2), Image.NEAREST)
                ocr_prep_path = os.path.join(spectro_dir, "spectrogram_ocr_inverted.png")
                ocr_prep_img.save(ocr_prep_path)

            ctx.add_extracted_file(ocr_prep_path, source="Spektrogram OCR Önizleme", category="image")

            # Hem blok metin (psm 6) hem dağınık metin (psm 11) dene
            ocr_texts = []
            for psm in ["6", "11"]:
                ret, out, _ = run_command_with_timeout([tess_exe, ocr_prep_path, "stdout", "--psm", psm], timeout=8)
                if ret == 0 and out.strip():
                    ocr_texts.append(out.strip())

            combined_ocr = "\n".join(ocr_texts)
            if combined_ocr:
                found_flags = ctx.search_flags_in_text("Spectrogram-OCR", combined_ocr)
                if not found_flags:
                    norm = re.sub(r'(?:FLAG|CTF|SECRET|PASS|KEY|SV|SiberVatan|hiCTF)[\|I1l\(\[]', lambda m: m.group(0)[:-1] + '{', combined_ocr, flags=re.I)
                    norm = re.sub(r'[\)\]]', '}', norm)
                    norm = re.sub(r'\{([^\}]+)\}', lambda m: '{' + re.sub(r'\s+', '', m.group(1)) + '}', norm)
                    found_flags = ctx.search_flags_in_text("Spectrogram-OCR-Normalized", norm)

                if found_flags:
                    ctx.emit(self.name, f"🚩 Spektrogram Görselinden CTF Bayrağı Okundu: {found_flags[0]}", "success")
                else:
                    clean_words = [w for w in combined_ocr.split() if len(w) >= 4 and w.isalnum()]
                    if clean_words:
                        snippet = " ".join(clean_words[:8])
                        ctx.emit(self.name, f"📝 Spektrogram OCR Metin Tespiti: {snippet}", "info")
        except Exception:
            pass
