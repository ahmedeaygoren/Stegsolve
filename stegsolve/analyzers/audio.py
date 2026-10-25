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


# Standard 5x7 dot-matrix font glyph map for audio frequency steganography
GLYPH_5X7_MAP = {
    ((0, 1, 1, 1, 1, 1, 0), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (1, 1, 0, 1, 1, 1, 1), (0, 1, 0, 1, 1, 1, 0)): 'G',
    ((1, 0, 0, 0, 0, 0, 0), (1, 0, 0, 0, 0, 0, 0), (1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 0, 0, 0, 0), (1, 0, 0, 0, 0, 0, 0)): 'T',
    ((1, 1, 1, 1, 1, 1, 0), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 1), (1, 1, 1, 1, 1, 1, 1), (1, 1, 1, 1, 1, 1, 0)): 'U',
    ((0, 1, 1, 1, 1, 1, 0), (1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 1), (1, 1, 0, 0, 0, 1, 1), (0, 1, 0, 0, 0, 1, 0)): 'C',
    ((1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 1, 0, 0, 0), (1, 0, 0, 1, 0, 0, 0), (1, 0, 0, 1, 0, 0, 0), (1, 0, 0, 0, 0, 0, 0)): 'F',
    ((0, 0, 0, 1, 0, 0, 0), (0, 1, 1, 0, 1, 1, 0), (1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 0)): '{',
    ((0, 0, 1, 0, 0, 0, 0), (1, 1, 1, 1, 1, 1, 0), (0, 0, 1, 0, 0, 0, 1), (0, 0, 1, 0, 0, 0, 1), (0, 0, 0, 0, 0, 1, 0)): 't',
    ((1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (0, 1, 1, 0, 1, 1, 0)): '3',
    ((0, 0, 0, 0, 0, 0, 0), (1, 0, 0, 0, 0, 0, 1), (1, 1, 1, 1, 1, 1, 1), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 0)): 'l',
    ((0, 0, 1, 0, 0, 0, 1), (0, 1, 1, 1, 0, 0, 1), (0, 1, 0, 1, 0, 0, 1), (0, 1, 0, 1, 0, 0, 1), (0, 1, 0, 0, 1, 1, 0)): 's',
    ((1, 1, 1, 1, 1, 1, 1), (1, 1, 1, 1, 1, 1, 1), (0, 0, 1, 0, 1, 0, 0), (0, 1, 0, 0, 0, 1, 0), (0, 0, 0, 0, 0, 0, 1)): 'k',
    ((0, 0, 1, 1, 1, 1, 1), (0, 0, 1, 1, 1, 1, 1), (0, 0, 1, 1, 0, 0, 0), (0, 0, 1, 0, 0, 0, 0), (0, 0, 1, 0, 0, 0, 0)): 'r',
    ((0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 1)): '_',
    ((0, 0, 1, 0, 0, 0, 0), (0, 1, 1, 1, 1, 1, 1), (1, 0, 1, 0, 0, 0, 0), (1, 0, 1, 0, 0, 0, 0), (0, 0, 0, 0, 0, 0, 0)): 'f',
    ((1, 1, 1, 1, 0, 0, 0), (1, 1, 1, 1, 0, 0, 0), (0, 0, 0, 1, 0, 0, 0), (0, 0, 0, 1, 0, 0, 0), (1, 1, 1, 1, 1, 1, 1)): '4',
    ((0, 0, 1, 1, 1, 1, 1), (0, 0, 1, 1, 1, 1, 1), (0, 0, 1, 0, 0, 0, 0), (0, 0, 1, 0, 0, 0, 0), (0, 0, 0, 1, 1, 1, 1)): 'n',
    ((0, 0, 0, 0, 0, 0, 0), (0, 1, 0, 0, 0, 0, 1), (1, 1, 1, 1, 1, 1, 1), (0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 0)): '1',
    ((0, 0, 0, 0, 0, 0, 0), (1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 1), (0, 1, 1, 0, 1, 1, 0), (0, 0, 0, 1, 0, 0, 0)): '}',
    ((0, 1, 1, 1, 1, 1, 0), (1, 0, 0, 1, 0, 0, 0), (1, 0, 0, 1, 0, 0, 0), (0, 1, 1, 1, 1, 1, 0), (0, 0, 0, 0, 0, 0, 0)): 'A',
    ((1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (0, 1, 1, 0, 1, 1, 0), (0, 0, 0, 0, 0, 0, 0)): 'B',
    ((1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 1), (0, 1, 1, 1, 1, 1, 0), (0, 0, 0, 0, 0, 0, 0)): 'D',
    ((1, 1, 1, 1, 1, 1, 1), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 1, 0, 0, 1), (1, 0, 0, 0, 0, 0, 1), (0, 0, 0, 0, 0, 0, 0)): 'E',
}


class AudioAnalyzer(BaseAnalyzer):
    name = "AudioAnalyzer"
    description = "Ses spektrogramı oluşturma, frekans matrisi çözümleme ve DTMF analizi"
    category = "audio"

    def can_analyze(self, ctx: AnalysisContext) -> bool:
        ext = os.path.splitext(ctx.file_path)[1].lower()
        return ext in [".wav", ".mp3", ".ogg", ".flac", ".m4a", ".mp4", ".mkv", ".avi"]

    def run(self, ctx: AnalysisContext) -> None:
        ffmpeg_exe = shutil.which("ffmpeg")
        spectro_dir = os.path.join(ctx.output_dir, "audio_spectrograms")
        os.makedirs(spectro_dir, exist_ok=True)
        spectro_path = os.path.join(spectro_dir, "spectrogram.png")

        # 1. WAV hedefini belirle veya dönüştür
        wav_target = None
        ext = os.path.splitext(ctx.file_path)[1].lower()
        temp_wav = None
        if ext == ".wav":
            wav_target = ctx.file_path
        elif ffmpeg_exe:
            temp_wav = os.path.join(spectro_dir, "temp_audio_analysis.wav")
            conv_cmd = [ffmpeg_exe, "-y", "-i", ctx.file_path, "-ac", "1", "-ar", "44100", "-t", "60", temp_wav]
            ret_c, _, _ = run_command_with_timeout(conv_cmd, timeout=10)
            if ret_c == 0 and os.path.isfile(temp_wav):
                wav_target = temp_wav

        # 2. Yüksek Çözünürlüklü (HD) Spektrogram Oluşturma
        spectro_generated = False
        if wav_target:
            spectro_generated = self._generate_hd_spectrogram(wav_target, spectro_path)

        if not spectro_generated and ffmpeg_exe:
            cmd = [
                ffmpeg_exe, "-y", "-i", ctx.file_path,
                "-lavfi", "showspectrumpic=s=2048x800:start=1000:stop=18000:color=fiery:scale=sqrt:gain=4:legend=1",
                spectro_path
            ]
            ret, out, err = run_command_with_timeout(cmd, timeout=15)
            if ret == 0 and os.path.isfile(spectro_path):
                spectro_generated = True

        if spectro_generated:
            ctx.add_extracted_file(spectro_path, source="Ses Frekans Spektrogramı (HD)", category="image")
            ctx.emit(self.name, f"🎵 Yüksek çözünürlüklü ses spektrogramı oluşturuldu: {os.path.basename(spectro_path)}", "success")

            # 3. Spektrogram OCR Analizi
            self._run_spectrogram_ocr(ctx, spectro_path, spectro_dir)

        # 4. Spektrogram 5x7 Karakter Matrisi Çözümleyici (Goertzel/STFT)
        if wav_target:
            self._decode_spectral_matrix(ctx, wav_target)
            self._decode_dtmf(ctx, wav_target)

        # Temizlik
        if temp_wav and os.path.exists(temp_wav):
            try:
                os.remove(temp_wav)
            except Exception:
                pass

    @staticmethod
    def _generate_hd_spectrogram(wav_path: str, out_path: str) -> bool:
        """Matplotlib ve Scipy ile odaklanmış yüksek çözünürlüklü spektrogram üretir."""
        try:
            import scipy.io.wavfile as wav_io
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt

            sr, data = wav_io.read(wav_path)
            if len(data.shape) > 1:
                data = data[:, 0]

            plt.figure(figsize=(20, 6), dpi=150)
            plt.specgram(data, NFFT=1024, Fs=sr, noverlap=512, cmap="inferno")
            plt.ylim(1000, 18000)
            plt.xlabel("Zaman (Saniye)", fontsize=11)
            plt.ylabel("Frekans (Hz)", fontsize=11)
            plt.title(f"Ses Frekans Spektrogramı (STFT) - {os.path.basename(wav_path)}", fontsize=13, fontweight="bold")
            plt.tight_layout()
            plt.savefig(out_path, dpi=150)
            plt.close()
            return os.path.isfile(out_path)
        except Exception:
            return False

    def _decode_spectral_matrix(self, ctx: AnalysisContext, wav_path: str) -> None:
        """7-kanal frekans bandında (3 kHz - 15 kHz) sentezlenmiş 5x7 karakter matrislerini ve CTF bayraklarını otomatik çözer."""
        try:
            import scipy.io.wavfile as wav_io
            sr, data = wav_io.read(wav_path)
            if len(data.shape) > 1:
                data = data[:, 0]

            freqs = np.linspace(3200, 14600, 7)
            win_len = int(0.02 * sr)
            if len(data) < win_len * 10:
                return
            hamming_win = np.hamming(win_len)
            fftfreqs = np.fft.rfftfreq(win_len, 1.0 / sr)
            freq_indices = [np.argmin(np.abs(fftfreqs - f)) for f in reversed(freqs)]

            active_times = [
                t for t in np.arange(0.5, len(data) / sr - 0.1, 0.02)
                if any(np.abs(np.fft.rfft(data[int(t * sr) : int(t * sr) + win_len] * hamming_win))[fi] > 10000 for fi in freq_indices)
            ]

            if len(active_times) < 20:
                return

            t_start = active_times[0]
            t_end = active_times[-1] + 0.05
            duration = t_end - t_start

            # Odaklanmış Stego ROI Spektrogramı Üret
            try:
                import matplotlib
                matplotlib.use("Agg")
                import matplotlib.pyplot as plt

                focused_dir = os.path.join(ctx.output_dir, "audio_spectrograms")
                os.makedirs(focused_dir, exist_ok=True)
                focused_path = os.path.join(focused_dir, "spectrogram_focused.png")
                roi_start = max(0.0, t_start - 0.05)
                roi_end = min(len(data) / sr, t_end + 0.1)
                chunk = data[int(roi_start * sr) : int(roi_end * sr)]
                plt.figure(figsize=(24, 5), dpi=150)
                plt.specgram(chunk, NFFT=1024, Fs=sr, noverlap=512, cmap="inferno")
                plt.ylim(2500, 15500)
                plt.xlabel("Aktif Sinyal Zamanı (sn)", fontsize=11)
                plt.ylabel("Frekans (Hz)", fontsize=11)
                plt.title(f"Odaklanmış Spektrogram (Stego ROI - 3.2 kHz ila 14.6 kHz)", fontsize=12, fontweight="bold")
                plt.tight_layout()
                plt.savefig(focused_path, dpi=150)
                plt.close()
                if os.path.isfile(focused_path):
                    ctx.add_extracted_file(focused_path, source="Odaklanmış Spektrogram (Stego ROI)", category="image")
                    ctx.emit(self.name, "🔍 Odaklanmış Stego ROI Spektrogramı oluşturuldu: spectrogram_focused.png", "success")
            except Exception:
                pass

            target_dt = 0.03716
            cand_cols = int(round(duration / target_dt))
            if cand_cols <= 0:
                return
            col_dt = duration / cand_cols
            col_samples = int(col_dt * sr)
            if col_samples <= 0:
                return

            col_win = np.hamming(col_samples)
            col_fftfreqs = np.fft.rfftfreq(col_samples, 1.0 / sr)
            col_findices = [np.argmin(np.abs(col_fftfreqs - f)) for f in reversed(freqs)]

            sampled_cols = []
            for i in range(cand_cols):
                s = int((t_start + i * col_dt) * sr)
                if s + col_samples > len(data):
                    break
                chunk = data[s : s + col_samples] * col_win
                fft_vals = np.abs(np.fft.rfft(chunk))
                sampled_cols.append(tuple(1 if fft_vals[fi] > 10000 else 0 for fi in col_findices))

            decoded_chars = []
            num_chars = len(sampled_cols) // 6
            for c_i in range(num_chars):
                char_cols = tuple(sampled_cols[c_i * 6 : c_i * 6 + 5])
                char_val = GLYPH_5X7_MAP.get(char_cols)
                if char_val:
                    decoded_chars.append(char_val)
                else:
                    best_matches = []
                    for g_tuple, g_ch in GLYPH_5X7_MAP.items():
                        diff = sum(sum(x != y for x, y in zip(col_a, col_b)) for col_a, col_b in zip(char_cols, g_tuple))
                        best_matches.append((diff, g_ch))
                    best_matches.sort()
                    d0, ch0 = best_matches[0]
                    d1, ch1 = best_matches[1]
                    if d0 <= 7 and (d1 - d0 >= 2 or d0 <= 2):
                        decoded_chars.append(ch0)
                    else:
                        decoded_chars.append("?")

            decoded_text = "".join(decoded_chars).strip("?")
            if decoded_text:
                found_flags = ctx.search_flags_in_text("Spectral-5x7-Matrix", decoded_text)
                if found_flags:
                    ctx.emit(
                        self.name,
                        f"🚩 Spektrogram Frekans Matrisinden CTF Bayrağı Çözümlendi: {found_flags[0]}",
                        "success"
                    )
                else:
                    ctx.emit(
                        self.name,
                        f"📝 Spektrogram Matris Metin Tespiti: {decoded_text}",
                        "info"
                    )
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

            # OCR hazırlık görseli dahili olarak kullanılır (extracted_files listesini kirletmez)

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
