"""Multi-pass CyberChef-like decoding wizard with strict noise reduction."""

import os
import re
import string
import base64
import binascii
import urllib.parse
from typing import List, Set, Optional, Tuple
from ..core.base import BaseAnalyzer
from ..core.models import AnalysisContext, DecodedFinding, FLAG_PATTERN


class DecodeWizardAnalyzer(BaseAnalyzer):
    name = "DecodeWizardAnalyzer"
    description = "Base64, Base32, Hex, ROT13, URL ve Ters çevirme zincirleriyle otomatik payload çözümü"
    category = "decoder"

    def __init__(self):
        super().__init__()
        self.dictionary: Set[str] = set()
        self._load_dictionary()

    def _load_dictionary(self):
        dict_paths = [
            "/usr/share/dict/words",
            "/usr/share/dict/american-english",
            "words.txt"
        ]
        for p in dict_paths:
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        self.dictionary = set(w.strip().lower() for w in f if len(w.strip()) >= 3)
                    if self.dictionary:
                        break
                except Exception:
                    pass

    def _is_meaningful_text(self, txt: str) -> bool:
        if not txt:
            return False
        t = txt.strip()
        if len(t) < 6:
            return False

        if FLAG_PATTERN.search(t):
            return True

        if re.search(r'https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', t) or re.search(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', t):
            return True

        printable_chars = set(string.ascii_letters + string.digits + string.punctuation + " \t\r\n")
        if sum(1 for c in t if c in printable_chars) / len(t) < 0.95:
            return False

        words = [w.lower() for w in re.findall(r'[a-zA-Z]{3,}', t)]
        if not words:
            return False

        if self.dictionary:
            valid_words = [w for w in words if w in self.dictionary]
            if len(valid_words) >= 2 and (len(valid_words) / len(words)) >= 0.5:
                return True
            if len(words) == 1 and len(words[0]) >= 7 and words[0] in self.dictionary:
                return True
            return False
        else:
            tokens = t.split()
            if len(tokens) >= 3 and len(t) >= 14:
                all_chars = "".join(words)
                vowels = sum(1 for c in all_chars if c in 'aeiou')
                if len(all_chars) >= 8 and (vowels / len(all_chars)) >= 0.20:
                    return True
            return False

    def run(self, ctx: AnalysisContext) -> None:
        candidates: List[Tuple[str, str]] = []
        seen: Set[str] = set()

        b64_pattern = re.compile(r'^[A-Za-z0-9+/]{4,}={0,2}$')
        b32_pattern = re.compile(r'^[A-Z2-7]{8,}={0,6}$', re.IGNORECASE)
        hex_pattern = re.compile(r'^[0-9a-fA-F]{6,}$')
        binary_pattern = re.compile(r'^(?:[01]{8}\s*)+$')

        def add_cand(src: str, text: str):
            t = text.strip()
            if 4 <= len(t) <= 10000 and t not in seen:
                seen.add(t)
                candidates.append((src, t))

        # 1. Harvest from extracted files
        for ef in ctx.extracted_files:
            fp = os.path.join(ctx.output_dir, ef.path)
            if os.path.isfile(fp) and ef.size_bytes < 500000:
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        cnt = f.read().strip()
                        add_cand(f"Extracted:{ef.name}", cnt)
                        for line in cnt.splitlines()[:50]:
                            add_cand(f"Extracted:{ef.name}", line)
                        for m in re.findall(r'[A-Za-z0-9+/]{12,}={0,2}', cnt):
                            add_cand(f"Extracted:{ef.name}", m)
                        for m in re.findall(r'[0-9a-fA-F]{16,}', cnt):
                            add_cand(f"Extracted:{ef.name}", m)
                except Exception:
                    pass

        # 2. Harvest from strings_report.txt
        str_rep = os.path.join(ctx.output_dir, "strings_report.txt")
        if os.path.exists(str_rep):
            try:
                with open(str_rep, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        w = line.strip()
                        if not w:
                            continue
                        if len(w) >= 16 and (b64_pattern.match(w) or b32_pattern.match(w)):
                            add_cand("Strings", w)
                        elif len(w) >= 12 and (w.endswith("==") or w.endswith("=")):
                            add_cand("Strings", w)
                        elif len(w) >= 16 and hex_pattern.match(w) and len(w) % 2 == 0:
                            add_cand("Strings", w)
                        elif "{" in w and "}" in w and len(w) >= 8:
                            add_cand("Strings", w)
            except Exception:
                pass

        # 3. Harvest from QR findings
        for qf in ctx.qr_findings:
            add_cand(f"QR:{qf.source_plane}", qf.data)

        decoded_dir = os.path.join(ctx.output_dir, "decoded_files")
        magic_headers = [
            (b'PK\x03\x04', '.zip'),
            (b'\x89PNG\r\n\x1a\n', '.png'),
            (b'\xff\xd8\xff', '.jpg'),
            (b'%PDF-', '.pdf'),
            (b'\x7fELF', '.elf'),
            (b'\x1f\x8b', '.tar.gz'),
            (b'7z\xbc\xaf\x27\x1c', '.7z'),
            (b'Rar!\x1a\x07', '.rar')
        ]

        def record(source: str, method: str, original: str, raw_bytes: bytes, decoded_text: Optional[str]) -> bool:
            # File magic carve
            if raw_bytes:
                for magic, ext in magic_headers:
                    if raw_bytes.startswith(magic):
                        os.makedirs(decoded_dir, exist_ok=True)
                        out_f = os.path.join(decoded_dir, f"carved_{method.lower()}_{abs(hash(original)) % 10000}{ext}")
                        with open(out_f, "wb") as cf:
                            cf.write(raw_bytes)
                        ctx.add_extracted_file(out_f, source=f"Decoder Wizard ({method})")
                        ctx.decoded_findings.append(DecodedFinding(
                            source=source,
                            method=method,
                            original=original[:80],
                            decoded_text=f"Gömülü Dosya Çıkarıldı ({ext}): {os.path.basename(out_f)}",
                            is_file=True,
                            saved_file=out_f
                        ))
                        ctx.emit(
                            "DecodeWizard",
                            f"🎉 Decode Sihirbazı ({method}) dosya çıkardı: {os.path.basename(out_f)}",
                            "success"
                        )
                        return True

            if decoded_text:
                txt = decoded_text.strip()
                if txt == original.strip():
                    return False

                is_flag = bool(FLAG_PATTERN.search(txt))
                is_meaningful = self._is_meaningful_text(txt)

                if is_flag or is_meaningful:
                    ctx.decoded_findings.append(DecodedFinding(
                        source=source,
                        method=method,
                        original=original[:80],
                        decoded_text=txt,
                        is_flag=is_flag
                    ))
                    if is_flag:
                        ctx.search_flags_in_text(f"DecodeWizard ({method})", txt)
                    ctx.emit(
                        "DecodeWizard",
                        f"💡 Decode Edildi [{method}] ({source}): {txt[:80]}",
                        "success" if is_flag else "info"
                    )
                    return True
            return False

        # Multi-pass decoding execution
        for src, original in candidates[:150]:
            # A) Base64
            clean_b64 = re.sub(r'\s+', '', original)
            if len(clean_b64) >= 4 and len(clean_b64) % 4 == 0 and b64_pattern.match(clean_b64):
                try:
                    raw = base64.b64decode(clean_b64, validate=True)
                    record(src, "Base64", original, raw, raw.decode("utf-8", errors="ignore"))
                except Exception:
                    pass

            # B) Hex
            clean_hex = re.sub(r'[\s:,-]+', '', original)
            if len(clean_hex) >= 8 and len(clean_hex) % 2 == 0 and hex_pattern.match(clean_hex):
                try:
                    raw = bytes.fromhex(clean_hex)
                    record(src, "Hex", original, raw, raw.decode("utf-8", errors="ignore"))
                except Exception:
                    pass

            # C) ROT13
            if any(c in string.ascii_letters for c in original):
                try:
                    rot13_txt = original.translate(str.maketrans(
                        "ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz",
                        "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"
                    ))
                    if rot13_txt != original:
                        record(src, "ROT13", original, b"", rot13_txt)
                except Exception:
                    pass

            # D) URL Decode
            if "%" in original:
                try:
                    url_dec = urllib.parse.unquote(original)
                    if url_dec != original:
                        record(src, "URL-Decode", original, b"", url_dec)
                except Exception:
                    pass

            # E) Binary bits to ASCII
            if binary_pattern.match(original):
                try:
                    bits = re.sub(r'\s+', '', original)
                    raw_b = bytearray()
                    for b_i in range(0, len(bits), 8):
                        chunk = bits[b_i:b_i + 8]
                        if len(chunk) == 8:
                            raw_b.append(int(chunk, 2))
                    raw_bytes = bytes(raw_b)
                    record(src, "Binary-to-ASCII", original, raw_bytes, raw_bytes.decode("utf-8", errors="ignore"))
                except Exception:
                    pass

            # F) Reverse
            if len(original) >= 8 and not original.isspace():
                rev = original[::-1]
                if FLAG_PATTERN.search(rev):
                    record(src, "Reverse", original, b"", rev)
