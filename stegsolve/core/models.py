"""Data models for Stegsolve Core Engine."""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Callable
import time
import os
import re

@dataclass
class FlagFinding:
    flag: str
    source: str
    context: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flag": self.flag,
            "source": self.source,
            "context": self.context,
            "timestamp": self.timestamp
        }


@dataclass
class ExtractedFile:
    path: str
    name: str
    size_bytes: int
    source: str
    category: str = "file"  # "image", "archive", "audio", "text", "binary"
    preview_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "size_bytes": self.size_bytes,
            "source": self.source,
            "category": self.category,
            "preview_url": self.preview_url
        }


@dataclass
class DecodedFinding:
    source: str
    method: str
    original: str
    decoded_text: str
    is_flag: bool = False
    is_file: bool = False
    saved_file: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "method": self.method,
            "original": self.original,
            "decoded_text": self.decoded_text,
            "is_flag": self.is_flag,
            "is_file": self.is_file,
            "saved_file": self.saved_file
        }


@dataclass
class QRCodeFinding:
    data: str
    source_plane: str
    is_flag: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "data": self.data,
            "source_plane": self.source_plane,
            "is_flag": self.is_flag
        }


@dataclass
class AnalysisEvent:
    stage: str
    message: str
    level: str = "info"  # "info", "success", "warning", "error"
    progress: int = 0    # 0 to 100
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "message": self.message,
            "level": self.level,
            "progress": self.progress,
            "timestamp": self.timestamp
        }


# Standard CTF Flag pattern used across the engine
FLAG_PATTERN = re.compile(
    r'(?:[A-Za-z0-9_]{0,15}CTF|FLAG|SECRET|PASS|KEY|SV|SiberVatan|hiCTF)\{[A-Za-z0-9_\-\+\=\!\?\.@#\$%^&*~]{3,100}\}',
    re.IGNORECASE
)


@dataclass
class AnalysisContext:
    file_path: str
    output_dir: str
    file_type: str = ""
    file_sha256: str = ""
    file_size: int = 0
    passphrase: Optional[str] = None
    zsteg_all: bool = False
    save_separate: bool = True

    # Collected findings
    flags: List[FlagFinding] = field(default_factory=list)
    extracted_files: List[ExtractedFile] = field(default_factory=list)
    decoded_findings: List[DecodedFinding] = field(default_factory=list)
    qr_findings: List[QRCodeFinding] = field(default_factory=list)
    events: List[AnalysisEvent] = field(default_factory=list)
    reports_generated: Dict[str, str] = field(default_factory=dict)
    stats: Dict[str, Any] = field(default_factory=dict)
    gps_info: Optional[Dict[str, Any]] = None
    timeline: List[Dict[str, Any]] = field(default_factory=list)

    # Event subscribers / callbacks: fn(event: AnalysisEvent)
    event_listeners: List[Callable[[AnalysisEvent], None]] = field(default_factory=list)

    def emit(self, stage: str, message: str, level: str = "info", progress: int = 0):
        ev = AnalysisEvent(stage=stage, message=message, level=level, progress=progress)
        self.events.append(ev)
        for listener in self.event_listeners:
            try:
                listener(ev)
            except Exception:
                pass

    def add_flag(self, flag: str, source: str, context: str = ""):
        # Check duplicate
        for existing in self.flags:
            if existing.flag == flag and existing.source == source:
                return
        ff = FlagFinding(flag=flag, source=source, context=context)
        self.flags.append(ff)
        self.emit(
            stage="flag_found",
            message=f"🚩 BAYRAK BULUNDU [{source}]: {flag}",
            level="success"
        )

    def search_flags_in_text(self, source: str, text: str) -> List[str]:
        if not text:
            return []
        found = []
        for m in FLAG_PATTERN.finditer(text):
            flag = m.group(0)
            start = max(0, m.start() - 30)
            end = min(len(text), m.end() + 30)
            ctx_snippet = text[start:end].replace('\n', ' ').strip()
            self.add_flag(flag=flag, source=source, context=ctx_snippet)
            found.append(flag)
        return found

    def add_extracted_file(self, file_path: str, source: str, category: str = "file") -> Optional[ExtractedFile]:
        if not os.path.isfile(file_path):
            return None
        # Relative path within output_dir if possible
        try:
            rel = os.path.relpath(file_path, self.output_dir)
        except ValueError:
            rel = os.path.basename(file_path)

        for ef in self.extracted_files:
            if ef.path == rel:
                return ef

        sz = os.path.getsize(file_path)
        ext = os.path.splitext(file_path)[1].lower()
        if ext in [".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp"]:
            cat = "image"
        elif ext in [".zip", ".tar", ".gz", ".7z", ".rar"]:
            cat = "archive"
        elif ext in [".wav", ".mp3", ".ogg", ".flac"]:
            cat = "audio"
        elif ext in [".txt", ".log", ".json", ".xml", ".csv"]:
            cat = "text"
        else:
            cat = category

        item = ExtractedFile(
            path=rel,
            name=os.path.basename(file_path),
            size_bytes=sz,
            source=source,
            category=cat,
            preview_url=f"/reports/{os.path.basename(self.output_dir)}/{rel.replace(chr(92), '/')}"
        )
        self.extracted_files.append(item)
        return item
