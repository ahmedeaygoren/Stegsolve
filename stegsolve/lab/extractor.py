"""Interactive Custom Data Extractor for manual CTF steganography extraction."""

import numpy as np
from PIL import Image
from typing import List, Dict, Any
import base64


def extract_custom_data(
    image_path: str,
    channels: List[str] = ["R", "G", "B"],
    bits: List[int] = [0],
    order: str = "row_first",
    bit_order: str = "msb_first",
    step: int = 1,
    offset: int = 0,
    max_bytes: int = 16384
) -> Dict[str, Any]:
    """Extracts raw bits from arbitrary image channels and bit planes."""
    with Image.open(image_path) as img:
        has_alpha = img.mode in ("RGBA", "LA")
        if has_alpha:
            arr = np.array(img.convert("RGBA"), dtype=np.uint8)
        else:
            arr = np.array(img.convert("RGB"), dtype=np.uint8)

    h, w, c = arr.shape
    channel_map = {"R": 0, "G": 1, "B": 2, "A": 3}
    active_channels = [channel_map[ch] for ch in channels if ch in channel_map and channel_map[ch] < c]

    if not active_channels:
        active_channels = [0]

    # Order pixels
    if order == "column_first":
        # Transpose (w, h, c)
        arr = np.transpose(arr, (1, 0, 2))

    # Apply step and offset
    sampled = arr[::1, offset::step, :]
    sh, sw, _ = sampled.shape

    extracted_bits = []
    # Collect bits according to channels and bit levels
    for b in bits:
        for ch in active_channels:
            ch_data = sampled[:, :, ch].flatten()
            plane_bit = (ch_data >> b) & 1
            extracted_bits.append(plane_bit)

    if not extracted_bits:
        return {"ascii": "", "hex": "", "base64": "", "total_bytes": 0}

    # Interleave bits along column
    # shape: (n_planes, n_pixels) -> transpose to (n_pixels, n_planes)
    bit_matrix = np.vstack(extracted_bits).T.flatten()

    # Limit to max_bytes * 8
    target_bits_len = min(len(bit_matrix), max_bytes * 8)
    target_bits_len = (target_bits_len // 8) * 8
    if target_bits_len == 0:
        return {"ascii": "", "hex": "", "base64": "", "total_bytes": 0}

    bit_chunks = bit_matrix[:target_bits_len].reshape(-1, 8)

    if bit_order == "msb_first":
        weights = 2 ** np.arange(7, -1, -1, dtype=np.uint8)
    else:
        weights = 2 ** np.arange(8, dtype=np.uint8)

    byte_array = np.dot(bit_chunks, weights).tobytes()

    # Generate ASCII, Hex, and Base64 previews
    ascii_chars = [chr(b) if 32 <= b <= 126 or b in (10, 13, 9) else "." for b in byte_array[:1024]]
    ascii_preview = "".join(ascii_chars)
    hex_preview = " ".join(f"{b:02X}" for b in byte_array[:512])
    b64_preview = base64.b64encode(byte_array[:2048]).decode("ascii")

    return {
        "ascii_preview": ascii_preview,
        "hex_preview": hex_preview,
        "base64_preview": b64_preview,
        "total_bytes": len(byte_array),
        "raw_bytes": byte_array
    }
