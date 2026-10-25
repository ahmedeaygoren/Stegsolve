"""Image Combiner / Differencing Lab (XOR, OR, AND, ADD, SUB, ABS_DIFF)."""

import cv2
import numpy as np
from PIL import Image


def combine_images(
    image_a_path: str,
    image_b_path: str,
    operation: str,
    output_path: str
) -> str:
    """Combines two images using bitwise or arithmetic operations."""
    img_a = cv2.imread(image_a_path)
    img_b = cv2.imread(image_b_path)

    if img_a is None:
        raise ValueError(f"Görsel A okunamadı: {image_a_path}")
    if img_b is None:
        raise ValueError(f"Görsel B okunamadı: {image_b_path}")

    # Resize image B to match image A if dimensions differ
    ha, wa = img_a.shape[:2]
    hb, wb = img_b.shape[:2]
    if (ha, wa) != (hb, wb):
        img_b = cv2.resize(img_b, (wa, ha), interpolation=cv2.INTER_LINEAR)

    op = operation.upper().strip()
    if op == "XOR":
        result = cv2.bitwise_xor(img_a, img_b)
    elif op == "OR":
        result = cv2.bitwise_or(img_a, img_b)
    elif op == "AND":
        result = cv2.bitwise_and(img_a, img_b)
    elif op == "ADD":
        result = cv2.add(img_a, img_b)
    elif op == "SUB":
        result = cv2.subtract(img_a, img_b)
    elif op in ("DIFF", "ABS_DIFF"):
        result = cv2.absdiff(img_a, img_b)
    else:
        raise ValueError(f"Bilinmeyen işlem: {operation}. Geçerli işlemler: XOR, OR, AND, ADD, SUB, ABS_DIFF")

    cv2.imwrite(output_path, result)
    return output_path
