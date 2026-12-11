"""OCR for simple arithmetic CAPTCHAs (local, no external service)."""
from __future__ import annotations

import io
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

import numpy as np
from PIL import Image, ImageFilter, ImageOps

try:  # optional: local tesseract
    import pytesseract
    _HAS_TESS = True
except Exception:  # pragma: no cover
    pytesseract = None
    _HAS_TESS = False

from .geometry import otsu_threshold

_WHITELIST = "0123456789+-=/xX×"
_OPS = "+-*/"


@dataclass
class ArithmeticResult:
    answer: int
    a: int
    op: str
    b: int
    expression: str
    raw: str
    source: str = "local-ocr"


def _binarize(img: Image.Image, threshold: Optional[int] = None, block: int = 3) -> Image.Image:
    g = ImageOps.grayscale(img)
    arr = np.asarray(g).astype(np.uint8)
    if threshold is None:
        thr = otsu_threshold(arr)
    else:
        # High-contrast CAPTCHAs: a fixed threshold stops light-gray decoy
        # lines/noise from being promoted to "ink" by Otsu.
        thr = min(int(threshold), otsu_threshold(arr) + 10)
    out = np.where(arr < thr, 0, 255).astype(np.uint8)
    # If the image is mostly dark, assume light-on-dark and invert.
    if float((out == 0).mean()) > 0.75:
        out = 255 - out
    res = Image.fromarray(out, mode="L")
    if block > 1:
        res = res.filter(ImageFilter.MedianFilter(block))
    return res


def preprocess(img: Image.Image, scale: int = 3, threshold: Optional[int] = None) -> Image.Image:
    img = ImageOps.grayscale(img)
    if scale != 1:
        img = img.resize((img.width * scale, img.height * scale), Image.LANCZOS)
    bw = _binarize(img, threshold=threshold)
    # pad so tesseract does not clip edge glyphs
    padded = Image.new("L", (bw.width + 40, bw.height + 40), 255)
    padded.paste(bw, (20, 20))
    return padded


def _tess(image: Image.Image, psm: int, whitelist: str = _WHITELIST) -> str:
    if not _HAS_TESS:
        return ""
    try:
        return pytesseract.image_to_string(
            image,
            config=f"--psm {psm} -c tessedit_char_whitelist={whitelist}",
        )
    except Exception:
        return ""


def _normalize(text: str) -> str:
    t = text.replace("−", "-").replace("–", "-").replace("—", "-")
    t = t.replace("×", "*").replace("x", "*").replace("X", "*")
    t = re.sub(r"\s+", "", t)
    t = re.sub(r"[^0-9+\-*/=]", "", t)
    return t


def parse_expression(text: str) -> Optional[Tuple[int, str, int]]:
    t = _normalize(text)
    m = re.search(r"(\d+)\s*([+\-*/])\s*(\d+)", t)
    if not m:
        return None
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if op == "/" and b == 0:
        return None
    return a, op, b


def evaluate(a: int, op: str, b: int) -> Optional[int]:
    try:
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            if b == 0 or a % b != 0:
                return None
            return a // b
    except Exception:
        return None
    return None


def ocr_arithmetic(src) -> Optional[ArithmeticResult]:
    """Best-effort: OCR an image like ``7 + 4 = ?`` and compute the result.

    Several binarisation/scale/PSM variants are voted on; a single variant
    often misreads one glyph, while the majority is stable on clean CAPTCHAs.
    """
    if isinstance(src, (bytes, bytearray)):
        img = Image.open(io.BytesIO(src))
    elif isinstance(src, Image.Image):
        img = src
    else:
        img = Image.open(src)

    from collections import Counter

    votes: Counter = Counter()
    samples = {}
    for scale in (2, 3):
        for threshold in (140, 180, None):
            for psm in (7, 6):
                prep = preprocess(img, scale, threshold)
                txt = _tess(prep, psm)
                parsed = parse_expression(txt)
                if not parsed:
                    continue
                a, op, b = parsed
                if a > 999 or b > 999 or evaluate(a, op, b) is None:
                    continue
                key = (a, op, b)
                votes[key] += 1
                samples.setdefault(key, txt.strip())

    if not votes:
        return None
    (a, op, b), count = votes.most_common(1)[0]
    ans = evaluate(a, op, b)
    if ans is None:
        return None
    return ArithmeticResult(
        answer=ans, a=a, op=op, b=b,
        expression=f"{a} {op} {b}",
        raw=samples.get((a, op, b), ""),
        source=f"local-ocr(votes={count})",
    )


def ocr_text(src, psm: int = 7) -> str:
    if isinstance(src, (bytes, bytearray)):
        img = Image.open(io.BytesIO(src))
    elif isinstance(src, Image.Image):
        img = src
    else:
        img = Image.open(src)
    return _tess(preprocess(img), psm).strip()


def ocr_digits(src) -> str:
    if isinstance(src, (bytes, bytearray)):
        img = Image.open(io.BytesIO(src))
    elif isinstance(src, Image.Image):
        img = src
    else:
        img = Image.open(src)
    raw = _tess(preprocess(img), 7)
    return re.sub(r"\D", "", raw)
