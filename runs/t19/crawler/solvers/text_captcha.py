"""Text / arithmetic CAPTCHA solver using local template matching OCR.

No network OCR service, no Tesseract: glyphs are segmented with a fixed ink
threshold, boxes merged by x-overlap, then each glyph is classified against
pre-rendered, rotated templates of the two fonts used by the generator.
"""
from __future__ import annotations

import io
import re
from functools import lru_cache

import numpy as np
from PIL import Image, ImageDraw, ImageFont
from scipy import ndimage

from .base import Challenge, ChallengeSolver, SolveResult, SolverContext, register_solver

FONT_PATHS = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
)
CHARSET = "0123456789+×=?"
INK_THRESHOLD = 145
TEMPLATE_SIZE = (26, 34)  # w, h
ROTATIONS = (-12, -6, 0, 6, 12)
SIZES = (40, 42, 44)


def _to_vec(arr: np.ndarray) -> np.ndarray:
    v = arr.astype(np.float32).reshape(-1)
    v = v - v.mean()
    n = float(np.linalg.norm(v))
    return v / n if n > 1e-6 else v


@lru_cache(maxsize=1)
def _templates() -> list[tuple[str, np.ndarray]]:
    """Render every (char, font, size, rotation) template exactly once."""
    out: list[tuple[str, np.ndarray]] = []
    for ch in CHARSET:
        for path in FONT_PATHS:
            for size in SIZES:
                font = ImageFont.truetype(path, size)
                for angle in ROTATIONS:
                    tile = Image.new("L", (120, 120), 0)
                    d = ImageDraw.Draw(tile)
                    d.text((60, 60), ch, font=font, fill=255, anchor="mm")
                    tile = tile.rotate(angle, resample=Image.BICUBIC, expand=True)
                    arr = np.asarray(tile)
                    ys, xs = np.nonzero(arr > 64)
                    if len(xs) == 0:
                        continue
                    crop = arr[ys.min() : ys.max() + 1, xs.min() : xs.max() + 1]
                    im = Image.fromarray(crop, "L").resize(TEMPLATE_SIZE, Image.BILINEAR)
                    out.append((ch, _to_vec(np.asarray(im) / 255.0)))
    return out


def _components(mask: np.ndarray) -> list[tuple[int, int, int, int]]:
    lbl, n = ndimage.label(mask, structure=np.ones((3, 3)))
    boxes = []
    for idx, sl in enumerate(ndimage.find_objects(lbl), start=1):
        if sl is None:
            continue
        y0, y1 = sl[0].start, sl[0].stop
        x0, x1 = sl[1].start, sl[1].stop
        h, w = y1 - y0, x1 - x0
        area = int((lbl[sl] == idx).sum())
        if h < 16 or w < 2 or area < 30:
            continue
        boxes.append((x0, y0, x1, y1))
    return boxes


def _merge_boxes(boxes: list[tuple[int, int, int, int]]) -> list[tuple[int, int, int, int]]:
    """Merge glyph fragments that overlap horizontally ('=' bars, split strokes)."""
    boxes = sorted(boxes)
    merged: list[list[int]] = []
    for b in boxes:
        placed = False
        for m in merged:
            ox = min(m[2], b[2]) - max(m[0], b[0])
            if ox >= 2:  # same column
                m[0] = min(m[0], b[0])
                m[1] = min(m[1], b[1])
                m[2] = max(m[2], b[2])
                m[3] = max(m[3], b[3])
                placed = True
                break
        if not placed:
            merged.append(list(b))
    return [tuple(m) for m in merged]


def recognize(png: bytes) -> tuple[str, float, dict]:
    img = Image.open(io.BytesIO(png)).convert("L")
    gray = np.asarray(img)
    mask = gray < INK_THRESHOLD

    # Drop speckles (tiny 8-connected blobs) before segmentation.
    lbl, n = ndimage.label(mask, structure=np.ones((3, 3)))
    clean = np.zeros_like(mask)
    for idx in range(1, n + 1):
        comp = lbl == idx
        if int(comp.sum()) >= 25:
            clean |= comp
    mask = clean

    boxes = _merge_boxes(_components(mask))
    boxes.sort(key=lambda b: b[0])
    if not boxes:
        return "", 0.0, {"boxes": [], "reason": "no_ink"}

    templates = _templates()
    chars: list[str] = []
    scores: list[float] = []
    boxes_debug = []
    for x0, y0, x1, y1 in boxes:
        pad = 2
        sub = mask[max(0, y0 - pad) : y1 + pad, max(0, x0 - pad) : x1 + pad]
        ys, xs = np.nonzero(sub)
        if len(xs) == 0:
            continue
        sub = sub[ys.min() : ys.max() + 1, xs.min() : xs.max() + 1]
        glyph = Image.fromarray((sub * 255).astype(np.uint8), "L").resize(
            TEMPLATE_SIZE, Image.BILINEAR
        )
        vec = _to_vec(np.asarray(glyph) / 255.0)
        best_ch, best_score, second = "?", -1.0, -1.0
        for ch, tvec in templates:
            s = float(vec @ tvec)
            if s > best_score:
                second = best_score
                best_score = s
                best_ch = ch
            elif s > second:
                second = s
        chars.append(best_ch)
        scores.append(best_score)
        boxes_debug.append(
            {"box": [int(x0), int(y0), int(x1), int(y1)], "char": best_ch,
             "score": round(best_score, 3), "margin": round(best_score - second, 3)}
        )

    text = "".join(chars)
    confidence = float(np.mean(scores)) if scores else 0.0
    return text, confidence, {"boxes": boxes_debug, "text": text}


_SAFE_OPS = {"+": lambda a, b: a + b, "*": lambda a, b: a * b}


def parse_and_solve(text: str) -> tuple[str | None, dict]:
    # Tolerate common OCR confusions around the operator.
    norm = text.replace("×", "*").replace("x", "*").replace("X", "*").replace("=", "")
    m = re.search(r"(\d)\s*([+*])\s*(\d)", norm)
    if not m:
        return None, {"reason": "unparsable", "normalized": norm}
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    return str(_SAFE_OPS[op](a, b)), {"normalized": norm, "a": a, "op": op, "b": b}


@register_solver
class TextCaptchaSolver(ChallengeSolver):
    kind = "text"
    name = "local-template-ocr"

    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        url = challenge.data.get("image_url")
        if not url:
            return SolveResult(False, solver=self.name, detail={"reason": "no_image_url"})
        png = ctx.fetch_bytes(url, referer=challenge.page_url)
        artifact = ctx.next_artifact("captcha_text", "png")
        with open(artifact, "wb") as fh:
            fh.write(png)
        text, confidence, dbg = recognize(png)
        answer, parsed = parse_and_solve(text)
        detail = {"ocr_text": text, "ocr": dbg, "parsed": parsed}
        if answer is None or confidence < 0.30:
            return SolveResult(
                False, confidence=confidence, solver=self.name, detail={**detail, "reason": "low_confidence"},
                artifact=artifact,
            )
        return SolveResult(
            True, answer=answer, confidence=confidence, solver=self.name, detail=detail, artifact=artifact
        )
