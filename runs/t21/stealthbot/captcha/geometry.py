"""Image-geometry primitives for grid CAPTCHAs.

No ML: segment the grid, measure ink density per cell, and optionally match a
template.  This is enough for the classic "select every tile containing X"
flow when the tiles are visually distinct, and it gives the OCR path a clean
crop to work with.
"""
from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

import numpy as np
from PIL import Image, ImageFilter, ImageOps


def load_image(src) -> Image.Image:
    if isinstance(src, Image.Image):
        return src
    if isinstance(src, (bytes, bytearray)):
        return Image.open(io.BytesIO(src))
    return Image.open(src)


def to_gray(src) -> Image.Image:
    img = load_image(src)
    if img.mode not in ("L", "RGB", "RGBA"):
        img = img.convert("RGB")
    return img.convert("L")


def otsu_threshold(gray: np.ndarray) -> int:
    """Otsu's method on a uint8 grayscale array."""
    hist = np.bincount(gray.ravel(), minlength=256).astype(np.float64)
    total = hist.sum()
    if total == 0:
        return 128
    omega = np.cumsum(hist)
    mu = np.cumsum(hist * np.arange(256))
    mu_t = mu[-1]
    denom = omega * (total - omega)
    denom[denom == 0] = 1e-12
    sigma_b = (mu_t * omega - mu) ** 2 / denom
    return int(np.argmax(sigma_b))


@dataclass
class Cell:
    index: int
    row: int
    col: int
    box: Tuple[int, int, int, int]   # x, y, w, h
    ink_ratio: float


def _cell_boxes(width: int, height: int, rows: int, cols: int,
                bbox: Optional[Tuple[int, int, int, int]] = None,
                gap: float = 0.02) -> List[Tuple[int, int, int, int]]:
    if bbox:
        x0, y0, w, h = bbox
    else:
        x0, y0, w, h = 0, 0, width, height
    boxes = []
    cw, ch = w / cols, h / rows
    for r in range(rows):
        for c in range(cols):
            gx = int(cw * gap)
            gy = int(ch * gap)
            x = int(x0 + c * cw) + gx
            y = int(y0 + r * ch) + gy
            ww = int(cw) - 2 * gx
            hh = int(ch) - 2 * gy
            boxes.append((x, y, max(1, ww), max(1, hh)))
    return boxes


def ink_mask(g: np.ndarray, invert: bool = False) -> np.ndarray:
    """Binary ink mask with a sane threshold.

    Otsu returns 255/252 on flat light backgrounds (antialiased white + one
    dark glyph), which marks the whole canvas as ink.  Clamp first, verify the
    resulting ink fraction, and auto-invert for light-on-dark images.
    """
    g = g.astype(np.uint8)
    otsu = otsu_threshold(g)
    candidates = []
    for t in (min(otsu, 200), 200, 160, 128, 96, otsu):
        if 0 < t < 255 and t not in candidates:
            candidates.append(t)
    for t in candidates:
        m = (g > t) if invert else (g < t)
        frac = float(m.mean())
        if invert:
            return m
        if frac <= 0.75:
            return m
        # Mostly "ink" at this threshold means the image is light-on-dark.
        inv = g > t
        if float(inv.mean()) <= 0.75:
            return inv
    t = min(otsu, 200) if otsu > 0 else 128
    return (g > t) if invert else (g < t)


def cell_ink_ratios(
    src,
    rows: int = 3,
    cols: int = 3,
    bbox: Optional[Tuple[int, int, int, int]] = None,
    invert: bool = False,
) -> List[float]:
    """Fraction of "ink" pixels in every cell."""
    g = np.asarray(to_gray(src))
    mask = ink_mask(g, invert=invert)
    h, w = g.shape
    ratios: List[float] = []
    for (x, y, ww, hh) in _cell_boxes(w, h, rows, cols, bbox):
        cell = mask[y:y + hh, x:x + ww]
        ratios.append(float(cell.mean()) if cell.size else 0.0)
    return ratios


def _kmeans_1d(values: np.ndarray, iters: int = 30) -> Tuple[float, float]:
    lo, hi = float(values.min()), float(values.max())
    if hi - lo < 1e-9:
        return lo, hi
    c0, c1 = lo, hi
    for _ in range(iters):
        mid = (c0 + c1) / 2.0
        a = values[values <= mid]
        b = values[values > mid]
        if a.size == 0 or b.size == 0:
            break
        n0, n1 = float(a.mean()), float(b.mean())
        if abs(n0 - c0) < 1e-6 and abs(n1 - c1) < 1e-6:
            break
        c0, c1 = n0, n1
    return c0, c1


def select_cells(
    ratios: Sequence[float],
    min_ink: float = 0.03,
    fallback_top: bool = True,
) -> List[int]:
    """Pick the high-ink cluster (e.g. the tiles that contain a shape)."""
    vals = np.asarray(list(ratios), dtype=np.float64)
    if vals.size == 0:
        return []
    if float(vals.max()) < min_ink:
        return []
    lo, hi = _kmeans_1d(vals)
    if hi - lo < 1e-6:
        # all cells look alike: fall back to anything clearly above floor
        picked = [int(i) for i, v in enumerate(vals) if v >= max(min_ink, float(vals.mean()))]
        if not picked and fallback_top:
            picked = [int(np.argmax(vals))]
        return picked
    thr = (lo + hi) / 2.0
    picked = [int(i) for i, v in enumerate(vals) if v >= thr and v >= min_ink]
    if not picked and fallback_top:
        picked = [int(np.argmax(vals))]
    return sorted(picked)


def select_cells_by_gap(ratios: Sequence[float], min_ink: float = 0.03) -> List[int]:
    """Alternative: split at the largest gap in sorted ink densities."""
    vals = np.asarray(list(ratios), dtype=np.float64)
    if vals.size == 0 or float(vals.max()) < min_ink:
        return []
    order = np.argsort(vals)[::-1]
    sorted_vals = vals[order]
    best_gap, best_k = 0.0, 0
    for k in range(1, len(sorted_vals)):
        gap = float(sorted_vals[k - 1] - sorted_vals[k])
        if gap > best_gap:
            best_gap, best_k = gap, k
    if best_gap <= 1e-6:
        return [int(np.argmax(vals))]
    return sorted(int(i) for i in order[:best_k])


def grid_cells(src, rows: int = 3, cols: int = 3,
               bbox: Optional[Tuple[int, int, int, int]] = None) -> List[Cell]:
    ratios = cell_ink_ratios(src, rows, cols, bbox)
    h, w = np.asarray(to_gray(src)).shape
    boxes = _cell_boxes(w, h, rows, cols, bbox)
    cells = []
    for i, (box, ratio) in enumerate(zip(boxes, ratios)):
        cells.append(Cell(index=i, row=i // cols, col=i % cols, box=box, ink_ratio=ratio))
    return cells


def save_debug_grid(src, out_path: str, rows: int = 3, cols: int = 3,
                    selected: Optional[Iterable[int]] = None) -> None:
    img = load_image(src).convert("RGB")
    from PIL import ImageDraw

    d = ImageDraw.Draw(img)
    cells = grid_cells(src, rows, cols)
    sel = set(selected or [])
    for cell in cells:
        x, y, w, h = cell.box
        color = (0, 200, 0) if cell.index in sel else (220, 0, 0)
        d.rectangle([x, y, x + w, y + h], outline=color, width=2)
        d.text((x + 4, y + 2), f"{cell.index}:{cell.ink_ratio:.2f}", fill=color)
    img.save(out_path)


def sharpen_for_ocr(img: Image.Image, scale: int = 3) -> Image.Image:
    img = ImageOps.grayscale(img)
    img = img.resize((img.width * scale, img.height * scale), Image.LANCZOS)
    img = img.filter(ImageFilter.MedianFilter(3))
    return img
