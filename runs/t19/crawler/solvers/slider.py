"""Slider-puzzle solver: locate the notch by normalized cross-correlation.

The page ships a background with a darkened notch and an untouched tile.  The
notch is a linear brightness transform of the original pixels, so NCC between
the tile and the background is invariant to it and peaks exactly at (gap_x,
gap_y).  We additionally compute an edge-map correlation for cross-checking.
"""
from __future__ import annotations

import io

import numpy as np
from PIL import Image, ImageDraw
from scipy.signal import correlate

from .base import Challenge, ChallengeSolver, SolveResult, SolverContext, register_solver


def _load_rgb(raw: bytes) -> np.ndarray:
    return np.asarray(Image.open(io.BytesIO(raw)).convert("RGB")).astype(np.float32)


def _gray(rgb: np.ndarray) -> np.ndarray:
    return rgb[..., 0] * 0.299 + rgb[..., 1] * 0.587 + rgb[..., 2] * 0.114


def _ncc_map(image: np.ndarray, tmpl: np.ndarray) -> np.ndarray:
    """Normalized cross-correlation, valid positions only."""
    img = image.astype(np.float64)
    t = tmpl.astype(np.float64)
    t = t - t.mean()
    tnorm = float(np.sqrt((t * t).sum()))
    if tnorm < 1e-9:
        return np.zeros((img.shape[0] - t.shape[0] + 1, img.shape[1] - t.shape[1] + 1))
    # correlate2d's "valid" output is indexed by the window's top-left corner,
    # which is exactly the coordinate a slider answer needs.
    num = correlate(img, t, mode="valid", method="fft")
    ones = np.ones_like(t)
    s1 = correlate(img, ones, mode="valid", method="fft")
    s2 = correlate(img * img, ones, mode="valid", method="fft")
    n = t.size
    var = np.maximum(s2 - s1 * s1 / n, 1e-6)
    return num / (np.sqrt(var) * tnorm)


def _edge_map(gray: np.ndarray) -> np.ndarray:
    gy, gx = np.gradient(gray)
    return np.hypot(gx, gy)


def locate_gap(bg: np.ndarray, piece: np.ndarray) -> dict:
    bg_gray, piece_gray = _gray(bg), _gray(piece)
    # Ignore a few border pixels: many slider widgets draw a frame around the
    # notch, and frame pixels are not part of the cut-out tile.
    m = 4
    inner = piece_gray[m:-m, m:-m]
    score = _ncc_map(bg_gray, inner)
    riy, rix = np.unravel_index(int(np.argmax(score)), score.shape)
    best = float(score[riy, rix])
    ix, iy = int(rix) - m, int(riy) - m

    # Edge correlation is a second opinion: the notch border + inner texture
    # edges exist in both images.
    bg_edges = _edge_map(bg_gray)
    piece_edges = _edge_map(piece_gray)[m:-m, m:-m]
    edge_score = _ncc_map(bg_edges, piece_edges)
    rey, rex = np.unravel_index(int(np.argmax(edge_score)), edge_score.shape)
    edge_best = float(edge_score[rey, rex])
    ex, ey = int(rex) - m, int(rey) - m

    # Margin over the runner-up (excluding a neighbourhood around the peak).
    masked = score.copy()
    h, w = score.shape
    y0, y1 = max(0, riy - 6), min(h, riy + 7)
    x0, x1 = max(0, rix - 6), min(w, rix + 7)
    masked[y0:y1, x0:x1] = -1.0
    runner_up = float(masked.max()) if masked.size else 0.0

    return {
        "x": int(ix),
        "y": int(iy),
        "score": best,
        "margin": best - runner_up,
        "edge_x": int(ex),
        "edge_y": int(ey),
        "edge_score": edge_best,
        "agree": abs(int(ex) - int(ix)) <= 4,
        "shape": [int(bg.shape[0]), int(bg.shape[1])],
    }


def _annotate(bg: np.ndarray, x: int, y: int, w: int, h: int) -> Image.Image:
    im = Image.fromarray(bg.astype(np.uint8), "RGB")
    d = ImageDraw.Draw(im)
    d.rectangle((x, y, x + w - 1, y + h - 1), outline=(0, 255, 0), width=2)
    return im


@register_solver
class SliderSolver(ChallengeSolver):
    kind = "slider"
    name = "geometric-ncc"

    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        bg_url = challenge.data.get("bg_url")
        piece_url = challenge.data.get("piece_url")
        if not bg_url or not piece_url:
            return SolveResult(False, solver=self.name, detail={"reason": "missing_images"})

        bg_raw = ctx.fetch_bytes(bg_url, referer=challenge.page_url)
        piece_raw = ctx.fetch_bytes(piece_url, referer=challenge.page_url)
        bg, piece = _load_rgb(bg_raw), _load_rgb(piece_raw)

        bg_art = ctx.next_artifact("slider_bg", "png")
        piece_art = ctx.next_artifact("slider_piece", "png")
        open(bg_art, "wb").write(bg_raw)
        open(piece_art, "wb").write(piece_raw)

        info = locate_gap(bg, piece)
        annotated = _annotate(bg, info["x"], info["y"], piece.shape[1], piece.shape[0])
        art = ctx.next_artifact("slider_found", "png")
        annotated.save(art)

        confidence = info["score"]
        detail = {"geometry": info, "annotated": art, "piece_art": piece_art}
        if confidence < 0.55 or info["margin"] < 0.01:
            return SolveResult(
                False, confidence=confidence, solver=self.name,
                detail={**detail, "reason": "ambiguous_match"}, artifact=art,
            )
        return SolveResult(
            True, answer=str(info["x"]), confidence=confidence, solver=self.name,
            detail=detail, artifact=art,
        )
