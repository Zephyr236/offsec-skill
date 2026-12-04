"""Server-side generators for the mock target's challenges (test fixture)."""
from __future__ import annotations

import io
import math
import random

import numpy as np
from PIL import Image, ImageDraw, ImageFont

SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
SERIF = "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf"
FONT_PATHS = (SANS, SERIF)

TEXT_W, TEXT_H = 280, 90
GLYPH_SIZE = 42
GLYPH_STEP = 44
GLYPH_START_X = 32
GLYPH_CENTER_Y = 46


def _font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def _background(rng: random.Random, w: int, h: int, top=(232, 237, 243), bottom=(248, 250, 252)) -> Image.Image:
    arr = np.zeros((h, w, 3), dtype=np.float32)
    for y in range(h):
        t = y / max(1, h - 1)
        arr[y, :, :] = np.array(top) * (1 - t) + np.array(bottom) * t
    noise = np.random.default_rng(rng.randrange(1 << 31)).normal(0, 3.0, (h, w, 1))
    arr = np.clip(arr + noise, 0, 255).astype(np.uint8)
    img = Image.fromarray(arr, "RGB")
    draw = ImageDraw.Draw(img)

    # A few light interference lines.  They stay above the ink threshold used
    # by the solver, so they add noise but do not destroy glyph topology.
    for _ in range(3):
        color = tuple(rng.randint(158, 205) for _ in range(3))
        amp = rng.uniform(4, 14)
        phase = rng.uniform(0, math.tau)
        freq = rng.uniform(1.2, 2.6)
        pts = [
            (x, int(h * 0.55 + amp * math.sin(freq * math.tau * x / w + phase) + rng.uniform(-2, 2)))
            for x in range(0, w + 1, 4)
        ]
        draw.line(pts, fill=color, width=rng.choice((1, 2)))

    # Speckle noise (small, so connected-component filtering removes it).
    for _ in range(180):
        x, y = rng.randrange(w), rng.randrange(h)
        c = rng.randint(165, 220)
        draw.ellipse((x, y, x + rng.choice((1, 2)), y + rng.choice((1, 2))), fill=(c, c, c))
    return img


def _draw_text_layer(rng: random.Random, expr: str) -> Image.Image:
    layer = Image.new("RGBA", (TEXT_W, TEXT_H), (0, 0, 0, 0))
    for i, ch in enumerate(expr):
        font_path = rng.choice(FONT_PATHS)
        size = GLYPH_SIZE + rng.choice((-2, 0, 0, 2))
        font = _font(font_path, size)
        tile = Image.new("RGBA", (110, 110), (0, 0, 0, 0))
        d = ImageDraw.Draw(tile)
        shade = rng.randint(20, 95)
        color = (shade, shade, min(255, shade + rng.randint(0, 25)), 255)
        d.text((55, 55), ch, font=font, fill=color, anchor="mm")
        angle = rng.uniform(-14, 14)
        tile = tile.rotate(angle, resample=Image.BICUBIC, expand=True)
        cx = GLYPH_START_X + i * GLYPH_STEP + rng.uniform(-3, 3)
        cy = GLYPH_CENTER_Y + rng.uniform(-6, 6)
        layer.alpha_composite(tile, (int(cx - tile.width / 2), int(cy - tile.height / 2)))
    return layer


def generate_text_captcha(seed: int | None = None) -> dict:
    """Return expr, answer, png bytes and per-glyph metadata (metadata is for
    the test harness only; the served page never contains it)."""
    rng = random.Random(seed)
    a = rng.randint(1, 9)
    b = rng.randint(1, 9)
    op = rng.choice("+×")
    answer = a + b if op == "+" else a * b
    expr = f"{a}{op}{b}=?"

    img = _background(rng, TEXT_W, TEXT_H)
    img = Image.alpha_composite(img.convert("RGBA"), _draw_text_layer(rng, expr))
    img = img.convert("RGB")

    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return {
        "expr": expr,
        "answer": str(answer),
        "png": buf.getvalue(),
        "image": img,
        "width": TEXT_W,
        "height": TEXT_H,
    }


# ---------------------------------------------------------------------------
# Slider puzzle
# ---------------------------------------------------------------------------
SLIDER_W, SLIDER_H = 340, 180
PIECE_W, PIECE_H = 52, 52


def generate_slider(seed: int | None = None) -> dict:
    rng = np.random.default_rng(seed)
    # Smooth multi-scale texture: low-frequency blobs + per-pixel grain.  The
    # grain makes the exact cut-out tile match its original pixels much more
    # strongly than any other location, which is what the geometric solver uses.
    small = rng.random((7, 12, 3))
    small_img = Image.fromarray((small * 255).astype(np.uint8), "RGB").resize(
        (SLIDER_W, SLIDER_H), Image.BICUBIC
    )
    arr = np.asarray(small_img).astype(np.float32)
    grain = rng.normal(0, 10.0, (SLIDER_H, SLIDER_W, 1))
    arr = np.clip(arr * 0.75 + 55 + grain, 0, 255)
    # Gentle vignette so edges are not flat.
    yy, xx = np.mgrid[0:SLIDER_H, 0:SLIDER_W]
    vign = 1.0 - 0.25 * (((xx - SLIDER_W / 2) ** 2 / (SLIDER_W ** 2)) + ((yy - SLIDER_H / 2) ** 2 / (SLIDER_H ** 2)))
    arr = np.clip(arr * vign[..., None], 0, 255).astype(np.uint8)

    gap_x = int(rng.integers(35, SLIDER_W - PIECE_W - 25))
    gap_y = int(rng.integers(18, SLIDER_H - PIECE_H - 18))

    piece = arr[gap_y : gap_y + PIECE_H, gap_x : gap_x + PIECE_W].copy()
    piece_img = Image.fromarray(piece, "RGB")

    # Carve the notch: darken the tile and add a thin border.  The darkening is
    # a linear transform, so NCC against the untouched piece still peaks here.
    bg = arr.astype(np.float32)
    bg[gap_y : gap_y + PIECE_H, gap_x : gap_x + PIECE_W] = (
        bg[gap_y : gap_y + PIECE_H, gap_x : gap_x + PIECE_W] * 0.38 + 18
    )
    bg_img = Image.fromarray(np.clip(bg, 0, 255).astype(np.uint8), "RGB")
    draw = ImageDraw.Draw(bg_img)
    # Border sits just outside the tile so the tile's pixels remain a clean
    # linear transform of the piece (real sliders often draw it that way).
    draw.rectangle(
        (gap_x - 2, gap_y - 2, gap_x + PIECE_W + 1, gap_y + PIECE_H + 1),
        outline=(245, 245, 245),
        width=1,
    )

    def png(im: Image.Image) -> bytes:
        b = io.BytesIO()
        im.save(b, format="PNG", optimize=True)
        return b.getvalue()

    return {
        "bg_png": png(bg_img),
        "piece_png": png(piece_img),
        "bg_image": bg_img,
        "piece_image": piece_img,
        "gap_x": gap_x,
        "gap_y": gap_y,
        "piece_w": PIECE_W,
        "piece_h": PIECE_H,
        "width": SLIDER_W,
        "height": SLIDER_H,
    }
