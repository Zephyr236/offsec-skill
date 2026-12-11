"""Solver chain: local OCR / geometry -> platform API -> human fallback."""
from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from PIL import Image

from .geometry import cell_ink_ratios, select_cells, select_cells_by_gap, to_gray
from .ocr import ArithmeticResult, ocr_arithmetic, ocr_text
from .platform_hook import CaptchaPlatform, PlatformResult


@dataclass
class SolveOutcome:
    ok: bool
    value: Any = None
    source: str = "none"
    detail: Dict[str, Any] = field(default_factory=dict)


class CaptchaSolver:
    def __init__(
        self,
        platform: Optional[CaptchaPlatform] = None,
        enable_local: bool = True,
        instructions: str = "",
    ):
        self.platform = platform
        self.enable_local = enable_local
        self.instructions = instructions

    # ---- arithmetic ------------------------------------------------------
    def solve_arithmetic(self, image: bytes) -> SolveOutcome:
        if self.enable_local:
            try:
                res: Optional[ArithmeticResult] = ocr_arithmetic(image)
                if res is not None:
                    return SolveOutcome(
                        ok=True, value=str(res.answer), source="local-ocr",
                        detail={"expression": res.expression, "raw": res.raw},
                    )
            except Exception as e:
                detail = {"error": f"{type(e).__name__}: {e}"}
            else:
                detail = {}
        else:
            detail = {"local": "disabled"}

        if self.platform and self.platform.enabled:
            r: PlatformResult = self.platform.solve_image(
                image, kind="arith", meta={"instructions": self.instructions or "solve the arithmetic captcha"}
            )
            if r.ok and r.text is not None:
                return SolveOutcome(ok=True, value=r.text.strip(), source="platform",
                                    detail={"platform": self.platform.name})
            return SolveOutcome(ok=False, source="platform", detail={"error": r.error})
        return SolveOutcome(ok=False, source="local-ocr", detail=detail)

    # ---- grid ------------------------------------------------------------
    def solve_grid(self, image: bytes, rows: int = 3, cols: int = 3,
                   method: str = "kmeans") -> SolveOutcome:
        try:
            ratios = cell_ink_ratios(image, rows=rows, cols=cols)
            if method == "gap":
                idx = select_cells_by_gap(ratios)
            else:
                idx = select_cells(ratios)
            return SolveOutcome(
                ok=bool(idx), value=idx, source="local-geometry",
                detail={"ratios": [round(r, 4) for r in ratios], "method": method},
            )
        except Exception as e:
            return SolveOutcome(ok=False, source="local-geometry",
                                detail={"error": f"{type(e).__name__}: {e}"})

    # ---- generic ---------------------------------------------------------
    def solve_image_text(self, image: bytes, instructions: str = "") -> SolveOutcome:
        if self.enable_local:
            try:
                txt = ocr_text(image)
                if txt:
                    return SolveOutcome(ok=True, value=txt, source="local-ocr")
            except Exception:
                pass
        if self.platform and self.platform.enabled:
            r = self.platform.solve_image(image, kind="text",
                                          meta={"instructions": instructions or self.instructions})
            if r.ok:
                return SolveOutcome(ok=True, value=(r.text or "").strip(), source="platform")
        return SolveOutcome(ok=False, source="none")

    def classify_tiles(self, image: bytes, rows: int, cols: int,
                       target_hint: str = "") -> SolveOutcome:
        """Classify every tile against an instruction.

        Local implementation is geometry-only (ink density); semantic matching
        (e.g. ``traffic lights``) is delegated to the platform hook, which is
        where a human/ML classifier lives in practice.
        """
        geo = self.solve_grid(image, rows, cols)
        if geo.ok:
            return geo
        if self.platform and self.platform.enabled:
            r = self.platform.solve_image(image, kind="grid",
                                          meta={"instructions": target_hint})
            if r.ok and r.text:
                try:
                    idx = [int(x) for x in r.text.replace(" ", "").split(",") if x != ""]
                    return SolveOutcome(ok=True, value=idx, source="platform")
                except Exception:
                    pass
        return SolveOutcome(ok=False, source="none")
