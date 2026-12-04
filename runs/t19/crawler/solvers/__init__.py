"""Solver package: importing it registers every built-in solver."""
from .base import (  # noqa: F401
    Challenge,
    ChallengeSolver,
    SolveResult,
    SolverContext,
    available,
    get_solver,
    load_plugin,
    register_solver,
)
from . import captcha_service  # noqa: F401
from . import js_challenge  # noqa: F401
from . import slider  # noqa: F401
from . import text_captcha  # noqa: F401

__all__ = [
    "Challenge",
    "ChallengeSolver",
    "SolveResult",
    "SolverContext",
    "available",
    "get_solver",
    "load_plugin",
    "register_solver",
]
