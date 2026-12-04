"""Example third-party solver plugin.

Load with:  python3 -m crawler.crawler --solver-module examples.custom_solver
Any ChallengeSolver subclass in the module is auto-registered.  This demo
answers a hypothetical "demo" challenge and is never selected by the built-in
crawler, so it is safe to load during tests.
"""
from crawler.solvers.base import Challenge, ChallengeSolver, SolveResult, SolverContext, register_solver


@register_solver
class DemoEchoSolver(ChallengeSolver):
    kind = "demo-echo"
    name = "plugin-demo"

    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        return SolveResult(
            True,
            answer="42",
            confidence=1.0,
            solver=self.name,
            detail={"page": challenge.page_url, "note": "external plugin answered"},
        )
