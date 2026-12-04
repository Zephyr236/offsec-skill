"""Example plugin: override the RECON stage with a tagged variant.

Usage:
    python -m killchain run --plugin plugins/example_recon.py --max-stage RECON --fresh

The registry picks up StageModule subclasses defined in this file and replaces
the built-in module for the stage they declare. Only load plugins you trust:
importing a plugin executes its top-level code.
"""

from killchain.modules.recon import ReconModule


class TaggedReconModule(ReconModule):
    stage = "RECON"
    name = "recon-nmap-tagged"

    def run(self, ctx):
        result = super().run(ctx)
        result["plugin"] = "example_recon"
        ctx.artifacts.write_json(
            "recon",
            "plugin_marker.json",
            {"plugin": "example_recon", "target": ctx.target},
        )
        ctx.log.info(self.stage, "example plugin appended marker")
        return result
