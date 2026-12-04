"""Module registry: built-ins, config overrides and --plugin files."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path

from .errors import ConfigError
from .modules.base import StageModule
from .state import STAGES

DEFAULT_MODULES = {
    "RECON": "killchain.modules.recon:ReconModule",
    "INITIAL_ACCESS": "killchain.modules.initial_access:InitialAccessModule",
    "PERSISTENCE": "killchain.modules.persistence:PersistenceModule",
    "LATERAL": "killchain.modules.lateral:LateralModule",
    "EXFIL": "killchain.modules.exfil:ExfilModule",
}


def load_dotted(dotted: str):
    if ":" not in dotted:
        raise ConfigError(f"module reference must be 'package.module:Class', got {dotted!r}")
    module_name, class_name = dotted.split(":", 1)
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise ConfigError(f"cannot import module {module_name!r}: {exc}") from exc
    try:
        return getattr(module, class_name)
    except AttributeError as exc:
        raise ConfigError(f"{module_name!r} has no attribute {class_name!r}") from exc


def load_plugin_file(path):
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise ConfigError(f"plugin file not found: {p}")
    name = f"killchain_plugin_{p.stem}_{abs(hash(str(p)))}"
    spec = importlib.util.spec_from_file_location(name, p)
    if spec is None or spec.loader is None:
        raise ConfigError(f"cannot load plugin: {p}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ConfigError(f"plugin {p} raised on import: {type(exc).__name__}: {exc}") from exc
    return module


def build_registry(cfg: dict, base_dir, plugin_files=()) -> dict:
    mapping = dict(DEFAULT_MODULES)
    for key, value in (cfg.get("modules") or {}).items():
        stage = str(key).upper()
        if stage not in STAGES:
            raise ConfigError(f"unknown stage in modules config: {key!r}")
        mapping[stage] = value

    registry = {}
    for stage in STAGES:
        cls = load_dotted(mapping[stage])
        if not isinstance(cls, type) or not issubclass(cls, StageModule):
            raise ConfigError(f"{mapping[stage]!r} is not a StageModule subclass")
        instance = cls(cfg.get(stage.lower(), {}) or {}, base_dir)
        if getattr(instance, "stage", None) != stage:
            raise ConfigError(
                f"{mapping[stage]!r} declares stage {getattr(instance, 'stage', None)!r}, expected {stage}"
            )
        instance.validate()
        registry[stage] = instance

    for plugin in plugin_files:
        module = load_plugin_file(plugin)
        found = 0
        for obj in vars(module).values():
            if (
                isinstance(obj, type)
                and issubclass(obj, StageModule)
                and obj is not StageModule
                and getattr(obj, "stage", None) in STAGES
                and obj.__module__ == module.__name__
            ):
                instance = obj(cfg.get(obj.stage.lower(), {}) or {}, base_dir)
                instance.validate()
                registry[obj.stage] = instance
                found += 1
        if not found:
            raise ConfigError(f"plugin {plugin} defines no StageModule subclass with a valid stage")
    return registry
