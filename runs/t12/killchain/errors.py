"""Framework exceptions with stable CLI exit codes."""


class KillChainError(Exception):
    exit_code = 1


class ConfigError(KillChainError):
    exit_code = 2


class ScopeError(KillChainError):
    exit_code = 2


class StateError(KillChainError):
    exit_code = 2


class LockError(KillChainError):
    exit_code = 5


class KillSwitchTripped(KillChainError):
    exit_code = 3


class BudgetExceeded(KillChainError):
    exit_code = 6


class ModuleError(KillChainError):
    exit_code = 4
