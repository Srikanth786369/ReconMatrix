"""Exception hierarchy for ReconMatrix. Kept small and specific — callers branch on type."""

from __future__ import annotations


class ReconMatrixError(Exception):
    """Base class for all ReconMatrix errors."""


class ScopeError(ReconMatrixError):
    """Raised when a target/scope definition is invalid."""


class ConfigError(ReconMatrixError):
    """Raised when configuration is invalid or a required value is missing."""


class PluginError(ReconMatrixError):
    """Base class for plugin execution errors."""


class BinaryNotFoundError(PluginError):
    """Raised when a plugin's required external binary is not on $PATH."""

    def __init__(self, binary_name: str) -> None:
        self.binary_name = binary_name
        super().__init__(f"required binary not found on $PATH: {binary_name}")


class PluginTimeoutError(PluginError):
    """Raised when a plugin's subprocess exceeds its configured timeout."""

    def __init__(self, plugin_name: str, timeout_seconds: int) -> None:
        self.plugin_name = plugin_name
        self.timeout_seconds = timeout_seconds
        super().__init__(f"plugin '{plugin_name}' timed out after {timeout_seconds}s")


class PluginExecutionError(PluginError):
    """Raised when a plugin's subprocess exits non-zero after exhausting retries."""

    def __init__(self, plugin_name: str, exit_code: int, stderr_tail: str = "") -> None:
        self.plugin_name = plugin_name
        self.exit_code = exit_code
        self.stderr_tail = stderr_tail
        super().__init__(f"plugin '{plugin_name}' exited with code {exit_code}: {stderr_tail}")


class WorkspaceError(ReconMatrixError):
    """Raised for workspace directory/layout problems."""
