"""
Plugin System for MCP Security Scanner
Allows users to create custom security checks
"""

import importlib.util
import inspect
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

# Fix imports for when running as script
sys.path.insert(0, str(Path(__file__).parent.parent))

from models import MCPServer, Vulnerability
from checks.registry import Check


class SecurityCheckPlugin(ABC):
    """
    Base class for security check plugins
    
    All custom checks should inherit from this class
    """
    
    # Plugin metadata
    name: str = "Unnamed Plugin"
    version: str = "0.1.0"
    description: str = "No description"
    author: str = "Unknown"
    
    def __init__(self):
        """Initialize plugin"""
        self.enabled = True
    
    @abstractmethod
    async def check(self, server: MCPServer) -> Optional[Vulnerability]:
        """
        Perform security check
        
        Args:
            server: MCP server to check
            
        Returns:
            Vulnerability if found, None otherwise
        """
        pass
    
    def get_info(self) -> Dict[str, Any]:
        """Get plugin information"""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "enabled": self.enabled
        }


class PluginError(Exception):
    """A plugin could not be loaded."""


class PluginManager:
    """
    Loads security check plugins from a directory.

    Loading a plugin runs its code, so the scanner only does this for a directory
    the user names with --plugin-dir. A plugin that does not load is an error:
    silently leaving out a check the user asked for would look like a pass.
    """

    def __init__(self, plugin_dir: Path):
        self.plugin_dir = Path(plugin_dir)
        self.plugins: List[SecurityCheckPlugin] = []

    def load_plugins(self) -> None:
        """Load every plugin class from the .py files in the directory."""
        if not self.plugin_dir.is_dir():
            raise PluginError(f"plugin directory not found: {self.plugin_dir}")
        for path in sorted(self.plugin_dir.glob("*.py")):
            if not path.name.startswith("_"):
                self.plugins += self._load_file(path)
        if not self.plugins:
            raise PluginError(f"no plugins found in {self.plugin_dir}")

    @staticmethod
    def _load_file(path: Path) -> List[SecurityCheckPlugin]:
        name = f"mcp_scanner_plugin_{path.stem}"
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
            return [
                cls()
                for _, cls in inspect.getmembers(module, inspect.isclass)
                if issubclass(cls, SecurityCheckPlugin)
                and cls.__module__ == name
                and not inspect.isabstract(cls)
            ]
        except Exception as e:
            raise PluginError(f"{path.name}: {type(e).__name__}: {e}") from e

    def as_checks(self) -> List[Check]:
        """The enabled plugins in the form the analyzer runs."""
        return [
            Check(f"plugin:{p.name}", p.name, (), "", p.check, static=True)
            for p in self.plugins
            if p.enabled
        ]
