"""Plugin Marketplace v8.0.0
Système de marketplace pour plugins tiers.

Fonctionnalités :
- Installation de plugins depuis un registre
- Gestion des dépendances
- Isolation des plugins
- API de découverte
"""
from __future__ import annotations

import json
import hashlib
import importlib
from pathlib import Path
from typing import Any, Dict, List, Optional


class PluginMetadata:
    """Métadonnées d'un plugin."""

    def __init__(self, name: str, version: str, author: str, description: str,
                 entry_point: str, dependencies: Optional[List[str]] = None,
                 category: str = "analysis"):
        self.name = name
        self.version = version
        self.author = author
        self.description = description
        self.entry_point = entry_point
        self.dependencies = dependencies or []
        self.category = category

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "entry_point": self.entry_point,
            "dependencies": self.dependencies,
            "category": self.category,
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "PluginMetadata":
        return cls(
            name=data["name"],
            version=data["version"],
            author=data.get("author", "unknown"),
            description=data.get("description", ""),
            entry_point=data.get("entry_point", ""),
            dependencies=data.get("dependencies", []),
            category=data.get("category", "analysis"),
        )


class PluginInstance:
    """Instance de plugin chargé."""

    def __init__(self, metadata: PluginMetadata, module: Any):
        self.metadata = metadata
        self.module = module
        self._instance = None

    def initialize(self, config: Optional[Dict] = None) -> bool:
        """Initialise le plugin."""
        try:
            if hasattr(self.module, "initialize"):
                self._instance = self.module.initialize(config or {})
            elif hasattr(self.module, "Plugin"):
                self._instance = self.module.Plugin(config or {})
            return True
        except Exception:
            return False

    def run(self, target: str, **kwargs) -> Dict[str, Any]:
        """Exécute le plugin sur une cible."""
        if not self._instance:
            return {"status": "error", "error": "plugin_not_initialized"}

        try:
            if hasattr(self._instance, "analyze"):
                return self._instance.analyze(target, **kwargs)
            elif hasattr(self._instance, "run"):
                return self._instance.run(target, **kwargs)
            else:
                return {"status": "error", "error": "no_analyze_method"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)[:500]}


class PluginMarketplace:
    """Marketplace de plugins."""

    def __init__(self, registry_dir: Optional[str] = None):
        if registry_dir:
            self.registry_dir = Path(registry_dir)
        else:
            self.registry_dir = Path(__file__).resolve().parent / "registry"
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self.plugins: Dict[str, PluginInstance] = {}

    def register_plugin(self, metadata: PluginMetadata, module: Any) -> None:
        """Enregistre un plugin."""
        instance = PluginInstance(metadata, module)
        self.plugins[metadata.name] = instance

    def load_plugin(self, name: str, config: Optional[Dict] = None) -> Optional[PluginInstance]:
        """Charge un plugin par son nom."""
        if name in self.plugins:
            return self.plugins[name]

        # Recherche dans le registre
        plugin_dir = self.registry_dir / name
        if not plugin_dir.is_dir():
            return None

        manifest_file = plugin_dir / "plugin.json"
        if not manifest_file.is_file():
            return None

        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            metadata = PluginMetadata.from_dict(manifest)

            # Vérifie les dépendances
            for dep in metadata.dependencies:
                if dep not in self.plugins:
                    self.load_plugin(dep, config)

            # Charge le module
            module_file = plugin_dir / metadata.entry_point
            if not module_file.is_file():
                return None

            spec = importlib.util.spec_from_file_location(
                f"r3con_plugin_{name}", str(module_file)
            )
            if not spec or not spec.loader:
                return None

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            instance = PluginInstance(metadata, module)
            if instance.initialize(config):
                self.plugins[name] = instance
                return instance

        except Exception:
            pass

        return None

    def list_available(self) -> List[Dict[str, Any]]:
        """Liste les plugins disponibles dans le registre."""
        available = []
        if not self.registry_dir.is_dir():
            return available

        for plugin_dir in self.registry_dir.iterdir():
            if not plugin_dir.is_dir():
                continue
            manifest_file = plugin_dir / "plugin.json"
            if manifest_file.is_file():
                try:
                    data = json.loads(manifest_file.read_text(encoding="utf-8"))
                    data["installed"] = data["name"] in self.plugins
                    available.append(data)
                except (json.JSONDecodeError, KeyError):
                    continue

        return available

    def list_loaded(self) -> List[Dict[str, Any]]:
        """Liste les plugins chargés."""
        return [p.metadata.to_dict() for p in self.plugins.values()]

    def get_plugin(self, name: str) -> Optional[PluginInstance]:
        """Récupère un plugin chargé."""
        return self.plugins.get(name)
