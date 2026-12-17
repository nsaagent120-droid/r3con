"""API d'extension publique r3con (contrat stable).

Ce module est le **seul** point d'accroche garanti entre le cœur public
(Community / Pro) et des paquets externes — y compris l'édition Enterprise.
Il ne contient aucune logique commerciale : il découvre, valide et appelle
des extensions déclarées, puis isole leurs erreurs.

Contrat de compatibilité
------------------------
``EXTENSION_API_VERSION`` suit un versionnage sémantique. Une extension
déclarant une version majeure différente est refusée au chargement (elle
n'est jamais importée). Les hooks ajoutés sont additifs ; un hook retiré
passe par un cycle de dépréciation documenté dans ``docs/EXTENSION_API.md``.

Points d'accroche (hooks)
-------------------------
``cli.register``       ``fn(root_group: click.Group) -> None``
``capabilities.list``  ``fn() -> list[dict]``
``analysis.before``    ``fn(context: dict) -> dict | None``
``analysis.after``     ``fn(result: dict) -> dict | None``
``findings.enrich``    ``fn(findings: list[dict]) -> list[dict] | None``
``report.render``      ``fn(context: dict) -> dict | None``

Un hook qui lève une exception est journalisé puis ignoré : il ne peut pas
faire échouer une analyse du cœur public.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
import logging
import os
import sys

EXTENSION_API_VERSION = "1.0"

ENTRY_POINT_GROUP = "r3con.extensions"

SUPPORTED_EDITIONS = ("community", "pro", "enterprise")

KNOWN_HOOKS = (
    "cli.register",
    "capabilities.list",
    "analysis.before",
    "analysis.after",
    "findings.enrich",
    "report.render",
)

_LOG = logging.getLogger("r3con.extensions")


def _api_major(version: str) -> Optional[int]:
    try:
        return int(str(version).split(".", 1)[0])
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class ExtensionManifest:
    """Déclaration d'une extension, fournie par le paquet externe."""

    name: str
    version: str
    api_version: str = EXTENSION_API_VERSION
    edition: str = "community"
    description: str = ""
    capabilities: List[str] = field(default_factory=list)
    license: str = ""
    homepage: str = ""

    def problems(self) -> List[str]:
        """Retourne la liste des incompatibilités bloquantes."""
        issues: List[str] = []
        if not self.name or not self.name.replace("-", "").replace("_", "").isalnum():
            issues.append("nom d'extension invalide")
        if _api_major(self.api_version) != _api_major(EXTENSION_API_VERSION):
            issues.append(
                f"API {self.api_version} incompatible avec {EXTENSION_API_VERSION}"
            )
        if self.edition not in SUPPORTED_EDITIONS:
            issues.append(f"édition inconnue: {self.edition}")
        return issues

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "api_version": self.api_version,
            "edition": self.edition,
            "description": self.description,
            "capabilities": list(self.capabilities),
            "license": self.license,
            "homepage": self.homepage,
        }


@dataclass
class ExtensionContext:
    """Contexte passé aux extensions (lecture seule côté cœur)."""

    edition: str = "community"
    core_version: str = ""
    api_version: str = EXTENSION_API_VERSION
    data_dir: Optional[Path] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "edition": self.edition,
            "core_version": self.core_version,
            "api_version": self.api_version,
            "data_dir": str(self.data_dir) if self.data_dir else None,
        }


class HookRegistry:
    """Registre ordonné de callbacks, tolérant aux erreurs."""

    def __init__(self, extension_name: str = "core"):
        self._hooks: Dict[str, List[tuple]] = {name: [] for name in KNOWN_HOOKS}
        self._extension_name = extension_name
        self.errors: List[Dict[str, str]] = []

    def on(self, hook: str, callback: Callable[..., Any], priority: int = 100) -> None:
        if hook not in self._hooks:
            raise ValueError(f"hook inconnu: {hook} (connus: {', '.join(KNOWN_HOOKS)})")
        if not callable(callback):
            raise TypeError(f"callback non appelable pour {hook}")
        self._hooks[hook].append((int(priority), callback))
        self._hooks[hook].sort(key=lambda item: item[0])

    def callbacks(self, hook: str) -> List[Callable[..., Any]]:
        return [callback for _, callback in self._hooks.get(hook, [])]

    def emit(self, hook: str, payload: Any = None, *, default: Any = None) -> Any:
        """Appelle les callbacks dans l'ordre ; renvoie la dernière valeur non nulle."""
        current = payload
        for callback in self.callbacks(hook):
            try:
                value = callback(current) if payload is not None else callback()
            except Exception as exc:  # isolation volontaire
                self.errors.append({"hook": hook, "extension": self._extension_name,
                                    "error": f"{type(exc).__name__}: {exc}"})
                _LOG.warning("hook %s (%s) en échec: %s", hook, self._extension_name, exc)
                continue
            if value is not None:
                current = value
        return current if current is not None else default


class Extension:
    """Classe de base optionnelle pour écrire une extension r3con."""

    manifest: ExtensionManifest

    def register(self, hooks: HookRegistry, context: ExtensionContext) -> None:
        """Enregistre les hooks. Surchargez dans l'extension."""


class ExtensionHost:
    """Découverte et chargement des extensions déclarées."""

    def __init__(self, context: Optional[ExtensionContext] = None):
        self.context = context or ExtensionContext()
        self.hooks = HookRegistry("host")
        self.loaded: List[Dict[str, Any]] = []
        self.failed: List[Dict[str, str]] = []

    # ── découverte ────────────────────────────────────────────────
    def _entry_points(self) -> List[metadata.EntryPoint]:
        try:
            return list(metadata.entry_points(group=ENTRY_POINT_GROUP))
        except TypeError:  # Python < 3.10
            eps = metadata.entry_points()
            return list(eps.get(ENTRY_POINT_GROUP, []))  # type: ignore[arg-type]

    def _module_names(self) -> List[str]:
        raw = os.environ.get("R3CON_EXTENSIONS", "")
        return [item.strip() for item in raw.split(",") if item.strip()]

    # ── chargement ────────────────────────────────────────────────
    def _accept(self, manifest: ExtensionManifest, source: str) -> bool:
        problems = manifest.problems()
        if problems:
            self.failed.append({"extension": manifest.name or source,
                                "source": source,
                                "error": "; ".join(problems)})
            return False
        return True

    def load_object(self, obj: Any, source: str) -> bool:
        """Charge un objet extension (instance, classe ou module)."""
        try:
            if isinstance(obj, type):
                obj = obj()
            manifest = getattr(obj, "manifest", None)
            if manifest is None and hasattr(obj, "get_manifest"):
                manifest = obj.get_manifest()
            if not isinstance(manifest, ExtensionManifest):
                raise TypeError("manifest ExtensionManifest manquant")
            if not self._accept(manifest, source):
                return False
            register = getattr(obj, "register", None)
            if callable(register):
                register(self.hooks, self.context)
            self.loaded.append({**manifest.to_dict(), "source": source})
            return True
        except Exception as exc:
            self.failed.append({"extension": source, "source": source,
                                "error": f"{type(exc).__name__}: {exc}"})
            _LOG.warning("chargement de l'extension %s impossible: %s", source, exc)
            return False

    def discover(self) -> None:
        """Charge les entry points puis les modules listés dans R3CON_EXTENSIONS."""
        for entry_point in self._entry_points():
            try:
                factory = entry_point.load()
            except Exception as exc:
                self.failed.append({"extension": entry_point.name,
                                    "source": f"entrypoint:{entry_point.value}",
                                    "error": f"{type(exc).__name__}: {exc}"})
                continue
            self.load_object(factory(), f"entrypoint:{entry_point.value}")

        for module_name in self._module_names():
            try:
                __import__(module_name)
                module = sys.modules[module_name]
            except Exception as exc:
                self.failed.append({"extension": module_name, "source": f"module:{module_name}",
                                    "error": f"{type(exc).__name__}: {exc}"})
                continue
            candidate = getattr(module, "EXTENSION", None)
            if candidate is None and isinstance(getattr(module, "manifest", None), ExtensionManifest):
                candidate = module
            if candidate is None:
                self.failed.append({"extension": module_name, "source": f"module:{module_name}",
                                    "error": "ni EXTENSION ni manifest exposé"})
                continue
            self.load_object(candidate, f"module:{module_name}")

    # ── introspection ─────────────────────────────────────────────
    def status(self) -> Dict[str, Any]:
        return {
            "api_version": EXTENSION_API_VERSION,
            "context": self.context.to_dict(),
            "loaded": self.loaded,
            "failed": self.failed,
            "hooks": {name: len(self.hooks.callbacks(name)) for name in KNOWN_HOOKS},
        }


def build_context() -> ExtensionContext:
    from core.__version__ import __version__

    edition = os.environ.get("R3CON_EDITION", "community").strip().lower()
    if edition not in SUPPORTED_EDITIONS:
        edition = "community"
    return ExtensionContext(
        edition=edition,
        core_version=__version__,
        data_dir=Path(os.environ.get("R3CON_DATA_DIR", Path.home() / ".r3con")),
    )


def load_extensions(root_group: Any = None,
                    context: Optional[ExtensionContext] = None) -> ExtensionHost:
    """Découvre les extensions et émet ``cli.register``.

    Ne lève jamais : une extension défectueuse est signalée dans ``failed``.
    Désactivable par ``R3CON_NO_EXTENSIONS=1``.
    """
    host = ExtensionHost(context or build_context())
    if os.environ.get("R3CON_NO_EXTENSIONS", "").strip() in ("1", "true", "yes"):
        return host
    try:
        host.discover()
        if root_group is not None:
            host.hooks.emit("cli.register", root_group)
    except Exception as exc:  # dernier rempart : la CLI doit démarrer
        host.failed.append({"extension": "host", "source": "load_extensions",
                            "error": f"{type(exc).__name__}: {exc}"})
    return host


def emit(hook: str, payload: Any = None, *, default: Any = None) -> Any:
    """Émet un hook sur les extensions déjà chargées (no-op si aucune)."""
    host = _ACTIVE_HOST
    if host is None:
        return payload if payload is not None else default
    return host.hooks.emit(hook, payload, default=default)


_ACTIVE_HOST: Optional[ExtensionHost] = None


def set_active_host(host: Optional[ExtensionHost]) -> None:
    """Mémorise l'hôte chargé par la CLI pour les hooks d'exécution."""
    global _ACTIVE_HOST
    _ACTIVE_HOST = host


def active_host() -> Optional[ExtensionHost]:
    return _ACTIVE_HOST


def capabilities() -> List[Dict[str, Any]]:
    """Capacités déclarées par les extensions chargées."""
    host = _ACTIVE_HOST
    declared = host.hooks.emit("capabilities.list", [], default=[]) if host else []
    return list(declared or [])
