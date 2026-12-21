"""Gestion sûre et explicite des outils externes - v5.0.3 PRO
Support 35+ outils, détection avancée, capacités, et chaîne d'outils
Par défaut, ne télécharge rien et n'installe rien.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from pathlib import Path


@dataclass(frozen=True)
class ToolSpec:
    key: str
    executables: tuple[str, ...]  # Multiple possible names
    purpose: str
    category: str  # binary, firmware, apk, network, dynamic, fuzzing, misc
    packages: Dict[str, str] = field(default_factory=dict)
    version_args: tuple[str, ...] = ("--version",)
    check_args: Optional[tuple[str, ...]] = None
    requires_root: bool = False
    python_lib: Optional[str] = None  # Alternative python lib
    capabilities: tuple[str, ...] = ()
    license: str = "unknown"
    homepage: str = ""
    install_hint: str = ""


# 35+ tools organized by category
SPECS = (
    # ── Binary analysis (12 tools) ──
    ToolSpec("r2", ("r2", "radare2", "rizin", "rz"), "binary analysis and disassembly", "binary",
             {"apt": "radare2", "brew": "radare2", "dnf": "radare2"}, ("-v",),
             capabilities=("disasm", "decompile", "functions", "strings", "imports")),
    ToolSpec("rizin", ("rizin", "rz"), "modern binary analysis", "binary",
             {"apt": "rizin", "brew": "rizin"}, ("-v",),
             capabilities=("disasm", "decompile", "functions")),
    ToolSpec("ghidra", ("analyzeHeadless",), "headless decompilation", "binary",
             {}, ("-h",), capabilities=("decompile", "functions", "decompiler"),
             python_lib=None),
    ToolSpec("checksec", ("checksec", "checksec.sh"), "binary protections", "binary",
             {"apt": "checksec", "pip": "checksec.py", "brew": "checksec"}, ("--help",),
             capabilities=("protections", "canary", "nx", "pie")),
    ToolSpec("ropper", ("ropper", "ropper2"), "ROP gadgets finder", "binary",
             {"pip": "ropper", "apt": "ropper"}, ("--help",),
             capabilities=("rop", "gadgets", "jop")),
    ToolSpec("one_gadget", ("one_gadget",), "one gadget RCE finder", "binary",
             {"gem": "one_gadget", "pip": "one_gadget"}, ("--help",),
             capabilities=("rop", "one_gadget", "execve")),
    ToolSpec("objdump", ("objdump", "gobjdump"), "disassembly via binutils", "binary",
             {"apt": "binutils", "brew": "binutils"}, ("--version",),
             capabilities=("disasm", "sections")),
    ToolSpec("readelf", ("readelf", "greadelf"), "ELF parser", "binary",
             {"apt": "binutils"}, ("--version",),
             capabilities=("elf", "headers", "sections", "symbols")),
    ToolSpec("nm", ("nm", "gnm"), "symbol lister", "binary",
             {"apt": "binutils"}, ("--version",),
             capabilities=("symbols", "imports")),
    ToolSpec("strings", ("strings", "gstrings"), "string extractor", "binary",
             {"apt": "binutils"}, ("--version",),
             capabilities=("strings", "secrets")),
    ToolSpec("file", ("file", "gfile"), "file type detector", "binary",
             {"apt": "file"}, ("--version",),
             capabilities=("magic", "type")),
    ToolSpec("angr", ("angr",), "symbolic execution", "binary",
             {"pip": "angr"}, (), capabilities=("symbolic", "exploration"),
             python_lib="angr"),
    ToolSpec("pwntk", ("pwntk", "pwntk.py"), "binary exploitation toolkit (GDB + audit)", "binary",
             {}, ("version",), capabilities=("exploit", "rop", "heap", "format_string", "bof", "kernel")),

    # ── Firmware (5 tools) ──
    ToolSpec("binwalk", ("binwalk",), "firmware extraction", "firmware",
             {"apt": "binwalk", "pip": "binwalk", "brew": "binwalk"}, ("--help",),
             capabilities=("extract", "entropy", "filesystem")),
    ToolSpec("firmwalker", ("firmwalker", "firmwalker.sh"), "firmware secrets", "firmware",
             {}, ("--help",), capabilities=("secrets", "creds", "keys")),
    ToolSpec("sasquatch", ("sasquatch",), "squashfs extractor", "firmware",
             {"apt": "sasquatch"}, ("--help",), capabilities=("squashfs", "extract")),
    ToolSpec("unsquashfs", ("unsquashfs",), "standard squashfs extractor", "firmware",
             {"apt": "squashfs-tools", "brew": "squashfs"}, ("-version",), capabilities=("squashfs", "extract")),
    ToolSpec("ubi_reader", ("ubireader_extract_images",), "UBI extractor", "firmware",
             {"pip": "ubi_reader"}, ("--help",), capabilities=("ubi", "extract")),
    ToolSpec("jefferson", ("jefferson",), "JFFS2 extractor", "firmware",
             {"pip": "jefferson"}, ("--help",), capabilities=("jffs2", "extract")),

    # ── Firmware / supply chain de nouvelle génération ──
    ToolSpec("unblob", ("unblob",), "extraction firmware récursive (78+ formats)", "firmware",
             {"pip": "unblob"}, ("--version",),
             capabilities=("extract", "recursive", "carve", "filesystem", "report-json"),
             license="MIT", homepage="https://github.com/onekey-sec/unblob",
             install_hint="python -m pip install unblob (7z, sasquatch, ubi_reader, jefferson recommandés)"),
    ToolSpec("emba", ("emba", "emba.sh"), "analyse firmware complète (extraction, SBOM, CVE, web)", "firmware",
             {}, ("--help",), requires_root=True,
             capabilities=("extract", "sbom", "cve", "emulation", "report-html"),
             license="GPL-3.0", homepage="https://github.com/e-m-b-a/emba",
             install_hint="cloner le dépôt EMBA et suivre son installateur (Debian/Kali) ; exécution isolée"),
    ToolSpec("firmae", ("firmae", "run.sh"), "émulation firmware (FirmAE) pour analyse dynamique", "firmware",
             {}, ("--help",), requires_root=True,
             capabilities=("emulate", "dynamic", "firmware"),
             license="MIT", homepage="https://github.com/pr0v3rbs/FirmAE",
             install_hint="cloner FirmAE ; nécessite qemu-system-* et root pour le réseau"),
    ToolSpec("firmadyne", ("firmadyne", "fat.py"), "émulation firmware (Firmadyne, historique)", "firmware",
             {}, ("--help",), requires_root=True,
             capabilities=("emulate", "dynamic", "firmware"),
             license="MIT", homepage="https://github.com/firmadyne/firmadyne",
             install_hint="cloner Firmadyne ; nécessite qemu-system-* et root"),
    ToolSpec("cve-bin-tool", ("cve-bin-tool",), "détection CVE par empreinte binaire (458 composants)", "firmware",
             {"pip": "cve-bin-tool"}, ("--version",),
             capabilities=("cve", "sbom", "binary", "offline"),
             license="GPL-3.0", homepage="https://github.com/ossf/cve-bin-tool",
             install_hint="python -m pip install cve-bin-tool ; base NVD à télécharger (mode hors ligne possible)"),
    ToolSpec("syft", ("syft",), "génération SBOM (CycloneDX/SPDX) depuis une racine extraite", "firmware",
             {}, ("--version",),
             capabilities=("sbom", "cyclonedx", "spdx", "inventory"),
             license="Apache-2.0", homepage="https://github.com/anchore/syft",
             install_hint="script officiel Anchore (https://get.anchore.io/syft) ou paquet distrib"),
    ToolSpec("grype", ("grype",), "corrélation CVE depuis un SBOM (base Anchore)", "firmware",
             {}, ("--version",),
             capabilities=("cve", "sbom", "epss"),
             license="Apache-2.0", homepage="https://github.com/anchore/grype",
             install_hint="script officiel Anchore (https://get.anchore.io/grype)"),
    ToolSpec("trivy", ("trivy",), "scan CVE/configuration/malware (Aqua)", "firmware",
             {}, ("--version",),
             capabilities=("cve", "sbom", "secrets", "misconfig"),
             license="Apache-2.0", homepage="https://github.com/aquasecurity/trivy",
             install_hint="dépôt Aqua ou binaire GitHub releases"),
    ToolSpec("osv-scanner", ("osv-scanner",), "corrélation OSV multi-écosystèmes", "firmware",
             {}, ("--version",),
             capabilities=("cve", "osv", "sbom"),
             license="Apache-2.0", homepage="https://github.com/google/osv-scanner",
             install_hint="binaire GitHub releases (Go) ou conteneur ghcr.io/google/osv-scanner"),
    ToolSpec("capa", ("capa",), "détection de capacités dans les binaires (ATT&CK/MBC)", "binary",
             {"pip": "flare-capa"}, ("--version",),
             capabilities=("capabilities", "att&ck", "binary"),
             license="Apache-2.0", homepage="https://github.com/mandiant/capa",
             install_hint="python -m pip install flare-capa ; règles téléchargées séparément"),
    ToolSpec("floss", ("floss",), "extraction de chaînes obfusquées (FLARE Obfuscated String Solver)", "binary",
             {"pip": "flare-floss"}, ("--version",),
             capabilities=("strings", "obfuscation", "malware"),
             license="Apache-2.0", homepage="https://github.com/mandiant/flare-floss",
             install_hint="python -m pip install flare-floss"),
    ToolSpec("lief", ("lief",), "manipulation/parsing ELF-PE-Mach-O", "binary",
             {"pip": "lief"}, (), capabilities=("elf", "pe", "macho", "patch"),
             python_lib="lief",
             license="Apache-2.0", homepage="https://github.com/lief-project/LIEF",
             install_hint="python -m pip install lief"),
    ToolSpec("qiling", ("qiling",), "émulation instrumentable multi-architecture", "dynamic",
             {"pip": "qiling"}, ("--version",),
             capabilities=("emulate", "instrument", "firmware", "kernel"),
             python_lib="qiling",
             license="GPL-2.0", homepage="https://github.com/qilingframework/qiling",
             install_hint="python -m pip install qiling ; racines qiling à installer séparément"),

    # ── APK / Mobile (5 tools) ──
    ToolSpec("jadx", ("jadx",), "DEX to Java decompiler", "apk",
             {"apt": "jadx", "brew": "jadx"}, ("--version",),
             capabilities=("decompile", "java", "dex")),
    ToolSpec("apktool", ("apktool",), "APK disassembly", "apk",
             {"apt": "apktool", "brew": "apktool"}, ("--version",),
             capabilities=("manifest", "smali", "resources")),
    ToolSpec("dex2jar", ("d2j-dex2jar", "dex2jar"), "DEX to JAR", "apk",
             {"apt": "dex2jar"}, ("--help",),
             capabilities=("dex", "jar")),
    ToolSpec("apksigner", ("apksigner",), "APK signature verifier", "apk",
             {"apt": "apksigner"}, ("--version",),
             capabilities=("signature", "cert")),
    ToolSpec("zipalign", ("zipalign",), "APK alignment checker", "apk",
             {"apt": "zipalign"}, ("--help",),
             capabilities=("alignment",)),

    # ── Network (5 tools) ──
    ToolSpec("tshark", ("tshark",), "protocol decoding", "network",
             {"apt": "tshark", "dnf": "wireshark-cli", "brew": "wireshark"}, ("--version",),
             capabilities=("pcap", "protocols", "iocs")),
    ToolSpec("zeek", ("zeek", "bro"), "network logs", "network",
             {"apt": "zeek", "brew": "zeek"}, ("--version",),
             capabilities=("logs", "flows", "protocols")),
    ToolSpec("tcpdump", ("tcpdump",), "packet capture", "network",
             {"apt": "tcpdump"}, ("--version",),
             capabilities=("capture", "pcap"), requires_root=True),
    ToolSpec("wireshark", ("wireshark",), "GUI analyzer (for tshark)", "network",
             {"apt": "wireshark"}, ("--version",),
             capabilities=("pcap",)),
    ToolSpec("capinfos", ("capinfos",), "PCAP info", "network",
             {"apt": "tshark"}, ("--help",),
             capabilities=("pcap", "info")),

    # ── Intrusion autorisée / opérations offensives ──
    ToolSpec("nmap", ("nmap",), "cartographie réseau et services", "network",
             {"apt": "nmap", "brew": "nmap"}, ("--version",),
             capabilities=("scan", "services", "nse", "intrusion"),
             license="NPSL/GPL-2.0", homepage="https://github.com/nmap/nmap",
             install_hint="apt install nmap"),
    ToolSpec("nuclei", ("nuclei",), "scan de vulnérabilités par templates", "network",
             {}, ("-version",),
             capabilities=("scan", "cve", "templates", "intrusion"),
             license="MIT", homepage="https://github.com/projectdiscovery/nuclei",
             install_hint="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest (ou paquet)"),
    ToolSpec("ffuf", ("ffuf",), "fuzzing web / découverte de chemins", "network",
             {}, ("-V",),
             capabilities=("fuzz", "content-discovery", "intrusion"),
             license="Apache-2.0", homepage="https://github.com/ffuf/ffuf",
             install_hint="go install github.com/ffuf/ffuf/v2@latest (ou paquet)"),
    ToolSpec("sqlmap", ("sqlmap",), "détection/exploitation SQLi (autorisé)", "network",
             {"apt": "sqlmap", "pip": "sqlmap"}, ("--version",),
             capabilities=("sqli", "intrusion"),
             license="GPL-2.0", homepage="https://github.com/sqlmapproject/sqlmap",
             install_hint="apt install sqlmap ou python -m pip install sqlmap"),
    ToolSpec("hydra", ("hydra",), "test d'authentification (autorisé)", "network",
             {"apt": "hydra"}, ("-h",),
             capabilities=("auth", "bruteforce", "intrusion"),
             license="AGPL-3.0", homepage="https://github.com/vanhauser-thc/thc-hydra",
             install_hint="apt install hydra"),
    ToolSpec("metasploit", ("msfconsole",), "framework d'exploitation (autorisé)", "network",
             {}, ("--version",),
             capabilities=("exploit", "payload", "intrusion"),
             license="BSD-3-Clause", homepage="https://github.com/rapid7/metasploit-framework",
             install_hint="installeur Rapid7 ou paquet metasploit-framework"),
    ToolSpec("netexec", ("nxc", "netexec", "crackmapexec"), "évaluation Active Directory/SMB/WinRM", "network",
             {"pip": "netexec"}, ("--version",),
             capabilities=("ad", "smb", "winrm", "intrusion"),
             license="BSD-2-Clause", homepage="https://github.com/Pennyw0rth/NetExec",
             install_hint="python -m pip install netexec"),
    ToolSpec("impacket", ("impacket-GetNPUsers", "impacket-secretsdump"), "toolkit protocoles Windows", "network",
             {"pip": "impacket"}, ("--help",),
             capabilities=("ad", "smb", "kerberos", "intrusion"),
             license="Apache-2.0", homepage="https://github.com/fortra/impacket",
             install_hint="python -m pip install impacket"),
    ToolSpec("chisel", ("chisel",), "tunnel TCP/UDP via HTTP (pivot autorisé)", "network",
             {}, ("--version",),
             capabilities=("pivot", "tunnel", "intrusion"),
             license="MIT", homepage="https://github.com/jpillora/chisel",
             install_hint="binaire GitHub releases ou go install github.com/jpillora/chisel@latest"),
    ToolSpec("ligolo-ng", ("ligolo-ng", "proxy"), "tunnel de pivot (ligolo-ng)", "network",
             {}, ("--version",),
             capabilities=("pivot", "tunnel", "intrusion"),
             license="GPL-3.0", homepage="https://github.com/nicocha30/ligolo-ng",
             install_hint="binaires GitHub releases (proxy + agent)"),
    ToolSpec("bettercap", ("bettercap",), "MITM/reconnaissance réseau (autorisé)", "network",
             {"apt": "bettercap"}, ("-version",),
             capabilities=("mitm", "recon", "intrusion"),
             license="GPL-3.0", homepage="https://github.com/bettercap/bettercap",
             install_hint="apt install bettercap"),
    ToolSpec("responder", ("responder",), "empoisonnement LLMNR/NBT-NS (lab autorisé)", "network",
             {"pip": "responder"}, ("--help",), requires_root=True,
             capabilities=("mitm", "ad", "intrusion"),
             license="GPL-3.0", homepage="https://github.com/lgandx/Responder",
             install_hint="cloner Responder (lgandx/Responder) ; root requis"),

    # ── Dynamic (8 tools) ──
    ToolSpec("gdb", ("gdb", "ggdb"), "debugger", "dynamic",
             {"apt": "gdb", "brew": "gdb"}, ("--version",),
             capabilities=("debug", "breakpoint", "memory")),
    ToolSpec("pwndbg", ("pwndbg",), "GDB plugin", "dynamic",
             {}, (), capabilities=("heap", "exploit")),
    ToolSpec("gef", ("gef",), "GDB Enhanced Features", "dynamic",
             {}, (), capabilities=("heap", "exploit")),
    ToolSpec("qemu", ("qemu-x86_64", "qemu-arm", "qemu-mips", "qemu"), "emulation", "dynamic",
             {"apt": "qemu-user", "brew": "qemu"}, ("--version",),
             capabilities=("emulate", "arch")),
    ToolSpec("frida", ("frida", "frida-trace"), "dynamic instrumentation", "dynamic",
             {"pip": "frida-tools", "npm": "frida"}, ("--version",),
             capabilities=("hook", "trace", "instrument")),
    ToolSpec("strace", ("strace",), "syscall tracer", "dynamic",
             {"apt": "strace"}, ("--version",),
             capabilities=("syscall", "trace")),
    ToolSpec("ltrace", ("ltrace",), "library call tracer", "dynamic",
             {"apt": "ltrace"}, ("--version",),
             capabilities=("library", "trace")),
    ToolSpec("valgrind", ("valgrind",), "memory checker", "dynamic",
             {"apt": "valgrind", "brew": "valgrind"}, ("--version",),
             capabilities=("memcheck", "leak", "heap")),

    # ── Fuzzing (3 tools) ──
    ToolSpec("afl", ("afl-fuzz", "afl++"), "fuzzer", "fuzzing",
             {"apt": "afl++", "brew": "afl++"}, ("-h",),
             capabilities=("fuzz", "coverage")),
    ToolSpec("honggfuzz", ("honggfuzz",), "fuzzer", "fuzzing",
             {"apt": "honggfuzz"}, ("--help",),
             capabilities=("fuzz",)),
    ToolSpec("radamsa", ("radamsa",), "fuzz case generator", "fuzzing",
             {"apt": "radamsa", "brew": "radamsa"}, ("--version",),
             capabilities=("mutate",)),

    # ── Misc / Security (7 tools) ──
    ToolSpec("yara", ("yara",), "pattern matching", "misc",
             {"apt": "yara", "pip": "yara-python", "brew": "yara"}, ("--version",),
             capabilities=("scan", "malware"), python_lib="yara"),
    ToolSpec("clamav", ("clamscan", "clamdscan"), "AV scanner", "misc",
             {"apt": "clamav"}, ("--version",),
             capabilities=("malware", "virus")),
    ToolSpec("ssdeep", ("ssdeep",), "fuzzy hashing", "misc",
             {"apt": "ssdeep"}, ("--help",),
             capabilities=("fuzzy", "hash")),
)


class ToolManager:
    # Durée de validité du cache d'inspection (les outils installés
    # ne changent pas pendant une analyse ; évite des centaines de spawn).
    # Cache partagé au niveau classe : valable pour toutes les instances.
    INSPECT_TTL = 300
    _shared_inspect_cache: Optional[List[Dict]] = None
    _shared_inspect_at: float = 0.0

    def __init__(self, specs=SPECS, config: Optional[Dict] = None):
        self.specs = tuple(specs)
        self.by_key = {s.key: s for s in self.specs}
        self.config = config or {}
        # Custom paths from config: external_tools.paths
        self.custom_paths = self.config.get("external_tools", {}).get("paths", {}) if isinstance(self.config, dict) else {}

    def _find_tool_path(self, spec: ToolSpec) -> Optional[str]:
        # Check custom path first
        custom = self.custom_paths.get(spec.key)
        if custom:
            p = Path(custom)
            if p.is_file():
                return str(p)
            # If custom is dir, look inside
            for exe in spec.executables:
                candidate = p / exe
                if candidate.is_file():
                    return str(candidate)
            # If custom path itself is executable name override
            found = shutil.which(custom)
            if found:
                return found

        # Check env var R3CON_TOOL_<KEY>
        env_key = f"R3CON_TOOL_{spec.key.upper()}"
        env_path = os.environ.get(env_key)
        if env_path:
            p = Path(env_path)
            if p.is_file():
                return str(p)
            found = shutil.which(env_path)
            if found:
                return found

        # Standard which
        for exe in spec.executables:
            found = shutil.which(exe)
            if found:
                return found

        # Outils installés dans le venv du projet (pip install unblob, capa…)
        # sans que .venv/bin soit dans le PATH du shell appelant.
        bindirs = []
        try:
            bindirs.append(Path(sys.executable).resolve().parent)
        except OSError:
            pass
        bindirs.append(Path(__file__).resolve().parents[2] / ".venv" / "bin")
        seen_dirs = set()
        for bindir in bindirs:
            key = str(bindir)
            if key in seen_dirs:
                continue
            seen_dirs.add(key)
            for exe in spec.executables:
                candidate = bindir / exe
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)

        if spec.key == "sasquatch":
            local_sq = Path.home() / ".local" / "bin" / "sasquatch"
            if local_sq.is_file() and os.access(local_sq, os.X_OK):
                return str(local_sq)

        # Special cases
        if spec.key == "pwndbg":
            candidates = [
                Path.home() / "tools" / "pwndbg" / "gdbinit.py",
                Path.home() / "pwndbg" / "gdbinit.py",
                Path("/opt/pwndbg/gdbinit.py"),
                Path("/usr/share/pwndbg/gdbinit.py"),
            ]
            for c in candidates:
                if c.is_file():
                    return str(c)

        if spec.key == "gef":
            candidates = [
                Path.home() / ".gef.py",
                Path.home() / ".config" / "gef" / "gef.py",
                Path("/opt/gef/gef.py"),
            ]
            for c in candidates:
                if c.is_file():
                    return str(c)

        if spec.key == "pwntk":
            # pwntk est un projet local : on le résout comme l'adaptateur
            # r3con (env puis emplacements usuels).
            candidates = []
            for env_key in ("PWNTK_ENTRY", "PWNTK_HOME", "R3CON_TOOL_PWNTK"):
                value = os.environ.get(env_key)
                if not value:
                    continue
                p = Path(value).expanduser()
                candidates.append(p if p.suffix == ".py" else p / "pwntk.py")
            candidates.extend([
                Path.home() / "Downloads" / "pwntk" / "pwntk.py",
                Path.home() / "pwntk" / "pwntk.py",
                Path.home() / "tools" / "pwntk" / "pwntk.py",
                Path("/opt/pwntk/pwntk.py"),
            ])
            for c in candidates:
                if c.is_file():
                    return str(c)

        if spec.key == "ghidra":
            candidates = [
                Path(os.environ.get("GHIDRA_HOME", "")) / "support" / "analyzeHeadless",
                Path("/opt/ghidra/support/analyzeHeadless"),
                Path("/usr/local/ghidra/support/analyzeHeadless"),
                Path("/usr/share/ghidra/support/analyzeHeadless"),
                Path.home() / "tools" / "ghidra" / "support" / "analyzeHeadless",
            ]
            for c in candidates:
                if c.is_file():
                    return str(c)

        # Check python lib as fallback
        if spec.python_lib:
            try:
                __import__(spec.python_lib)
                return f"python:{spec.python_lib}"
            except ImportError:
                pass

        return None

    @staticmethod
    def _probe_cache_file() -> Path:
        return Path.home() / ".cache" / "r3con" / "tool_versions.json"

    @classmethod
    def _load_probe_cache(cls) -> Dict[str, Dict[str, object]]:
        try:
            data = json.loads(cls._probe_cache_file().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @classmethod
    def _save_probe_cache(cls, cache: Dict[str, Dict[str, object]]) -> None:
        try:
            target = cls._probe_cache_file()
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, target)
        except OSError:
            pass

    @staticmethod
    def _probe_entry_key(spec_key: str, path: str) -> Optional[str]:
        try:
            st = Path(path).stat()
        except OSError:
            return None
        return f"{spec_key}|{path}|{st.st_mtime_ns}|{st.st_size}"

    def inspect(self, refresh: bool = False,
                probe_versions: bool = False) -> List[Dict]:
        import time as _time
        # Pas de cache partagé si chemins custom ou specs non standards
        use_shared = (not refresh and not self.custom_paths
                      and self.specs == SPECS)
        if (use_shared and ToolManager._shared_inspect_cache is not None
                and _time.time() - ToolManager._shared_inspect_at < self.INSPECT_TTL):
            return ToolManager._shared_inspect_cache
        # Déduplique par clé (garde la première)
        seen_keys = set()
        unique_specs = []
        for spec in self.specs:
            if spec.key not in seen_keys:
                seen_keys.add(spec.key)
                unique_specs.append(spec)

        # Chemins d'abord (rapide, séquentiel), versions ensuite en parallèle
        probed = [(spec, self._find_tool_path(spec)) for spec in unique_specs]

        # Le cache disque reste valable même avec des chemins custom : sa clé
        # inclut le chemin réel et la date/taille du binaire.
        use_disk = (not refresh and self.specs == SPECS)
        disk_cache = self._load_probe_cache() if use_disk else {}
        new_cache: Dict[str, Dict[str, object]] = {}
        fixed_versions: Dict[str, tuple[Optional[str], Optional[str]]] = {}

        def _probe_version(item):
            spec, path = item
            if not path:
                return None, None
            if path.startswith("python:"):
                return f"python lib {spec.python_lib}", None
            try:
                if spec.key in ("pwndbg", "gef", "ghidra", "binwalk"):
                    return "installed (plugin/config)", None
                # TMPDIR sur disque : une sonde tuée au timeout sur un binaire
                # PyInstaller laisse un dossier _MEI* orphelin ; sur le tmpfs
                # /tmp (1,9 Gio) quelques sondes suffisent à le saturer.
                _env = dict(os.environ)
                try:
                    _tmpdir = Path.home() / ".r3con" / "tmp"
                    _tmpdir.mkdir(parents=True, exist_ok=True)
                    _env["TMPDIR"] = str(_tmpdir)
                except OSError:
                    pass
                # Jamais de vérification de mise à jour réseau pendant la sonde.
                _env.setdefault("SYFT_CHECK_FOR_APP_UPDATE", "false")
                _env.setdefault("GRYPE_CHECK_FOR_APP_UPDATE", "false")
                _env.setdefault("SEMGREP_CHECK_VERSION", "false")
                _env.setdefault("TRIVY_NO_PROGRESS", "true")
                if spec.key == "pwntk":
                    # Entrée Python locale : interroger sa CLI avec l'interpréteur.
                    cmd = ([sys.executable, path, "version"]
                           if path.endswith(".py") else [path, "version"])
                    proc = subprocess.run(cmd, capture_output=True, text=True,
                                          timeout=3, env=_env)
                    raw = (proc.stdout or proc.stderr or "installed").strip()
                    return raw.splitlines()[0][:240], None
                proc = subprocess.Popen(
                    [path, *spec.version_args],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                    env=_env,
                )
                # Certains binaires démarrent lentement (imports lourds) : un
                # délai court les déclarerait « error » à tort, mais la sonde
                # doit rester bornée pour ne pas bloquer toute l'analyse.
                _timeout = 6.0 if spec.key in (
                    "unblob", "syft", "metasploit", "nuclei", "cve-bin-tool",
                    "capa", "floss", "wireshark", "tshark", "hydra", "sqlmap",
                    "netexec", "impacket", "apktool", "dex2jar") else 2.0
                try:
                    stdout, stderr = proc.communicate(timeout=_timeout)
                except subprocess.TimeoutExpired:
                    import signal
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        proc.kill()
                    try:
                        proc.communicate(timeout=1)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=1)
                    raise
                raw = (stdout or stderr or "").strip()
                if raw:
                    return raw.splitlines()[0][:240], None
                return "installed", None
            except (OSError, subprocess.TimeoutExpired) as exc:
                return "error", type(exc).__name__

        # Sépare les résultats connus (instantanés) des sondes à lancer.
        versions: Dict[str, tuple[Optional[str], Optional[str]]] = {}
        to_probe = []
        for spec, path in probed:
            if not path:
                versions[spec.key] = (None, None)
                continue
            if path.startswith("python:") or spec.key in (
                    "pwndbg", "gef", "ghidra", "binwalk"):
                versions[spec.key] = _probe_version((spec, path))
                continue
            ck = self._probe_entry_key(spec.key, path) if use_disk else None
            hit = disk_cache.get(ck) if ck else None
            if isinstance(hit, dict) and not hit.get("error"):
                versions[spec.key] = (hit.get("version"), hit.get("error"))
                continue
            # Sonde paresseuse par défaut : les analyses et l'inventaire ne
            # bloquent jamais sur des `--version` lents ou qui parlent au
            # réseau. Seules les commandes explicites (tools status/check)
            # demandent probe_versions=True.
            if not probe_versions:
                versions[spec.key] = (None, None)
                continue
            to_probe.append((spec, path, ck))

        if to_probe:
            import concurrent.futures as _futures
            with _futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(
                    _probe_version, [(s, p) for s, p, _ in to_probe]))
            for (spec, _path, ck), (version, error) in zip(to_probe, results):
                versions[spec.key] = (version, error)
                # Un timeout n'est pas mémorisé : il pourra être retenté à la
                # prochaine sonde (moins de contention ou binaire plus rapide).
                if ck and not error:
                    new_cache[ck] = {"version": version, "error": error}
            if use_disk and new_cache:
                disk_cache.update(new_cache)
                self._save_probe_cache(disk_cache)

        rows = []
        for spec, path in probed:
            version, error = versions[spec.key]
            rows.append({
                "key": spec.key,
                "executables": spec.executables,
                "present": bool(path),
                "path": path,
                "version": version,
                "error": error,
                "purpose": spec.purpose,
                "category": spec.category,
                "capabilities": list(spec.capabilities),
                "requires_root": spec.requires_root,
                "python_lib": spec.python_lib,
                "license": spec.license,
                "homepage": spec.homepage,
                "install_hint": spec.install_hint,
            })
        rows = sorted(rows, key=lambda x: (x["category"], x["key"]))
        if not self.custom_paths and self.specs == SPECS:
            ToolManager._shared_inspect_cache = rows
            ToolManager._shared_inspect_at = _time.time()
        return rows

    def get_by_category(self, category: str) -> List[Dict]:
        return [t for t in self.inspect() if t["category"] == category]

    def get_available(self) -> List[Dict]:
        return [t for t in self.inspect() if t["present"]]

    def get_missing(self) -> List[Dict]:
        return [t for t in self.inspect() if not t["present"]]

    def is_available(self, key: str) -> bool:
        spec = self.by_key.get(key)
        if not spec:
            return False
        return bool(self._find_tool_path(spec))

    def get_capabilities(self, capability: str) -> List[Dict]:
        """Get all tools that provide a capability, e.g. 'disasm'."""
        return [t for t in self.inspect() if capability in t["capabilities"] and t["present"]]

    def install_plan(self, keys: Optional[List[str]] = None) -> List[Dict]:
        family = self._package_family()
        selected = keys or [s.key for s in self.specs]
        plan = []
        seen = set()
        for key in selected:
            if key in seen:
                continue
            seen.add(key)
            if key not in self.by_key:
                plan.append({"key": key, "status": "unknown_tool"})
                continue
            spec = self.by_key[key]
            path = self._find_tool_path(spec)
            if path:
                plan.append({"key": key, "status": "already_present", "path": path})
                continue
            manager = None
            package = None
            for candidate in (family, "pip", "apt", "dnf", "brew", "gem"):
                if candidate in spec.packages:
                    manager = candidate
                    package = spec.packages[candidate]
                    break
            if package:
                plan.append({
                    "key": key,
                    "status": "available",
                    "manager": manager,
                    "package": package,
                    "command": self._command(manager, package, spec),
                    "category": spec.category,
                    "license": spec.license,
                    "homepage": spec.homepage,
                })
            else:
                plan.append({
                    "key": key,
                    "status": "manual",
                    "message": "No safe package recipe configured; install from official project documentation.",
                    "category": spec.category,
                    "license": spec.license,
                    "homepage": spec.homepage,
                    "install_hint": spec.install_hint,
                })
        return plan

    def install(self, keys: List[str], apply: bool = False) -> Dict:
        plan = self.install_plan(keys)
        if not apply:
            return {
                "status": "plan_only",
                "plan": plan,
                "message": "No installation performed. Re-run with apply=True after reviewing the plan. Use --dry-run to see plan."
            }
        if os.geteuid() != 0:
            return {"status": "refused", "error": "system_install_requires_root_or_user_confirmation"}
        results = []
        for item in plan:
            if item.get("status") != "available":
                results.append(item)
                continue
            command = item["command"]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            results.append({
                **item,
                "status": "installed" if proc.returncode == 0 else "failed",
                "returncode": proc.returncode,
                "stderr": proc.stderr[-1000:]
            })
        return {"status": "completed", "results": results}

    def summary(self) -> Dict:
        all_tools = self.inspect()
        by_cat = {}
        for t in all_tools:
            cat = t["category"]
            if cat not in by_cat:
                by_cat[cat] = {"total": 0, "present": 0, "tools": []}
            by_cat[cat]["total"] += 1
            if t["present"]:
                by_cat[cat]["present"] += 1
            by_cat[cat]["tools"].append(t["key"])

        return {
            "total": len(all_tools),
            "present": len([t for t in all_tools if t["present"]]),
            "missing": len([t for t in all_tools if not t["present"]]),
            "by_category": by_cat,
            "capabilities": {
                "disasm": len(self.get_capabilities("disasm")),
                "decompile": len(self.get_capabilities("decompile")),
                "rop": len(self.get_capabilities("rop")),
                "firmware": len(self.get_capabilities("firmware")),
            }
        }

    @staticmethod
    def _package_family() -> str:
        if shutil.which("apt-get"):
            return "apt"
        if shutil.which("dnf"):
            return "dnf"
        if shutil.which("brew"):
            return "brew"
        if shutil.which("pip"):
            return "pip"
        return "unknown"

    @staticmethod
    def _command(family: str, package: str, spec: ToolSpec) -> List[str]:
        if family == "apt":
            return ["sudo", "apt-get", "install", "-y", package]
        if family == "dnf":
            return ["sudo", "dnf", "install", "-y", package]
        if family == "brew":
            return ["brew", "install", package]
        if family == "gem":
            return ["gem", "install", package]
        return [sys.executable or "python3", "-m", "pip", "install", package]
