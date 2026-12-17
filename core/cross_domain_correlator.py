"""Cross-Domain Finding Correlator v8.0.0
Corrèle les findings entre domaines (source, binaire, APK, firmware, réseau)
pour produire des insights actionnables.

Exemple : un buffer overflow en C → fonction Java dans APK → permission Android
→ réseau C2 → corrélation complète.
"""
from __future__ import annotations

import re
import hashlib
from typing import Any, Dict, List, Set, Tuple
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Correlation:
    """Corrélation entre deux findings de domaines différents."""
    source_finding: str
    target_finding: str
    source_domain: str
    target_domain: str
    correlation_type: str  # data_flow, control_flow, taint, behavioral
    confidence: float  # 0.0 - 1.0
    description: str
    attack_chain: List[str] = field(default_factory=list)


class CrossDomainCorrelator:
    """Corrélateur cross-domain pour findings de sécurité."""

    # Patterns de corrélation entre domaines
    TAINT_PATTERNS = {
        "source_to_binary": [
            (r"strcpy|strcat|sprintf|gets", "buffer_overflow"),
            (r"malloc|calloc|realloc", "heap_corruption"),
            (r"fopen|open|read|write", "file_disclosure"),
            (r"system|exec|execve|popen", "command_injection"),
        ],
        "binary_to_apk": [
            (r"JNI_OnLoad|Java_", "native_method"),
            (r"dex|odex|vdex", "dex_manipulation"),
            (r"lib.*\.so", "native_library"),
        ],
        "apk_to_network": [
            (r"http://|https://|ftp://", "network_endpoint"),
            (r"socket|connect|bind", "network_socket"),
            (r"dns|resolve", "dns_query"),
        ],
        "firmware_to_binary": [
            (r"busybox|dropback|telnetd", "backdoor_service"),
            (r"wget|curl|tftp", "remote_update"),
            (r"gdbserver|strace", "debug_service"),
        ],
    }

    def __init__(self):
        self.correlations: List[Correlation] = []
        self.findings_index: Dict[str, List[Dict]] = defaultdict(list)

    def index_findings(self, domain: str, findings: List[Dict]) -> None:
        """Indexe les findings par domaine pour corrélation rapide."""
        self.findings_index[domain].extend(findings)

    def correlate_all(self) -> List[Correlation]:
        """Exécute toutes les corrélations cross-domain."""
        self.correlations = []

        # Source → Binary
        if "source" in self.findings_index and "binary" in self.findings_index:
            self._correlate_source_to_binary()

        # Binary → APK
        if "binary" in self.findings_index and "apk" in self.findings_index:
            self._correlate_binary_to_apk()

        # APK → Network
        if "apk" in self.findings_index and "network" in self.findings_index:
            self._correlate_apk_to_network()

        # Firmware → Binary
        if "firmware" in self.findings_index and "binary" in self.findings_index:
            self._correlate_firmware_to_binary()

        return self.correlations

    def _correlate_source_to_binary(self) -> None:
        """Corrèle les findings source avec les findings binaires."""
        source_findings = self.findings_index.get("source", [])
        binary_findings = self.findings_index.get("binary", [])

        for src in source_findings:
            src_desc = src.get("description", "").lower()
            src_file = src.get("file", "")

            for bin_f in binary_findings:
                bin_func = bin_f.get("function", "")
                bin_type = bin_f.get("type", "").lower()

                # Recherche de patterns de taint
                for pattern, corr_type in self.TAINT_PATTERNS["source_to_binary"]:
                    if re.search(pattern, src_desc):
                        confidence = self._compute_confidence(src, bin_f)
                        self.correlations.append(Correlation(
                            source_finding=src.get("id", ""),
                            target_finding=bin_f.get("id", ""),
                            source_domain="source",
                            target_domain="binary",
                            correlation_type="taint",
                            confidence=confidence,
                            description=f"Possible taint: {src_desc[:50]} → {bin_func}",
                            attack_chain=[src_desc[:50], bin_func]
                        ))

    def _correlate_binary_to_apk(self) -> None:
        """Corrèle les findings binaires avec les findings APK."""
        binary_findings = self.findings_index.get("binary", [])
        apk_findings = self.findings_index.get("apk", [])

        for bin_f in binary_findings:
            bin_func = bin_f.get("function", "").lower()

            for apk_f in apk_findings:
                apk_name = apk_f.get("name", "").lower()

                # Corrélation par nom de fonction
                if bin_func and bin_func in apk_name:
                    confidence = self._compute_confidence(bin_f, apk_f)
                    self.correlations.append(Correlation(
                        source_finding=bin_f.get("id", ""),
                        target_finding=apk_f.get("id", ""),
                        source_domain="binary",
                        target_domain="apk",
                        correlation_type="control_flow",
                        confidence=confidence,
                        description=f"Native method bridge: {bin_func} → {apk_name}",
                        attack_chain=[bin_func, apk_name]
                    ))

    def _correlate_apk_to_network(self) -> None:
        """Corrèle les findings APK avec les findings réseau."""
        apk_findings = self.findings_index.get("apk", [])
        network_findings = self.findings_index.get("network", [])

        for apk_f in apk_findings:
            apk_desc = apk_f.get("description", "").lower()

            for net_f in network_findings:
                net_desc = net_f.get("description", "").lower()

                # Corrélation par URL ou endpoint
                urls_apk = set(re.findall(r'https?://[^\s"\']+', apk_desc))
                urls_net = set(re.findall(r'https?://[^\s"\']+', net_desc))

                if urls_apk & urls_net:  # Intersection
                    confidence = min(1.0, len(urls_apk & urls_net) * 0.5 + 0.5)
                    self.correlations.append(Correlation(
                        source_finding=apk_f.get("id", ""),
                        target_finding=net_f.get("id", ""),
                        source_domain="apk",
                        target_domain="network",
                        correlation_type="data_flow",
                        confidence=confidence,
                        description=f"Network endpoint match: {list(urls_apk & urls_net)[0][:60]}",
                        attack_chain=[apk_desc[:50], net_desc[:50]]
                    ))

    def _correlate_firmware_to_binary(self) -> None:
        """Corrèle les findings firmware avec les findings binaires."""
        firmware_findings = self.findings_index.get("firmware", [])
        binary_findings = self.findings_index.get("binary", [])

        for fw_f in firmware_findings:
            fw_desc = fw_f.get("description", "").lower()

            for bin_f in binary_findings:
                bin_desc = bin_f.get("description", "").lower()

                # Corrélation par backdoor ou service debug
                if any(kw in fw_desc for kw in ["backdoor", "telnetd", "gdbserver"]):
                    if any(kw in bin_desc for kw in ["debug", "shell", "exec"]):
                        confidence = self._compute_confidence(fw_f, bin_f)
                        self.correlations.append(Correlation(
                            source_finding=fw_f.get("id", ""),
                            target_finding=bin_f.get("id", ""),
                            source_domain="firmware",
                            target_domain="binary",
                            correlation_type="behavioral",
                            confidence=confidence,
                            description=f"Backdoor behavior: {fw_desc[:50]} → {bin_desc[:50]}",
                            attack_chain=[fw_desc[:50], bin_desc[:50]]
                        ))

    def _compute_confidence(self, finding1: Dict, finding2: Dict) -> float:
        """Calcule un score de confiance entre 0.0 et 1.0."""
        score = 0.0

        # Bonus pour sévérité élevée
        sev1 = finding1.get("severity", "low").lower()
        sev2 = finding2.get("severity", "low").lower()
        if sev1 in ("critical", "high") and sev2 in ("critical", "high"):
            score += 0.3
        elif sev1 in ("critical", "high", "medium") or sev2 in ("critical", "high", "medium"):
            score += 0.15

        # Bonus pour corroboration (même CWE)
        cwe1 = finding1.get("cwe", "")
        cwe2 = finding2.get("cwe", "")
        if cwe1 and cwe2 and cwe1 == cwe2:
            score += 0.4

        # Bonus pour localisation proche
        loc1 = finding1.get("location", {})
        loc2 = finding2.get("location", {})
        if isinstance(loc1, dict) and isinstance(loc2, dict):
            if loc1.get("file") == loc2.get("file"):
                score += 0.2

        return min(1.0, score)

    def get_attack_chains(self) -> List[List[str]]:
        """Retrouve les chaînes d'attaque complètes (graph de corrélations)."""
        chains: List[List[str]] = []
        visited: Set[str] = set()

        for corr in self.correlations:
            if corr.confidence >= 0.6 and corr.source_finding not in visited:
                chain = self._trace_chain(corr.source_finding, [])
                if len(chain) > 1:
                    chains.append(chain)
                visited.add(corr.source_finding)

        return chains

    def _trace_chain(self, finding_id: str, current_chain: List[str]) -> List[str]:
        """Remonte la chaîne de corrélations à partir d'un finding."""
        current_chain = current_chain + [finding_id]

        for corr in self.correlations:
            if corr.source_finding == finding_id and corr.confidence >= 0.5:
                return self._trace_chain(corr.target_finding, current_chain)

        return current_chain

    def to_dict(self, auto_correlate: bool = True) -> Dict[str, Any]:
        """Exporte les corrélations en dictionnaire sérialisable."""
        if auto_correlate and not self.correlations and self.findings_index:
            self.correlate_all()
        return {
            "correlations": [
                {
                    "source_finding": c.source_finding,
                    "target_finding": c.target_finding,
                    "source_domain": c.source_domain,
                    "target_domain": c.target_domain,
                    "type": c.correlation_type,
                    "confidence": round(c.confidence, 3),
                    "description": c.description,
                    "attack_chain": c.attack_chain,
                }
                for c in self.correlations
            ],
            "attack_chains": self.get_attack_chains(),
            "total_correlations": len(self.correlations),
            "high_confidence": len([c for c in self.correlations if c.confidence >= 0.7]),
        }
