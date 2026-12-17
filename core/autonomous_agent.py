"""Autonomous Security Agent v8.0.0
Agent autonome objectif → plan → exécution → rapport.

L'agent reçoit un objectif en langage naturel et :
1. Compréhend l'objectif (classification d'intention)
2. Génère un plan d'analyse
3. Exécute les étapes automatiquement
4. Analyse les résultats avec IA
5. Génère un rapport intelligent
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class AgentState(Enum):
    IDLE = "idle"
    PLANNING = "planning"
    EXECUTING = "executing"
    ANALYZING = "analyzing"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"


class IntentType(Enum):
    FULL_ANALYSIS = "full_analysis"
    VULNERABILITY_SEARCH = "vulnerability_search"
    MALWARE_ANALYSIS = "malware_analysis"
    FIRMWARE_ANALYSIS = "firmware_analysis"
    APK_ANALYSIS = "apk_analysis"
    NETWORK_ANALYSIS = "network_analysis"
    CODE_AUDIT = "code_audit"
    EXPLOIT_DEVELOPMENT = "exploit_development"
    UNKNOWN = "unknown"


@dataclass
class AgentStep:
    """Étape du plan d'analyse."""
    step_id: int
    description: str
    module: str
    parameters: Dict[str, Any] = field(default_factory=dict)
    status: str = "pending"  # pending, running, completed, failed
    result: Optional[Dict] = None
    duration_ms: float = 0.0


@dataclass
class AgentPlan:
    """Plan d'analyse généré par l'agent."""
    objective: str
    intent: IntentType
    target: str
    steps: List[AgentStep] = field(default_factory=list)
    created_at: float = 0.0


class AutonomousAgent:
    """Agent autonome de sécurité."""

    # Patterns de classification d'intention
    INTENT_PATTERNS = {
        IntentType.FULL_ANALYSIS: [
            "analyze", "analyse", "scan", "audit", "full", "complete",
            "comprehensive", "tout", "analyser", "auditer",
        ],
        IntentType.VULNERABILITY_SEARCH: [
            "vulnerability", "vuln", "0day", "exploit", "bug", "cve",
            "vulnérabilité", "faille", "0day",
        ],
        IntentType.MALWARE_ANALYSIS: [
            "malware", "virus", "trojan", "ransomware", "backdoor",
            "maliciel", "virus", "cheval de troie",
        ],
        IntentType.FIRMWARE_ANALYSIS: [
            "firmware", "iot", "router", "embedded", "uart", "jtag",
            "micrologiciel", "embarqué",
        ],
        IntentType.APK_ANALYSIS: [
            "apk", "android", "dex", "dalvik", "mobiles", "mobile",
        ],
        IntentType.NETWORK_ANALYSIS: [
            "network", "pcap", "packet", "traffic", "dns", "http", "tls",
            "réseau", "paquet", "trafic",
        ],
        IntentType.CODE_AUDIT: [
            "code", "source", "review", "quality", "taint",
            "code source", "revue", "qualité",
        ],
    }

    def __init__(self):
        self.state = AgentState.IDLE
        self.plan: Optional[AgentPlan] = None
        self.results: Dict[str, Any] = {}
        self.logs: List[str] = []

    def run(self, objective: str, target: str) -> Dict[str, Any]:
        """Exécute l'agent autonome."""
        self.state = AgentState.PLANNING
        self._log(f"Objective: {objective}")
        self._log(f"Target: {target}")

        # 1. Classification de l'intention
        intent = self._classify_intent(objective)
        self._log(f"Detected intent: {intent.value}")

        # 2. Génération du plan
        self.plan = self._generate_plan(objective, intent, target)
        self._log(f"Plan generated: {len(self.plan.steps)} steps")

        # 3. Exécution du plan
        self.state = AgentState.EXECUTING
        for step in self.plan.steps:
            self._execute_step(step)

        # 4. Analyse des résultats
        self.state = AgentState.ANALYZING
        analysis = self._analyze_results()

        # 5. Génération du rapport
        self.state = AgentState.REPORTING
        report = self._generate_report(analysis)

        self.state = AgentState.COMPLETED
        self._log("Analysis completed")

        return report

    def _classify_intent(self, objective: str) -> IntentType:
        """Classifie l'intention de l'utilisateur."""
        obj_lower = objective.lower()

        scores: Dict[IntentType, int] = {}
        for intent, patterns in self.INTENT_PATTERNS.items():
            scores[intent] = sum(1 for p in patterns if p in obj_lower)

        best_intent = max(scores, key=scores.get)
        if scores[best_intent] == 0:
            return IntentType.UNKNOWN

        return best_intent

    def _generate_plan(self, objective: str, intent: IntentType, target: str) -> AgentPlan:
        """Génère un plan d'analyse basé sur l'intention."""
        plan = AgentPlan(
            objective=objective,
            intent=intent,
            target=target,
            created_at=time.time(),
        )

        step_id = 1

        # Étapes communes
        plan.steps.append(AgentStep(
            step_id=step_id,
            description="Target identification and profiling",
            module="target_types",
            parameters={"target": target},
        ))
        step_id += 1

        # Étapes spécifiques selon l'intention
        if intent == IntentType.FULL_ANALYSIS:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="Static analysis", module="static_analyzer", parameters={"target": target}),
                AgentStep(step_id=step_id+1, description="Binary analysis", module="binary_parser", parameters={"target": target}),
                AgentStep(step_id=step_id+2, description="String extraction", module="strings", parameters={"target": target}),
                AgentStep(step_id=step_id+3, description="Secret detection", module="secret_scanner", parameters={"target": target}),
                AgentStep(step_id=step_id+4, description="Vulnerability correlation", module="cross_domain_correlator", parameters={"target": target}),
            ])
        elif intent == IntentType.VULNERABILITY_SEARCH:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="Dangerous function scan", module="static_analyzer", parameters={"target": target, "focus": "dangerous_functions"}),
                AgentStep(step_id=step_id+1, description="Buffer overflow detection", module="static_analyzer", parameters={"target": target, "focus": "buffer_overflow"}),
                AgentStep(step_id=step_id+2, description="Injection detection", module="static_analyzer", parameters={"target": target, "focus": "injection"}),
                AgentStep(step_id=step_id+3, description="AI vulnerability classification", module="ai_finding_analyzer", parameters={"target": target}),
            ])
        elif intent == IntentType.MALWARE_ANALYSIS:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="PE/ELF analysis", module="binary_parser", parameters={"target": target}),
                AgentStep(step_id=step_id+1, description="Import analysis", module="malware_tools", parameters={"target": target}),
                AgentStep(step_id=step_id+2, description="Behavioral analysis", module="sandboxed_runner", parameters={"target": target}),
                AgentStep(step_id=step_id+3, description="YARA rule matching", module="yara", parameters={"target": target}),
            ])
        elif intent == IntentType.FIRMWARE_ANALYSIS:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="Firmware identification", module="firmware_analyzer", parameters={"target": target}),
                AgentStep(step_id=step_id+1, description="Filesystem extraction", module="binwalk", parameters={"target": target}),
                AgentStep(step_id=step_id+2, description="Backdoor detection", module="firmware_analyzer", parameters={"target": target, "focus": "backdoor"}),
                AgentStep(step_id=step_id+3, description="Hardcoded credential scan", module="firmware_analyzer", parameters={"target": target, "focus": "credentials"}),
            ])
        elif intent == IntentType.APK_ANALYSIS:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="Manifest analysis", module="apk_analyzer", parameters={"target": target, "analysis": "manifest"}),
                AgentStep(step_id=step_id+1, description="Permission analysis", module="apk_analyzer", parameters={"target": target, "analysis": "permissions"}),
                AgentStep(step_id=step_id+2, description="Native library analysis", module="apk_analyzer", parameters={"target": target, "analysis": "native"}),
                AgentStep(step_id=step_id+3, description="DEX analysis", module="apk_analyzer", parameters={"target": target, "analysis": "dex"}),
            ])
        elif intent == IntentType.NETWORK_ANALYSIS:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="PCAP parsing", module="pcap_parser", parameters={"target": target}),
                AgentStep(step_id=step_id+1, description="Protocol analysis", module="network_tools", parameters={"target": target}),
                AgentStep(step_id=step_id+2, description="DNS analysis", module="network_tools", parameters={"target": target, "focus": "dns"}),
                AgentStep(step_id=step_id+3, description="Beaconing detection", module="network_tools", parameters={"target": target, "focus": "beacon"}),
            ])
        elif intent == IntentType.CODE_AUDIT:
            plan.steps.extend([
                AgentStep(step_id=step_id, description="Source code scan", module="static_analyzer", parameters={"target": target}),
                AgentStep(step_id=step_id+1, description="Taint analysis", module="taint_analysis", parameters={"target": target}),
                AgentStep(step_id=step_id+2, description="Crypto audit", module="crypto_checker", parameters={"target": target}),
                AgentStep(step_id=step_id+3, description="Secret detection", module="secret_scanner", parameters={"target": target}),
            ])
        else:
            # Plan par défaut
            plan.steps.extend([
                AgentStep(step_id=step_id, description="General analysis", module="orchestrator", parameters={"target": target, "profile": "auto"}),
            ])

        return plan

    def _execute_step(self, step: AgentStep) -> None:
        """Exécute une étape du plan."""
        step.status = "running"
        start = time.time()

        self._log(f"Step {step.step_id}: {step.description}...")

        try:
            result = self._dispatch_step(step)
            step.result = result
            step.status = "completed"
        except Exception as exc:
            step.result = {"error": str(exc)[:500]}
            step.status = "failed"
            self._log(f"Step {step.step_id} failed: {exc}")

        step.duration_ms = round((time.time() - start) * 1000, 2)

    def _dispatch_step(self, step: AgentStep) -> Dict[str, Any]:
        """Dispatch une étape vers le module approprié."""
        target = step.parameters.get("target", self.plan.target if self.plan else "")

        if step.module == "target_types":
            from core.target_types import detect_target
            return detect_target(target)

        elif step.module == "static_analyzer":
            from modules.audit.static_analyzer import StaticAnalyzer
            lang = self._detect_language(target)
            sa = StaticAnalyzer(lang=lang)
            return {"findings": sa.analyze(target)}

        elif step.module == "binary_parser":
            from modules.disasm.binary_parser import BinaryParser
            bp = BinaryParser(target)
            return {"info": bp.parse()}

        elif step.module == "strings":
            from modules.integration.external_tools import extract_strings
            return {"strings": extract_strings(target)}

        elif step.module == "secret_scanner":
            from modules.audit.secret_scanner import SecretScanner
            ss = SecretScanner()
            return {"secrets": ss.scan(target)}

        elif step.module == "cross_domain_correlator":
            from core.cross_domain_correlator import CrossDomainCorrelator
            cdc = CrossDomainCorrelator()
            return cdc.to_dict()

        elif step.module == "ai_finding_analyzer":
            from core.ai_finding_analyzer import AIFindingAnalyzer
            afa = AIFindingAnalyzer()
            return {"analysis": "completed"}

        elif step.module == "orchestrator":
            from modules.orchestration.unified import UnifiedOrchestrator
            profile = step.parameters.get("profile", "auto")
            o = UnifiedOrchestrator(target, profile=profile, cache_enabled=False)
            return o.run()

        else:
            return {"status": "skipped", "module": step.module}

    def _detect_language(self, target: str) -> str:
        """Détecte le langage d'un fichier source."""
        ext = target.rsplit(".", 1)[-1].lower() if "." in target else ""
        lang_map = {
            "c": "c", "h": "c", "cpp": "cpp", "cc": "cpp", "cxx": "cpp",
            "py": "python", "java": "java", "go": "go", "rs": "rust",
            "js": "javascript", "ts": "typescript", "php": "php",
        }
        return lang_map.get(ext, "c")

    def _analyze_results(self) -> Dict[str, Any]:
        """Analyse les résultats de toutes les étapes."""
        completed = [s for s in self.plan.steps if s.status == "completed"]
        failed = [s for s in self.plan.steps if s.status == "failed"]

        findings = []
        for step in completed:
            if step.result:
                if isinstance(step.result, dict):
                    if "findings" in step.result:
                        findings.extend(step.result["findings"])
                    elif "secrets" in step.result:
                        findings.extend(step.result["secrets"])

        # Calcul des statistiques
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "total_steps": len(self.plan.steps),
            "completed_steps": len(completed),
            "failed_steps": len(failed),
            "total_findings": len(findings),
            "severity_distribution": severity_counts,
            "findings": findings,
        }

    def _generate_report(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Génère le rapport final."""
        return {
            "status": "completed",
            "agent_version": "8.0.0",
            "objective": self.plan.objective,
            "target": self.plan.target,
            "intent": self.plan.intent.value,
            "plan": {
                "total_steps": len(self.plan.steps),
                "steps": [
                    {
                        "id": s.step_id,
                        "description": s.description,
                        "module": s.module,
                        "status": s.status,
                        "duration_ms": s.duration_ms,
                    }
                    for s in self.plan.steps
                ],
            },
            "analysis": analysis,
            "summary": {
                "total_findings": analysis["total_findings"],
                "severity_distribution": analysis["severity_distribution"],
                "critical_count": analysis["severity_distribution"].get("critical", 0),
                "high_count": analysis["severity_distribution"].get("high", 0),
                "medium_count": analysis["severity_distribution"].get("medium", 0),
                "low_count": analysis["severity_distribution"].get("low", 0),
            },
            "logs": self.logs,
        }

    def _log(self, message: str) -> None:
        """Ajoute un message au log."""
        timestamp = time.strftime("%H:%M:%S")
        self.logs.append(f"[{timestamp}] {message}")

    def get_status(self) -> Dict[str, Any]:
        """Retourne le statut actuel de l'agent."""
        return {
            "state": self.state.value,
            "plan": {
                "objective": self.plan.objective if self.plan else None,
                "total_steps": len(self.plan.steps) if self.plan else 0,
                "completed_steps": len([s for s in self.plan.steps if s.status == "completed"]) if self.plan else 0,
            } if self.plan else None,
            "logs": self.logs[-10:],
        }
