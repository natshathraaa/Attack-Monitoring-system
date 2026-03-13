"""
eBPF Threat Collector Service

Supports two runtime sources:
1) simulated (default) for demo resilience
2) falco (real-time Falco event ingestion)

The stream output format is intentionally stable so frontend pages do not
require changes during source cutover.
"""

import asyncio
import ipaddress
import json
import os
import random
import time
from dataclasses import dataclass, field
from typing import AsyncGenerator, Optional
from collections import defaultdict

from ..config import get_settings


@dataclass
class ThreatFlow:
    """Represents a network flow with threat classification"""
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str
    threat_level: str  # HIGH, MEDIUM, LOW
    confidence: float  # 0-1
    rule_name: str
    timestamp: float
    correlation_id: Optional[str] = None  # Links related events
    reputation_score: float = field(default=0.5)  # 0-1, higher = more malicious
    geolocation: Optional[str] = None  # Country/region
    
    def to_dict(self):
        return {
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "threat_level": self.threat_level,
            "confidence": self.confidence,
            "rule_name": self.rule_name,
            "timestamp": self.timestamp,
            "correlation_id": self.correlation_id,
            "reputation_score": self.reputation_score,
            "geolocation": self.geolocation,
        }


class eBPFCollector:
    """
    Collects threat events from eBPF-enabled kernel monitoring.
    
    Hour 2: Enhanced with realistic threat patterns:
    - Port scanning (multiple connections to many ports from one source)
    - Brute force attacks (repeated failed auth attempts)
    - Data exfiltration (large data transfers to external IPs)
    - Malware execution (suspicious process behavior)
    - Privilege escalation (kernel-level exploit attempts)
    
    Currently uses ENHANCED SIMULATED DATA for demo (very realistic).
    Hour 3+: Replace with real Falco gRPC connection.
    """

    _runtime = {
        "source": "simulated",
        "ingested_events": 0,
        "parse_errors": 0,
        "dropped_events": 0,
        "simulated_flows": 0,
        "uptime_seconds": 0.0,
        "filtered_events": 0,
    }

    PRIORITY_ORDER = {
        "emergency": 7,
        "alert": 6,
        "critical": 5,
        "error": 4,
        "warning": 3,
        "notice": 2,
        "informational": 1,
        "debug": 0,
    }

    FALCO_NETWORK_EVT_TYPES = {
        "accept",
        "accept4",
        "bind",
        "connect",
        "listen",
        "recvfrom",
        "recvmsg",
        "sendto",
        "sendmsg",
        "socket",
    }

    # Deterministic classifier keyed by Falco rule name text.
    FALCO_RULE_CLASSIFICATION = [
        ("port scan", "Port Scan", "Reconnaissance", "T1046"),
        ("network service discovery", "Port Scan", "Reconnaissance", "T1046"),
        ("brute force", "Brute Force", "Credential Access", "T1110"),
        ("password", "Credential Abuse", "Credential Access", "T1078"),
        ("credential", "Credential Abuse", "Credential Access", "T1078"),
        ("reverse shell", "Remote Execution", "Execution", "T1059"),
        ("command", "Suspicious Command", "Execution", "T1059"),
        ("privilege escalation", "Privilege Escalation", "Privilege Escalation", "T1068"),
        ("setuid", "Privilege Escalation", "Privilege Escalation", "T1068"),
        ("kernel", "Kernel Abuse", "Privilege Escalation", "T1068"),
        ("exfiltration", "Data Exfiltration", "Exfiltration", "T1041"),
        ("outbound", "Suspicious Outbound", "Exfiltration", "T1041"),
        ("c2", "Command and Control", "Command and Control", "T1071"),
        ("malware", "Malware Execution", "Execution", "T1204"),
        ("crypto", "Crypto Mining", "Impact", "T1496"),
        ("defense evasion", "Defense Evasion", "Defense Evasion", "T1070"),
    ]
    
    # Sample IPs - with attacker IPs separated for realistic patterns
    INTERNAL_IPS = [
        "192.168.1.100", "192.168.1.101", "192.168.1.102",
        "192.168.1.103", "192.168.1.104", "192.168.1.105",
        "10.0.0.50", "10.0.0.51", "10.0.0.52",
    ]
    
    # Known malicious IPs (for demo realism)
    ATTACKER_IPS = [
        "203.0.113.45",    # "Russian botnet"
        "198.51.100.22",   # "Chinese C2"
        "192.0.2.88",      # "Unknown threat"
        "198.51.100.100",  # "Ransomware group"
        "203.0.113.200",   # "APT infrastructure"
    ]
    
    # Geolocation map for demo
    GEO_MAP = {
        "203.0.113.45": "RU",
        "198.51.100.22": "CN",
        "192.0.2.88": "??",
        "198.51.100.100": "RU",
        "203.0.113.200": "KP",
    }
    
    # Threat patterns (rule name, base threat level, base confidence)
    THREAT_PATTERNS = {
        "port_scan": [
            ("Port Scanning Detected", "HIGH", 0.92),
            ("Multiple Port Connections", "MEDIUM", 0.80),
            ("Network Discovery Probe", "MEDIUM", 0.75),
        ],
        "brute_force": [
            ("Brute Force Login Detected", "HIGH", 0.98),
            ("Failed Auth Attempts", "MEDIUM", 0.85),
            ("Repeated Connection Attempts", "MEDIUM", 0.80),
        ],
        "data_exfil": [
            ("Potential Data Exfiltration", "HIGH", 0.95),
            ("Large Data Transfer to External IP", "HIGH", 0.90),
            ("Suspicious Outbound Connection", "MEDIUM", 0.78),
        ],
        "malware": [
            ("Suspicious Process Execution", "HIGH", 0.95),
            ("Potential Crypto Mining", "MEDIUM", 0.85),
            ("Unusual Process Behavior", "MEDIUM", 0.82),
        ],
        "escalation": [
            ("Privilege Escalation Attempt", "HIGH", 0.98),
            ("Kernel Exploit Detection", "HIGH", 0.99),
            ("Unauthorized Privilege Grant", "HIGH", 0.96),
        ],
        "normal": [
            ("Executed from /tmp", "MEDIUM", 0.80),
            ("Shell Script Execution", "LOW", 0.60),
            ("File Descriptor Open", "LOW", 0.40),
            ("Network Listen Socket", "LOW", 0.35),
        ]
    }
    
    def __init__(self):
        self.settings = get_settings()
        self.start_time = time.time()
        self.flow_count = 0
        self.correlation_groups = defaultdict(list)
        self.active_attacks = {}  # Track ongoing attack patterns
        self.last_pattern_time = defaultdict(float)
        self.stream_source = self.settings.THREAT_STREAM_SOURCE.lower().strip()
        self.parse_errors = 0
        self.dropped_events = 0
        self.ingested_events = 0
        self.filtered_events = 0
        self._sync_runtime()

    def _sync_runtime(self):
        eBPFCollector._runtime.update({
            "source": self.stream_source,
            "ingested_events": self.ingested_events,
            "parse_errors": self.parse_errors,
            "dropped_events": self.dropped_events,
            "simulated_flows": self.flow_count,
            "uptime_seconds": round(time.time() - self.start_time, 1),
            "filtered_events": self.filtered_events,
        })

    def _map_mitre(self, rule_name: str) -> tuple[str, str, str]:
        """Deterministically map Falco rule names to ATT&CK metadata."""
        rule = (rule_name or "").lower()
        for key, attack_type, tactic, technique in self.FALCO_RULE_CLASSIFICATION:
            if key in rule:
                return attack_type, tactic, technique
        return "Suspicious Activity", "Defense Evasion", "T1070"

    def _to_unified_event(self, flow: ThreatFlow) -> dict:
        """Convert internal flow object to the system-wide event JSON schema."""
        attack_type, mitre_tactic, mitre_technique = self._map_mitre(flow.rule_name)

        return {
            "timestamp": str(int(flow.timestamp * 1000)),
            "source_ip": flow.source_ip,
            "destination_ip": flow.dest_ip,
            "country": flow.geolocation or "Unknown",
            "severity": flow.threat_level.lower(),  # Convert to lowercase for frontend
            "confidence": round(float(flow.confidence), 3),
            "reputation_score": round(float(flow.reputation_score), 3),
            "attack_type": attack_type,
            "mitre_tactic": mitre_tactic,
            "mitre_technique": mitre_technique,
            "correlation_id": flow.correlation_id or "unknown",
        }

    def runtime_status(self) -> dict:
        """Runtime details for health and debug endpoints."""
        self._sync_runtime()
        return dict(eBPFCollector._runtime)
    
    def _get_pattern_type(self) -> str:
        """Decide which threat pattern to generate (biased toward realism)"""
        rand = random.random()
        if rand < 0.15:  # 15% port scans
            return "port_scan"
        elif rand < 0.25:  # 10% brute force
            return "brute_force"
        elif rand < 0.35:  # 10% data exfil
            return "data_exfil"
        elif rand < 0.45:  # 10% malware
            return "malware"
        elif rand < 0.55:  # 10% escalation
            return "escalation"
        else:  # 45% normal
            return "normal"
    
    def _calculate_correlation_id(self, source: str, pattern: str) -> str:
        """Generate correlation ID for related events"""
        return f"{pattern}:{source[-3:]}"  # Group by pattern + source suffix
    
    def _get_attacker_reputation(self, ip: str) -> float:
        """Higher score = more likely to be malicious"""
        if ip in self.ATTACKER_IPS:
            return random.uniform(0.85, 0.99)  # Known attackers
        return random.uniform(0.20, 0.50)  # Random legitimate IPs
    
    def _get_geolocation(self, ip: str) -> str:
        """Return geolocation for IP"""
        if ip in self.GEO_MAP:
            return self.GEO_MAP[ip]
        # Simulate geolocation for random IPs
        regions = ["US", "EU", "CN", "RU", "JP", "BR"]
        return random.choice(regions)
    
    def _generate_port_scan_sequence(self, source: str) -> list:
        """Generate a sequence of port scan events"""
        target = random.choice(self.INTERNAL_IPS)
        ports = random.sample([22, 80, 443, 3306, 5432, 8080, 8443, 27017, 6379], 
                             k=random.randint(3, 6))
        
        flows = []
        correlation_id = self._calculate_correlation_id(source, "port_scan")
        
        for port in ports:
            rule_name, threat_level, base_conf = random.choice(self.THREAT_PATTERNS["port_scan"])
            flow = ThreatFlow(
                source_ip=source,
                dest_ip=target,
                dest_port=port,
                protocol="TCP",
                threat_level=threat_level,
                confidence=base_conf + random.uniform(-0.05, 0.05),
                rule_name=rule_name,
                timestamp=time.time(),
                correlation_id=correlation_id,
                reputation_score=self._get_attacker_reputation(source),
                geolocation=self._get_geolocation(source),
            )
            flows.append(flow)
        
        return flows
    
    def _generate_brute_force_sequence(self, source: str) -> list:
        """Generate brute force attack sequence"""
        target = random.choice(self.INTERNAL_IPS)
        correlation_id = self._calculate_correlation_id(source, "brute_force")
        
        flows = []
        for _ in range(random.randint(2, 5)):
            rule_name, threat_level, base_conf = random.choice(self.THREAT_PATTERNS["brute_force"])
            flow = ThreatFlow(
                source_ip=source,
                dest_ip=target,
                dest_port=random.choice([22, 3306, 5432]),  # SSH, MySQL, Postgres
                protocol="TCP",
                threat_level=threat_level,
                confidence=base_conf + random.uniform(-0.02, 0.02),
                rule_name=rule_name,
                timestamp=time.time(),
                correlation_id=correlation_id,
                reputation_score=self._get_attacker_reputation(source),
                geolocation=self._get_geolocation(source),
            )
            flows.append(flow)
        
        return flows
    
    def _generate_data_exfil_sequence(self, source: str) -> list:
        """Generate data exfiltration attack"""
        target = random.choice(self.ATTACKER_IPS)
        correlation_id = self._calculate_correlation_id(source, "data_exfil")
        
        rule_name, threat_level, base_conf = random.choice(self.THREAT_PATTERNS["data_exfil"])
        flow = ThreatFlow(
            source_ip=source,
            dest_ip=target,
            dest_port=random.choice([443, 8080, 9999]),
            protocol="TCP",
            threat_level=threat_level,
            confidence=base_conf + random.uniform(-0.03, 0.03),
            rule_name=rule_name,
            timestamp=time.time(),
            correlation_id=correlation_id,
            reputation_score=self._get_attacker_reputation(target),
            geolocation=self._get_geolocation(target),
        )
        
        return [flow]
    
    async def _stream_simulated_flows(self) -> AsyncGenerator[ThreatFlow, None]:
        """Existing realistic simulation stream (fallback-safe)."""
        while True:
            # Decide which pattern to generate
            pattern = self._get_pattern_type()
            
            # Select source (mostly internal IPs, sometimes attacker IPs)
            if random.random() < 0.3:  # 30% chance attacker is source
                source = random.choice(self.ATTACKER_IPS)
            else:
                source = random.choice(self.INTERNAL_IPS)
            
            # Generate flow(s) based on pattern
            flows = []
            
            if pattern == "port_scan":
                flows = self._generate_port_scan_sequence(source)
                delay = 0.05  # Fast sequence for port scan
            elif pattern == "brute_force":
                flows = self._generate_brute_force_sequence(source)
                delay = 0.15  # Medium speed for brute force
            elif pattern == "data_exfil":
                flows = self._generate_data_exfil_sequence(source)
                delay = 0.5  # Slower for data exfil
            else:  # malware, escalation, normal
                rule_name, threat_level, base_conf = random.choice(
                    self.THREAT_PATTERNS.get(pattern, self.THREAT_PATTERNS["normal"])
                )
                correlation_id = self._calculate_correlation_id(source, pattern)
                flow = ThreatFlow(
                    source_ip=source,
                    dest_ip=random.choice(self.INTERNAL_IPS),
                    dest_port=random.choice([22, 80, 443, 3306, 5432, 8080, 27017]),
                    protocol=random.choice(["TCP", "UDP"]),
                    threat_level=threat_level,
                    confidence=base_conf + random.uniform(-0.05, 0.05),
                    rule_name=rule_name,
                    timestamp=time.time(),
                    correlation_id=correlation_id,
                    reputation_score=self._get_attacker_reputation(source),
                    geolocation=self._get_geolocation(source),
                )
                flows = [flow]
                delay = random.uniform(0.2, 0.6)
            
            # Stream the flows
            for flow in flows:
                self.flow_count += 1
                self._sync_runtime()
                yield flow
                await asyncio.sleep(0.05)  # Small delay between individual flows
            
            # Wait before next pattern
            await asyncio.sleep(delay)

    def _extract_json_object(self, line: str) -> Optional[dict]:
        """Extract and parse JSON object from noisy log lines."""
        line = line.strip()
        if not line:
            return None

        start = line.find("{")
        if start == -1:
            return None

        raw = line[start:]
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    def _priority_to_threat(self, priority: str) -> tuple[str, float]:
        """Map Falco priority to dashboard threat level and confidence."""
        p = (priority or "").lower()
        if p in {"emergency", "alert", "critical"}:
            return "HIGH", 0.98
        if p in {"error", "warning"}:
            return "MEDIUM", 0.82
        return "LOW", 0.65

    def _is_allowed_priority(self, priority: str) -> bool:
        """Drop events below configured minimum Falco priority."""
        min_priority = (self.settings.FALCO_MIN_PRIORITY or "warning").lower().strip()
        min_rank = self.PRIORITY_ORDER.get(min_priority, self.PRIORITY_ORDER["warning"])
        rank = self.PRIORITY_ORDER.get((priority or "").lower(), 0)
        return rank >= min_rank

    def _is_valid_ip(self, ip_value: str) -> bool:
        try:
            ipaddress.ip_address(ip_value)
            return True
        except ValueError:
            return False

    def _is_network_event(self, event: dict) -> bool:
        """Strict filter: keep only Falco events with network semantics."""
        output_fields = event.get("output_fields") or {}

        evt_type = str(output_fields.get("evt.type") or "").lower()
        if evt_type in self.FALCO_NETWORK_EVT_TYPES:
            return True

        sip = output_fields.get("fd.sip") or output_fields.get("fd.cip")
        dip = output_fields.get("fd.dip") or output_fields.get("fd.rip")
        if sip and dip and self._is_valid_ip(str(sip)) and self._is_valid_ip(str(dip)):
            return True

        # Last fallback for network-like rules when output_fields are sparse.
        rule_name = str(event.get("rule") or "").lower()
        keywords = ("network", "socket", "port", "outbound", "inbound", "dns", "http", "ssh")
        return any(k in rule_name for k in keywords)

    def _to_timestamp(self, value) -> float:
        """Convert Falco timestamp variants to epoch seconds."""
        if isinstance(value, (int, float)):
            return float(value)
        # Keep parser simple/robust: fallback to current time for string dates.
        return time.time()

    def _build_correlation_id(self, src: str, dst: str, rule: str, ts: float) -> str:
        """Build a stable, coarse grouping key for attack chain visualization."""
        minute_bucket = int(ts // 60)
        src_key = (src or "unknown").replace(".", "")[-4:]
        dst_key = (dst or "unknown").replace(".", "")[-4:]
        rule_key = (rule or "event").replace(" ", "_").lower()[:18]
        return f"{rule_key}:{src_key}:{dst_key}:{minute_bucket}"

    def _parse_falco_event(self, event: dict) -> Optional[ThreatFlow]:
        """Translate a Falco event JSON object into ThreatFlow."""
        output_fields = event.get("output_fields") or {}

        src_ip = (
            output_fields.get("fd.sip")
            or output_fields.get("fd.cip")
            or output_fields.get("evt.src")
            or "0.0.0.0"
        )
        dst_ip = (
            output_fields.get("fd.dip")
            or output_fields.get("fd.rip")
            or output_fields.get("evt.dst")
            or "0.0.0.0"
        )

        dport_raw = output_fields.get("fd.dport") or output_fields.get("fd.rport") or 0
        try:
            dest_port = int(str(dport_raw))
        except ValueError:
            dest_port = 0

        protocol = output_fields.get("fd.l4proto") or output_fields.get("evt.type") or "TCP"
        rule_name = event.get("rule") or "Falco Rule"
        priority = event.get("priority") or "warning"

        if not self._is_allowed_priority(priority):
            return None

        threat_level, confidence = self._priority_to_threat(priority)
        ts = self._to_timestamp(output_fields.get("evt.time") or event.get("time"))
        correlation_id = self._build_correlation_id(src_ip, dst_ip, rule_name, ts)

        # Basic reputation heuristic: non-private source appears riskier by default.
        try:
            is_private_src = ipaddress.ip_address(src_ip).is_private
        except ValueError:
            is_private_src = False
        reputation = random.uniform(0.25, 0.55) if is_private_src else random.uniform(0.7, 0.95)

        return ThreatFlow(
            source_ip=src_ip,
            dest_ip=dst_ip,
            dest_port=dest_port,
            protocol=str(protocol).upper(),
            threat_level=threat_level,
            confidence=confidence,
            rule_name=rule_name,
            timestamp=ts,
            correlation_id=correlation_id,
            reputation_score=reputation,
            geolocation="Unknown",
        )

    async def _stream_falco_docker_logs(self) -> AsyncGenerator[ThreatFlow, None]:
        """Ingest Falco events from docker logs -f <container>."""
        container = self.settings.FALCO_DOCKER_CONTAINER
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "logs",
            "-f",
            container,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        try:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break

                decoded = line.decode(errors="ignore")
                event = self._extract_json_object(decoded)
                if not event:
                    self.dropped_events += 1
                    self._sync_runtime()
                    continue

                if self.settings.FALCO_NETWORK_ONLY and not self._is_network_event(event):
                    self.filtered_events += 1
                    self._sync_runtime()
                    continue

                self.ingested_events += 1
                flow = self._parse_falco_event(event)
                if not flow:
                    self.filtered_events += 1
                    self._sync_runtime()
                    continue

                self.flow_count += 1
                self._sync_runtime()
                yield flow
        finally:
            if proc.returncode is None:
                proc.kill()

    async def _stream_falco_file(self) -> AsyncGenerator[ThreatFlow, None]:
        """Tail Falco JSON output from a local file path."""
        path = self.settings.FALCO_LOG_FILE
        if not path or not os.path.exists(path):
            raise RuntimeError("FALCO_LOG_FILE is not set or file does not exist")

        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            handle.seek(0, os.SEEK_END)
            while True:
                line = handle.readline()
                if not line:
                    await asyncio.sleep(0.2)
                    continue

                event = self._extract_json_object(line)
                if not event:
                    self.dropped_events += 1
                    self._sync_runtime()
                    continue

                if self.settings.FALCO_NETWORK_ONLY and not self._is_network_event(event):
                    self.filtered_events += 1
                    self._sync_runtime()
                    continue

                self.ingested_events += 1
                flow = self._parse_falco_event(event)
                if not flow:
                    self.filtered_events += 1
                    self._sync_runtime()
                    continue

                self.flow_count += 1
                self._sync_runtime()
                yield flow

    async def _stream_falco_flows(self) -> AsyncGenerator[ThreatFlow, None]:
        """Select Falco ingest transport."""
        if self.settings.FALCO_USE_DOCKER_LOGS:
            async for flow in self._stream_falco_docker_logs():
                yield flow
            return

        async for flow in self._stream_falco_file():
            yield flow

    async def stream_flows(self) -> AsyncGenerator[ThreatFlow, None]:
        """Main stream entrypoint with source switching and safe fallback."""
        if self.stream_source == "falco":
            try:
                async for flow in self._stream_falco_flows():
                    yield flow
                return
            except Exception as exc:
                print(f"[FALCO] Stream failed: {exc}")
                if not self.settings.THREAT_STREAM_FALLBACK_TO_SIMULATED:
                    raise
                self.stream_source = "simulated"
                self._sync_runtime()

        async for flow in self._stream_simulated_flows():
            yield flow

    async def stream_events(self) -> AsyncGenerator[dict, None]:
        """Unified schema event stream consumed by frontend pages."""
        async for flow in self.stream_flows():
            yield self._to_unified_event(flow)
