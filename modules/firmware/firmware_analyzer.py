"""
r3con - Firmware Analyzer - FIXED VERSION
Fixes: magic scanning all occurrences, UTF-16 strings, XOR detection, better vuln patterns
"""

import re
import os
import math
import struct
import subprocess
from pathlib import Path
from typing import List, Dict
from collections import Counter


MAGIC_SIGNATURES = {
    b'\x1f\x8b':           "gzip compressed",
    b'BZh':                "bzip2 compressed",
    b'\xfd7zXZ\x00':      "xz compressed",
    b'LZMA':               "LZMA compressed",
    b'\x27\x05\x19\x56':  "U-Boot image",
    b'hsqs':               "SquashFS (little-endian)",
    b'sqsh':               "SquashFS (big-endian)",
    b'\x85\x19\x01\xe0':  "JFFS2 filesystem",
    b'\x19\x85':           "JFFS2 (big-endian)",
    b'PK\x03\x04':        "ZIP archive",
    b'\x7fELF':           "ELF binary",
    b'MZ':                 "PE binary (Windows/UEFI)",
    b'\xeb\x3c\x90':      "FAT filesystem",
    b'\xeb\x58\x90':      "FAT32 filesystem",
    b'\x53\xef':           "EXT2/3/4 filesystem (at offset 0x438)",
    b'ANDROID!':           "Android boot image",
    b'\x41\x4e\x44\x52':  "Android sparse image",
    b'\x89PNG':            "PNG image",
    b'\xff\xd8\xff':       "JPEG image",
    b'UBI#':               "UBI filesystem",
    b'\x28\xb5\x2f\xfd':  "ZSTD compressed",
    b'\x04\x22\x4d\x18':  "LZ4 compressed",
    b'\x5d\x00\x00':      "LZMA alone",
    b'CRAMFS':             "CRAMFS filesystem",
    b'-rom1fs-':           "ROMFS filesystem",
    b'\x53\x51\x4c\x69':  "SQLite database",
    b'\x75\x73\x74\x61\x72': "TAR archive",
    b'\x30\x82':           "DER certificate",
    b'-----BEGIN ':       "PEM certificate/key",
    b'\x02\x00\x00\x00':  "Possible UBI or binary struct",
}

FIRMWARE_VULN_PATTERNS = [
    # (?![%<{$[*]) : "password=%s", "password=<password>", "password=[...]", "password=***"
    # sont des formats/templates d'interface (Tasmota/ESP), pas des secrets codés en dur.
    (r'(?i)(password|passwd)\s*[=:]+\s*(?![%<{\$*\[])(?!(?:""|\'\')\s*$)\S{3,}', "CRITICAL", "Hardcoded Credential", "Hardcoded password found in firmware"),
    (r'(?i)(admin|root|user)\s*[=:]+\s*(admin|root|1234|password|default|toor|123456)', "CRITICAL", "Default Credential", "Default credential pair found — common backdoor"),
    (r'(?i)telnetd.*-l\s*/bin/sh.*-p\s*\d+', "CRITICAL", "Telnet backdoor with custom port", "Telnet backdoor with custom port - cleartext RCE"),
    (r'(?i)(telnetd|telnet\s+-l|busybox\s+telnetd)', "HIGH", "Telnet Service", "Telnet daemon string — cleartext remote access"),
    (r'(?i)(gdbserver|gdb\s+--remote)', "HIGH", "Debug Server", "GDB server string — debug interface exposed"),
    (r'(?i)/dev/ttyS[0-9]|uart[0-9]|console=ttyS', "MED", "UART Console", "UART serial console string — debug access"),
    # « swd » seul (3 lettres) apparaît dans des chaînes binaires aléatoires
    # délimitées par de la ponctuation : exiger le nom complet ou un signal
    # de debug matériel non ambigu.
    (r'(?i)\bjtag\b|\bopenocd\b|\bserial[ _-]?wire[ _-]?debug\b|\bswdio\b|\bswclk\b|\bswd[ _-]?(interface|port|header|debug)\b|boundary[._-]?scan', "MED", "JTAG Interface", "JTAG debugging string — hardware debug interface"),
    (r'(?i)(dropbear|openssh|sshd)', "INFO", "SSH Service", "SSH daemon — verify key-based auth"),
    (r'(?i)(wget|curl)\s+http://', "HIGH", "Insecure Update", "Firmware update over HTTP — MitM possible"),
    # "insecure" seul est un faux positif massif (warnings noyau…) : exiger un
    # contexte de vérification de signature/certificat explicitement désactivée.
    (r'(?i)((no|skip)[._-]?verify|--no-check-certificate|VERIFY_NONE|CERT_NONE|verify\s*[:=]\s*(false|none|off|disabled)|signature[^\n]{0,40}(disabled|skipped|not checked|bypass))', "CRITICAL", "Verification Disabled", "Signature/certificate verification disabled"),
    (r'(?i)(busybox|ash|dash|bash|sh)\s*-[ci]', "MED", "Shell Invocation", "Shell invocation string"),
    (r'(?i)(chmod\s+777|chmod\s+a\+[rwx])', "HIGH", "World-Writable Permission", "World-writable chmod"),
    (r'(?i)CVE-[0-9]{4}-[0-9]{4,7}', "HIGH", "Known CVE Reference", "CVE identifier found in strings"),
    (r'(?i)(openssl|libssl)\s+[01]\.[0-9]\.[0-9][a-z]?', "HIGH", "Old OpenSSL Version", "Old OpenSSL version string"),
    (r'(?i)linux\s+[23]\.[0-9]|kernel\s+[23]\.[0-9]\.[0-9]+', "HIGH", "Old Kernel Version", "Old Linux kernel version"),
    (r'(?i)(udhcpc|dnsmasq|hostapd)\s+[0-9]\.[0-9]', "MED", "Service Version String", "Network service version"),
    (r'(?i)\bbackdoor\b|\bbackd00r\b|hardcoded.*key', "HIGH", "Backdoor keyword", "Backdoor keyword found"),
    (r'(?i)(aws_access|aws_secret|AKIA[0-9A-Z]{16})', "CRITICAL", "AWS Key", "AWS key found"),
    (r'(?i)(BEGIN RSA PRIVATE|BEGIN EC PRIVATE|BEGIN PRIVATE)', "CRITICAL", "Private Key", "Private key material embedded"),
    # Séparateur court exigé : "admin.*password" traversait des pages HTML
    # entières ("Web Admin … champ password") sur Tasmota -> faux positifs.
    (r'(?i)(admin\s*[:/|]\s*(?:password|admin|1234|toor)|password\s*[:/|]\s*admin|root\s*[:/|]?\s*toor)', "CRITICAL", "Default Cred Combo", "Default credential combination"),
]

INTERESTING_PATHS = [
    "/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/gshadow",
    "/etc/init.d/", "/etc/rc.d/", "/etc/crontab", "/etc/sudoers",
    "/tmp/", "/var/run/", "/proc/", "/sys/",
    "/usr/sbin/telnetd", "/usr/bin/gdbserver", "/usr/sbin/sshd",
    "/bin/sh", "/bin/bash", "/bin/busybox", "/bin/dropbear",
    "update.sh", "upgrade.sh", "factory_reset", "debug.sh",
    "/etc/lighttpd/", "/etc/nginx/", "/www/", "/htdocs/",
]


class FirmwareAnalyzer:
    STREAMING_THRESHOLD = 64 * 1024 * 1024  # 64 Mio

    def __init__(self, firmware_path: str, max_memory_bytes: int = STREAMING_THRESHOLD):
        self.path = firmware_path
        self.max_memory_bytes = max_memory_bytes
        self.size = 0
        self.data = b""
        self.streaming = False
        self.strings = []
        self.regions = []
        self.warnings: List[str] = []
        self._loaded = False

    def load(self) -> bool:
        try:
            p = Path(self.path)
            if not p.is_file():
                return False
            self.size = p.stat().st_size
            self.warnings = []
            if self.size > self.max_memory_bytes:
                self.streaming = True
                self.data = b""
                self.warnings.append(
                    f"Gros firmware ({self._human_size(self.size)} > "
                    f"{self._human_size(self.max_memory_bytes)}) : lecture en streaming bornée."
                )
            else:
                self.streaming = False
                self.data = p.read_bytes()
            self._loaded = True
            return True
        except Exception:
            return False

    def _iter_chunks(self, chunk_size: int = 4 * 1024 * 1024, overlap: int = 4096):
        """Itère sur le fichier en tranches bornées avec recouvrement."""
        if not self.streaming:
            yield 0, self.data
            return
        with open(self.path, "rb") as fh:
            offset = 0
            tail = b""
            while True:
                buf = fh.read(chunk_size)
                if not buf:
                    break
                block = tail + buf
                base = offset - len(tail)
                yield base, block
                offset += len(buf)
                tail = block[-overlap:] if overlap > 0 and len(block) > overlap else block

    def _read_slice(self, offset: int, length: int) -> bytes:
        if not self.streaming:
            return self.data[offset:offset + length]
        try:
            with open(self.path, "rb") as fh:
                fh.seek(max(0, offset))
                return fh.read(length)
        except OSError:
            return b""

    @staticmethod
    def _service_in_chunk(data: bytes, lowered: bytes, needle: bytes) -> bool:
        """Vrai si le service apparaît dans une chaîne texte plausible.

        Un `find()` brut sur tout le fichier transforme trois octets compressés
        (« ssh »…) en « service exposé ». On exige donc que l'occurrence soit
        incluse dans une séquence imprimable d'au moins quelques caractères,
        signe d'une vraie chaîne (bannière, script, configuration) et non de
        bruit binaire.
        """
        n = len(needle)
        start = 0
        while True:
            idx = lowered.find(needle, start)
            if idx < 0:
                return False
            left = idx
            while left > 0 and (32 <= data[left - 1] < 127 or data[left - 1] in (9, 10, 13)):
                left -= 1
            right = idx + n
            while right < len(data) and (32 <= data[right] < 127 or data[right] in (9, 10, 13)):
                right += 1
            if right - left >= n + 3:
                run = data[left:right].lower()
                # Noms très courts : exiger un indice de contexte (séparateur,
                # bannière, nom complet) pour éviter « sShv@C » ou « 66=SSHZ ».
                if needle == b"ssh" and not re.search(
                        rb"ssh[-:=\s]|sshd|openssh|dropbear", run):
                    start = idx + 1
                    continue
                if needle == b"upnp" and not re.search(
                        rb"upnp[-:=\s.]|miniupnpd", run):
                    start = idx + 1
                    continue
                return True
            start = idx + 1

    @staticmethod
    def _valid_short_magic_in(data: bytes, magic: bytes, offset: int) -> bool:
        """Valide le contexte d'une signature de 2 octets (anti faux positifs)."""
        end = len(data)
        if magic == b'\x1f\x8b':  # gzip : méthode deflate + FLG sans bits réservés
            return (offset + 3 < end and data[offset + 2] == 0x08
                    and (data[offset + 3] & 0xE0) == 0)
        if magic == b'MZ':  # PE : e_lfanew plausible pointant sur "PE\0\0"
            if offset + 0x40 > end:
                return False
            try:
                pe_off = struct.unpack_from("<I", data, offset + 0x3C)[0]
            except Exception:
                return False
            return 0 < pe_off < 4096 and offset + pe_off + 4 <= end and data[offset + pe_off:offset + pe_off + 4] == b'PE\x00\x00'
        if magic == b'\x30\x82':  # DER : longueur longue-forme au moins 8 octets de contenu
            return (offset + 4 < end
                    and struct.unpack_from(">H", data, offset + 2)[0] >= 8
                    and data[offset + 4] == 0x30)
        if magic == b'\x53\xef':  # EXT : superbloc à +1024, magie à +56 → offset ≡ 56 (mod 1024)
            return offset % 1024 == 56
        if magic == b'\x19\x85':  # JFFS2 BE : aligné 4 et type de nœud connu (0x2000..0x2003, 0xE001..0xE002)
            if offset % 4 != 0 or offset + 4 > end:
                return False
            node_type = struct.unpack_from(">H", data, offset + 2)[0]
            return node_type in (0x2001, 0x2002, 0x2003, 0xE001, 0xE002)
        return False

    def _valid_short_magic(self, magic: bytes, offset: int) -> bool:
        return self._valid_short_magic_in(self.data, magic, offset)

    def identify(self) -> Dict:
        result = {
            "size": self.size,
            "size_human": self._human_size(self.size),
            "components": [],
            "arch_hints": [],
            "total_magic_hits": 0,
            "filesystem_hints": [],
            "certificate_hints": [],
            "service_hints": [],
            "obfuscation_hints": [],
            "warnings": list(self.warnings),
        }
        if not self._loaded:
            return result

        MAX_HITS_PER_MAGIC = 25
        hits_by_magic: Dict[bytes, int] = {m: 0 for m in MAGIC_SIGNATURES}
        seen_offsets: set[tuple[bytes, int]] = set()
        elf_offsets: List[int] = []
        seen_elf: set[int] = set()
        services_found: set[str] = set()
        service_list = ("telnetd", "gdbserver", "dropbear", "sshd", "dnsmasq", "hostapd",
                        "busybox", "lighttpd", "nginx", "apache", "ftpd", "vsftpd",
                        "udhcpd", "telnet", "ssh", "upnp", "miniupnpd")
        service_bytes = tuple(s.encode("ascii") for s in service_list)

        for base, chunk in self._iter_chunks(chunk_size=4 * 1024 * 1024, overlap=4096):
            for magic, desc in MAGIC_SIGNATURES.items():
                if not magic or hits_by_magic[magic] >= MAX_HITS_PER_MAGIC:
                    continue
                start = 0
                while hits_by_magic[magic] < MAX_HITS_PER_MAGIC:
                    rel_off = chunk.find(magic, start)
                    if rel_off < 0:
                        break
                    abs_off = base + rel_off
                    if len(magic) <= 2 and not self._valid_short_magic_in(chunk, magic, rel_off):
                        start = rel_off + 1
                        continue
                    key = (magic, abs_off)
                    if key not in seen_offsets:
                        seen_offsets.add(key)
                        result["components"].append({
                            "offset": abs_off,
                            "hex": hex(abs_off),
                            "type": desc,
                            "magic": magic.hex()[:16],
                        })
                        hits_by_magic[magic] += 1
                    start = rel_off + 1

            chunk_lower = chunk.lower()
            for name, needle in zip(service_list, service_bytes):
                if name not in services_found and self._service_in_chunk(chunk, chunk_lower, needle):
                    services_found.add(name)

            if len(elf_offsets) < 50:
                start = 0
                while len(elf_offsets) < 50:
                    rel_off = chunk.find(b'\x7fELF', start)
                    if rel_off < 0:
                        break
                    abs_off = base + rel_off
                    if abs_off not in seen_elf:
                        seen_elf.add(abs_off)
                        elf_offsets.append(abs_off)
                        if len(result["arch_hints"]) < 20 and rel_off + 24 < len(chunk):
                            try:
                                ei_class = chunk[rel_off + 4]
                                ei_data = chunk[rel_off + 5]
                                if ei_class in (1, 2) and ei_data in (1, 2):
                                    fmt = "<" if ei_data == 1 else ">"
                                    e_type = struct.unpack_from(fmt + "H", chunk, rel_off + 16)[0]
                                    e_machine = struct.unpack_from(fmt + "H", chunk, rel_off + 18)[0]
                                    e_version = struct.unpack_from(fmt + "I", chunk, rel_off + 20)[0]
                                    arch_map = {3: "x86", 62: "x86_64", 40: "ARM", 183: "ARM64",
                                                8: "MIPS", 243: "RISC-V", 20: "PPC", 21: "PPC64"}
                                    if e_type in (1, 2, 3) and e_version == 1 and e_machine in arch_map:
                                        arch = arch_map[e_machine]
                                        bits = "64-bit" if ei_class == 2 else "32-bit"
                                        endian = "little-endian" if ei_data == 1 else "big-endian"
                                        result["arch_hints"].append(f"ELF at 0x{abs_off:x}: {arch} {bits} {endian}")
                            except Exception:
                                pass
                    start = rel_off + 4

        result["components"].sort(key=lambda x: x["offset"])
        result["total_magic_hits"] = len(result["components"])

        counts = {}
        for c in result["components"]:
            counts[c["type"]] = counts.get(c["type"], 0) + 1
        result["component_counts"] = counts

        result["filesystem_hints"] = [c for c in result["components"] if any(k in c["type"].lower() for k in ("filesystem", "squash", "jffs", "ext", "ubi", "cram", "rom", "fat"))]
        result["certificate_hints"] = [c for c in result["components"] if "certificate" in c["type"].lower() or "PEM" in c["type"] or "DER" in c["type"]]
        result["service_hints"] = sorted(services_found)
        result["obfuscation_hints"] = self._detect_obfuscation()
        result["pjl"] = self._detect_pjl()
        return result

    # En-tête PJL/RFU (imprimantes HP et compatibles) : les métadonnées de
    # modèle/version sont en clair au début du conteneur. Sans cette lecture,
    # un firmware d'imprimante paraît n'être qu'un sac binaire anonyme.
    _PJL_LINE_RE = re.compile(r"@PJL[^\r\n\x00]{0,300}")

    def _detect_pjl(self) -> Dict:
        if not self._loaded:
            return {}
        head = self._read_slice(0, min(self.size, 8 * 1024 * 1024))
        if b"@PJL" not in head:
            return {}
        text = head.decode("latin-1", "ignore")
        models: List[str] = []
        variables: Dict[str, str] = {}
        upgrade_sizes: List[str] = []
        is_rfu = Path(self.path).suffix.lower() in (".rfu",)
        for match in self._PJL_LINE_RE.finditer(text):
            stmt = match.group(0)[4:].strip()
            if not stmt:
                continue
            parts = stmt.split(None, 1)
            keyword = parts[0].upper()
            rest = parts[1].strip() if len(parts) > 1 else ""
            if keyword == "COMMENT":
                if "=" in rest:
                    key, value = rest.split("=", 1)
                    key = key.strip().upper()
                    value = value.strip()
                    if key == "MODEL":
                        if value and value not in models:
                            models.append(value)
                    elif key:
                        variables.setdefault(key, value)
            elif keyword == "UPGRADE":
                is_rfu = True
                if "=" in rest and rest.upper().startswith("SIZE"):
                    value = rest.split("=", 1)[1].strip()
                    if value and value not in upgrade_sizes:
                        upgrade_sizes.append(value)
            elif "=" in rest:
                key, value = rest.split("=", 1)
                variables.setdefault(key.strip().upper(), value.strip())
        if not (models or variables or upgrade_sizes):
            return {}
        numeric = [int(s) for s in upgrade_sizes if s.isdigit()]
        return {
            "container": "PJL/RFU" if is_rfu else "PJL",
            "models": models,
            "version": variables.get("VERSION", ""),
            "datecode": variables.get("DATECODE", ""),
            "locversion": variables.get("LOCVERSION", ""),
            "upgrade_sizes": upgrade_sizes,
            "upgrade_segments": len(upgrade_sizes),
            "upgrade_size": str(sum(numeric)) if numeric else "",
        }

    def _detect_obfuscation(self) -> List[str]:
        hints = []
        if not self._loaded or self.size < 100:
            return hints
        sample = self._read_slice(0, 65536)
        freq = Counter(sample)
        most_common = freq.most_common(5)
        for byte_val, count in most_common:
            if count > len(sample) * 0.25 and byte_val in (0x00, 0xFF):
                hints.append(f"High frequency 0x{byte_val:02x} ({count/len(sample)*100:.1f}%) - possible padding/XOR")
        if len(sample) >= 4096:
            ent = self._entropy(sample[:4096])
            if 0.5 < ent < 4.0 and sample[:100].count(b'\x00') < 50:
                hints.append(f"Low entropy {ent:.2f} not zero-filled - possible XOR/encryption")
        if len(sample) >= 256:
            xored = bytes(b ^ 0xFF for b in sample[:1024])
            if b'/etc/passwd' in xored or b'/bin/sh' in xored:
                hints.append("XOR 0xFF obfuscation detected - strings visible after XOR")
        return hints

    def entropy_map(self, block_size: int = 4096) -> List[Dict]:
        regions = []
        if not self._loaded or self.size == 0:
            return regions
        if not self.streaming:
            for offset in range(0, self.size, block_size):
                block = self.data[offset:offset + block_size]
                entropy = self._entropy(block)
                regions.append({
                    "offset": offset,
                    "hex": hex(offset),
                    "size": len(block),
                    "entropy": round(entropy, 3),
                    "type": self._entropy_class(entropy),
                })
            return regions
        # Mode streaming : échantillonnage borné (<= 4096 blocs) sans charger le fichier.
        step = max(block_size, self.size // 4096)
        with open(self.path, "rb") as fh:
            for offset in range(0, self.size, step):
                fh.seek(offset)
                block = fh.read(block_size)
                if not block:
                    break
                entropy = self._entropy(block)
                regions.append({
                    "offset": offset,
                    "hex": hex(offset),
                    "size": len(block),
                    "entropy": round(entropy, 3),
                    "type": self._entropy_class(entropy),
                })
        return regions

    def high_entropy_regions(self, threshold: float = 7.0) -> List[Dict]:
        return [r for r in self.entropy_map() if r["entropy"] >= threshold]

    def _entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        freq = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        total = len(data)
        return -sum((c/total) * math.log2(c/total) for c in freq.values())

    def _entropy_class(self, e: float) -> str:
        if e >= 7.5: return "encrypted/compressed"
        if e >= 6.5: return "high entropy"
        if e >= 4.0: return "normal"
        return "low entropy (text/padding)"

    def extract_strings(self, min_len: int = 6, max_strings: int = 200000) -> List[Dict]:
        results = []
        regex = re.compile(rb'[ -~]{' + str(min_len).encode() + rb',}')
        utf16_regex = re.compile(rb'(?:[ -~]\x00){' + str(min_len).encode() + rb',}')
        seen_offsets: set[int] = set()

        for base, chunk in self._iter_chunks(chunk_size=4 * 1024 * 1024, overlap=512):
            for m in regex.finditer(chunk):
                abs_off = base + m.start()
                if abs_off in seen_offsets:
                    continue
                seen_offsets.add(abs_off)
                s = m.group().decode("ascii", errors="ignore")
                cat = self._categorize_string(s)
                results.append({"offset": abs_off, "hex": hex(abs_off), "value": s, "category": cat, "encoding": "ascii"})
                if len(results) >= max_strings:
                    break

            if len(results) < max_strings:
                try:
                    for m in utf16_regex.finditer(chunk):
                        abs_off = base + m.start()
                        if abs_off in seen_offsets:
                            continue
                        try:
                            s = m.group().decode("utf-16le", errors="ignore")
                            if all(32 <= ord(c) <= 126 or c in '\r\n\t' for c in s):
                                seen_offsets.add(abs_off)
                                cat = self._categorize_string(s)
                                results.append({"offset": abs_off, "hex": hex(abs_off), "value": s, "category": cat, "encoding": "utf16le"})
                                if len(results) >= max_strings:
                                    break
                        except Exception:
                            continue
                except Exception:
                    pass

            if len(results) >= max_strings:
                break

        deduped = sorted(results, key=lambda x: x["offset"])
        self.strings = deduped
        return deduped

    def _categorize_string(self, s: str) -> str:
        if re.search(r'(?i)(password|passwd|secret|key|token|aws_access|aws_secret)', s): return "credential"
        if re.search(r'(?i)\b(?:admin|root|user)\s*[:=]\s*(?:admin|root|1234|password|default|toor)\b', s): return "credential"
        if re.search(r'https?://', s): return "url"
        if re.search(r'^(/[a-z][a-z0-9/_.-]{3,})$', s): return "path"
        if re.search(r'(?i)(error|fail|warn|debug|info)\b', s): return "log"
        if re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', s): return "ip_addr"
        if re.search(r'(?i)(telnet|ssh|uart|jtag|gdb|backdoor)', s): return "debug"
        if re.search(r'CVE-[0-9]{4}-[0-9]+', s): return "cve_ref"
        if re.search(r'-----BEGIN ', s): return "private_key"
        return ""

    def scan_vulns(self) -> List[Dict]:
        findings = []
        if not self.strings:
            self.extract_strings()
        for s_entry in self.strings:
            s = s_entry["value"]
            off = s_entry["hex"]
            for pat, sev, vtype, desc in FIRMWARE_VULN_PATTERNS:
                if re.search(pat, s):
                    findings.append({
                        "severity": sev,
                        "type": vtype,
                        "offset": off,
                        "line": None,
                        "description": f"{desc}: '{s[:80]}'",
                        "recommendation": desc.split("—")[-1].strip() if "—" in desc else "Investigate this string",
                        "evidence": {"offset": off, "string": s[:100], "encoding": s_entry.get("encoding", "ascii")},
                    })
                    break
        return findings

    def find_interesting_paths(self) -> List[Dict]:
        results = []
        if not self.strings:
            self.extract_strings()
        for s_entry in self.strings:
            s = s_entry["value"]
            for path in INTERESTING_PATHS:
                if path.lower() in s.lower():
                    results.append({"offset": s_entry["hex"], "path": s, "match": path})
        return results

    @staticmethod
    def _find_sasquatch() -> str:
        """Localise sasquatch (SquashFS LZMA) : PATH puis ~/.local/bin.

        Sans sasquatch, les racines SquashFS en LZMA (fréquentes chez TP-Link/
        Qualcomm) restent opaques : seul unsquashfs standard, sans LZMA, échoue.
        """
        import shutil
        found = shutil.which("sasquatch")
        if found:
            return found
        local = Path.home() / ".local" / "bin" / "sasquatch"
        return str(local) if local.is_file() and os.access(local, os.X_OK) else ""

    @staticmethod
    def tools_status() -> Dict:
        """Diagnostic réutilisable des outils d'extraction (binwalk, sasquatch, unsquashfs)."""
        import shutil

        binwalk = shutil.which("binwalk") or ""
        sasquatch = FirmwareAnalyzer._find_sasquatch()
        unsquashfs = shutil.which("unsquashfs") or ""
        warnings: List[str] = []
        if not binwalk:
            warnings.append("binwalk absent : repli sur extraction SquashFS directe uniquement.")
        if not sasquatch:
            warnings.append(
                "sasquatch absent : les racines SquashFS LZMA (TP-Link/Qualcomm) ne pourront pas être extraites."
            )
        if not sasquatch and not unsquashfs:
            warnings.append("unsquashfs et sasquatch absents : aucune racine SquashFS ne pourra être décompressée.")
        return {
            "binwalk": {"present": bool(binwalk), "path": binwalk or None},
            "sasquatch": {"present": bool(sasquatch), "path": sasquatch or None},
            "unsquashfs": {"present": bool(unsquashfs), "path": unsquashfs or None},
            "warnings": warnings,
        }

    def _extract_squashfs_blobs(self, output_dir: str) -> list:
        """Extrait les blobs SquashFS trouvés après binwalk (sasquatch si présent,
        sinon unsquashfs standard). Retourne les dossiers racine créés."""
        import shutil

        sasquatch = self._find_sasquatch()
        unsquashfs = shutil.which("unsquashfs")
        extractor = sasquatch or unsquashfs
        if not extractor:
            return []
        created = []
        for root, _dirs, files in os.walk(output_dir):
            for name in files:
                blob = os.path.join(root, name)
                try:
                    with open(blob, "rb") as fh:
                        magic = fh.read(4)
                except OSError:
                    continue
                if magic not in (b"hsqs", b"sqsh"):
                    continue
                # binwalk a déjà extrait cette racine (sasquatch dans le PATH) :
                # ne pas la décompresser une seconde fois.
                if Path(blob).parent.joinpath("squashfs-root").is_dir():
                    continue
                dest = os.path.join(output_dir, f"rootfs-{Path(name).stem}")
                if os.path.exists(dest):
                    continue
                args = []
                if extractor == sasquatch:
                    args = [extractor, "-d", dest, blob]
                else:
                    args = [extractor, "-d", dest, blob]
                try:
                    proc = subprocess.run(args, capture_output=True, text=True, timeout=180)
                except Exception:
                    continue
                if proc.returncode == 0 and os.path.isdir(dest):
                    created.append(dest)
        return created

    def extract_filesystem(self, output_dir: str) -> Dict:
        result = {"success": False, "method": None, "output": output_dir, "error": None}
        os.makedirs(output_dir, exist_ok=True)
        # binwalk a besoin de sasquatch dans le PATH pour les SquashFS LZMA :
        # on expose ~/.local/bin s'il contient l'outil.
        env = dict(os.environ)
        sasquatch = self._find_sasquatch()
        if sasquatch:
            bin_dir = str(Path(sasquatch).parent)
            env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")
        # Try binwalk
        try:
            proc = subprocess.run(
                ["binwalk", "--extract", "--directory", output_dir, self.path],
                capture_output=True, text=True, timeout=180, env=env
            )
            result["method"] = "binwalk"
            result["returncode"] = proc.returncode
            result["stdout"] = (proc.stdout or "")[-20000:]
            result["stderr"] = (proc.stderr or "")[-20000:]
            result["success"] = proc.returncode == 0
            if not result["success"]:
                result["error"] = "binwalk_failed"
            # Extraction directe des SquashFS (LZMA via sasquatch si présent).
            roots = self._extract_squashfs_blobs(output_dir)
            if roots:
                result["rootfs_extracted"] = roots
                result["success"] = True
                result["error"] = None
            return result
        except FileNotFoundError:
            pass
        except Exception as e:
            result["error"] = str(e)

        # Repli sans binwalk : extraction directe des SquashFS de l'image.
        roots = self._extract_squashfs_blobs_from_image(output_dir)
        if roots:
            result.update({"success": True, "method": "squashfs-direct",
                           "rootfs_extracted": roots, "error": None})
            return result

        result["method"] = "manual"
        result["error"] = "binwalk not found. Install: pip install binwalk or apt install binwalk. Manual: dd if=firmware.bin bs=1 skip=<offset>"
        return result

    def _extract_squashfs_blobs_from_image(self, output_dir: str) -> list:
        """Sans binwalk : découpe chaque SquashFS de l'image et l'extrait."""
        import shutil

        sasquatch = self._find_sasquatch()
        extractor = sasquatch or shutil.which("unsquashfs")
        if not extractor:
            return []
        created = []
        offsets: List[int] = []
        for base, chunk in self._iter_chunks(chunk_size=4 * 1024 * 1024, overlap=64):
            for magic in (b"hsqs", b"sqsh"):
                start = 0
                while len(offsets) < 8:
                    off = chunk.find(magic, start)
                    if off < 0:
                        break
                    abs_off = base + off
                    if abs_off not in offsets:
                        offsets.append(abs_off)
                    start = off + 4
        for off in offsets[:4]:
            tmp_file = os.path.join(output_dir, f"squashfs_{off}.bin")
            dest = os.path.join(output_dir, f"rootfs-{off}")
            try:
                with open(self.path, "rb") as src, open(tmp_file, "wb") as dst:
                    src.seek(off)
                    remaining = 512 * 1024 * 1024
                    while remaining > 0:
                        buf = src.read(min(1024 * 1024, remaining))
                        if not buf:
                            break
                        dst.write(buf)
                        remaining -= len(buf)
                proc = subprocess.run([extractor, "-d", dest, tmp_file],
                                      capture_output=True, text=True, timeout=180)
            except Exception:
                proc = None
            if proc is not None and proc.returncode == 0 and os.path.isdir(dest):
                created.append(dest)
        return created

    def _human_size(self, size: int) -> str:
        for unit in ["B","KB","MB","GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    def get_summary(self) -> Dict:
        id_info = self.identify()
        strings = self.extract_strings()[:300]
        cred_strings = [s["value"] for s in strings if s["category"] == "credential"]
        url_strings = [s["value"] for s in strings if s["category"] == "url"]
        debug_strings = [s["value"] for s in strings if s["category"] == "debug"]
        path_strings = [s["value"] for s in strings if s["category"] == "path"]
        key_strings = [s["value"] for s in strings if s["category"] == "private_key"]
        entropy_map = self.entropy_map()
        high_entropy = [r for r in entropy_map if r["entropy"] >= 7.0]
        return {
            "file_list": id_info.get("components", []),
            "arch_hints": id_info.get("arch_hints", []),
            "service_hints": id_info.get("service_hints", []),
            "obfuscation_hints": id_info.get("obfuscation_hints", []),
            "strings": {
                "credentials": cred_strings[:20],
                "urls": url_strings[:20],
                "debug": debug_strings[:20],
                "paths": path_strings[:30],
                "private_keys": key_strings[:10],
            },
            "entropy_map": {"high_entropy_regions": len(high_entropy), "samples": high_entropy[:5]},
            "size": self._human_size(self.size),
            "total_components": id_info.get("total_magic_hits", 0),
        }


_WEB_SPEC = {
    "lua": {
        "sources": re.compile(
            r"(?:luci\.http\.formvalue|luci\.http\.content|ngx\.req\.get_(?:uri|post)_args"
            r"|ngx\.var\.\w+|os\.getenv|cgilua\.(?:QUERY|POST))"
        ),
        "sanitizers": re.compile(r"(?:shellquote|tonumber\s*\(|escape_html)"),
        "assign": re.compile(r"^\s*(?:local\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$"),
        "sinks": [
            (re.compile(r"\b(?:os\.execute|io\.popen|luci\.sys\.exec|luci\.sys\.call|loadstring)\s*\(([^)]*)\)"),
             "CRITICAL", "Web: exécution de commande Lua (source→sink)", "CWE-78"),
        ],
    },
    "php": {
        "sources": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|php://input"),
        "sanitizers": re.compile(r"(?:htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|intval|\(\s*int\s*\))"),
        "assign": re.compile(r"^\s*\$([A-Za-z_]\w*)\s*=\s*(.+)$"),
        "sinks": [
            (re.compile(r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|eval|assert)\s*\(([^)]*)\)"),
             "CRITICAL", "Web: exécution PHP dangereuse (source→sink)", "CWE-78"),
            (re.compile(r"\b(?:echo|print)\s+(.+)$"),
             "HIGH", "Web: écho PHP non échappé (source→sink)", "CWE-79"),
        ],
    },
    "js": {
        "sources": re.compile(
            r"(?:(?:document|window)\.location|location\.(?:search|hash|href|pathname)"
            r"|document\.(?:URL|referrer)|URLSearchParams)"
        ),
        "sanitizers": re.compile(r"(?:encodeURIComponent|DOMPurify\.sanitize|textContent)"),
        "assign": re.compile(r"^\s*(?:(?:var|let|const)\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$"),
        "sinks": [
            (re.compile(r"\b(?:eval|Function)\s*\(([^)]*)\)"),
             "HIGH", "Web: eval JS sur entrée non fiable (source→sink)", "CWE-95"),
            (re.compile(r"(?:\.(?:innerHTML|outerHTML)\s*=|document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\()(.+)$"),
             "HIGH", "Web: injection DOM / innerHTML (source→sink)", "CWE-79"),
        ],
    },
    "shell": {
        "sources": re.compile(
            r"(?:\$\{?(?:QUERY_STRING|HTTP_COOKIE|HTTP_USER_AGENT|HTTP_HOST|HTTP_REFERER|REQUEST_URI|PATH_INFO)\}?)"
        ),
        "sanitizers": re.compile(r"(?:tr\s+-dc|printf\s+%q)"),
        "assign": re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+)$"),
        "sinks": [
            (re.compile(r"\b(?:eval|sh\s+-c|ash\s+-c|bash\s+-c)\b(.*)$"),
             "CRITICAL", "Web: exécution shell CGI (source→sink)", "CWE-78"),
            (re.compile(r"\becho\b(.*)$"),
             "MEDIUM", "Web: sortie CGI non échappée (source→sink)", "CWE-79"),
        ],
    },
}


def _detect_web_kind(rel_path: str, text: str) -> str:
    low = rel_path.lower()
    if low.endswith(".lua"):
        return "lua"
    if low.endswith((".php", ".phtml", ".php5")):
        return "php"
    if low.endswith((".js", ".htm", ".html")):
        return "js"
    if low.endswith((".cgi", ".sh", ".ash")) or "/cgi-bin/" in low:
        return "shell"
    first = text.splitlines()[0].lower() if text else ""
    if first.startswith("#!") and "lua" in first:
        return "lua"
    if first.startswith("#!") and ("/sh" in first or "/ash" in first or "/bash" in first):
        return "shell"
    return ""


def scan_web_script(rel_path: str, text: str, max_findings: int = 12) -> List[Dict]:
    """Mini-analyse statique source→sink sur un fichier web/CGI extrait."""
    kind = _detect_web_kind(rel_path, text)
    if not kind:
        return []
    spec = _WEB_SPEC[kind]
    tainted: Dict[str, str] = {}
    findings: List[Dict] = []

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        # Les lignes minifiées (> 500 car., ex. jQuery) génèrent du bruit sans flux réel.
        if len(raw_line) > 500:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", "--")):
            continue

        # 1) Propagation de source vers variable locale.
        m_assign = spec["assign"].match(raw_line)
        if m_assign:
            var_name, rhs = m_assign.group(1), m_assign.group(2)
            if not spec["sanitizers"].search(rhs):
                src_m = spec["sources"].search(rhs)
                if src_m:
                    tainted[var_name] = src_m.group(0)
                else:
                    for tv, origin in list(tainted.items()):
                        if re.search(rf"\b{re.escape(tv)}\b", rhs):
                            tainted[var_name] = origin
                            break

        # 2) Vérification des sinks (source directe ou variable contaminée).
        for sink_re, sev, title, cwe in spec["sinks"]:
            m_sink = sink_re.search(raw_line)
            if not m_sink:
                continue
            arg = m_sink.group(1) if m_sink.lastindex else raw_line
            if spec["sanitizers"].search(raw_line):
                continue
            direct_src = spec["sources"].search(arg) or spec["sources"].search(raw_line)
            tainted_hit = ""
            if not direct_src:
                for tv, origin in tainted.items():
                    if re.search(rf"(?:\$\{{?{re.escape(tv)}\}}?|\b{re.escape(tv)}\b)", arg):
                        tainted_hit = f"{tv} ← {origin}"
                        break
            if direct_src or tainted_hit:
                flow = direct_src.group(0) if direct_src else tainted_hit
                findings.append({
                    "severity": sev,
                    "type": title,
                    "cwe": cwe,
                    "location": {"file": rel_path, "line": lineno},
                    "description": f"{title} ({flow}) dans {rel_path}:L{lineno} : '{stripped[:80]}'",
                    "recommendation": "Valider et échapper l'entrée utilisateur avant le sink.",
                    "evidence": {"file": rel_path, "line": lineno, "flow": flow, "string": stripped[:100]},
                    "tool": "web-static",
                })
                break
        if len(findings) >= max_findings:
            break
    return findings
