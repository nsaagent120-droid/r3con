"""Extraction de composants logiciels depuis un firmware (bannières + racine extraite).

Reconstruit un SBOM depuis deux niveaux de preuve :
1. **Racine extraite** (fichiers de paquets ``opkg``/``apk``/``dpkg``,
   ``/etc/os-release``, ``/lib/modules/<ver>/``, ``/proc/version``, noms et
   SONAME/``DT_NEEDED`` des bibliothèques ELF ``lib*.so*``) ;
2. **Bannières de chaînes** (``binary-strings``, confiance heuristique 0.45).

La fusion déduplique par nom+version en donnant la priorité aux versions issues
des gestionnaires de paquets. Ce module reste hors ligne et ne dépend que de
la bibliothèque standard.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

# (nom, motif, écosystème). Les motifs capturent la version dans le groupe 1.
# Ils sont volontairement prudents : pas de correspondance sur un simple nom
# seul, afin d'éviter de gonfler le SBOM avec des faux positifs.
KNOWN_COMPONENTS: List[tuple[str, str, str]] = [
    ("openssl", r"(?i)\bOpenSSL\s+(\d+\.\d+\.\d+[a-z]?)", "generic"),
    ("libssl", r"(?i)\blibssl[^\n]{0,20}?(\d+\.\d+\.\d+[a-z]?)", "generic"),
    ("libcrypto", r"(?i)\blibcrypto[^\n]{0,20}?(\d+\.\d+\.\d+[a-z]?)", "generic"),
    ("busybox", r"(?i)\bBusyBox\s+v?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("dropbear", r"(?i)\bdropbear(?:_?ssh)?\s*(?:v|version)?\s*(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("openssh", r"(?i)\bOpenSSH[_\s](?:v)?(\d+\.\d+(?:p\d+)?)", "generic"),
    ("dnsmasq", r"(?i)\bdnsmasq[ -](?:v|version)?\s*(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("hostapd", r"(?i)\bhostapd[ -](?:v|version)?\s*(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("wpa_supplicant", r"(?i)\bwpa_supplicant[ -](?:v|version)?\s*(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("lighttpd", r"(?i)\blighttpd[/ ](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("nginx", r"(?i)\bnginx[/ ](?:v)?(\d+\.\d+\.\d+)", "generic"),
    ("curl", r"(?i)\bcurl[/ ](?:v)?(\d+\.\d+\.\d+)", "generic"),
    ("libcurl", r"(?i)\blibcurl[/ ](?:v)?(\d+\.\d+\.\d+)", "generic"),
    ("mbedtls", r"(?i)\bmbed\s*tls[ -](?:v)?(\d+\.\d+\.\d+)", "generic"),
    ("wolfssl", r"(?i)\bwolf\s*ssl[ -](?:v)?(\d+\.\d+\.\d+)", "generic"),
    ("miniupnpd", r"(?i)\bminiupnpd[/ ](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("libupnp", r"(?i)\blibupnp[/ ](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("zlib", r"(?i)\bzlib[/ ](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("sqlite", r"(?i)\bSQLite\s+(\d+\.\d+\.\d+)", "generic"),
    ("glibc", r"(?i)\bGNU C Library[^\n]{0,40}?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("uclibc", r"(?i)\buClibc[ -](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("musl", r"(?i)\bmusl[ -](?:v)?(\d+\.\d+(?:\.\d+)?)", "generic"),
    ("linux-kernel", r"(?i)\bLinux version\s+(\d+\.\d+(?:\.\d+)?)", "generic"),
]


def _purge_version(version: str) -> str:
    version = version.strip().strip("-_. ")
    return version[:60]


def extract_components(strings: Iterable[Any], limit: int = 200) -> List[Dict[str, Any]]:
    """Retourne les composants détectés dans un itérable de chaînes.

    ``strings`` peut contenir des ``str`` ou des dictionnaires issus de
    :meth:`FirmwareAnalyzer.extract_strings` (clé ``value``).
    """
    blob_parts: List[str] = []
    for entry in strings:
        if isinstance(entry, dict):
            value = entry.get("value")
        else:
            value = entry
        if value:
            blob_parts.append(str(value))
        if len(blob_parts) >= 200000:
            break
    blob = "\n".join(blob_parts)

    components: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    from collections import Counter

    for name, pattern, ecosystem in KNOWN_COMPONENTS:
        try:
            matches = list(re.finditer(pattern, blob))
        except re.error:
            continue
        if not matches:
            continue
        # La première occurrence dans un corpus fusionné peut être un commentaire
        # ou une vieille chaîne morte : on retient la version la plus fréquente
        # (la bannière réelle du binaire revient partout), ex æquo = première vue.
        versions = [_purge_version(m.group(1)) for m in matches]
        counts = Counter(versions)
        best_count = max(counts.values())
        version = next(v for v in versions if counts[v] == best_count)
        match = next(m for m, v in zip(matches, versions) if v == version)
        key = (name.lower(), version.lower())
        if key in seen:
            continue
        seen.add(key)
        components.append({
            "name": name,
            "version": version or "inconnue",
            "ecosystem": ecosystem,
            "purl": f"pkg:generic/{name}@{version}" if version else f"pkg:generic/{name}",
            "source": "binary-strings",
            "confidence": 0.45,
            "evidence": match.group(0)[:120],
        })
        if len(components) >= limit:
            break
    return components


_SOURCE_PRIORITY: Dict[str, int] = {
    "opkg-status": 5,
    "ipkg-status": 5,
    "apk-installed": 5,
    "dpkg-status": 5,
    "os-release": 4,
    "kernel-modules-dir": 4,
    "proc-version": 4,
    "vermagic": 4,
    "fit-dtb": 4,
    "android-boot": 4,
    "uimage-header": 4,
    "rootfs-lib": 3,
    "syft-sbom": 3,
    "elf-soname": 2,
    "elf-dt_needed": 1,
    "binary-strings": 0,
}

_PACKAGE_SOURCES = {"opkg-status", "ipkg-status", "apk-installed", "dpkg-status"}


def _source_rank(comp: Dict[str, Any]) -> tuple[int, float]:
    src = str(comp.get("source") or "").strip().lower()
    conf = comp.get("confidence")
    conf_val = float(conf) if isinstance(conf, (int, float)) else 0.0
    return (_SOURCE_PRIORITY.get(src, 1), conf_val)


def _is_known_version(version: Any) -> bool:
    v = str(version or "").strip().lower()
    return bool(v) and v not in ("inconnue", "unknown", "?")


def _version_specificity(version: str) -> tuple[int, int]:
    if not _is_known_version(version):
        return (0, 0)
    parts = re.findall(r"\d+|[a-zA-Z]+", version)
    return (len(parts), len(version))


def _make_component(
    name: str,
    version: str,
    ecosystem: str,
    source: str,
    confidence: float,
    evidence: str = "",
    purl: str = "",
) -> Dict[str, Any]:
    clean_name = name.strip()[:120]
    clean_ver = _purge_version(version) if version else ""
    ver_display = clean_ver or "inconnue"
    if not purl:
        if ecosystem == "opkg":
            purl_ns = "openwrt"
        elif ecosystem == "apk":
            purl_ns = "apk/alpine"
        elif ecosystem == "deb":
            purl_ns = "deb/debian"
        else:
            purl_ns = "generic"
        purl = (f"pkg:{purl_ns}/{clean_name}@{clean_ver}"
                if clean_ver else f"pkg:{purl_ns}/{clean_name}")
    return {
        "name": clean_name,
        "version": ver_display,
        "ecosystem": ecosystem,
        "purl": purl,
        "source": source,
        "confidence": round(confidence, 2),
        "evidence": evidence[:120],
    }


def parse_opkg_status(text: str, source: str = "opkg-status") -> List[Dict[str, Any]]:
    """Parse ``/usr/lib/opkg/status`` (ou ``ipkg/status``) en composants SBOM."""
    out: List[Dict[str, Any]] = []
    for block in re.split(r"\r?\n\s*\r?\n", text or ""):
        pkg = ver = status = ""
        for line in block.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                ver = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                status = line.split(":", 1)[1].strip().lower()
        if not pkg:
            continue
        if status and ("not-installed" in status or "deinstall" in status):
            continue
        out.append(_make_component(
            pkg, ver, "opkg", source, 0.95,
            evidence=f"{pkg} {ver}".strip(),
        ))
    return out


def parse_apk_installed(text: str) -> List[Dict[str, Any]]:
    """Parse ``/lib/apk/db/installed`` (Alpine Linux) en composants SBOM."""
    out: List[Dict[str, Any]] = []
    for block in re.split(r"\r?\n\s*\r?\n", text or ""):
        pkg = ver = ""
        for line in block.splitlines():
            if line.startswith("P:"):
                pkg = line[2:].strip()
            elif line.startswith("V:"):
                ver = line[2:].strip()
        if pkg:
            out.append(_make_component(
                pkg, ver, "apk", "apk-installed", 0.95,
                evidence=f"P:{pkg} V:{ver}".strip(),
            ))
    return out


def parse_dpkg_status(text: str) -> List[Dict[str, Any]]:
    """Parse ``/var/lib/dpkg/status`` (Debian/Ubuntu) en composants SBOM."""
    out: List[Dict[str, Any]] = []
    for block in re.split(r"\r?\n\s*\r?\n", text or ""):
        pkg = ver = status = ""
        for line in block.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                ver = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                status = line.split(":", 1)[1].strip().lower()
        if not pkg:
            continue
        if status and "installed" not in status:
            continue
        if status and ("not-installed" in status or "config-files" in status):
            continue
        out.append(_make_component(
            pkg, ver, "deb", "dpkg-status", 0.95,
            evidence=f"{pkg} {ver}".strip(),
        ))
    return out


def parse_os_release(text: str) -> List[Dict[str, Any]]:
    """Parse ``/etc/os-release`` (ou ``/etc/openwrt_release``) en composant OS."""
    fields: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        fields[k.strip()] = v.strip().strip("\"'")
    name = (fields.get("ID") or fields.get("DISTRIB_ID") or "").strip().lower()
    version = (fields.get("VERSION_ID") or fields.get("DISTRIB_RELEASE")
               or fields.get("VERSION_CODENAME") or "").strip()
    if not name:
        return []
    return [_make_component(
        name, version, "os", "os-release", 0.90,
        evidence=fields.get("PRETTY_NAME") or f"{name} {version}".strip(),
    )]


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, offset + 256)
    if end < 0:
        end = min(len(buf), offset + 256)
    return buf[offset:end].decode("ascii", errors="ignore")


def parse_elf_dynamic(data: bytes) -> Dict[str, Any]:
    """Extrait ``soname`` (DT_SONAME) et ``needed`` (DT_NEEDED) d'un ELF 32/64 bits."""
    out: Dict[str, Any] = {"soname": "", "needed": []}
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return out
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return out
    endian = "<" if ei_data == 1 else ">"

    dyn_bytes = b""
    dynstr = b""

    # 1) Via les en-têtes de section (SHT_DYNAMIC = 6, sh_link -> .dynstr).
    try:
        if ei_class == 1:
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 46)
        else:
            if len(data) < 64:
                return out
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 58)

        min_sh = 40 if ei_class == 1 else 64
        if e_shoff and e_shentsize >= min_sh and 0 < e_shnum <= 256:
            if e_shoff + e_shnum * e_shentsize <= len(data):
                sections = []
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    if ei_class == 1:
                        _n, sh_type, _f, _a, sh_off, sh_sz, sh_link = struct.unpack_from(
                            endian + "7I", data, off)
                    else:
                        _n, sh_type, _f, _a, sh_off, sh_sz, sh_link = struct.unpack_from(
                            endian + "IIQQQQI", data, off)
                    sections.append((sh_type, sh_off, sh_sz, sh_link))
                for sh_type, sh_off, sh_sz, sh_link in sections:
                    if sh_type == 6 and sh_link < len(sections):
                        _, str_off, str_sz, _ = sections[sh_link]
                        if sh_off + sh_sz <= len(data) and str_off + str_sz <= len(data):
                            dyn_bytes = data[sh_off:sh_off + sh_sz]
                            dynstr = data[str_off:str_off + str_sz]
                            break
    except Exception:
        dyn_bytes = b""

    # 2) Repli ELF strippé (sans table des sections) : PT_DYNAMIC + PT_LOAD.
    if not dyn_bytes:
        try:
            if ei_class == 1:
                e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
                e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 42)
                min_ph = 32
            else:
                e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
                e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)
                min_ph = 56
            if e_phoff and e_phentsize >= min_ph and 0 < e_phnum <= 64:
                if e_phoff + e_phnum * e_phentsize <= len(data):
                    loads = []
                    dyn_seg = None
                    for i in range(e_phnum):
                        off = e_phoff + i * e_phentsize
                        if ei_class == 1:
                            p_type, p_off, p_vaddr, _pa, p_filesz, p_memsz = struct.unpack_from(
                                endian + "6I", data, off)
                        else:
                            p_type, _pf, p_off, p_vaddr, _pa, p_filesz, p_memsz = struct.unpack_from(
                                endian + "II5Q", data, off)
                        if p_type == 1:
                            loads.append((p_vaddr, p_off, p_filesz))
                        elif p_type == 2:
                            dyn_seg = (p_off, p_filesz)
                    if dyn_seg and dyn_seg[0] + dyn_seg[1] <= len(data):
                        dyn_bytes = data[dyn_seg[0]:dyn_seg[0] + dyn_seg[1]]
                        step = 8 if ei_class == 1 else 16
                        fmt = endian + ("2I" if ei_class == 1 else "2Q")
                        strtab_va = strsz = 0
                        for pos in range(0, len(dyn_bytes) - step + 1, step):
                            d_tag, d_val = struct.unpack_from(fmt, dyn_bytes, pos)
                            if d_tag == 0:
                                break
                            if d_tag == 5:
                                strtab_va = d_val
                            elif d_tag == 10:
                                strsz = d_val
                        if strtab_va and strsz:
                            for va, foff, fsz in loads:
                                if va <= strtab_va < va + fsz:
                                    s_off = foff + (strtab_va - va)
                                    dynstr = data[s_off:min(len(data), s_off + strsz)]
                                    break
        except Exception:
            return out

    if not dyn_bytes or not dynstr:
        return out

    step = 8 if ei_class == 1 else 16
    fmt = endian + ("2I" if ei_class == 1 else "2Q")
    for pos in range(0, len(dyn_bytes) - step + 1, step):
        d_tag, d_val = struct.unpack_from(fmt, dyn_bytes, pos)
        if d_tag == 0:
            break
        if d_tag == 1:  # DT_NEEDED
            val = _read_cstr(dynstr, d_val)
            if val and val not in out["needed"]:
                out["needed"].append(val)
        elif d_tag == 14 and not out["soname"]:  # DT_SONAME
            out["soname"] = _read_cstr(dynstr, d_val)
    return out


_LIB_DASH_VER_RE = re.compile(
    r"^((?:lib|ld-)[^/]+?)-(\d+\.\d+(?:\.\d+)*[a-z]?)\.so(?:\..*)?$"
)
_LIB_DOT_VER_RE = re.compile(
    r"^((?:lib|ld-)[^/]+?)\.so\.(\d+(?:\.\d+)*[a-z]?)$"
)
_LIB_PLAIN_RE = re.compile(r"^((?:lib|ld-)[^/]+?)\.so$")


def parse_library_filename(filename: str) -> Optional[Tuple[str, str]]:
    """Déduit ``(nom, version)`` depuis un nom de bibliothèque partagée."""
    base = Path(filename).name
    if base.endswith((".la", ".a", ".pc", ".py", ".pyc")):
        return None
    for pat in (_LIB_DOT_VER_RE, _LIB_DASH_VER_RE):
        m = pat.match(base)
        if m:
            return m.group(1), m.group(2)
    m = _LIB_PLAIN_RE.match(base)
    if m:
        return m.group(1), "inconnue"
    return None


def extract_rootfs_components(
    inventory: Iterable[Tuple[Path, int]],
    root: Path,
    max_elf_scan: int = 120,
    limit: int = 300,
) -> List[Dict[str, Any]]:
    """Construit un SBOM réel depuis les fichiers d'une racine extraite.

    Couvre :
    - gestionnaires de paquets (``opkg/status``, ``ipkg/status``,
      ``apk/db/installed``, ``dpkg/status``) ;
    - système et noyau (``/etc/os-release``, ``/proc/version``,
      ``/lib/modules/<ver>/``) ;
    - bibliothèques ``lib*.so*`` et métadonnées ELF (``DT_SONAME``, ``DT_NEEDED``).
    """
    pkg_comps: List[Dict[str, Any]] = []
    os_comps: List[Dict[str, Any]] = []
    libs_by_name: Dict[str, Dict[str, Any]] = {}
    dt_needed_names: List[str] = []
    seen_modules_ver: set[str] = set()
    elf_scanned = 0

    for path, size in inventory:
        try:
            rel = str(path.relative_to(root)) if (root in path.parents or path.is_relative_to(root)) else str(path)
        except Exception:
            rel = str(path)
        rel_norm = rel.replace("\\", "/").lower()

        # 1) Gestionnaires de paquets (source la plus fiable).
        if rel_norm.endswith("opkg/status") or rel_norm.endswith("ipkg/status"):
            if size <= 8 * 1024 * 1024:
                try:
                    src = "ipkg-status" if rel_norm.endswith("ipkg/status") else "opkg-status"
                    pkg_comps.extend(parse_opkg_status(
                        path.read_text(encoding="utf-8", errors="ignore"), source=src))
                except OSError:
                    pass
            continue
        if rel_norm.endswith("lib/apk/db/installed") or rel_norm.endswith("apk/db/installed"):
            if size <= 8 * 1024 * 1024:
                try:
                    pkg_comps.extend(parse_apk_installed(
                        path.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    pass
            continue
        if rel_norm.endswith("var/lib/dpkg/status") or rel_norm.endswith("dpkg/status"):
            if size <= 16 * 1024 * 1024:
                try:
                    pkg_comps.extend(parse_dpkg_status(
                        path.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    pass
            continue

        # 2) /etc/os-release, /proc/version, /lib/modules/<ver>/
        if rel_norm.endswith("etc/os-release") or rel_norm.endswith("usr/lib/os-release") \
                or rel_norm.endswith("etc/openwrt_release"):
            if size <= 64 * 1024:
                try:
                    os_comps.extend(parse_os_release(
                        path.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    pass
            continue
        if rel_norm.endswith("proc/version"):
            if size <= 16 * 1024:
                try:
                    txt = path.read_text(encoding="utf-8", errors="ignore")
                    km = re.search(r"Linux version (\d+\.\d+(?:\.\d+)?)", txt)
                    if km:
                        os_comps.append(_make_component(
                            "linux-kernel", km.group(1), "generic", "proc-version", 0.90,
                            evidence=txt.strip()[:120]))
                except OSError:
                    pass
            continue

        mod_match = re.search(r"lib/modules/(\d+\.\d+(?:\.\d+)?)(?:[^/]*)/", rel.replace("\\", "/"))
        if mod_match:
            kver = mod_match.group(1)
            if kver not in seen_modules_ver:
                seen_modules_ver.add(kver)
                os_comps.append(_make_component(
                    "linux-kernel", kver, "generic", "kernel-modules-dir", 0.90,
                    evidence=f"/lib/modules/{kver}/"))

        # 3) Bibliothèques partagées lib*.so* / ld-*.so*
        parsed_lib = parse_library_filename(path.name)
        is_elf_candidate = False
        if parsed_lib is not None:
            if path.is_symlink():
                # Les liens symboliques SONAME (ex: libc.so.0 -> libuClibc-0.9.30.so)
                # pointent vers la vraie bibliothèque déjà inventoriée.
                continue
            lib_name, lib_ver = parsed_lib
            lib_src = "rootfs-lib"
            lib_conf = 0.75 if _is_known_version(lib_ver) else 0.55
            # Ignorer les liens symboliques si la cible résolue existe (évite les
            # doublons libz.so -> libz.so.1 -> libz.so.1.2.6), tout en gardant
            # un lien orphelin si aucune version réelle n'a encore été vue.
            if not path.is_symlink() and size <= 8 * 1024 * 1024 and elf_scanned < max_elf_scan:
                is_elf_candidate = True
                try:
                    elf_data = path.read_bytes()
                    elf_scanned += 1
                    dyn = parse_elf_dynamic(elf_data)
                    if dyn["soname"]:
                        so_parsed = parse_library_filename(dyn["soname"])
                        if so_parsed and _version_specificity(so_parsed[1]) > _version_specificity(lib_ver):
                            lib_ver = so_parsed[1]
                            lib_src = "elf-soname"
                            lib_conf = 0.75
                    for dep in dyn["needed"]:
                        dt_needed_names.append(dep)
                except OSError:
                    pass

            key = lib_name.lower()
            prev = libs_by_name.get(key)
            if prev is None or _version_specificity(lib_ver) > _version_specificity(prev["version"]):
                libs_by_name[key] = _make_component(
                    lib_name, lib_ver, "generic", lib_src, lib_conf,
                    evidence=Path(rel).name)

        # 4) DT_NEEDED des exécutables ELF (bin/ sbin/ usr/bin/ usr/sbin/)
        if not is_elf_candidate and not path.is_symlink() and 64 <= size <= 8 * 1024 * 1024 \
                and elf_scanned < max_elf_scan and not path.name.endswith((".htm", ".html", ".js", ".lua", ".png", ".jpg", ".gif", ".css", ".txt")):
            try:
                with path.open("rb") as fh:
                    head = fh.read(4)
                if head == b"\x7fELF":
                    elf_scanned += 1
                    dyn = parse_elf_dynamic(path.read_bytes())
                    for dep in dyn["needed"]:
                        dt_needed_names.append(dep)
                    if dyn["soname"]:
                        so_parsed = parse_library_filename(dyn["soname"])
                        if so_parsed:
                            skey = so_parsed[0].lower()
                            prev = libs_by_name.get(skey)
                            if prev is None or _version_specificity(so_parsed[1]) > _version_specificity(prev["version"]):
                                libs_by_name[skey] = _make_component(
                                    so_parsed[0], so_parsed[1], "generic", "elf-soname", 0.75,
                                    evidence=dyn["soname"])
            except OSError:
                pass

    dt_comps: List[Dict[str, Any]] = []
    seen_dt: set[str] = set()
    for dep in dt_needed_names:
        parsed_dep = parse_library_filename(dep)
        if not parsed_dep:
            continue
        dep_name, dep_ver = parsed_dep
        dkey = dep_name.lower()
        if dkey in libs_by_name or dkey in seen_dt:
            continue
        seen_dt.add(dkey)
        dt_comps.append(_make_component(
            dep_name, dep_ver, "generic", "elf-dt_needed", 0.60, evidence=dep))

    combined = merge_components(pkg_comps, os_comps, list(libs_by_name.values()), dt_comps)
    return combined[:limit]


def merge_components(primary: Iterable[Dict[str, Any]],
                     secondary: Iterable[Dict[str, Any]],
                     *extra: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Fusionne des listes de composants en dédupliquant nom+version.

    Préfère les sources issues des gestionnaires de paquets (``opkg-status``,
    ``apk-installed``, ``dpkg-status``) aux bibliothèques et aux bannières,
    et supprime les entrées de version ``inconnue`` dès qu'une version réelle
    existe pour le même composant.
    """
    candidates: List[Dict[str, Any]] = []
    for source in (primary or [], secondary or [], *extra):
        for comp in source or []:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "").strip()
            if not name:
                continue
            candidates.append(dict(comp))

    has_known: set[str] = {
        str(c["name"]).strip().lower()
        for c in candidates
        if _is_known_version(c.get("version"))
    }
    pkg_versions: Dict[str, str] = {}
    for c in candidates:
        src = str(c.get("source") or "").strip().lower()
        ver = str(c.get("version") or "").strip()
        if src in _PACKAGE_SOURCES and _is_known_version(ver):
            pkg_versions.setdefault(str(c["name"]).strip().lower(), ver.lower())

    best_by_key: Dict[tuple[str, str], Dict[str, Any]] = {}
    order: List[tuple[str, str]] = []
    for comp in candidates:
        name = str(comp.get("name") or "").strip()
        version = str(comp.get("version") or "").strip()
        nlow = name.lower()
        vlow = version.lower()
        if not _is_known_version(version) and nlow in has_known:
            continue
        # Si un gestionnaire de paquets donne déjà la version exacte (ex: 1.35.0-4),
        # éviter d'ajouter un doublon bannière sans suffixe (1.35.0) pour le même nom.
        pkg_ver = pkg_versions.get(nlow)
        src = str(comp.get("source") or "").strip().lower()
        if pkg_ver and src not in _PACKAGE_SOURCES and vlow != pkg_ver:
            base_pkg = pkg_ver.split("-")[0].split("+")[0]
            if vlow == base_pkg or pkg_ver.startswith(vlow):
                continue

        key = (nlow, vlow)
        prev = best_by_key.get(key)
        if prev is None:
            best_by_key[key] = comp
            order.append(key)
        elif _source_rank(comp) > _source_rank(prev):
            best_by_key[key] = comp

    return [best_by_key[k] for k in order]
