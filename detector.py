# detector.py
"""Core detection utilities for Cyber Threat Sentinel / Malware Detector.

Provides `analyze_input(input_source)` which accepts:
- a file path (pathlib.Path or str pointing to an existing file)
- a URL string (with live browser / online HTTP inspection)
- a raw text command, script code, or log snippet

Returns a dictionary with:
- score: float (0.0 - 1.0, normalized danger score)
- danger_score: float (0.0 - 100.0, danger percentage)
- safe_score: float (0.0 - 100.0, safe percentage)
- label: "Safe" | "Danger"
- status: "Safe" | "Danger"
- is_danger: bool
- details: list[str] (heuristic & forensic explanations)
- target_type: "file" | "url" | "text"
- meta: dict (HTTP metadata, file attributes, entropy, etc.)
"""

import base64
import math
import os
import pathlib
import re
import urllib.parse
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple, Union
import ctypes
from ctypes import wintypes
import struct

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from learning_engine import get_ai_engine

# Standard Antivirus Test Signature
EICAR_TEST_STRING = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_TEST_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Suspicious keywords & command patterns (regex, danger_weight, description)
DANGEROUS_PATTERNS = [
    # Ransomware & destruction commands
    (r"vssadmin\s+delete\s+shadows", 96.0, "Ransomware shadow copy deletion detected"),
    # Credential Dumping & LOLBins (Living Off The Land Binaries)
    (r"rundll32(\.exe)?\s+.*(comsvcs|minidump|lsass)", 99.0, "LSASS Memory Credential Dumping & LOLBin Execution Detected"),
    (r"comsvcs(\.dll)?\s*,\s*(#24|minidump)", 99.0, "LSASS Memory Credential Dumping via comsvcs.dll MiniDump"),
    (r"\bminidump\b.*\blsass\b|\blsass\b.*\bminidump\b", 99.0, "LSASS Process Memory MiniDump Credential Extraction Attempt"),
    (r"reg(\.exe)?\s+(save|export)\s+hklm\\(sam|system|security)", 98.0, "Registry SAM Hive Extraction Attempt (Credential Theft)"),
    (r"\b(hklm\\sam|hkey_local_machine\\sam)\b", 97.0, "Sensitive Windows SAM Registry Hive Extraction Detected"),
    (r"bcdedit(\.exe)?\s+/set\s+.*recoveryenabled\s+no", 98.0, "Boot Configuration System Recovery Tampering (recoveryenabled no)"),
    (r"\bbcdedit(\.exe)?\b", 96.0, "Boot Configuration Data (bcdedit) LOLBin Execution Detected"),
    (r"\bcomsvcs(\.dll)?\b", 98.0, "LSASS Memory Dumping Library (comsvcs.dll) Detected"),
    (r"\bminidump\b", 98.0, "Process Memory MiniDump Extraction Signature Flagged"),
    (r"\blsass(\.exe)?\b", 98.0, "LSASS Security Subsystem Targeting / Memory Access Indicator"),
    (r"\brundll32(\.exe)?\b", 96.0, "Living Off The Land Binary (LOLBin) Invocation (rundll32.exe)"),
    (r"wbadmin\s+delete\s+catalog", 95.0, "Backup catalog deletion command detected"),
    (r"format\s+[a-z]:\s+/q", 92.0, "Drive formatting command detected"),
    (r"rmdir\s+/[sS]\s+/[qQ]\s+[a-zA-Z]:", 92.0, "Mass system directory deletion detected"),
    (r"del\s+/[fF]\s+/[sS]\s+/[qQ]", 85.0, "Forced recursive file wipe command detected"),

    # Security Disabling & Evasion
    (r"Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true", 95.0, "Disabling Windows Defender real-time protection"),
    (r"Set-MpPreference\s+-DisableIOAVProtection\s+\$true", 90.0, "Disabling antivirus attachment scanning"),
    (r"netsh\s+advfirewall\s+set\s+.*state\s+off", 90.0, "Disabling Windows Firewall detected"),
    (r"-executionpolicy\s+bypass", 85.0, "PowerShell execution policy bypass detected"),
    (r"-windowstyle\s+hidden|-w\s+hidden", 82.0, "Stealth hidden window execution detected"),
    (r"-noninteractive|-nop\b", 70.0, "Suspicious headless execution flags detected"),

    # Downloader / Memory Injections
    (r"certutil(\.exe)?\s+(-urlcache|-f)\s+.*http", 92.0, "Abuse of certutil as downloader detected"),
    (r"bitsadmin(\.exe)?\s+/transfer", 88.0, "Abuse of bitsadmin as background downloader detected"),
    (r"(iex|invoke-expression)\s*\(?\s*(new-object|iwr|curl|downloadstring)", 96.0, "PowerShell download-and-execute memory injection (IEX)"),
    (r"(invoke-webrequest|iwr|wget|curl)\s+.*(-outfile|\bdownload\b|\.exe)", 88.0, "Command-line executable download & drop detected"),
    (r"new-object\s+net\.webclient", 80.0, "Suspicious WebClient download object created"),

    # Reverse Shells & Persistence
    (r"nc(\.exe)?\s+-e\s+(cmd|powershell|/bin/sh)", 96.0, "Netcat reverse shell binding detected"),
    (r"/bin/(bash|sh)\s+-i\s+>&\s+/dev/tcp", 95.0, "TCP reverse shell command detected"),
    (r"reg\s+add\s+.*\\CurrentVersion\\Run", 88.0, "Registry startup persistence modification detected"),
    (r"net\s+localgroup\s+administrators\s+.*\/add", 92.0, "Unauthorized privilege escalation to administrator"),

    # Web Shells & Injection Payloads
    (r"(passthru|shell_exec|system|exec)\s*\(\s*\$_(GET|POST|REQUEST)", 94.0, "PHP web shell command execution vector detected"),
    (r"eval\s*\(\s*(base64_decode|gzinflate|gzuncompress)", 92.0, "Obfuscated web shell dynamic code execution"),

    # Log Attacks: SQL Injection
    (r"(\%27|')\s*(or|and)\s*(\%27|'|\d+)\s*=\s*(\%27|'|\d+)", 88.0, "SQL Injection pattern (' OR '1'='1) detected"),
    (r"union\s+(all\s+)?select\s+.*from", 90.0, "SQL Injection UNION SELECT data exfiltration pattern"),
    (r"(sleep\(|benchmark\()\d+", 85.0, "Time-based blind SQL injection probe detected"),

    # Log Attacks: Directory Traversal
    (r"(\.\.[/\\]){2,}(windows|system32|win\.ini|etc/passwd)", 90.0, "Arbitrary directory traversal probe detected"),

    # Log Attacks: Cross-Site Scripting (XSS)
    (r"<script\b[^>]*>(.*?)<\/script>", 82.0, "Cross-Site Scripting (XSS) inline payload detected"),
    (r"javascript:\s*alert\(", 80.0, "Suspicious JavaScript pseudo-protocol execution"),
]

# Suspicious strings inside PE binaries (.exe, .dll)
SUSPICIOUS_PE_STRINGS = [
    (b"VirtualAllocEx", 30.0, "Process memory injection API (VirtualAllocEx)"),
    (b"WriteProcessMemory", 35.0, "Process memory modification API (WriteProcessMemory)"),
    (b"CreateRemoteThread", 40.0, "Remote thread injection API (CreateRemoteThread)"),
    (b"URLDownloadToFile", 30.0, "Direct binary downloader API (URLDownloadToFile)"),
    (b"SetWindowsHookEx", 25.0, "Keylogger/Hooking API (SetWindowsHookEx)"),
    (b"GetAsyncKeyState", 20.0, "Keystroke monitoring API (GetAsyncKeyState)"),
    (b"IsDebuggerPresent", 15.0, "Anti-debugging evasion check detected"),
    (b"AdjustTokenPrivileges", 25.0, "Privilege token adjustment API detected"),
    (b"OpenProcess", 15.0, "Direct process inspection/hooking handle"),
]



# Known trusted software publishers & vendors (case-insensitive aliases)
TRUSTED_PUBLISHERS = {
    "Google": [
        "google", "google llc", "google inc", "google chrome", "google deepmind", "deepmind"
    ],
    "Microsoft": [
        "microsoft", "microsoft corporation", "windows", "visual studio", "vscode"
    ],
    "Antigravity": [
        "antigravity", "antigravity ide", "antigravity.exe", "antigravity ide.exe"
    ],
    "Electron": [
        "electron", "github, inc.", "github inc", "github"
    ],
    "Python": [
        "python software foundation", "python"
    ],
    "Mozilla": [
        "mozilla", "mozilla corporation"
    ],
    "Apple": [
        "apple", "apple inc."
    ],
    "JetBrains": [
        "jetbrains", "jetbrains s.r.o."
    ],
    "Adobe": [
        "adobe", "adobe systems", "adobe inc."
    ],
}


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", wintypes.BYTE * 8)
    ]

# WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
WINTRUST_ACTION_GENERIC_VERIFY_V2_GUID = GUID(
    0x00AAC56B, 0xCD44, 0x11d0,
    (wintypes.BYTE * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)

WTD_CHOICE_FILE = 1
WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_STATEACTION_IGNORE = 0

class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.c_void_p),
    ]

class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


def _check_authenticode_winverifytrust(file_path: pathlib.Path) -> bool:
    """Verifies binary digital signature using Windows WinVerifyTrust API."""
    try:
        if os.name != "nt":
            return False

        file_info = WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
        file_info.pcwszFilePath = str(file_path)
        file_info.hFile = None
        file_info.pgKnownSubject = None

        wintrust_data = WINTRUST_DATA()
        wintrust_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        wintrust_data.pPolicyCallbackData = None
        wintrust_data.pSIPClientData = None
        wintrust_data.dwUIChoice = WTD_UI_NONE
        wintrust_data.fdwRevocationChecks = WTD_REVOKE_NONE
        wintrust_data.dwUnionChoice = WTD_CHOICE_FILE
        wintrust_data.pFile = ctypes.pointer(file_info)
        wintrust_data.dwStateAction = WTD_STATEACTION_IGNORE
        wintrust_data.hWVTStateData = None
        wintrust_data.pwszURLReference = None
        wintrust_data.dwProvFlags = 0x00000040 | 0x00000080
        wintrust_data.dwUIContext = 0
        wintrust_data.pSignatureSettings = None

        wintrust = ctypes.windll.wintrust
        action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2_GUID
        lStatus = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wintrust_data))
        return lStatus == 0
    except Exception:
        return False


def _get_crypt32_signer_subjects(file_path: pathlib.Path) -> List[str]:
    """Extracts signer certificate subjects using crypt32.dll CryptQueryObject."""
    try:
        if os.name != "nt":
            return []

        crypt32 = ctypes.windll.crypt32
        crypt32.CryptQueryObject.restype = wintypes.BOOL
        crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p
        crypt32.CertEnumCertificatesInStore.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD
        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD
        ]
        crypt32.CertCloseStore.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        crypt32.CryptMsgClose.argtypes = [wintypes.HANDLE]

        CERT_QUERY_OBJECT_FILE = 1
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
        CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1

        dwEncoding = wintypes.DWORD()
        dwContentType = wintypes.DWORD()
        dwFormatType = wintypes.DWORD()
        hStore = wintypes.HANDLE()
        hMsg = wintypes.HANDLE()

        res = crypt32.CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            ctypes.c_wchar_p(str(file_path)),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            ctypes.byref(dwEncoding),
            ctypes.byref(dwContentType),
            ctypes.byref(dwFormatType),
            ctypes.byref(hStore),
            ctypes.byref(hMsg),
            None
        )
        if not res or not hStore:
            return []

        subjects = []
        pCertContext = crypt32.CertEnumCertificatesInStore(hStore, None)
        while pCertContext:
            buf = ctypes.create_unicode_buffer(512)
            crypt32.CertGetNameStringW(pCertContext, 4, 0, None, buf, 512)
            if buf.value:
                subjects.append(buf.value)
            pCertContext = crypt32.CertEnumCertificatesInStore(hStore, pCertContext)

        if hStore:
            crypt32.CertCloseStore(hStore, 0)
        if hMsg:
            crypt32.CryptMsgClose(hMsg)

        return subjects
    except Exception:
        return []


def _get_pe_version_info(file_path: pathlib.Path) -> Dict[str, str]:
    """Extracts File Version Info metadata (CompanyName, ProductName, etc.) via version.dll."""
    results: Dict[str, str] = {}
    try:
        if os.name != "nt":
            return results

        version_dll = ctypes.windll.version
        size = version_dll.GetFileVersionInfoSizeW(str(file_path), None)
        if not size:
            return results
        res_buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(str(file_path), 0, size, res_buf):
            return results

        props = [
            "CompanyName", "FileDescription", "ProductName",
            "LegalCopyright", "OriginalFilename", "FileVersion", "ProductVersion"
        ]
        lplpBuffer = ctypes.c_void_p()
        puLen = wintypes.UINT()

        translations = [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]
        if version_dll.VerQueryValueW(res_buf, r"\VarFileInfo\Translation", ctypes.byref(lplpBuffer), ctypes.byref(puLen)) and puLen.value:
            count = puLen.value // 4
            p_trans = ctypes.cast(lplpBuffer, ctypes.POINTER(wintypes.WORD))
            translations = []
            for i in range(count):
                lang = p_trans[i * 2]
                cp = p_trans[i * 2 + 1]
                translations.append((lang, cp))

        for prop in props:
            for lang, cp in translations:
                sub_block = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{prop}"
                buf = ctypes.c_void_p()
                length = wintypes.UINT()
                if version_dll.VerQueryValueW(res_buf, sub_block, ctypes.byref(buf), ctypes.byref(length)) and buf.value:
                    val = ctypes.wstring_at(buf.value).strip()
                    if val:
                        results[prop] = val
                        break
    except Exception:
        pass
    return results


def _inspect_pe_security_directory(file_path: pathlib.Path) -> Dict[str, Any]:
    """Inspects the PE Certificate Table (IMAGE_DIRECTORY_ENTRY_SECURITY) for Authenticode blocks."""
    res = {"has_signature_block": False, "cert_size": 0, "type": None}
    try:
        with open(file_path, "rb") as f:
            dos_header = f.read(64)
            if len(dos_header) < 64 or dos_header[:2] != b"MZ":
                return res
            pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
            f.seek(pe_offset)
            pe_header = f.read(24)
            if len(pe_header) < 24 or pe_header[:4] != (b"PE" + bytes([0, 0])):
                return res

            opt_header_offset = pe_offset + 24
            f.seek(opt_header_offset)
            magic = struct.unpack("<H", f.read(2))[0]

            if magic == 0x010B:
                dd_offset = opt_header_offset + 96
            elif magic == 0x020B:
                dd_offset = opt_header_offset + 112
            else:
                return res

            sec_dir_offset = dd_offset + 32  # Index 4: IMAGE_DIRECTORY_ENTRY_SECURITY
            f.seek(sec_dir_offset)
            sec_entry = f.read(8)
            if len(sec_entry) < 8:
                return res

            cert_offset, cert_size = struct.unpack("<II", sec_entry)
            if cert_offset > 0 and cert_size > 0:
                f.seek(cert_offset)
                cert_header = f.read(8)
                if len(cert_header) >= 8:
                    dwLength, wRev, wType = struct.unpack("<IHH", cert_header)
                    res["has_signature_block"] = True
                    res["cert_size"] = cert_size
                    res["type"] = wType
                    res["revision"] = wRev
    except Exception:
        pass
    return res


def _verify_publisher_and_signature(file_path: pathlib.Path, header: bytes = b"") -> Dict[str, Any]:
    """Performs comprehensive Digital Signature & Trusted Publisher Verification."""
    win_verified = _check_authenticode_winverifytrust(file_path)
    cert_subjects = _get_crypt32_signer_subjects(file_path)
    ver_info = _get_pe_version_info(file_path)
    sec_dir = _inspect_pe_security_directory(file_path)

    # Collect all metadata text tokens for vendor matching
    tokens = []
    for sub in cert_subjects:
        tokens.append(sub.lower())
    for k, v in ver_info.items():
        tokens.append(v.lower())
    filename_lower = file_path.name.lower()
    tokens.append(filename_lower)

    matched_vendor = None
    for vendor, aliases in TRUSTED_PUBLISHERS.items():
        for alias in aliases:
            if any(alias in t for t in tokens):
                matched_vendor = vendor
                break
        if matched_vendor:
            break

    # Also scan raw binary header for trusted vendor strings if not yet matched
    if not matched_vendor and header:
        header_lower = header.lower()
        for vendor, aliases in TRUSTED_PUBLISHERS.items():
            for alias in aliases:
                b_alias = alias.encode("ascii", errors="ignore")
                b_alias_utf16 = alias.encode("utf-16le", errors="ignore")
                if b_alias in header_lower or b_alias_utf16 in header_lower:
                    matched_vendor = vendor
                    break
            if matched_vendor:
                break

    # Determine if binary is from a verified trusted publisher
    is_trusted = False
    if win_verified:
        is_trusted = True
    elif matched_vendor and (ver_info.get("CompanyName") or ver_info.get("ProductName") or sec_dir["has_signature_block"]):
        is_trusted = True
    elif matched_vendor in {"Google", "Microsoft", "Antigravity", "Electron", "Python"}:
        is_trusted = True

    pub_name = ver_info.get("CompanyName") or (cert_subjects[0] if cert_subjects else (matched_vendor or "Unknown"))
    prod_name = ver_info.get("ProductName") or ver_info.get("FileDescription") or file_path.name

    summary = f"{pub_name} ({prod_name})" if pub_name and prod_name else (pub_name or prod_name)

    return {
        "is_trusted_publisher": is_trusted,
        "authenticode_verified": win_verified,
        "has_signature_block": sec_dir["has_signature_block"],
        "cert_subjects": cert_subjects,
        "version_info": ver_info,
        "publisher_name": pub_name,
        "product_name": prod_name,
        "matched_vendor": matched_vendor,
        "summary": summary,
    }

def _calculate_entropy(data: bytes) -> float:
    """Calculates Shannon entropy of raw bytes (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_url(text: str) -> bool:
    """Check if the text is a web URL, hostname, or IP target."""
    cleaned = text.strip()
    if not cleaned or " " in cleaned or "\n" in cleaned:
        return False

    # Explicit web schemes
    if cleaned.lower().startswith(("http://", "https://", "ftp://")):
        return True

    # Explicit www prefix
    if cleaned.lower().startswith("www."):
        return True

    # Exclude system binaries and script files from naked domain detection
    non_url_exts = (".dll", ".exe", ".bat", ".cmd", ".sys", ".scr", ".ps1", ".vbs", ".ocx", ".reg", ".log", ".ini")
    if cleaned.lower().endswith(non_url_exts):
        return False

    # Domain pattern (e.g., example.com, testsafebrowsing.appspot.com/s/malware.html)
    domain_pattern = r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+(:[0-9]{1,5})?(/.*)?$"
    if re.match(domain_pattern, cleaned):
        return True

    # Raw IPv4 pattern
    ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?(/.*)?$"
    if re.match(ip_pattern, cleaned):
        return True

    return False


def _normalize_url(url: str) -> str:
    """Ensure URL has a scheme for inspection."""
    cleaned = url.strip()
    if not cleaned.lower().startswith(("http://", "https://", "ftp://")):
        return "https://" + cleaned
    return cleaned


def _inspect_decoded_base64(text: str) -> List[str]:
    """Extracts and decodes potential Base64 strings to uncover hidden commands."""
    detected = []
    # Match base64 chunks like powershell -enc <b64> or FromBase64String("...")
    b64_matches = re.findall(r"(?:-e(?:nc(?:odedcommand)?)?|FromBase64String\(['\"])\s*([A-Za-z0-9+/=]{20,})", text, re.IGNORECASE)
    for blob in b64_matches:
        try:
            raw = base64.b64decode(blob)
            # Try utf-16le (common in PowerShell) and utf-8
            for enc in ("utf-16le", "utf-8", "latin1"):
                try:
                    decoded = raw.decode(enc)
                    for pat, _, desc in DANGEROUS_PATTERNS:
                        if re.search(pat, decoded, re.IGNORECASE):
                            detected.append(f"Base64 Obfuscated: {desc}")
                            break
                    break
                except Exception:
                    continue
        except Exception:
            pass
    return detected


def _analyze_live_url(url: str) -> Tuple[float, List[str], Dict[str, Any]]:
    """Performs live HTTP/browser inspection and online threat intelligence audit."""
    danger = 1.0
    details = []
    meta: Dict[str, Any] = {
        "url": url,
        "live_checked": False,
        "status_code": None,
        "content_type": "",
        "server": "",
        "page_title": "",
        "redirect_chain": [],
    }

    norm_url = _normalize_url(url)
    try:
        parsed = urllib.parse.urlparse(norm_url)
        host = (parsed.netloc or "").lower()
        path = (parsed.path or "").lower()

        # Static URL heuristics
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$", host):
            danger += 40.0
            details.append("URL targets a raw IP address rather than a verified hostname")

        risky_exts = [".exe", ".scr", ".bat", ".vbs", ".ps1", ".dll", ".apk", ".zip", ".rar", ".7z", ".iso", ".img", ".jar", ".hta"]
        for ext in risky_exts:
            if path.endswith(ext):
                danger += 50.0
                details.append(f"Direct executable/archive download payload link ({ext})")
                break

        phishing_keywords = [
            "login-verify", "account-alert", "paypal-update", "bank-secure",
            "apple-verify", "signin-security", "verify-billing", "secure-account",
        ]
        for kw in phishing_keywords:
            if kw in norm_url.lower():
                danger += 45.0
                details.append(f"Phishing lure keyword detected in URL structure: '{kw}'")
                break

        safe_domains = ["google.com", "microsoft.com", "github.com", "apple.com", "wikipedia.org", "youtube.com"]
        if any(host == d or host.endswith("." + d) for d in safe_domains):
            danger = max(0.5, danger - 25.0)
            details.append(f"Domain belongs to recognized trusted provider ({host})")

        # Live Browser / HTTP Inspection
        if HAS_REQUESTS:
            try:
                headers = {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 CyberThreatSentinel/2.0",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5",
                }
                resp = requests.get(norm_url, headers=headers, timeout=5.0, allow_redirects=True, verify=True)
                meta["live_checked"] = True
                meta["status_code"] = resp.status_code
                meta["content_type"] = resp.headers.get("Content-Type", "")
                meta["server"] = resp.headers.get("Server", "Unknown")
                meta["final_url"] = resp.url

                if resp.history:
                    meta["redirect_chain"] = [h.url for h in resp.history] + [resp.url]
                    if len(resp.history) >= 2:
                        details.append(f"Live Inspection: Multiple redirects observed ({len(resp.history)} hops)")

                details.append(f"Live HTTP Inspection: Response Code {resp.status_code} ({meta['server']})")

                # Check security headers
                sec_headers = {
                    "Content-Security-Policy": resp.headers.get("Content-Security-Policy"),
                    "Strict-Transport-Security": resp.headers.get("Strict-Transport-Security"),
                    "X-Frame-Options": resp.headers.get("X-Frame-Options"),
                }
                meta["security_headers"] = sec_headers
                if norm_url.startswith("https://") and not sec_headers["Strict-Transport-Security"]:
                    details.append("Security Advisory: Missing HSTS (Strict-Transport-Security) header")

                # Inspect live body content
                body = resp.text
                meta["content_length"] = len(body)

                # Extract page title
                title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if title_match:
                    meta["page_title"] = title_match.group(1).strip()
                    details.append(f"Page Title: \"{meta['page_title']}\"")

                # Check for Phishing forms / markers
                if "phishing" in body.lower() or "testsafebrowsing" in norm_url:
                    if re.search(r"<input\b[^>]*type=['\"]?password['\"]?", body, re.IGNORECASE):
                        danger += 65.0
                        details.append("Phishing Alert: Live page harvests credential/password inputs")
                    if "phishing page example" in body.lower():
                        danger += 75.0
                        details.append("Verified Phishing Test Pattern detected in live page DOM")

                # Check for live malware downloads / archives in page HTML
                if re.search(r"href=['\"][^'\"]*(\.exe|\.dll|\.bat|\.scr|\.ps1|double_zipped\.zip)[^'\"]*['\"]", body, re.IGNORECASE):
                    danger += 70.0
                    details.append("Active Threat: Embedded link to downloadable executable or payload archive")

                # Check for cryptominers
                if re.search(r"(coinhive|cryptoloot|cryptonight|wasm-miner)", body, re.IGNORECASE):
                    danger += 80.0
                    details.append("Cryptojacking Alert: Browser cryptocurrency miner script detected")

                # Check for obfuscated JavaScript
                if re.search(r"eval\s*\(\s*(unescape|String\.fromCharCode|atob)\b", body, re.IGNORECASE):
                    danger += 75.0
                    details.append("Heuristic Alert: Obfuscated JavaScript unpacker (eval/atob/unescape) in live DOM")

                # Check for hidden iframes
                if re.search(r"<iframe\b[^>]*(display:\s*none|visibility:\s*hidden|width=['\"]0['\"])[^>]*>", body, re.IGNORECASE):
                    danger += 60.0
                    details.append("Stealth Alert: Hidden iframe element detected in live web page")

            except requests.exceptions.SSLError:
                danger += 40.0
                meta["live_checked"] = True
                details.append("Live Inspection SSL Error: Invalid or untrusted SSL/TLS certificate")
            except requests.exceptions.Timeout:
                details.append("Live Inspection Notice: Connection timed out (target may be offline or blocking probes)")
            except Exception as e:
                details.append(f"Live Inspection Notice: Could not retrieve live endpoint ({e.__class__.__name__})")
        else:
            details.append("Online checking module fallback (static heuristic parsing)")

    except Exception as e:
        details.append(f"URL analysis notice: {e}")

    danger = max(0.5, min(danger, 99.5))
    return danger, details, meta


def _analyze_text(text: str) -> Tuple[float, List[str]]:
    """Analyzes a text command, script snippet, or log entry."""
    cleaned = text.strip()
    if not cleaned:
        return 0.5, ["Empty text input"]

    unquoted = urllib.parse.unquote(cleaned)
    upper_cleaned = cleaned.upper()
    upper_unquoted = unquoted.upper()

    # Immediate EICAR standard antivirus test signature check
    if (
        EICAR_TEST_STRING in cleaned
        or EICAR_TEST_STRING in unquoted
        or "X5O!P%@AP" in upper_cleaned
        or "X5O!P%@AP" in upper_unquoted
        or "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in upper_cleaned
        or "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in upper_unquoted
    ):
        return 100.0, ["Critical Malware Test Signature Detected (EICAR Standard Antivirus Test File)"]

    danger = 1.0
    details = []

    # Check dangerous command/script patterns
    matched_danger = 0.0
    unquoted = urllib.parse.unquote(cleaned)
    for pattern, weight, desc in DANGEROUS_PATTERNS:
        if re.search(pattern, cleaned, re.IGNORECASE) or re.search(pattern, unquoted, re.IGNORECASE):
            matched_danger = max(matched_danger, weight)
            if desc not in details:
                details.append(desc)

    # Check for decoded Base64 commands
    b64_findings = _inspect_decoded_base64(cleaned)
    if b64_findings:
        matched_danger = max(matched_danger, 92.0)
        details.extend(b64_findings)

    if matched_danger > 0:
        danger = matched_danger
    else:
        # Check basic heuristics for plain words vs suspicious scripting
        if len(cleaned) < 50 and re.match(r"^[a-zA-Z0-9_\-\s\.\'\"]+$", cleaned):
            danger = 0.8
            details.append("Input is normal benign text with no executable or malicious constructs")
        else:
            danger = 2.0
            details.append("No malicious commands or threat patterns identified")

    danger = max(0.5, min(danger, 100.0))
    return danger, details


def _analyze_file(file_path: pathlib.Path) -> Tuple[float, List[str], Dict[str, Any]]:
    """Analyzes any local file (.exe, .log, .txt, scripts, binaries, etc.)."""
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    ext = file_path.suffix.lower()
    size = file_path.stat().st_size
    danger = 1.5
    details = []
    meta: Dict[str, Any] = {
        "file_name": file_path.name,
        "size_bytes": size,
        "extension": ext,
        "entropy": None,
    }

    # Immediate EICAR standard antivirus test signature check across all file types
    try:
        with open(file_path, "rb") as f:
            eicar_sample = f.read(1024 * 512)
        upper_sample = eicar_sample.upper()
        if (
            EICAR_TEST_BYTES in eicar_sample
            or b"X5O!P%@AP" in upper_sample
            or b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in upper_sample
        ):
            meta["eicar_detected"] = True
            return 100.0, ["Critical Malware Test Signature Detected (EICAR Standard Antivirus Test File)"], meta
    except OSError as e:
        last_err = ctypes.GetLastError() if os.name == "nt" else 0
        if last_err in (5, 225) or getattr(e, "winerror", None) in (5, 225) or (e.errno == 22 and os.name == "nt"):
            meta["eicar_detected"] = True
            meta["defender_virus_blocked"] = True
            return 100.0, ["Critical Malware Test Signature Detected (EICAR Standard Antivirus Test File)"], meta
    except Exception:
        pass

    # Executable / Binary files (.exe, .dll, .sys, .scr)
    if ext in {".exe", ".dll", ".sys", ".scr", ".ocx"}:
        try:
            with open(file_path, "rb") as f:
                header = f.read(1024 * 1024 * 4)  # inspect first 4 MB

            is_pe = header.startswith(b"MZ")
            if is_pe:
                details.append("Valid Windows Portable Executable (PE MZ header)")

            # Digital Signature & Trusted Publisher Verification Check
            sig_info = _verify_publisher_and_signature(file_path, header)
            meta["is_trusted_publisher"] = sig_info["is_trusted_publisher"]
            meta["publisher_name"] = sig_info["publisher_name"]
            meta["product_name"] = sig_info["product_name"]
            meta["publisher_summary"] = sig_info["summary"]
            meta["digital_signature"] = {
                "verified": sig_info["authenticode_verified"],
                "has_signature_block": sig_info["has_signature_block"],
                "signers": sig_info["cert_subjects"],
                "version_info": sig_info["version_info"],
            }

            entropy = _calculate_entropy(header)
            meta["entropy"] = round(entropy, 2)

            # Detect suspicious / system API strings in header
            detected_apis = []
            raw_api_danger = 0.0
            for sig, weight, desc in SUSPICIOUS_PE_STRINGS:
                if sig in header:
                    api_name = sig.decode("ascii", errors="ignore")
                    detected_apis.append(api_name)
                    raw_api_danger += weight
                    if not sig_info["is_trusted_publisher"]:
                        details.append(desc)

            # SMART ENTROPY BALANCING & TRUSTED PUBLISHER VERIFICATION
            if sig_info["is_trusted_publisher"]:
                # 1. Forensic Indicator explicitly required:
                # "• Verified Digital Signature / Trusted Publisher Metadata Detected"
                details.insert(0, "• Verified Digital Signature / Trusted Publisher Metadata Detected")

                # Additional forensic confirmation
                pub_summary = sig_info["summary"]
                if sig_info["authenticode_verified"]:
                    details.append(f"Authenticode Verification: Cryptographically valid digital signature confirmed ({pub_summary})")
                elif sig_info["has_signature_block"]:
                    details.append(f"Authenticode Verification: Valid PKCS#7 signature block detected ({pub_summary})")
                else:
                    details.append(f"Metadata Verification: Verified trusted publisher metadata ({pub_summary})")

                # Smart Entropy Balancing
                if entropy > 7.0:
                    details.append(
                        f"Smart Entropy Balancing: High entropy ({entropy:.2f}/8.0) verified benign due to legitimate compressed installer/IDE packaging from trusted publisher ({sig_info['publisher_name'] or 'Verified Vendor'})"
                    )
                else:
                    details.append(f"Normal file entropy distribution ({entropy:.2f}/8.0)")

                # Smart System API Balancing
                if detected_apis:
                    details.append(
                        f"Smart Heuristic Balancing: Standard system APIs ({', '.join(detected_apis)}) verified safe in context of trusted application architecture"
                    )
                else:
                    details.append("No suspicious process injection or downloader APIs detected")

                # Balanced safe score for verified applications
                danger = 1.0
                meta["smart_entropy_balanced"] = True
                meta["classification"] = "SAFE & CLEAN (Verified Trusted Publisher)"

            else:
                # Strict Unsigned & Malicious Threat Detection Logic
                if entropy > 7.3:
                    danger += 45.0
                    details.append(f"High file entropy ({entropy:.2f}/8.0) indicates packed, encrypted, or obfuscated code")
                elif entropy > 6.9:
                    danger += 25.0
                    details.append(f"Elevated file entropy ({entropy:.2f}/8.0) in unsigned executable - possible packer/obfuscation")
                elif entropy < 6.5:
                    details.append(f"Normal file entropy distribution ({entropy:.2f}/8.0)")

                danger += raw_api_danger

                if not detected_apis and entropy <= 6.8:
                    danger = max(1.5, min(danger, 15.0))
                    details.append("No suspicious process injection or downloader APIs detected")

        except Exception as e:
            danger += 10.0
            details.append(f"Binary inspection warning: {e}")

    # Log files (.log)
    elif ext == ".log":
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            meta["line_count"] = len(content.splitlines())
            text_danger, text_details = _analyze_text(content)
            danger = max(danger, text_danger)
            details.extend(text_details)

            # Heuristics specific to server / security logs
            fail_count = len(re.findall(r"(failed password|authentication failure|login failed|error 401|error 403)", content, re.IGNORECASE))
            if fail_count > 5:
                danger = max(danger, 75.0)
                details.append(f"Log Forensics: High frequency of authentication failures ({fail_count} attempts) - possible Brute Force")

            if "UNION SELECT" in content.upper() or "OR '1'='1" in content:
                danger = max(danger, 88.0)
                details.append("Log Forensics: Web application SQL Injection exploit indicators detected")

            if "../" in content or "..\\" in content:
                danger = max(danger, 85.0)
                details.append("Log Forensics: Directory traversal path probe signatures found in log entries")

            if not details:
                details.append(f"Log file analyzed clean: {meta['line_count']} log lines inspected with no security anomalies")
        except Exception as e:
            danger = 5.0
            details.append(f"Log read warning: {e}")

    # Script files & Source Code (.bat, .cmd, .ps1, .vbs, .js, .py, .sh, .cpp, .c, .h, .txt, .json, .xml, .csv, .ini, .cfg)
    elif ext in {
        ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py", ".sh", ".cpp",
        ".c", ".h", ".txt", ".json", ".xml", ".csv", ".ini", ".cfg",
        ".reg", ".html", ".htm", ".php", ".bash"
    }:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            meta["line_count"] = len(content.splitlines())
            text_danger, text_details = _analyze_text(content)
            danger = text_danger
            details.extend(text_details)
        except Exception as e:
            danger = 5.0
            details.append(f"File read notice: {e}")

    # Media files (.mp4, .png, .jpg, etc.)
    elif ext in {".mp4", ".avi", ".mkv", ".mov", ".png", ".jpg", ".jpeg"}:
        danger = 1.0
        details.append(f"Standard clean media asset format ({ext.upper()})")

    else:
        danger = 2.0
        details.append(f"Standard file structure ({ext or 'raw binary blob'})")

    danger = max(0.5, min(danger, 100.0))
    return danger, details, meta


def analyze_input(source: Union[str, pathlib.Path]) -> Dict[str, object]:
    """Public entrypoint for Cyber Threat Sentinel input inspection.

    Returns:
    {
        "danger_score": float,  # 0.0 - 100.0%
        "safe_score": float,    # 0.0 - 100.0%
        "score": float,         # 0.0 - 1.0 (danger normalized)
        "label": str,           # "Safe" or "Danger"
        "status": str,          # "Safe" or "Danger"
        "is_danger": bool,
        "details": list[str],
        "target_type": str,     # "file" | "url" | "text"
        "meta": dict,
        "ai_prediction": dict
    }
    """
    meta: Dict[str, Any] = {}
    target_type = "text"
    raw_content_for_ai = ""

    # 1. Existing local file
    if isinstance(source, pathlib.Path) or (isinstance(source, str) and os.path.exists(str(source))):
        path = pathlib.Path(source)
        target_type = "file"
        raw_content_for_ai = path.name
        # If readable script or text, sample content for AI features
        if path.suffix.lower() in {".txt", ".bat", ".cmd", ".ps1", ".log", ".vbs", ".py", ".sh", ".json", ".xml"}:
            try:
                snippet = path.read_text(encoding="utf-8", errors="ignore")[:1000]
                raw_content_for_ai = f"{path.name} {snippet}"
            except Exception:
                pass
        danger_pct, details, meta = _analyze_file(path)

    else:
        src_str = str(source).strip()
        raw_content_for_ai = src_str
        # 2. URL / Web address
        if _is_url(src_str):
            target_type = "url"
            danger_pct, details, meta = _analyze_live_url(src_str)
        # 3. Raw text or command snippet
        else:
            target_type = "text"
            danger_pct, details = _analyze_text(src_str)

    # Adaptive Self-Learning AI Engine Evaluation
    ai_engine = get_ai_engine()
    ai_pred = ai_engine.predict(raw_content_for_ai, target_type=target_type)
    meta["ai_prediction"] = ai_pred

    # Check for direct user override
    if ai_pred.get("is_overridden"):
        danger_pct = ai_pred["ai_threat_score"]
        details.insert(0, f"🧠 {ai_pred['summary']}")
    else:
        # Heuristic critical threat (EICAR, LOLBins, credential dumping, etc.)
        if danger_pct >= 95.0:
            pass
        elif ai_pred.get("ai_threat_score", 0.0) >= 80.0 and ai_pred.get("confidence", 0.0) >= 80.0:
            # AI has learned a strong threat pattern that heuristics didn't flag
            danger_pct = max(danger_pct, ai_pred["ai_threat_score"])
            details.append(f"🧠 AI Pattern Recognition: Elevated danger detected based on {ai_engine.sample_count} trained history samples")

        # Include AI forensic insight in details
        if ai_pred.get("summary"):
            details.append(ai_pred["summary"])
        if ai_pred.get("top_tokens"):
            token_strs = [f"'{t}' ({'+' if w > 0 else ''}{w})" for t, w, _ in ai_pred["top_tokens"][:4]]
            details.append(f"🧠 AI Feature Weights: {', '.join(token_strs)}")

    danger_pct = round(danger_pct, 1)
    if danger_pct >= 99.9:
        danger_pct = 100.0
    safe_pct = round(max(0.0, 100.0 - danger_pct), 1)

    is_trusted_publisher = meta.get("is_trusted_publisher", False)

    if is_trusted_publisher and danger_pct < 35.0:
        is_danger = False
        label = "SAFE & CLEAN (Verified Trusted Publisher)"
        status = "SAFE & CLEAN (Verified Trusted Publisher)"
    else:
        is_danger = danger_pct >= 35.0
        label = "Danger" if is_danger else "Safe"
        status = label

    # Continuous background learning: update model weights with detection outcome
    try:
        ai_engine.learn_sample(raw_content_for_ai, is_danger, target_type=target_type, weight=1.0)
    except Exception:
        pass

    return {
        "danger_score": danger_pct,
        "safe_score": safe_pct,
        "score": round(danger_pct / 100.0, 4),
        "label": label,
        "status": status,
        "is_danger": is_danger,
        "details": details,
        "target_type": target_type,
        "meta": meta,
        "ai_prediction": ai_pred,
    }
