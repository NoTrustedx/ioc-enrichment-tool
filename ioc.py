#!/usr/bin/env python3
"""IOC extractor + optional VirusTotal v3 enrichment.

Supported IOC types:
- IPv4
- IPv6
- URLs
- Email addresses
- Domains / FQDNs
- File paths (Windows drive paths, UNC paths and Unix/Linux paths)

VirusTotal enrichment is performed only for IP addresses, domains and URLs.
Email addresses and file paths are still extracted/normalized/defanged, but are
marked as NOT_APPLICABLE for direct VirusTotal enrichment.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableSequence, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import aiohttp


DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\.)"
COLON = r"(?:\[:\]|\(:\)|\{:\}|:)"
AT = r"(?:@|\[@\]|\(@\)|\{@\}|\(at\))"


@dataclass(frozen=True)
class ExtractedIOC:
    raw: str
    normalized: str


class AsyncRateLimiter:
    """Simple request spacer suitable for API request-per-minute limits."""

    def __init__(self, requests_per_minute: float) -> None:
        if requests_per_minute <= 0:
            raise ValueError("requests_per_minute must be > 0")
        self.interval = 60.0 / requests_per_minute
        self._lock = asyncio.Lock()
        self._next_allowed = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._next_allowed - now)
            if delay:
                await asyncio.sleep(delay)
            now = time.monotonic()
            self._next_allowed = max(now, self._next_allowed) + self.interval


class IoCProcessorWithVT:
    def __init__(
        self,
        vt_api_key: Optional[str] = None,
        *,
        requests_per_minute: float = 4,
        timeout_seconds: float = 20,
        max_retries: int = 3,
        enrich_non_global_ips: bool = False,
    ) -> None:
        self.api_key = vt_api_key or os.getenv("VT_API_KEY")
        self.base_url = "https://www.virustotal.com/api/v3"
        self.timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        self.max_retries = max_retries
        self.enrich_non_global_ips = enrich_non_global_ips
        self.rate_limiter = AsyncRateLimiter(requests_per_minute)

        # URLs first, so nested host/domain/path fragments are not double-counted.
        self.raw_url_pattern = re.compile(
            rf"\b(?:h(?:tt|xx)ps?|ftp|fxp){COLON}//[^\s<>\"']+",
            re.IGNORECASE,
        )

        # Email supports standard and common defanged forms, e.g. user[@]example[.]com.
        self.raw_email_pattern = re.compile(
            rf"(?<![\w.+-])"
            rf"[A-Z0-9.!#$%&'*+/=?^_`{{|}}~-]+\s*{AT}\s*"
            rf"(?:[A-Z0-9](?:[A-Z0-9-]{{0,61}}[A-Z0-9])?{DOT})+"
            rf"(?:[A-Z]{{2,63}}|xn--[A-Z0-9-]{{2,59}})"
            rf"(?![\w-])",
            re.IGNORECASE,
        )

        self.raw_ipv4_pattern = re.compile(
            rf"(?<![\d])"
            rf"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
            rf"(?:{DOT}(?:25[0-5]|2[0-4]\d|1?\d?\d)){{3}}"
            rf"(?![\d])"
        )

        # Broad candidate finder; ipaddress performs the strict IPv6 validation.
        self.raw_ipv6_candidate_pattern = re.compile(
            rf"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{{0,4}}{COLON}){{2,8}}[0-9A-Fa-f]{{0,4}}(?![0-9A-Fa-f])"
        )

        self.raw_domain_pattern = re.compile(
            rf"(?<![\w@-])"
            rf"(?:[A-Z0-9](?:[A-Z0-9-]{{0,61}}[A-Z0-9])?{DOT})+"
            rf"(?:[A-Z]{{2,63}}|xn--[A-Z0-9-]{{2,59}})"
            rf"(?![\w-])",
            re.IGNORECASE,
        )

        # File path patterns intentionally focus on common IOC/log formats.
        self.windows_path_pattern = re.compile(
            r"(?<![A-Za-z0-9])(?:[A-Za-z]:\\)(?:[^\s<>\"|?*\r\n]+\\)*[^\s<>\"|?*\r\n]+"
        )
        self.unc_path_pattern = re.compile(
            r"(?<!\\)\\\\[A-Za-z0-9._-]+\\[^\s<>\"|?*\r\n]+(?:\\[^\s<>\"|?*\r\n]+)*"
        )
        self.unix_path_pattern = re.compile(
            r"(?<![:\w])/(?:[A-Za-z0-9._~+@%-]+/)*[A-Za-z0-9._~+@%-]+(?:\.[A-Za-z0-9_-]{1,16})?(?![\w/])"
        )

    # ------------------------------------------------------------------
    # Refang / normalization / defang
    # ------------------------------------------------------------------

    @staticmethod
    def refang(indicator: str) -> str:
        cleaned = indicator.strip().strip("`\"'")
        cleaned = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", cleaned)
        cleaned = re.sub(r"\[:\]|\(:\)|\{:\}", ":", cleaned)
        cleaned = re.sub(r"\[@\]|\(@\)|\{@\}|\(at\)", "@", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"^fxp://", "ftp://", cleaned, flags=re.IGNORECASE)
        return cleaned

    @classmethod
    def normalize_ip(cls, value: str) -> str:
        cleaned = cls.refang(value)
        return str(ipaddress.ip_address(cleaned))

    @classmethod
    def normalize_domain(cls, value: str) -> str:
        domain = cls.refang(value).strip().rstrip(".").lower()
        # IDNA-normalize where possible; leave original if conversion fails.
        try:
            return domain.encode("idna").decode("ascii")
        except UnicodeError:
            return domain

    @classmethod
    def normalize_email(cls, value: str) -> str:
        email = cls.refang(value)
        local, domain = email.rsplit("@", 1)
        return f"{local}@{cls.normalize_domain(domain)}"

    @classmethod
    def normalize_url(cls, value: str) -> str:
        url = cls.refang(cls._trim_url_punctuation(value))
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            return url

        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            host = cls.normalize_domain(host)

        userinfo = ""
        if "@" in parts.netloc:
            raw_userinfo = parts.netloc.rsplit("@", 1)[0]
            userinfo = raw_userinfo + "@"

        host_for_netloc = f"[{host}]" if ":" in host else host
        try:
            port = f":{parts.port}" if parts.port is not None else ""
        except ValueError:
            port = ""

        return urlunsplit((scheme, f"{userinfo}{host_for_netloc}{port}", parts.path, parts.query, parts.fragment))

    @staticmethod
    def _trim_url_punctuation(value: str) -> str:
        # Common prose punctuation is not part of the IOC.
        return value.rstrip(".,;!?")

    @classmethod
    def defang_ip(cls, value: str) -> str:
        ip = cls.normalize_ip(value)
        parsed = ipaddress.ip_address(ip)
        return ip.replace(":", "[:]") if parsed.version == 6 else ip.replace(".", "[.]")

    @classmethod
    def defang_domain(cls, value: str) -> str:
        return cls.normalize_domain(value).replace(".", "[.]")

    @classmethod
    def defang_email(cls, value: str) -> str:
        email = cls.normalize_email(value)
        local, domain = email.rsplit("@", 1)
        return f"{local}[@]{cls.defang_domain(domain)}"

    @classmethod
    def defang_url(cls, value: str) -> str:
        url = cls.normalize_url(value)
        parts = urlsplit(url)
        scheme_map = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
        scheme = scheme_map.get(parts.scheme.lower(), parts.scheme)

        host = parts.hostname or ""
        try:
            parsed = ipaddress.ip_address(host)
            defanged_host = cls.defang_ip(host)
            if parsed.version == 6:
                defanged_host = f"[{defanged_host}]"
        except ValueError:
            defanged_host = cls.defang_domain(host)

        userinfo = ""
        if "@" in parts.netloc:
            raw_userinfo = parts.netloc.rsplit("@", 1)[0]
            userinfo = raw_userinfo + "[@]"

        try:
            port = f"[:]{parts.port}" if parts.port is not None else ""
        except ValueError:
            port = ""

        return urlunsplit((scheme, f"{userinfo}{defanged_host}{port}", parts.path, parts.query, parts.fragment))

    # ------------------------------------------------------------------
    # IOC extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _mask_span(chars: MutableSequence[str], start: int, end: int) -> None:
        for idx in range(start, end):
            chars[idx] = " "

    @staticmethod
    def _dedupe_add(store: Dict[str, str], normalized: str, raw: str) -> None:
        store.setdefault(normalized, raw)

    def _extract_pattern(
        self,
        chars: MutableSequence[str],
        pattern: re.Pattern[str],
        normalizer,
        store: Dict[str, str],
    ) -> None:
        snapshot = "".join(chars)
        for match in pattern.finditer(snapshot):
            raw = match.group(0)
            try:
                normalized = normalizer(raw)
            except (ValueError, IndexError):
                continue
            self._dedupe_add(store, normalized, raw)
            self._mask_span(chars, match.start(), match.end())

    def extract_iocs(self, raw_data: str) -> Dict[str, List[ExtractedIOC]]:
        chars: List[str] = list(raw_data)
        urls: Dict[str, str] = {}
        emails: Dict[str, str] = {}
        ipv4: Dict[str, str] = {}
        ipv6: Dict[str, str] = {}
        domains: Dict[str, str] = {}
        file_paths: Dict[str, str] = {}

        # 1) URLs and emails first to avoid extracting nested domains/IPs.
        self._extract_pattern(chars, self.raw_url_pattern, self.normalize_url, urls)
        self._extract_pattern(chars, self.raw_email_pattern, self.normalize_email, emails)

        # 2) File paths before bare domains (e.g. C:\\Temp\\sample.com.exe).
        for path_pattern in (self.unc_path_pattern, self.windows_path_pattern, self.unix_path_pattern):
            self._extract_pattern(chars, path_pattern, self._normalize_file_path, file_paths)

        # 3) Network indicators.
        self._extract_pattern(chars, self.raw_ipv4_pattern, self.normalize_ip, ipv4)

        snapshot = "".join(chars)
        for match in self.raw_ipv6_candidate_pattern.finditer(snapshot):
            raw = match.group(0)
            try:
                normalized = self.normalize_ip(raw)
                if ipaddress.ip_address(normalized).version != 6:
                    continue
            except ValueError:
                continue
            self._dedupe_add(ipv6, normalized, raw)
            self._mask_span(chars, match.start(), match.end())

        # 4) Remaining standalone domains/FQDNs.
        self._extract_pattern(chars, self.raw_domain_pattern, self.normalize_domain, domains)

        def pack(store: Mapping[str, str]) -> List[ExtractedIOC]:
            return [ExtractedIOC(raw=store[k], normalized=k) for k in sorted(store, key=str.lower)]

        return {
            "ipv4": pack(ipv4),
            "ipv6": pack(ipv6),
            "urls": pack(urls),
            "emails": pack(emails),
            "domains": pack(domains),
            "file_paths": pack(file_paths),
        }

    @staticmethod
    def _normalize_file_path(value: str) -> str:
        return value.strip().strip("`\"'").rstrip(".,;!?")

    @staticmethod
    def _file_path_type(path: str) -> str:
        if path.startswith("\\\\"):
            return "UNC"
        if re.match(r"^[A-Za-z]:\\", path):
            return "WINDOWS"
        if path.startswith("/"):
            return "UNIX"
        return "UNKNOWN"

    # ------------------------------------------------------------------
    # VirusTotal enrichment
    # ------------------------------------------------------------------

    @property
    def headers(self) -> Dict[str, str]:
        if not self.api_key:
            return {"Accept": "application/json"}
        return {"x-apikey": self.api_key, "Accept": "application/json"}

    @staticmethod
    def _verdict_from_stats(stats: Mapping[str, Any]) -> str:
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values() if isinstance(v, (int, float)))
        if malicious > 0:
            return "MALICIOUS"
        if suspicious > 0:
            return "SUSPICIOUS"
        if total > 0:
            return "CLEAN"
        return "UNKNOWN"

    async def _query_vt(self, session: aiohttp.ClientSession, endpoint: str) -> Dict[str, Any]:
        if not self.api_key:
            return {
                "verdict": "SKIPPED_NO_API_KEY",
                "reason": "VT_API_KEY no está configurada.",
            }

        url = f"{self.base_url}/{endpoint}"

        for attempt in range(self.max_retries + 1):
            await self.rate_limiter.wait()
            try:
                async with session.get(url, headers=self.headers) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        attributes = data.get("data", {}).get("attributes", {})
                        stats = attributes.get("last_analysis_stats", {}) or {}
                        return {
                            "verdict": self._verdict_from_stats(stats),
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "undetected": stats.get("undetected", 0),
                            "reputation": attributes.get("reputation"),
                            "last_analysis_date": attributes.get("last_analysis_date"),
                        }

                    if resp.status == 404:
                        return {"verdict": "NOT_FOUND"}
                    if resp.status == 401:
                        return {"verdict": "AUTH_ERROR", "http_status": 401}
                    if resp.status == 403:
                        return {"verdict": "FORBIDDEN", "http_status": 403}

                    if resp.status == 429 and attempt < self.max_retries:
                        retry_after = resp.headers.get("Retry-After")
                        try:
                            delay = float(retry_after) if retry_after else min(60.0, 2 ** attempt)
                        except ValueError:
                            delay = min(60.0, 2 ** attempt)
                        await asyncio.sleep(delay)
                        continue

                    if resp.status in {500, 502, 503, 504} and attempt < self.max_retries:
                        await asyncio.sleep(min(30.0, 2 ** attempt))
                        continue

                    body = (await resp.text())[:300]
                    return {
                        "verdict": "HTTP_ERROR",
                        "http_status": resp.status,
                        "details": body,
                    }

            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                if attempt < self.max_retries:
                    await asyncio.sleep(min(30.0, 2 ** attempt))
                    continue
                return {"verdict": "ERROR", "details": str(exc)}

        return {"verdict": "ERROR", "details": "Retries exhausted"}

    async def _enrich_ip(self, session: aiohttp.ClientSession, ip: str) -> Dict[str, Any]:
        parsed = ipaddress.ip_address(ip)
        if not parsed.is_global and not self.enrich_non_global_ips:
            return {
                "verdict": "SKIPPED_NON_GLOBAL",
                "reason": "La IP no es global; no se consultó a VirusTotal.",
            }
        return await self._query_vt(session, f"ip_addresses/{ip}")

    async def _enrich_domain(self, session: aiohttp.ClientSession, domain: str) -> Dict[str, Any]:
        return await self._query_vt(session, f"domains/{domain}")

    async def _enrich_url(self, session: aiohttp.ClientSession, url: str) -> Dict[str, Any]:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        return await self._query_vt(session, f"urls/{url_id}")

    @staticmethod
    def _not_applicable(reason: str) -> Dict[str, Any]:
        return {"verdict": "NOT_APPLICABLE", "reason": reason}

    async def process_and_enrich(self, raw_data: str) -> Dict[str, List[Dict[str, Any]]]:
        extracted = self.extract_iocs(raw_data)

        connector = aiohttp.TCPConnector(limit=10)
        async with aiohttp.ClientSession(timeout=self.timeout, connector=connector) as session:
            ip4_results = await asyncio.gather(
                *(self._enrich_ip(session, item.normalized) for item in extracted["ipv4"])
            )
            ip6_results = await asyncio.gather(
                *(self._enrich_ip(session, item.normalized) for item in extracted["ipv6"])
            )
            domain_results = await asyncio.gather(
                *(self._enrich_domain(session, item.normalized) for item in extracted["domains"])
            )
            url_results = await asyncio.gather(
                *(self._enrich_url(session, item.normalized) for item in extracted["urls"])
            )

        def network_item(item: ExtractedIOC, vt: Dict[str, Any], defanged: str) -> Dict[str, Any]:
            return {
                "ioc_raw": item.raw,
                "ioc_fanged": item.normalized,
                "ioc_defanged": defanged,
                "virustotal": vt,
            }

        return {
            "ipv4": [
                network_item(item, vt, self.defang_ip(item.normalized))
                for item, vt in zip(extracted["ipv4"], ip4_results)
            ],
            "ipv6": [
                network_item(item, vt, self.defang_ip(item.normalized))
                for item, vt in zip(extracted["ipv6"], ip6_results)
            ],
            "urls": [
                network_item(item, vt, self.defang_url(item.normalized))
                for item, vt in zip(extracted["urls"], url_results)
            ],
            "emails": [
                {
                    "ioc_raw": item.raw,
                    "ioc_fanged": item.normalized,
                    "ioc_defanged": self.defang_email(item.normalized),
                    "virustotal": self._not_applicable(
                        "VirusTotal no expone un reporte directo de reputación para direcciones de correo como objeto IOC."
                    ),
                }
                for item in extracted["emails"]
            ],
            "domains": [
                network_item(item, vt, self.defang_domain(item.normalized))
                for item, vt in zip(extracted["domains"], domain_results)
            ],
            "file_paths": [
                {
                    "ioc_raw": item.raw,
                    "ioc_fanged": item.normalized,
                    "ioc_defanged": item.normalized,
                    "path_type": self._file_path_type(item.normalized),
                    "defang_applicable": False,
                    "virustotal": self._not_applicable(
                        "Una ruta de archivo no es un objeto consultable directamente en VirusTotal; para archivos use MD5/SHA1/SHA256."
                    ),
                }
                for item in extracted["file_paths"]
            ],
        }


def _serialize_extracted(data: Dict[str, List[ExtractedIOC]]) -> Dict[str, List[Dict[str, str]]]:
    return {
        key: [{"ioc_raw": item.raw, "ioc_fanged": item.normalized} for item in values]
        for key, values in data.items()
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract and optionally enrich IOCs with VirusTotal API v3")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ioc", "--text", dest="text", help="IOC o texto a analizar")
    source.add_argument("--file", "--input", dest="input", type=Path, help="Archivo de texto a analizar")
    parser.add_argument("--no-vt", action="store_true", help="Solo extraer IOCs; no consultar VirusTotal")
    parser.add_argument("--rpm", type=float, default=4, help="Máximo de consultas VT por minuto (default: 4)")
    parser.add_argument("--include-private-ips", action="store_true", help="Permitir consultas VT para IPs no globales")
    parser.add_argument("--output", type=Path, help="Guardar resultado JSON en un archivo")
    return parser


async def _main_async(args: argparse.Namespace) -> Dict[str, Any]:
    if args.input:
        raw_data = args.input.read_text(encoding="utf-8", errors="replace")
    elif args.text:
        raw_data = args.text
    else:
        raw_data = r"""
        Alerta SOC:
        URL: hxxps[:]//evil-tracker[.]xyz/login?id=123
        IPv4: 8.8.8[.]8
        IPv6: 2606[:]4700[:]4700[:]0[:]0[:]0[:]0[:]1111
        Email: attacker[@]evil-tracker[.]xyz
        Dominio: malware-c2[.]example
        Windows: C:\Windows\Temp\payload.exe
        UNC: \\fileserver\share\sample.dll
        Linux: /var/tmp/dropper.sh
        IP interna: 192.168.1[.]50
        """

    processor = IoCProcessorWithVT(
        requests_per_minute=args.rpm,
        enrich_non_global_ips=args.include_private_ips,
    )

    if args.no_vt:
        return _serialize_extracted(processor.extract_iocs(raw_data))
    return await processor.process_and_enrich(raw_data)


def main() -> None:
    args = build_arg_parser().parse_args()
    result = asyncio.run(_main_async(args))
    output = json.dumps(result, indent=2, ensure_ascii=False)
    print(output)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
