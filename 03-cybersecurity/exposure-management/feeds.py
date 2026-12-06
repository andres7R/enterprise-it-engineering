"""Threat intelligence feed clients: KEV, EPSS, NVD and OSV.

Four public sources, each fetched with the standard library and cached on disk:

* **CISA KEV** — observed exploitation in the wild, with the catalogue's own
  remediation due dates, which override any locally computed SLA.
* **EPSS** — FIRST's thirty-day exploitation probability. Model version is
  recorded with every score: an EPSS value without its model date is not
  reproducible.
* **NVD 2.0** — authoritative CVSS vectors and CWE mapping when a scanner
  export carries only a score.
* **OSV.dev** — package-level advisories for dependency findings, where CVE
  identifiers are often absent or late.

Offline is the default. Nothing is fetched unless `--refresh` is passed, every
response is cached, and the assessment reads the cache. That is what makes the
pipeline reproducible and CI-safe: the same cache always produces the same
backlog, and a feed outage degrades the result instead of failing the run.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_API = "https://api.first.org/data/v1/epss"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "exposure-management/1.0 (+https://github.com/andres7R)"
# NVD asks for six seconds between requests without an API key and allows
# roughly one every 0.6 seconds with one. Respecting the published rate is not
# politeness, it is the difference between a working integration and a block.
NVD_DELAY_ANONYMOUS = 6.0
NVD_DELAY_KEYED = 0.8
EPSS_BATCH = 100


class FeedError(RuntimeError):
    """Raised when a feed cannot be fetched or its payload is not understood."""


class Feeds:
    """Cache-backed feed client. Reads the cache unless refresh is requested."""

    def __init__(self, cache_dir, refresh=False, timeout=30, nvd_api_key=None,
                 opener=None):
        self.cache = Path(cache_dir)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.refresh = refresh
        self.timeout = timeout
        self.nvd_api_key = nvd_api_key
        self.opener = opener or self._http
        self.log = []
        self._last_nvd = 0.0

    # --- transport ---------------------------------------------------------

    def _http(self, url, headers=None, data=None):
        request = urllib.request.Request(url, data=data, method="POST" if data
                                         else "GET")
        request.add_header("User-Agent", USER_AGENT)
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        last = ""
        for attempt in range(1, 4):
            try:
                with urllib.request.urlopen(request,
                                            timeout=self.timeout) as response:
                    payload = response.read()
                    if response.headers.get("Content-Encoding") == "gzip" or \
                            url.endswith(".gz"):
                        payload = gzip.decompress(payload)
                    return payload
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 429) or exc.code >= 500:
                    last = f"HTTP {exc.code}"
                    time.sleep(min(2 ** attempt, 10))
                    continue
                raise FeedError(f"{url}: HTTP {exc.code}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = str(exc)
                time.sleep(min(2 ** attempt, 10))
        raise FeedError(f"{url}: unavailable after retries ({last})")

    def _cached(self, name, loader):
        path = self.cache / name
        if not self.refresh and path.exists():
            self.log.append({"feed": name, "source": "cache",
                             "bytes": path.stat().st_size})
            return json.loads(path.read_text(encoding="utf-8"))
        if not self.refresh:
            raise FeedError(f"{name} is not cached; run with --refresh once "
                            f"to populate {self.cache}")
        payload = loader()
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        self.log.append({"feed": name, "source": "network",
                         "fetched": datetime.now(timezone.utc).strftime(
                             "%Y-%m-%dT%H:%M:%SZ"),
                         "records": len(payload.get("records", payload))
                         if isinstance(payload, dict) else len(payload)})
        return payload

    # --- KEV ---------------------------------------------------------------

    def kev(self):
        """CISA Known Exploited Vulnerabilities, indexed by CVE."""
        def load():
            raw = json.loads(self._http(KEV_URL).decode("utf-8"))
            if "vulnerabilities" not in raw:
                raise FeedError("KEV payload has no vulnerabilities array")
            records = {}
            for entry in raw["vulnerabilities"]:
                cve = str(entry.get("cveID", "")).upper()
                if not cve:
                    continue
                records[cve] = {
                    "vendor": entry.get("vendorProject", ""),
                    "product": entry.get("product", ""),
                    "date_added": entry.get("dateAdded", ""),
                    "due_date": entry.get("dueDate", ""),
                    "required_action": entry.get("requiredAction", ""),
                    "known_ransomware": str(entry.get(
                        "knownRansomwareCampaignUse", "Unknown")),
                    "notes": entry.get("notes", ""),
                }
            return {"catalog_version": raw.get("catalogVersion", ""),
                    "date_released": raw.get("dateReleased", ""),
                    "count": len(records), "records": records}
        return self._cached("kev.json", load)

    # --- EPSS --------------------------------------------------------------

    def epss(self, cves):
        """EPSS scores for the supplied CVEs, batched and cached."""
        wanted = sorted({str(cve).upper() for cve in cves if cve})

        def load():
            records, model = {}, ""
            for index in range(0, len(wanted), EPSS_BATCH):
                batch = wanted[index:index + EPSS_BATCH]
                query = urllib.parse.urlencode({"cve": ",".join(batch)})
                raw = json.loads(
                    self._http(f"{EPSS_API}?{query}").decode("utf-8"))
                for entry in raw.get("data", []):
                    records[str(entry.get("cve", "")).upper()] = {
                        "epss": float(entry.get("epss", 0) or 0),
                        "percentile": float(entry.get("percentile", 0) or 0),
                        "date": entry.get("date", ""),
                    }
                model = raw.get("status-code") and model or model
            return {"model_date": max((r["date"] for r in records.values()),
                                      default=""),
                    "count": len(records), "records": records}
        payload = self._cached("epss.json", load)
        missing = [cve for cve in wanted if cve not in payload["records"]]
        if missing:
            self.log.append({"feed": "epss.json", "unscored": len(missing),
                             "note": "EPSS only scores published CVEs"})
        return payload

    @staticmethod
    def epss_from_csv(path):
        """Parse FIRST's bulk EPSS CSV, plain or gzipped.

        The bulk file carries the model version in a comment line. Keeping it
        is what lets a historical assessment be explained later.
        """
        path = Path(path)
        data = path.read_bytes()
        if path.suffix == ".gz":
            data = gzip.decompress(data)
        text = data.decode("utf-8")
        model, rows = "", {}
        stream = io.StringIO(text)
        for line in stream:
            if line.startswith("#"):
                model = line.strip("#\n ").strip()
                continue
            stream.seek(stream.tell() - len(line))
            break
        reader = csv.DictReader(stream)
        for row in reader:
            cve = str(row.get("cve", "")).upper()
            if cve:
                rows[cve] = {"epss": float(row.get("epss", 0) or 0),
                             "percentile": float(row.get("percentile", 0) or 0),
                             "date": model}
        return {"model_date": model, "count": len(rows), "records": rows}

    # --- NVD ---------------------------------------------------------------

    def nvd(self, cves):
        """CVSS vectors and CWE mapping from NVD, one CVE per request."""
        wanted = sorted({str(cve).upper() for cve in cves if cve})

        def load():
            records = {}
            delay = NVD_DELAY_KEYED if self.nvd_api_key else NVD_DELAY_ANONYMOUS
            headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
            for cve in wanted:
                elapsed = time.monotonic() - self._last_nvd
                if elapsed < delay:
                    time.sleep(delay - elapsed)
                self._last_nvd = time.monotonic()
                query = urllib.parse.urlencode({"cveId": cve})
                raw = json.loads(self._http(f"{NVD_API}?{query}",
                                            headers).decode("utf-8"))
                for item in raw.get("vulnerabilities", []):
                    record = self._nvd_record(item.get("cve", {}))
                    if record:
                        records[record["cve"]] = record
            return {"count": len(records), "records": records}
        return self._cached("nvd.json", load)

    @staticmethod
    def _nvd_record(cve):
        identifier = str(cve.get("id", "")).upper()
        if not identifier:
            return None
        vectors = {}
        for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            for metric in cve.get("metrics", {}).get(version, []):
                data = metric.get("cvssData", {})
                if data.get("vectorString"):
                    vectors.setdefault(data.get("version", version),
                                       data["vectorString"])
        description = next((entry.get("value", "") for entry in
                            cve.get("descriptions", [])
                            if entry.get("lang") == "en"), "")
        weaknesses = sorted({item.get("value", "") for weakness in
                             cve.get("weaknesses", [])
                             for item in weakness.get("description", [])
                             if item.get("value", "").startswith("CWE-")})
        return {"cve": identifier, "published": cve.get("published", ""),
                "last_modified": cve.get("lastModified", ""),
                "status": cve.get("vulnStatus", ""),
                "vectors": vectors, "cwe": weaknesses,
                "description": description[:500]}

    # --- OSV ---------------------------------------------------------------

    def osv(self, packages):
        """Package-level advisories from OSV.dev for dependency findings.

        `packages` is a list of (ecosystem, name, version) tuples.
        """
        wanted = sorted({(str(e), str(n), str(v)) for e, n, v in packages})

        def load():
            queries = [{"package": {"ecosystem": ecosystem, "name": name},
                        "version": version}
                       for ecosystem, name, version in wanted]
            records = {}
            for index in range(0, len(queries), 100):
                body = json.dumps({"queries": queries[index:index + 100]}
                                  ).encode("utf-8")
                raw = json.loads(self._http(
                    OSV_BATCH, {"Content-Type": "application/json"},
                    body).decode("utf-8"))
                for offset, result in enumerate(raw.get("results", [])):
                    ecosystem, name, version = wanted[index + offset]
                    ids = [vuln.get("id") for vuln in result.get("vulns", [])
                           if vuln.get("id")]
                    if ids:
                        records[f"{ecosystem}:{name}@{version}"] = sorted(ids)
            return {"count": len(records), "records": records}
        return self._cached("osv.json", load)

    def osv_detail(self, advisory_ids):
        """Full OSV records, including fixed versions and CVE aliases."""
        wanted = sorted({str(identifier) for identifier in advisory_ids})

        def load():
            records = {}
            for identifier in wanted:
                raw = json.loads(self._http(
                    f"{OSV_VULN}{urllib.parse.quote(identifier)}"
                ).decode("utf-8"))
                fixed = []
                for affected in raw.get("affected", []):
                    for entry in affected.get("ranges", []):
                        for event in entry.get("events", []):
                            if event.get("fixed"):
                                fixed.append(event["fixed"])
                records[identifier] = {
                    "aliases": sorted(raw.get("aliases", [])),
                    "summary": raw.get("summary", "")[:300],
                    "severity": raw.get("severity", []),
                    "fixed_versions": sorted(set(fixed)),
                    "published": raw.get("published", ""),
                }
            return {"count": len(records), "records": records}
        return self._cached("osv-detail.json", load)

    # --- status ------------------------------------------------------------

    def status(self):
        """Report cache contents and age so a stale assessment is visible."""
        report = []
        for path in sorted(self.cache.glob("*.json")):
            stat = path.stat()
            report.append({
                "feed": path.name,
                "bytes": stat.st_size,
                "modified": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "age_days": round((time.time() - stat.st_mtime) / 86400, 1),
            })
        return report
