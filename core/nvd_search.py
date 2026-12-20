import json

from urllib.request import Request, urlopen
from urllib.parse import urlencode


API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SEVERITIES = {
    "CRITICAL": "Crítica",
    "HIGH": "Alta",
    "MEDIUM": "Media",
    "LOW": "Baja",
    "NONE": "Ninguna",
}


def normalize(cve):

    descriptions = cve.get("descriptions", [])

    description = next(
        (d["value"] for d in descriptions
         if d.get("lang") == "es"),
        None
    )

    if not description:
        description = next(
            (d["value"] for d in descriptions
             if d.get("lang") == "en"),
            "Descripción no disponible."
        )

    severity = "Sin clasificar"
    score = "—"
    version = "—"
    metric_source = "—"

    metrics = cve.get("metrics", {})

    for key in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ):

        entries = metrics.get(key, [])

        if not entries:
            continue

        metric = next(
            (m for m in entries
             if m.get("type") == "Primary"),
            entries[0]
        )

        cvss = metric.get("cvssData", {})

        score = cvss.get("baseScore", "—")
        version = cvss.get("version", "—")
        metric_source = metric.get("source", "—")

        original = cvss.get(
            "baseSeverity",
            metric.get("baseSeverity", "")
        )

        severity = SEVERITIES.get(
            original.upper(),
            "Sin clasificar"
        )

        break

    return {
        "id": cve.get("id", ""),
        "description": description,
        "severity": severity,
        "score": score,
        "version": version,
        "metric_source": metric_source,
        "published": cve.get("published", ""),
        "modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "references": [
            r.get("url", "")
            for r in cve.get("references", [])
        ],
        "weaknesses": [
            d.get("value", "")
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
        ]
    }


def search_nvd(query, severity="Todas", start=0):

    query = query.strip()

    if not query:
        raise ValueError(
            "Introduzca un término de búsqueda."
        )

    params = {
        "resultsPerPage": 50,
        "startIndex": start
    }

    if query.upper().startswith("CVE-"):
        params["cveId"] = query.upper()
    else:
        params["keywordSearch"] = query

    severity_map = {
        "Crítica": "CRITICAL",
        "Alta": "HIGH",
        "Media": "MEDIUM",
        "Baja": "LOW"
    }

    if severity in severity_map:
        params["cvssV3Severity"] = severity_map[severity]

    request = Request(
        API + "?" + urlencode(params),
        headers={
            "User-Agent": "RSC-Argus/0.1.0",
            "Accept": "application/json"
        }
    )

    with urlopen(request, timeout=30) as response:
        data = json.load(response)

    return {
        "total": data.get("totalResults", 0),
        "start": data.get("startIndex", 0),
        "rows": [
            normalize(item["cve"])
            for item in data.get("vulnerabilities", [])
        ]
    }
