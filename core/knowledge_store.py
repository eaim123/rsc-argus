import json
import re
import sqlite3

from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlencode


BASE = Path(__file__).resolve().parent.parent
CATALOG = BASE / "knowledge" / "catalog.json"
DATABASE = BASE / "data" / "knowledge.db"

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def connect():

    DATABASE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(DATABASE)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS cve_cache (
            cve_id TEXT PRIMARY KEY,
            payload TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    conn.commit()

    return conn


def load_catalog():

    return json.loads(
        CATALOG.read_text(encoding="utf-8")
    )


def cache_count():

    with connect() as conn:

        return conn.execute(
            "SELECT COUNT(*) FROM cve_cache"
        ).fetchone()[0]


def lookup_cve(cve_id, refresh=False):

    cve_id = cve_id.strip().upper()

    if not re.fullmatch(
        r"CVE-\d{4}-\d{4,}", cve_id
    ):
        raise ValueError(
            "Introduzca un identificador CVE válido."
        )

    if not refresh:

        with connect() as conn:

            cached = conn.execute(
                """
                SELECT payload
                FROM cve_cache
                WHERE cve_id = ?
                """,
                (cve_id,)
            ).fetchone()

        if cached:

            result = json.loads(cached[0])
            result["source"] = "Caché local"

            return result

    url = NVD_API + "?" + urlencode({
        "cveId": cve_id
    })

    request = Request(
        url,
        headers={
            "User-Agent": "RSC-Argus/0.1.0",
            "Accept": "application/json"
        }
    )

    with urlopen(request, timeout=25) as response:

        data = json.load(response)

    vulnerabilities = data.get(
        "vulnerabilities", []
    )

    if not vulnerabilities:

        raise ValueError(
            "No se encontró el CVE solicitado."
        )

    cve = vulnerabilities[0]["cve"]

    descriptions = cve.get("descriptions", [])

    description = next(
        (
            item["value"]
            for item in descriptions
            if item.get("lang") == "es"
        ),
        ""
    )

    if not description:

        description = next(
            (
                item["value"]
                for item in descriptions
                if item.get("lang") == "en"
            ),
            "Descripción no disponible."
        )

    severity = "Sin clasificar"
    score = "No disponible"
    version = "No disponible"

    translations = {
        "CRITICAL": "Crítica",
        "HIGH": "Alta",
        "MEDIUM": "Media",
        "LOW": "Baja",
        "NONE": "Ninguna"
    }

    metrics = cve.get("metrics", {})

    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]:

        values = metrics.get(key, [])

        if not values:
            continue

        metric = next(
            (
                item for item in values
                if item.get("type") == "Primary"
            ),
            values[0]
        )

        cvss = metric.get("cvssData", {})

        score = cvss.get(
            "baseScore", "No disponible"
        )

        version = cvss.get(
            "version", "No disponible"
        )

        original = cvss.get(
            "baseSeverity",
            metric.get("baseSeverity", "")
        )

        severity = translations.get(
            original.upper(),
            "Sin clasificar"
        )

        break

    result = {
        "id": cve_id,
        "description": description,
        "severity": severity,
        "score": score,
        "cvss_version": version,
        "published": cve.get("published", ""),
        "modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "reference": (
            "https://nvd.nist.gov/vuln/detail/"
            + cve_id
        ),
        "updated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "source": "NIST / NVD"
    }

    with connect() as conn:

        conn.execute(
            """
            INSERT OR REPLACE INTO cve_cache
            (cve_id, payload, updated_at)
            VALUES (?, ?, ?)
            """,
            (
                cve_id,
                json.dumps(
                    result,
                    ensure_ascii=False
                ),
                result["updated_at"]
            )
        )

    return result
