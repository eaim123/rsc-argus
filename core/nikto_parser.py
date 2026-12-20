import json
from pathlib import Path


RULES = {
    "999957": (
        "Ausencia de X-Frame-Options",
        "Baja",
        "El servidor no presenta esta cabecera de protección "
        "contra clickjacking.",
        "Configurar X-Frame-Options o CSP frame-ancestors."
    ),
    "999103": (
        "Ausencia de X-Content-Type-Options",
        "Baja",
        "El navegador podría interpretar incorrectamente "
        "el tipo MIME del contenido.",
        "Configurar X-Content-Type-Options: nosniff."
    ),
    "600720": (
        "Software posiblemente desactualizado",
        "Sin clasificar",
        "El motor reporta una versión aparentemente antigua. "
        "El hallazgo requiere validación.",
        "Verificar la versión real del software y sus actualizaciones."
    ),
    "007252": (
        "Posible exposición de archivo de configuración",
        "Sin clasificar",
        "El motor reporta un posible archivo de configuración "
        "expuesto. No constituye una exposición confirmada.",
        "Validar el hallazgo y restringir el acceso si corresponde."
    ),
}


def parse_nikto(filename, target):

    data = json.loads(
        Path(filename).read_text(encoding="utf-8")
    )

    if not isinstance(data, dict):
        raise ValueError("Formato JSON de Nikto no reconocido.")

    rows = []

    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError(
            "El resultado no contiene una lista válida de hallazgos."
        )

    for item in vulnerabilities:

        if not isinstance(item, dict):
            raise ValueError("Hallazgo Nikto no válido.")

        identifier = str(item.get("id", ""))
        message = str(item.get("msg", ""))
        method = str(item.get("method", ""))
        url = str(item.get("url", ""))
        references = str(item.get("references", ""))

        title, severity, description, recommendation = RULES.get(
            identifier,
            (
                "Hallazgo Nikto " + identifier,
                "Sin clasificar",
                message,
                "Revisar la evidencia y consultar documentación oficial."
            )
        )

        evidence = (
            f"Nikto ID: {identifier}\n"
            f"Método: {method}\n"
            f"Ruta: {url or 'No proporcionada'}\n"
            f"Mensaje original: {message}\n"
            f"Referencias: {references or 'No proporcionadas'}"
        )

        rows.append([
            target,
            title,
            severity,
            description,
            evidence,
            recommendation
        ])

    return rows
