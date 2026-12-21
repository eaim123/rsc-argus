from core.authorized_targets import is_authorized
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QObject, QProcess, Signal

from core.nikto_parser import RULES, parse_nikto

# Líneas "+ ..." de Nikto que son información y no hallazgos.
INFO_PREFIXES = (
    "Target IP", "Target Hostname", "Target Port", "Start Time",
    "End Time", "Server:", "Multiple IPs", "No CGI", "host(s) tested",
    "requests:", "Scan terminated", "SSL Info", "Subject", "Ciphers",
    "Issuer", "Using Encoding", "Platform", "ERROR",
)

MSG_CONNECT = (
    "No se pudo conectar con el objetivo (0 hosts probados). "
    "Verifique la URL, la red y el puerto."
)


class NiktoEngine(QObject):

    log = Signal(str, str)
    results = Signal(list)
    completed = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)

        self.process = QProcess(self)
        self.process.setProcessChannelMode(
            QProcess.ProcessChannelMode.MergedChannels
        )

        self.process.readyReadStandardOutput.connect(
            self.read_output
        )

        self.process.finished.connect(self.finish)
        self.process.errorOccurred.connect(self.handle_error)

        self.directory = None
        self.cancelled = False
        self.buffer = ""
        self.active = False
        self.live_rows = []
        self.no_host = False
        self.timed_out = False

    def start(self, target, profile):

        if self.active:
            return

        if not is_authorized(target):
            self.log.emit(
                "El objetivo no es una URL http/https válida.",
                "ERROR"
            )
            self.completed.emit("Objetivo no permitido")
            return

        profiles = {
            "Análisis rápido": ("2", "120s"),
            "Análisis estándar": ("23b", "600s"),
            "Análisis completo": ("123b", "1800s"),
        }

        if profile not in profiles:
            self.log.emit("Perfil no válido.", "ERROR")
            self.completed.emit("Error de configuración")
            return

        tuning, duration = profiles[profile]

        self.log.emit("Perfil: " + profile, "INFO")

        self.directory = TemporaryDirectory(
            prefix="rsc-argus-"
        )

        self.output_file = (
            Path(self.directory.name) / "results.json"
        )

        self.target = target
        self.cancelled = False
        self.buffer = ""
        self.live_rows = []
        self.no_host = False
        self.active = True
        self.started = time.monotonic()
        self.limit = int(duration.rstrip("s"))

        self.log.emit("Iniciando motor Nikto.", "INFO")

        self.process.start(
            "/usr/bin/nikto",
            [
                "-host", target,
                "-Tuning", tuning,
                "-nointeractive",
                "-ask", "no",
                "-maxtime", duration,
                "-Format", "json",
                "-output", str(self.output_file)
            ]
        )

    def live_finding(self, line):
        """Convierte una línea '+ ...' de Nikto en una fila de hallazgo."""

        if not line.startswith("+ "):
            return None

        message = line[2:].strip()

        if not message or message.startswith(INFO_PREFIXES):
            return None

        path = ""
        text = message

        if message.startswith("/") and ": " in message:
            path, text = message.split(": ", 1)

        if "X-Frame-Options" in text:
            title, severity, description, recommendation = RULES["999957"]
        elif "X-Content-Type-Options" in text:
            title, severity, description, recommendation = RULES["999103"]
        else:
            title = "Hallazgo Nikto (captura en vivo)"
            severity = "Sin clasificar"
            description = text
            recommendation = (
                "Revisar la evidencia y consultar documentación oficial."
            )

        evidence = (
            f"Ruta: {path or 'No proporcionada'}\n"
            f"Mensaje original: {text}\n"
            "Origen: captura en vivo (evaluación parcial)"
        )

        return [
            self.target, title, severity,
            description, evidence, recommendation
        ]

    def capture(self, line):

        if line.startswith("+ 0 host(s) tested"):
            self.no_host = True

        row = self.live_finding(line)

        if row is not None and row not in self.live_rows:
            self.live_rows.append(row)

    def emit_partial(self, reason):
        """Publica los hallazgos capturados en vivo."""

        if not self.live_rows:
            return

        rows = list(self.live_rows)
        self.results.emit(rows)

        for row in rows:
            self.log.emit(row[1], "HALLAZGO")

        self.log.emit(
            f"{reason}: se muestran {len(rows)} hallazgo(s) "
            "capturados durante la ejecución (resultado parcial).",
            "AVISO"
        )

    def read_output(self):

        self.buffer += bytes(
            self.process.readAllStandardOutput()
        ).decode("utf-8", errors="replace")

        lines = self.buffer.split("\n")
        self.buffer = lines.pop()

        for line in lines:
            line = line.strip()
            if line:
                self.log.emit(line, "INFO")
                self.capture(line)

    def stop(self):

        if self.active:
            self.cancelled = True
            self.process.kill()

    def handle_error(self, error):

        if error == QProcess.ProcessError.FailedToStart:
            self.log.emit(
                self.process.errorString(), "ERROR"
            )
            self.complete("Error de ejecución")

    def finish(self, code, status):

        if not self.active:
            return

        self.read_output()

        if self.buffer.strip():
            rest = self.buffer.strip()
            self.log.emit(rest, "INFO")
            self.capture(rest)

        if self.cancelled:
            self.emit_partial("Evaluación cancelada")
            self.complete("Cancelada")
            return

        if self.no_host:
            self.log.emit(MSG_CONNECT, "ERROR")
            self.complete("Error de ejecución")
            return

        if (
            code not in (0, 1) or
            status != QProcess.ExitStatus.NormalExit
        ):
            self.log.emit(
                f"El motor terminó con código {code}.",
                "ERROR"
            )
            self.emit_partial("El motor terminó de forma anormal")
            self.complete("Error de ejecución")
            return

        try:
            rows = parse_nikto(
                self.output_file,
                self.target
            )

            self.results.emit(rows)

            for row in rows:
                self.log.emit(row[1], "HALLAZGO")

            if time.monotonic() - self.started >= self.limit - 3:
                self.timed_out = True
                self.log.emit(
                    f"El escaneo alcanzó el tiempo máximo del perfil "
                    f"({self.limit} s) y puede estar incompleto. "
                    "Que no haya hallazgos no garantiza que el sitio "
                    "sea seguro.",
                    "AVISO"
                )

            self.complete("Finalizada")

        except Exception as exc:

            if self.live_rows:
                self.log.emit(
                    "No se pudo leer el informe de Nikto; se usan "
                    "los hallazgos capturados durante la ejecución.",
                    "AVISO"
                )
                self.emit_partial("Informe incompleto")
                self.complete("Finalizada")
                return

            report_empty = (
                not self.output_file.exists()
                or self.output_file.stat().st_size == 0
            )

            if report_empty:
                self.log.emit(MSG_CONNECT, "ERROR")
                self.complete("Error de ejecución")
                return

            self.log.emit(str(exc), "ERROR")
            self.complete("Error de procesamiento")

    def complete(self, status):

        self.active = False

        if self.directory is not None:
            self.directory.cleanup()
            self.directory = None

        self.completed.emit(status)
