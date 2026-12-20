from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QObject, QProcess, Signal

from core.nikto_parser import parse_nikto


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

    def start(self, target):

        if self.active:
            return

        if target.rstrip("/") != "http://127.0.0.1:8088":
            self.log.emit(
                "Esta prueba está limitada al laboratorio local.",
                "ERROR"
            )
            self.completed.emit("Objetivo no permitido")
            return

        self.directory = TemporaryDirectory(
            prefix="rsc-argus-"
        )

        self.output_file = (
            Path(self.directory.name) / "results.json"
        )

        self.target = target
        self.cancelled = False
        self.buffer = ""
        self.active = True

        self.log.emit("Iniciando motor Nikto.", "INFO")

        self.process.start(
            "/usr/bin/nikto",
            [
                "-host", target,
                "-Tuning", "2",
                "-nointeractive",
                "-ask", "no",
                "-maxtime", "60s",
                "-Format", "json",
                "-output", str(self.output_file)
            ]
        )

    def read_output(self):

        self.buffer += bytes(
            self.process.readAllStandardOutput()
        ).decode("utf-8", errors="replace")

        lines = self.buffer.split("\n")
        self.buffer = lines.pop()

        for line in lines:
            if line.strip():
                self.log.emit(line.strip(), "INFO")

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
            self.log.emit(self.buffer.strip(), "INFO")

        if self.cancelled:
            self.complete("Cancelada")
            return

        if (
            code not in (0, 1) or
            status != QProcess.ExitStatus.NormalExit
        ):
            self.log.emit(
                f"El motor terminó con código {code}.",
                "ERROR"
            )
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

            self.complete("Finalizada")

        except Exception as exc:
            self.log.emit(str(exc), "ERROR")
            self.complete("Error de procesamiento")

    def complete(self, status):

        self.active = False

        if self.directory is not None:
            self.directory.cleanup()
            self.directory = None

        self.completed.emit(status)
