from datetime import datetime
from time import monotonic
from pathlib import Path

from PySide6.QtCore import QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QFrame,
    QPlainTextEdit,
    QFileDialog,
    QMessageBox,
)


class LiveConsolePage(QWidget):

    stop_requested = Signal()

    def __init__(self):
        super().__init__()

        self.running = False
        self.started_at = None
        self.findings = 0
        self.errors = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(16)

        header = QHBoxLayout()

        heading = QLabel("Consola en vivo")
        heading.setObjectName("heading")

        self.status = QLabel("En espera")
        self.status.setObjectName("consoleStatus")

        header.addWidget(heading)
        header.addStretch()
        header.addWidget(self.status)

        layout.addLayout(header)

        subtitle = QLabel(
            "Registro de actividad del motor de evaluación."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        panel = QFrame()
        panel.setObjectName("panel")

        grid = QGridLayout(panel)
        grid.setContentsMargins(20, 20, 20, 20)
        grid.setSpacing(15)

        self.target = QLabel("—")
        self.project = QLabel("—")
        self.profile = QLabel("—")
        self.engine = QLabel("Nikto")
        self.start_time = QLabel("—")
        self.elapsed = QLabel("00:00:00")

        fields = [
            ("Sitio web:", self.target),
            ("Proyecto:", self.project),
            ("Perfil:", self.profile),
            ("Motor:", self.engine),
            ("Hora de inicio:", self.start_time),
            ("Tiempo transcurrido:", self.elapsed),
        ]

        for index, (name, value) in enumerate(fields):
            row = index // 2
            col = (index % 2) * 2

            label = QLabel(name)
            label.setObjectName("consoleField")

            value.setObjectName("consoleValue")
            value.setWordWrap(True)

            grid.addWidget(label, row, col)
            grid.addWidget(value, row, col + 1)

        layout.addWidget(panel)

        self.console = QPlainTextEdit()
        self.console.setReadOnly(True)
        self.console.setObjectName("liveConsole")
        self.console.setFont(QFont("Monospace", 11))

        layout.addWidget(self.console, 1)

        metrics = QHBoxLayout()

        self.findings_label = QLabel("0")
        self.errors_label = QLabel("0")

        metrics.addWidget(
            self.metric_card(
                "Hallazgos",
                self.findings_label
            )
        )

        metrics.addWidget(
            self.metric_card(
                "Errores",
                self.errors_label
            )
        )

        layout.addLayout(metrics)

        actions = QHBoxLayout()

        self.stop_button = QPushButton(
            "Detener evaluación"
        )
        self.stop_button.setObjectName("stopAssessment")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.request_stop)

        save_button = QPushButton("Guardar registro")
        save_button.clicked.connect(self.save_log)

        clear_button = QPushButton("Limpiar consola")
        clear_button.clicked.connect(self.clear_console)

        actions.addWidget(self.stop_button)
        actions.addWidget(save_button)
        actions.addWidget(clear_button)

        layout.addLayout(actions)

        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.update_elapsed)

        self.append_log(
            "Consola inicializada. Esperando evaluación."
        )

    def metric_card(self, title, value):

        panel = QFrame()
        panel.setObjectName("panel")

        layout = QVBoxLayout(panel)

        label = QLabel(title)
        label.setObjectName("subtitle")

        value.setObjectName("consoleMetric")

        layout.addWidget(label)
        layout.addWidget(value)

        return panel

    def append_log(self, message, level="INFO"):

        timestamp = datetime.now().strftime("%H:%M:%S")

        self.console.appendPlainText(
            f"[{timestamp}] [{level}] {message}"
        )

        if level == "HALLAZGO":
            self.findings += 1
            self.findings_label.setText(str(self.findings))

        elif level == "ERROR":
            self.errors += 1
            self.errors_label.setText(str(self.errors))

        scrollbar = self.console.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def begin_session(self, target, project, profile):

        if self.running:
            return

        self.console.clear()

        self.findings = 0
        self.errors = 0

        self.findings_label.setText("0")
        self.errors_label.setText("0")

        self.target.setText(target)
        self.project.setText(project)
        self.profile.setText(profile)

        self.start_time.setText(
            datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        )

        self.elapsed.setText("00:00:00")

        self.started_at = monotonic()
        self.running = True

        self.status.setText("En ejecución")
        self.stop_button.setEnabled(True)

        self.timer.start()

        self.append_log("Evaluación inicializada.")
        self.append_log(f"Objetivo: {target}")
        self.append_log(f"Proyecto: {project}")
        self.append_log(f"Perfil: {profile}")

    def update_elapsed(self):

        if self.started_at is None:
            return

        seconds = int(monotonic() - self.started_at)

        hours, remainder = divmod(seconds, 3600)
        minutes, seconds = divmod(remainder, 60)

        self.elapsed.setText(
            f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        )

    def request_stop(self):

        if not self.running:
            return

        self.append_log(
            "Se solicitó detener la evaluación.",
            "AVISO"
        )

        self.stop_requested.emit()

    def finish_session(self, status="Finalizada"):

        self.update_elapsed()
        self.timer.stop()

        self.running = False

        self.status.setText(status)
        self.stop_button.setEnabled(False)

        self.append_log(
            f"Estado de la evaluación: {status}."
        )

    def clear_console(self):

        if self.running:
            QMessageBox.warning(
                self,
                "RSC Argus",
                "No puede limpiar la consola durante "
                "una evaluación activa."
            )
            return

        self.console.clear()

    def save_log(self):

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Guardar registro de evaluación",
            "argus-registro.txt",
            "Archivos de texto (*.txt)"
        )

        if not filename:
            return

        try:
            Path(filename).write_text(
                self.console.toPlainText(),
                encoding="utf-8"
            )

        except OSError as error:

            QMessageBox.critical(
                self,
                "RSC Argus",
                f"No se pudo guardar el registro:\n{error}"
            )
            return

        QMessageBox.information(
            self,
            "RSC Argus",
            "Registro guardado correctamente."
        )
