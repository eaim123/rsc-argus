from PySide6.QtCore import Signal
from urllib.parse import urlsplit

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QLineEdit,
    QComboBox,
    QPushButton,
    QVBoxLayout,
    QFormLayout,
    QFrame,
    QTextEdit,
    QMessageBox,
)


class TargetPage(QWidget):

    assessment_requested = Signal(str, str, str)

    def __init__(self):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(18)

        heading = QLabel("Configuración del objetivo")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Laboratorio de seguridad web"
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        panel = QFrame()
        panel.setObjectName("panel")

        form = QFormLayout(panel)
        form.setContentsMargins(25, 25, 25, 25)
        form.setSpacing(20)

        self.target = QLineEdit()
        self.target.setPlaceholderText(
            "http://localhost:8080"
        )
        self.target.setClearButtonEnabled(True)

        self.project = QLineEdit()
        self.project.setPlaceholderText(
            "Nombre del proyecto"
        )
        self.project.setClearButtonEnabled(True)

        form.addRow("Sitio web:", self.target)
        form.addRow("Proyecto:", self.project)

        self.profile = QComboBox()

        self.profile.addItems([
            "Análisis rápido",
            "Análisis estándar",
            "Análisis completo",
            "Auditoría de configuración",
            "Exposición de información",
            "Auditoría SSL/TLS",
        ])

        self.profile.setCurrentText("Análisis estándar")

        form.addRow("Perfil de análisis:", self.profile)

        self.profile_descriptions = {
            "Análisis rápido": (
                "Análisis rápido de seguridad enfocado en información "
                "del servidor, cabeceras HTTP y problemas comunes "
                "de configuración."
            ),
            "Análisis estándar": (
                "Evaluación general de seguridad web que incluye "
                "vulnerabilidades conocidas, configuraciones inseguras, "
                "software desactualizado y exposición de información."
            ),
            "Análisis completo": (
                "Evaluación exhaustiva que incluye todas las "
                "comprobaciones de seguridad habilitadas en Argus, "
                "incluyendo SSL/TLS."
            ),
            "Auditoría de configuración": (
                "Auditoría enfocada en configuraciones inseguras "
                "del servidor web, ausencia de cabeceras de seguridad "
                "y errores de configuración."
            ),
            "Exposición de información": (
                "Evaluación de información expuesta involuntariamente, "
                "versiones de software y mensajes de error detallados."
            ),
            "Auditoría SSL/TLS": (
                "Evaluación de certificados digitales, vigencia, "
                "protocolos TLS y configuración de cifrado."
            ),
        }

        self.profile_description = QLabel()

        self.profile_description.setObjectName(
            "profileDescription"
        )

        self.profile_description.setWordWrap(True)

        self.profile_description.setMinimumHeight(65)

        self.profile_description.setText(
            self.profile_descriptions.get(
                self.profile.currentText(), ""
            )
        )

        self.profile.currentTextChanged.connect(
            lambda profile: self.profile_description.setText(
                self.profile_descriptions.get(profile, "")
            )
        )

        form.addRow("Descripción:", self.profile_description)



        layout.addWidget(panel)

        self.start_button = QPushButton(
            "Iniciar evaluación"
        )

        self.start_button.setObjectName(
            "startAssessment"
        )

        self.start_button.clicked.connect(
            self.start_assessment
        )

        layout.addWidget(self.start_button)

        self.output = QTextEdit()
        self.output.setReadOnly(True)

        self.output.setPlainText(
            "[LISTO] Esperando configuración del objetivo."
        )

        layout.addWidget(self.output, 1)

    def start_assessment(self):

        target = self.target.text().strip()
        project = self.project.text().strip()

        if not target or not project:

            QMessageBox.warning(
                self,
                "RSC Argus",
                "El sitio web y el proyecto son obligatorios."
            )
            return

        if "://" not in target:
            target = "http://" + target

        try:
            parsed = urlsplit(target)

            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
                or any(c.isspace() for c in target)
            ):
                raise ValueError("URL no válida")

            port = parsed.port

            if port is not None and not 1 <= port <= 65535:
                raise ValueError("Puerto no válido")

        except ValueError:

            QMessageBox.warning(
                self,
                "RSC Argus",
                "La URL del sitio web no es válida."
            )
            return

        confirmation = QMessageBox.question(
            self,
            "Autorización de evaluación",
            "¿Tiene autorización para evaluar "
            "este sitio web?\n\n" + target,
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if confirmation != QMessageBox.StandardButton.Yes:
            return

        self.target.setText(target)

        self.output.setPlainText(
            "[OK] Configuración del objetivo validada\n"
            f"[INFO] Target: {target}\n"
            f"[INFO] Project: {project}\n"
            f"[INFO] Profile: {self.profile.currentText()}\n"
            "[OK] Autorización confirmada\n"
            "[LISTO] Configuración de evaluación aceptada\n"
            "[INFORMACIÓN] Solicitud enviada al motor de evaluación."
        )

        self.assessment_requested.emit(
            target,
            project,
            self.profile.currentText()
        )
