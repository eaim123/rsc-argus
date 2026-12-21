from core.authorized_targets import is_authorized
from core.nikto_engine import NiktoEngine
import sys
from ui.knowledge import KnowledgePage
from ui.reports import ReportsPage
from ui.live_console import LiveConsolePage
from ui.findings import FindingsPage
from ui.target import TargetPage
import shutil
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QStackedWidget,
    QTextEdit,
    QButtonGroup,
)

BASE = Path(__file__).resolve().parent
ASSETS = BASE / "assets"

VERSION = "0.1.1"


class ArgusWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle(
            f"RSC Argus v{VERSION}"
        )

        self.setWindowIcon(
            QIcon(str(ASSETS / "argus-icon.png"))
        )

        self.resize(1440, 900)
        self.setMinimumSize(1050, 700)

        root = QWidget()
        self.setCentralWidget(root)

        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(235)

        menu = QVBoxLayout(sidebar)
        menu.setContentsMargins(15, 20, 15, 15)
        menu.setSpacing(8)

        avatar = QLabel()
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)

        pixmap = QPixmap(
            str(ASSETS / "argus-avatar.png")
        )

        avatar.setPixmap(
            pixmap.scaled(
                150,
                150,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )

        menu.addWidget(avatar)

        brand = QLabel("RSC ARGUS")
        brand.setObjectName("heading")
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # Brand already included in avatar

        version = QLabel(f"VERSION {VERSION}")
        version.setObjectName("subtitle")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        menu.addWidget(version)

        menu.addSpacing(20)

        self.pages = QStackedWidget()
        self.buttons = QButtonGroup(self)
        self.buttons.setExclusive(True)

        self.dashboard_metrics = {}
        self.evaluation_count = 0
        self.report_count = 0

        modules = [
            "Panel principal",
            "Objetivo",
            "Consola en vivo",
            "Resultados",
            "Informes",
            "Vulnerabilidades",
        ]

        for index, name in enumerate(modules):

            button = QPushButton(name)
            button.setCheckable(True)

            self.buttons.addButton(button, index)
            menu.addWidget(button)

            if index == 0:
                page = self.dashboard()
                button.setChecked(True)
            elif name == "Objetivo":
                self.target_page = TargetPage()
                page = self.target_page
            elif name == "Consola en vivo":
                self.live_console = LiveConsolePage()
                page = self.live_console

            elif name == "Resultados":
                self.findings_page = FindingsPage()
                page = self.findings_page

            elif name == "Informes":
                self.reports_page = ReportsPage(
                    findings=self.findings_page,
                    console=self.live_console
                )
                page = self.reports_page

            elif name == "Vulnerabilidades":
                self.knowledge_page = KnowledgePage()
                page = self.knowledge_page
            else:
                page = self.placeholder(name)

            self.pages.addWidget(page)

        self.buttons.idClicked.connect(
            self.pages.setCurrentIndex
        )




        self.engine = NiktoEngine(self)

        self.reports_page.report_generated.connect(
            self.register_report
        )

        self.target_page.assessment_requested.connect(
            self.start_evaluation
        )

        self.target_page.extend_requested.connect(
            self.extend_evaluation
        )

        self.engine.log.connect(
            self.live_console.append_log
        )

        self.engine.results.connect(
            self.findings_page.load_findings
        )

        self.engine.completed.connect(
            self.finish_evaluation
        )

        self.live_console.stop_requested.connect(
            self.engine.stop
        )

        menu.addStretch()

        footer = QLabel("Routing · Switching · Cyber")
        footer.setObjectName("subtitle")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        menu.addWidget(footer)

        layout.addWidget(sidebar)
        layout.addWidget(self.pages, 1)

        developer = QLabel(
            "Desarrollado por Eddy Infante M. | "
            "© 2026 RSC | "
            '<a href="https://eaim123.github.io/" '
            'style="color: #38bdf8;">eaim123.github.io</a>'
        )

        developer.setObjectName("developerFooter")
        developer.setOpenExternalLinks(True)

        developer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        status = self.statusBar()
        status.setSizeGripEnabled(False)

        status.addPermanentWidget(developer, 1)

        self.statusBar().showMessage(
            f"RSC Argus {VERSION} | Nikto: " + ("Disponible" if shutil.which("nikto") else "No instalado")
        )


    def start_evaluation(self, target, project, profile):

        if self.live_console.running:
            return

        if not is_authorized(target):
            self.target_page.output.append(
                "[AVISO] El objetivo no es una URL http/https válida."
            )
            return


        self.findings_page.load_findings([])

        self.target_page.start_button.setEnabled(False)

        self.live_console.begin_session(
            target, project, profile
        )

        self.pages.setCurrentWidget(self.live_console)
        self.buttons.button(2).setChecked(True)

        self.dashboard_console.append(
            "[INFO] Evaluación iniciada: " + target
        )

        self.engine.start(target, profile)

    def extend_evaluation(self):

        if self.live_console.running:
            return

        self.target_page.show_extend(False)
        self.findings_page.load_findings([])
        self.target_page.start_button.setEnabled(False)

        self.live_console.begin_session(
            self.engine.target, "(extensión)", "Reintento extendido"
        )

        self.pages.setCurrentWidget(self.live_console)
        self.buttons.button(2).setChecked(True)

        self.dashboard_console.append(
            "[INFO] Reintentando con más tiempo: " + self.engine.target
        )

        self.engine.retry_extended()

    def finish_evaluation(self, status):

        self.live_console.finish_session(status)

        self.target_page.start_button.setEnabled(True)

        self.target_page.output.append(
            "[INFO] Estado: " + status
        )

        self.target_page.show_extend(
            status == "Finalizada" and self.engine.timed_out
        )

        self.dashboard_console.append(
            "[INFO] Estado de evaluación: " + status
        )

        if status == "Finalizada":

            self.evaluation_count += 1

            rows = self.findings_page.rows

            critical = sum(
                row[2] in ("Crítica", "Alta")
                for row in rows
            )

            self.dashboard_metrics["Evaluaciones"].setText(
                str(self.evaluation_count)
            )

            self.dashboard_metrics["Hallazgos"].setText(
                str(len(rows))
            )

            self.dashboard_metrics["Críticas y altas"].setText(
                str(critical)
            )

            self.dashboard_console.append(
                f"[OK] Hallazgos detectados: {len(rows)}"
            )

            self.pages.setCurrentWidget(self.findings_page)
            self.buttons.button(3).setChecked(True)

    def register_report(self, filename):

        self.report_count += 1

        self.dashboard_metrics["Informes generados"].setText(
            str(self.report_count)
        )

        self.dashboard_console.append(
            "[OK] Informe generado: " + filename
        )

    def metric_card(self, title, value):

        panel = QFrame()
        panel.setObjectName("panel")

        layout = QVBoxLayout(panel)

        label = QLabel(title)
        label.setObjectName("subtitle")

        number = QLabel(value)
        number.setObjectName("metric")
        self.dashboard_metrics[title] = number

        layout.addWidget(label)
        layout.addWidget(number)

        return panel

    def dashboard(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(18)

        heading = QLabel("Panel principal")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Laboratorio de seguridad web"
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        metrics = QGridLayout()

        items = [
            ("Evaluaciones", "0"),
            ("Hallazgos", "0"),
            ("Críticas y altas", "0"),
            ("Informes generados", "0"),
        ]

        for index, item in enumerate(items):
            metrics.addWidget(
                self.metric_card(*item), 0, index
            )

        layout.addLayout(metrics)

        banner = QLabel()
        banner.setAlignment(Qt.AlignmentFlag.AlignCenter)

        pixmap = QPixmap(str(ASSETS / "argus.png"))

        banner.setPixmap(
            pixmap.scaled(
                620,
                320,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )

        layout.addWidget(banner)

        console = QTextEdit()
        self.dashboard_console = console
        console.setReadOnly(True)

        console.setPlainText(
            "[OK] RSC Argus initialized\n"
            "[OK] Graphical interface loaded\n"
            "[INFORMACIÓN] Laboratory mode\n"
            "[INFORMACIÓN] No assessment executed\n"
            "[LISTO] Waiting for configuration"
        )

        layout.addWidget(console, 1)

        return page

    def placeholder(self, name):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(25, 25, 25, 25)

        heading = QLabel(name)
        heading.setObjectName("heading")

        subtitle = QLabel(
            "Módulo pendiente de implementación."
        )
        subtitle.setObjectName("subtitle")

        layout.addWidget(heading)
        layout.addWidget(subtitle)
        layout.addStretch()

        return page


def main():

    app = QApplication(sys.argv)
    app.setApplicationName("RSC Argus")

    theme = ASSETS / "theme.qss"

    if theme.exists():
        app.setStyleSheet(
            theme.read_text(encoding="utf-8")
        )

    window = ArgusWindow()
    window.showMaximized()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
