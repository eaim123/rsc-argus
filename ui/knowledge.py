import re
from PySide6.QtCore import (
    Qt,
    QThread,
    Signal,
    QUrl
)

from PySide6.QtGui import (
    QColor,
    QDesktopServices
)

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QLineEdit,
    QComboBox,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
    QPlainTextEdit,
    QMessageBox,
    QSplitter,
    QFrame
)

from core.nvd_search import search_nvd


class SearchWorker(QThread):

    result_ready = Signal(dict)
    error_ready = Signal(str)

    def __init__(self, query, severity, start, parent=None):

        super().__init__(parent)

        self.query = query
        self.severity = severity
        self.start_index = start

    def run(self):

        try:

            result = search_nvd(
                self.query,
                self.severity,
                self.start_index
            )

            self.result_ready.emit(result)

        except Exception as error:

            self.error_ready.emit(str(error))


class KnowledgePage(QWidget):

    COLORS = {
        "Crítica": "#dc2626",
        "Alta": "#ef4444",
        "Media": "#f97316",
        "Baja": "#eab308",
        "Sin clasificar": "#94a3b8"
    }

    def __init__(self):

        super().__init__()

        self.rows = []
        self.worker = None
        self.start_index = 0
        self.total = 0
        self.active_query = ""
        self.active_severity = "Todas"

        layout = QVBoxLayout(self)

        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)

        heading = QLabel("Vulnerabilidades")
        heading.setObjectName("heading")

        layout.addWidget(heading)

        subtitle = QLabel(
            "Centro de consulta de vulnerabilidades "
            "y documentación de seguridad."
        )

        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        panel = QFrame()
        panel.setObjectName("panel")

        search_layout = QHBoxLayout(panel)

        self.query = QLineEdit()

        self.query.setPlaceholderText(
            "CVE-AAAA-NNNN"
        )

        self.query.setClearButtonEnabled(True)

        self.severity = QComboBox()

        self.severity.addItems([
            "Todas",
            "Crítica",
            "Alta",
            "Media",
            "Baja"
        ])

        self.severity.setToolTip(
            "Filtro de severidad CVSS v3"
        )

        self.search_button = QPushButton(
            "Consultar"
        )

        self.search_button.setObjectName(
            "startAssessment"
        )

        self.search_button.clicked.connect(
            self.new_search
        )

        self.query.returnPressed.connect(
            self.new_search
        )

        search_layout.addWidget(self.query, 3)
        self.severity.hide()
        search_layout.addWidget(self.search_button)

        layout.addWidget(panel)

        self.status = QLabel(
            "Fuente de consulta: NIST / NVD"
        )

        self.status.setObjectName("subtitle")

        layout.addWidget(self.status)

        splitter = QSplitter(
            Qt.Orientation.Vertical
        )

        self.table = QTableWidget(0, 5)

        self.table.setObjectName("findingsTable")

        self.table.setHorizontalHeaderLabels([
            "Identificador CVE",
            "Severidad",
            "CVSS",
            "Publicación",
            "Descripción"
        ])

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.table.verticalHeader().hide()

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(True)

        self.table.setColumnWidth(0, 170)
        self.table.setColumnWidth(1, 120)
        self.table.setColumnWidth(2, 80)
        self.table.setColumnWidth(3, 120)

        self.table.cellClicked.connect(
            self.show_details
        )

        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)

        self.details.setPlaceholderText(
            "Seleccione un resultado para "
            "consultar su información técnica."
        )

        self.table.hide()
        splitter.addWidget(self.details)



        layout.addWidget(splitter, 1)

        pagination = QHBoxLayout()

        self.previous = QPushButton("Anterior")
        self.next = QPushButton("Siguiente")

        self.previous.setEnabled(False)
        self.next.setEnabled(False)

        self.previous.clicked.connect(
            lambda: self.run_search(
                max(0, self.start_index - 50)
            )
        )

        self.next.clicked.connect(
            lambda: self.run_search(
                self.start_index + 50
            )
        )

        self.page_label = QLabel("Sin resultados")

        self.open_button = QPushButton(
            "Ver ficha oficial"
        )

        self.open_button.setEnabled(False)

        self.open_button.clicked.connect(
            self.open_reference
        )

        self.previous.hide()
        self.page_label.hide()
        self.next.hide()
        pagination.addStretch()
        self.open_button.hide()



        sources = QFrame()
        sources.setObjectName("panel")

        source_layout = QVBoxLayout(sources)

        source_layout.addWidget(
            QLabel("Fuentes oficiales de consulta")
        )

        links = QHBoxLayout()

        for name, url in [
            ("NIST / NVD", "https://nvd.nist.gov/"),
            ("MITRE CVE", "https://www.cve.org/"),
            ("MITRE CWE", "https://cwe.mitre.org/"),
            ("OWASP", "https://owasp.org/"),
            ("CISA KEV",
             "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
            ("Nikto", "https://github.com/sullo/nikto")
        ]:

            button = QPushButton(name)

            button.clicked.connect(
                lambda checked=False, address=url:
                QDesktopServices.openUrl(
                    QUrl(address)
                )
            )

            links.addWidget(button)

        source_layout.addLayout(links)

        sources.hide()

    def new_search(self):

        if self.worker is not None:
            return

        query = self.query.text().strip()

        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", query.upper()):

            QMessageBox.warning(
                self,
                "Vulnerabilidades",
                "Introduzca un identificador válido: CVE-AAAA-NNNN."
            )

            return

        self.active_query = query.upper()
        self.active_severity = "Todas"

        self.run_search(0)

    def run_search(self, start):

        if self.worker is not None:
            return

        self.search_button.setEnabled(False)
        self.previous.setEnabled(False)
        self.next.setEnabled(False)
        self.open_button.setEnabled(False)

        self.status.setText(
            "Consultando NIST / NVD..."
        )

        self.worker = SearchWorker(
            self.active_query,
            self.active_severity,
            start,
            self
        )

        self.worker.result_ready.connect(
            self.load_results
        )

        self.worker.error_ready.connect(
            self.show_error
        )

        self.worker.finished.connect(
            self.finish_search
        )

        self.worker.start()

    def load_results(self, result):

        self.rows = result["rows"]
        self.total = result["total"]
        self.start_index = result["start"]

        self.table.clearContents()
        self.table.setRowCount(len(self.rows))

        self.details.clear()

        for index, row in enumerate(self.rows):

            values = [
                row["id"],
                row["severity"],
                str(row["score"]),
                row["published"][:10],
                row["description"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(value)

                item.setToolTip(value)

                if column == 1:

                    item.setForeground(
                        QColor(
                            self.COLORS.get(
                                value,
                                "#94a3b8"
                            )
                        )
                    )

                self.table.setItem(
                    index,
                    column,
                    item
                )

        if self.rows:
            self.table.selectRow(0)
            self.show_details(0)

        first = self.start_index + 1 if self.rows else 0
        last = self.start_index + len(self.rows)

        self.page_label.setText(
            f"{first} - {last} de {self.total}"
        )

        self.status.setText(
            f"NIST / NVD | "
            f"{self.total} resultados encontrados"
        )

    def show_details(self, row, column=0):

        if not 0 <= row < len(self.rows):
            return

        item = self.rows[row]

        references = "\n".join(
            item["references"]
        )

        weaknesses = ", ".join(
            item["weaknesses"]
        ) or "No disponible"

        self.details.setPlainText(
            f'{item["id"]}\n'
            f'{"=" * 55}\n\n'
            f'Severidad: {item["severity"]}\n'
            f'Puntuación CVSS: {item["score"]}\n'
            f'Versión CVSS: {item["version"]}\n'
            f'Fuente CVSS: {item["metric_source"]}\n'
            f'Estado: {item["status"]}\n'
            f'Publicación: {item["published"]}\n'
            f'Modificación: {item["modified"]}\n'
            f'CWE: {weaknesses}\n\n'
            f'DESCRIPCIÓN OFICIAL\n'
            f'{item["description"]}\n\n'
            f'REFERENCIAS\n{references}'
        )

        self.open_button.setEnabled(True)

    def open_reference(self):

        row = self.table.currentRow()

        if not 0 <= row < len(self.rows):
            return

        cve_id = self.rows[row]["id"]

        QDesktopServices.openUrl(
            QUrl(
                "https://nvd.nist.gov/vuln/detail/"
                + cve_id
            )
        )

    def show_error(self, error):

        self.status.setText(
            "Error de consulta a NIST / NVD"
        )

        QMessageBox.warning(
            self,
            "Error de consulta",
            error
        )

    def finish_search(self):

        self.worker.deleteLater()
        self.worker = None

        self.search_button.setEnabled(True)

        self.previous.setEnabled(
            self.start_index > 0
        )

        self.next.setEnabled(
            self.start_index + len(self.rows)
            < self.total
        )
