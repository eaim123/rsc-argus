import csv

from collections import Counter

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QFrame,
    QLineEdit,
    QComboBox,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
    QFileDialog,
    QMessageBox,
    QDialog,
    QPlainTextEdit,
)


class FindingsPage(QWidget):

    HEADERS = [
        "Sitio",
        "Vulnerabilidad detectada",
        "Severidad",
        "Descripción",
        "Evidencia",
        "Recomendación",
    ]

    COLORS = {
        "Total": "#d4b477",
        "Crítica": "#dc2626",
        "Alta": "#ef4444",
        "Media": "#f97316",
        "Baja": "#eab308",
        "Informativa": "#38bdf8",
        "Sin clasificar": "#94a3b8",
    }

    def __init__(self):
        super().__init__()

        self.rows = []
        self.metrics = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(16)

        heading = QLabel("Vulnerabilidades detectadas")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Resultados de la evaluación de seguridad web."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        # Indicadores de severidad

        metrics_layout = QGridLayout()
        metrics_layout.setSpacing(10)

        for index, severity in enumerate(self.COLORS):

            panel = QFrame()
            panel.setObjectName("findingMetricCard")

            card_layout = QVBoxLayout(panel)
            card_layout.setContentsMargins(12, 12, 12, 12)

            title = QLabel(severity)
            title.setObjectName("subtitle")

            value = QLabel("0")
            value.setObjectName("findingMetricValue")

            value.setStyleSheet(
                f"color: {self.COLORS[severity]};"
            )

            card_layout.addWidget(title)
            card_layout.addWidget(value)

            self.metrics[severity] = value

            metrics_layout.addWidget(panel, 0, index)
            metrics_layout.setColumnStretch(index, 1)

        layout.addLayout(metrics_layout)

        # Buscador y filtro

        filters = QHBoxLayout()

        self.search = QLineEdit()
        self.search.setPlaceholderText(
            "Buscar vulnerabilidad, sitio o evidencia..."
        )
        self.search.setClearButtonEnabled(True)

        self.severity = QComboBox()

        self.severity.addItems([
            "Todas las severidades",
            "Crítica",
            "Alta",
            "Media",
            "Baja",
            "Informativa",
            "Sin clasificar",
        ])

        filters.addWidget(self.search, 1)
        filters.addWidget(self.severity)

        layout.addLayout(filters)

        # Tabla de resultados

        self.table = QTableWidget(0, len(self.HEADERS))

        self.table.setObjectName("findingsTable")

        self.table.setHorizontalHeaderLabels(self.HEADERS)

        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.table.verticalHeader().setVisible(False)

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(True)

        widths = [150, 240, 115, 280, 240, 300]

        for index, width in enumerate(widths):
            self.table.setColumnWidth(index, width)

        self.table.setSortingEnabled(True)

        self.table.cellDoubleClicked.connect(
            self.show_details
        )

        layout.addWidget(self.table, 1)

        # Estado de resultados

        self.result_count = QLabel(
            "Sin resultados. Inicie una evaluación."
        )

        self.result_count.setObjectName("subtitle")

        layout.addWidget(self.result_count)

        # Acciones

        actions = QHBoxLayout()

        self.details_button = QPushButton("Ver detalles")
        self.details_button.setEnabled(False)

        self.details_button.clicked.connect(
            self.show_selected_details
        )

        self.export_button = QPushButton("Exportar CSV")
        self.export_button.setEnabled(False)

        self.export_button.clicked.connect(self.export_csv)

        actions.addStretch()
        actions.addWidget(self.details_button)
        actions.addWidget(self.export_button)

        layout.addLayout(actions)

        self.search.textChanged.connect(self.apply_filters)

        self.severity.currentTextChanged.connect(
            self.apply_filters
        )

        self.table.itemSelectionChanged.connect(
            self.update_actions
        )

    def load_findings(self, rows):

        normalized = []

        for row in rows:

            if len(row) != 6:
                continue

            values = [
                str(value) if value is not None else ""
                for value in row
            ]

            if values[2] not in self.COLORS or values[2] == "Total":
                values[2] = "Sin clasificar"

            normalized.append(values)

        self.rows = normalized

        self.update_metrics()
        self.apply_filters()

    def update_metrics(self):

        counts = Counter(row[2] for row in self.rows)

        self.metrics["Total"].setText(
            str(len(self.rows))
        )

        for severity, label in self.metrics.items():

            if severity != "Total":
                label.setText(str(counts[severity]))

    def apply_filters(self, *_):

        query = self.search.text().strip().casefold()
        severity = self.severity.currentText()

        filtered = []

        for row in self.rows:

            if severity != "Todas las severidades":
                if row[2] != severity:
                    continue

            if query and query not in " ".join(row).casefold():
                continue

            filtered.append(row)

        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(len(filtered))

        for row_index, row in enumerate(filtered):

            for column_index, value in enumerate(row):

                item = QTableWidgetItem(value)

                item.setToolTip(value)

                if column_index == 2:

                    item.setForeground(
                        QColor(self.COLORS[value])
                    )

                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)

                self.table.setItem(
                    row_index,
                    column_index,
                    item
                )

        self.table.setSortingEnabled(True)
        self.table.resizeRowsToContents()

        for row in range(self.table.rowCount()):
            height = self.table.rowHeight(row)
            self.table.setRowHeight(
                row, max(65, min(height, 85))
            )

        self.table.scrollToTop()


        if not self.rows:

            self.result_count.setText(
                "Sin resultados. Inicie una evaluación."
            )

        else:

            self.result_count.setText(
                f"Mostrando {len(filtered)} de "
                f"{len(self.rows)} vulnerabilidades."
            )

        self.update_actions()

    def update_actions(self):

        self.details_button.setEnabled(
            bool(self.table.selectedItems())
        )

        self.export_button.setEnabled(
            self.table.rowCount() > 0
        )

    def get_row(self, row):

        return [
            self.table.item(row, column).text()
            if self.table.item(row, column) else ""
            for column in range(len(self.HEADERS))
        ]

    def show_selected_details(self):

        row = self.table.currentRow()

        if row >= 0:
            self.show_details(row, 0)

    def show_details(self, row, column=0):

        if row < 0 or row >= self.table.rowCount():
            return

        values = self.get_row(row)

        dialog = QDialog(self)
        dialog.setWindowTitle("Detalle de vulnerabilidad")
        dialog.resize(850, 650)

        layout = QVBoxLayout(dialog)

        heading = QLabel(values[1])
        heading.setObjectName("heading")
        heading.setWordWrap(True)
        heading.setTextFormat(Qt.TextFormat.PlainText)

        layout.addWidget(heading)

        severity = QLabel(f"Severidad: {values[2]}")

        severity.setStyleSheet(
            f"color: {self.COLORS.get(values[2], '#94a3b8')};"
            "font-size: 16px;"
            "font-weight: bold;"
        )

        layout.addWidget(severity)

        details = QPlainTextEdit()
        details.setReadOnly(True)

        content = []

        for title, value in zip(self.HEADERS, values):

            content.append(
                f"{title.upper()}\n"
                f"{'─' * 45}\n"
                f"{value}\n"
            )

        details.setPlainText("\n".join(content))

        layout.addWidget(details, 1)

        close_button = QPushButton("Cerrar")
        close_button.clicked.connect(dialog.accept)

        layout.addWidget(close_button)

        dialog.exec()

    def export_csv(self):

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar vulnerabilidades",
            "argus-vulnerabilidades.csv",
            "Archivos CSV (*.csv)"
        )

        if not filename:
            return

        if not filename.lower().endswith(".csv"):
            filename += ".csv"

        def safe_cell(value):

            if value.lstrip().startswith(
                ("=", "+", "-", "@")
            ):
                return "'" + value

            return value

        try:

            with open(
                filename,
                "w",
                encoding="utf-8-sig",
                newline=""
            ) as file:

                writer = csv.writer(file)

                writer.writerow(self.HEADERS)

                for row in range(self.table.rowCount()):

                    writer.writerow([
                        safe_cell(value)
                        for value in self.get_row(row)
                    ])

        except OSError as error:

            QMessageBox.critical(
                self,
                "Error de exportación",
                str(error)
            )

            return

        QMessageBox.information(
            self,
            "RSC Argus",
            "Vulnerabilidades exportadas correctamente."
        )
