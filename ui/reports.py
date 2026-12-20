from PySide6.QtCore import Signal, Qt, QRectF, QSizeF
import csv

from datetime import datetime
from collections import Counter
from html import escape
from pathlib import Path

from PySide6.QtGui import (
    QTextDocument, QPainter, QFont,
    QColor, QPen, QPageLayout
)
from PySide6.QtPrintSupport import (
    QPrinter,
    QPrintPreviewDialog,
)

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QLineEdit,
    QComboBox,
    QCheckBox,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QFormLayout,
    QFrame,
    QFileDialog,
    QMessageBox,
)


class ReportsPage(QWidget):

    report_generated = Signal(str)

    HEADERS = [
        "Sitio",
        "Vulnerabilidad detectada",
        "Severidad",
        "Descripción",
        "Evidencia",
        "Recomendación",
    ]

    COLORS = {
        "Crítica": "#dc2626",
        "Alta": "#ef4444",
        "Media": "#f97316",
        "Baja": "#b58900",
        "Informativa": "#0284c7",
        "Sin clasificar": "#64748b",
    }

    def __init__(self, findings=None, console=None):
        super().__init__()

        self.findings = findings
        self.console = console

        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(16)

        heading = QLabel("Generación de informes")
        heading.setObjectName("heading")
        layout.addWidget(heading)

        subtitle = QLabel(
            "Documentación de resultados de seguridad web."
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        panel = QFrame()
        panel.setObjectName("panel")

        form = QFormLayout(panel)
        form.setContentsMargins(20, 20, 20, 20)
        form.setSpacing(16)


        self.project = QLineEdit()
        self.project.setPlaceholderText(
            "Nombre del proyecto"
        )

        self.evaluator = QLineEdit()
        self.evaluator.setPlaceholderText(
            "Nombre del evaluador"
        )

        self.format = QComboBox()
        self.format.addItems([
            "PDF",
            "Excel",
            "HTML",
            "CSV",
        ])

        form.addRow("Proyecto:", self.project)
        form.addRow("Evaluador:", self.evaluator)
        form.addRow("Formato:", self.format)

        layout.addWidget(panel)

        sections_panel = QFrame()
        sections_panel.setObjectName("panel")

        sections_layout = QVBoxLayout(sections_panel)
        sections_layout.setContentsMargins(20, 20, 20, 20)

        label = QLabel("Contenido del informe")
        label.setObjectName("subtitle")
        sections_layout.addWidget(label)

        self.sections = {}

        for name in [
            "Portada",
            "Resumen ejecutivo",
            "Gráficos de severidad",
            "Tabla de vulnerabilidades",
            "Recomendaciones de seguridad",
            "Conclusiones",
            "Registro técnico del motor",
        ]:

            checkbox = QCheckBox(name)

            checkbox.setChecked(
                name != "Registro técnico del motor"
            )

            self.sections[name] = checkbox
            sections_layout.addWidget(checkbox)

        layout.addWidget(sections_panel)

        self.status = QLabel(
            "Esperando resultados de evaluación."
        )
        self.status.setObjectName("subtitle")

        layout.addWidget(self.status)
        layout.addStretch()

        actions = QHBoxLayout()

        preview = QPushButton("Vista previa")
        preview.clicked.connect(self.preview_report)

        generate = QPushButton("Generar informe")
        generate.setObjectName("startAssessment")
        generate.clicked.connect(self.generate_report)

        actions.addWidget(preview)
        actions.addWidget(generate)

        layout.addLayout(actions)

    def get_rows(self):

        if self.findings is None:
            return []

        return list(self.findings.rows)

    def showEvent(self, event):

        super().showEvent(event)

        rows = self.get_rows()

        self.status.setText(
            f"Hallazgos disponibles: {len(rows)}"
        )

        if self.console is not None:

            project = self.console.project.text()

            if project and project != "—":
                self.project.setText(project)

    def selected(self, name):

        return self.sections[name].isChecked()

    def validate_report(self):

        if not self.get_rows():

            QMessageBox.warning(
                self,
                "RSC Argus",
                "No existen hallazgos disponibles "
                "para generar el informe."
            )

            return False

        if not self.project.text().strip():

            QMessageBox.warning(
                self,
                "RSC Argus",
                "Introduzca el nombre del proyecto."
            )

            return False

        return True

    def build_html(self):

        rows = self.get_rows()
        counts = Counter(row[2] for row in rows)

        title = "Informe de evaluación de seguridad web"
        project = escape(self.project.text())
        evaluator = escape(
            self.evaluator.text() or "No especificado"
        )

        date = datetime.now().strftime(
            "%d/%m/%Y %H:%M:%S"
        )

        target = "No especificado"
        profile = "No especificado"
        status = "No disponible"
        duration = "No disponible"

        if self.console is not None:

            target = escape(self.console.target.text())
            profile = escape(self.console.profile.text())
            status = escape(self.console.status.text())
            duration = escape(self.console.elapsed.text())

        html = [
            """
            <html>
            <head>
            <meta charset="utf-8">
            <style>
                body {
                    font-family: sans-serif;
                    font-size: 10pt;
                    color: #172638;
                }
                h1 {
                    color: #172638;
                    font-size: 24pt;
                }
                h2 {
                    color: #87652e;
                    border-bottom: 1px solid #d4b477;
                    padding-bottom: 5px;
                }
                table {
                    border-collapse: separate;
                    border-spacing: 0px;
                    width: 100%;
                }
                th {
                    background-color: #172638;
                    color: white;
                    padding: 7px;
                }
                td {
                    border: 1px solid #cbd5e1;
                    padding: 6px;
                    vertical-align: top;
                }
                pre {
                    white-space: pre-wrap;
                    background-color: #f1f5f9;
                    font-size: 8pt;
                }
            </style>
            </head>
            <body>
            """
        ]

        if self.selected("Portada"):

            html.append(
                f"""
                <div align="center">
                    <h1>RSC ARGUS</h1>
                    <p>Laboratorio de seguridad web</p>
                    <hr>
                    <h2>{title}</h2>
                    <p><b>Proyecto:</b> {project}</p>
                    <p><b>Evaluador:</b> {evaluator}</p>
                    <p><b>Sitio:</b> {target}</p>
                    <p><b>Perfil:</b> {profile}</p>
                    <p><b>Fecha:</b> {date}</p>
                    <p><b>Estado:</b> {status}</p>
                    <p><b>Duración:</b> {duration}</p>
                </div>
                """
            )

        if self.selected("Resumen ejecutivo"):

            html.append(
                f"""
                <h2>Resumen ejecutivo</h2>
                <p>Total de hallazgos: <b>{len(rows)}</b></p>
                <p>Estado de evaluación: {status}</p>
                <p>
                    Los resultados corresponden a las
                    comprobaciones registradas durante
                    la evaluación actual.
                </p>
                """
            )

            html.append(
                "<table><tr><th>Severidad</th>"
                "<th>Cantidad</th></tr>"
            )

            for severity, color in self.COLORS.items():

                html.append(
                    f'<tr><td style="color:{color}">'
                    f'{severity}</td>'
                    f'<td>{counts[severity]}</td></tr>'
                )

            html.append("</table>")

        if self.selected("Gráficos de severidad"):

            html.append("<h2>Distribución de severidad</h2>")

            for severity, color in self.COLORS.items():

                count = counts[severity]

                percent = (
                    count / len(rows) * 100
                    if rows else 0
                )

                html.append(
                    f"<p><b>{severity}</b>: "
                    f"{count} ({percent:.1f}%)</p>"
                )

                if count:

                    width = max(1, int(percent))

                    html.append(
                        f'<table width="{width}%">'
                        f'<tr><td bgcolor="{color}">'
                        '&nbsp;</td></tr></table>'
                    )

        if self.selected("Tabla de vulnerabilidades"):

            html.append("<h2>Vulnerabilidades detectadas</h2>")
            html.append('<table border="1" cellspacing="0" cellpadding="6" width="100%"><tr>')

            for header in self.HEADERS:
                html.append(
                    f'<th style="border:1px solid #cbd5e1;">'
                    f'{header}</th>'
                )

            html.append("</tr>")

            for row in rows:

                html.append("<tr>")

                for index, value in enumerate(row):

                    value = escape(str(value))

                    if index == 2:

                        color = self.COLORS.get(
                            row[2], "#64748b"
                        )

                        html.append(
                            f'<td valign="top" style="border:1px solid #cbd5e1; color:{color};">'
                            f'<b>{value}</b></td>'
                        )

                    else:
                        html.append(
                            f'<td valign="top" '
                            f'style="border:1px solid #cbd5e1;">'
                            f'{value}</td>'
                        )

                html.append("</tr>")

            html.append("</table>")

        if self.selected("Recomendaciones de seguridad"):

            html.append("<h2>Recomendaciones de seguridad</h2>")

            seen = set()

            for row in rows:

                recommendation = str(row[5]).strip()

                if not recommendation:
                    continue

                if recommendation in seen:
                    continue

                seen.add(recommendation)

                html.append(
                    f"<p>• {escape(recommendation)}</p>"
                )

        if self.selected("Conclusiones"):

            html.append(
                """
                <h2>Conclusiones</h2>
                <p>
                    Los hallazgos deben ser revisados y
                    validados antes de establecer su
                    impacto definitivo.
                </p>
                <p>
                    La ausencia de hallazgos no garantiza
                    la ausencia de vulnerabilidades.
                </p>
                """
            )

        if self.selected("Registro técnico del motor"):

            html.append("<h2>Registro técnico del motor</h2>")

            if self.console is not None:

                log = escape(
                    self.console.console.toPlainText()
                )

                html.append(f"<pre>{log}</pre>")

            else:

                html.append(
                    "<p>Registro no disponible.</p>"
                )

        html.append(
            """
            <hr>
            <div align="center">
                Desarrollado por Eddy Infante M.<br>
                © 2026 RSC — Routing · Switching · Cyber<br>
                eaim123.github.io
            </div>
            </body>
            </html>
            """
        )

        return "\n".join(html)


    def print_with_footer(self, printer):

        document = QTextDocument()

        content = self.build_html()

        footer_start = content.rfind("<hr>")

        if footer_start != -1:
            content = content[:footer_start] + "</body></html>"

        document.setHtml(content)
        document.setDocumentMargin(8)

        rect = printer.pageLayout().paintRectPixels(
            printer.resolution()
        )

        scale = printer.resolution() / 96.0

        width = rect.width() / scale
        height = rect.height() / scale

        footer_height = 82
        body_height = height - footer_height

        document.setPageSize(
            QSizeF(width, body_height)
        )

        total = document.pageCount()

        painter = QPainter()

        if not painter.begin(printer):
            raise RuntimeError("No se pudo iniciar la impresión.")

        try:

            for page in range(total):

                if page > 0:
                    if not printer.newPage():
                        raise RuntimeError(
                            "No se pudo crear una página."
                        )

                painter.save()
                painter.scale(scale, scale)

                painter.save()

                painter.setClipRect(
                    QRectF(0, 0, width, body_height)
                )

                painter.translate(
                    0, -page * body_height
                )

                document.drawContents(
                    painter,
                    QRectF(
                        0,
                        page * body_height,
                        width,
                        body_height
                    )
                )

                painter.restore()

                y = body_height + 10

                painter.setPen(
                    QPen(QColor("#b69a60"), 1)
                )

                painter.drawLine(
                    8, int(y),
                    int(width - 8), int(y)
                )

                footer_font = QFont("Sans Serif")
                footer_font.setPixelSize(10)
                painter.setFont(footer_font)

                painter.setPen(QColor("#172638"))

                painter.drawText(
                    QRectF(0, y + 5, width, 16),
                    Qt.AlignmentFlag.AlignCenter,
                    "Desarrollado por Eddy Infante M."
                )

                painter.setPen(QColor("#64748b"))

                painter.drawText(
                    QRectF(0, y + 21, width, 16),
                    Qt.AlignmentFlag.AlignCenter,
                    "© 2026 RSC — Routing · Switching · Cyber"
                )

                painter.setPen(QColor("#2563eb"))

                painter.drawText(
                    QRectF(0, y + 37, width, 16),
                    Qt.AlignmentFlag.AlignCenter,
                    "eaim123.github.io"
                )

                painter.setPen(QColor("#64748b"))

                painter.drawText(
                    QRectF(0, y + 53, width - 8, 16),
                    Qt.AlignmentFlag.AlignRight,
                    f"Página {page + 1} de {total}"
                )

                painter.restore()

        finally:
            painter.end()

    def preview_report(self):

        if not self.validate_report():
            return

        document = QTextDocument()
        document.setHtml(self.build_html())

        printer = QPrinter(
            QPrinter.PrinterMode.HighResolution
        )

        preview = QPrintPreviewDialog(printer, self)
        preview.setWindowTitle("Vista previa del informe")
        preview.resize(1100, 800)

        preview.paintRequested.connect(
            self.print_with_footer
        )

        preview.exec()

    def safe_cell(self, value):

        value = str(value)

        if value.lstrip().startswith(
            ("=", "+", "-", "@")
        ):
            return "'" + value

        return value

    def export_excel(self, filename):

        from openpyxl import Workbook
        from openpyxl.styles import (
            Font,
            PatternFill,
            Alignment,
        )

        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Vulnerabilidades"

        sheet.append(self.HEADERS)

        for cell in sheet[1]:

            cell.font = Font(
                bold=True,
                color="D4B477"
            )

            cell.fill = PatternFill(
                "solid",
                fgColor="172638"
            )

        for row in self.get_rows():

            sheet.append([
                self.safe_cell(value)
                for value in row
            ])

        widths = [30, 40, 18, 65, 65, 65]

        for index, width in enumerate(widths):

            letter = chr(65 + index)
            sheet.column_dimensions[letter].width = width

        for row in sheet.iter_rows(min_row=2):

            for cell in row:

                cell.alignment = Alignment(
                    vertical="top",
                    wrap_text=True
                )

            color = self.COLORS.get(
                row[2].value, "#64748b"
            )

            row[2].font = Font(
                bold=True,
                color=color.lstrip("#")
            )

        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions

        summary = workbook.create_sheet("Resumen")

        summary.append(["Proyecto", self.safe_cell(
            self.project.text()
        )])

        summary.append(["Evaluador", self.safe_cell(
            self.evaluator.text()
        )])

        summary.append(["Total", len(self.get_rows())])

        counts = Counter(
            row[2] for row in self.get_rows()
        )

        for severity in self.COLORS:

            summary.append([
                severity,
                counts[severity]
            ])

        summary.column_dimensions["A"].width = 30
        summary.column_dimensions["B"].width = 45

        workbook.save(filename)

    def generate_report(self):

        if not self.validate_report():
            return

        formats = {
            "PDF": ("pdf", "Documentos PDF (*.pdf)"),
            "Excel": ("xlsx", "Archivos Excel (*.xlsx)"),
            "HTML": ("html", "Archivos HTML (*.html)"),
            "CSV": ("csv", "Archivos CSV (*.csv)"),
        }

        extension, file_filter = formats[
            self.format.currentText()
        ]

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Guardar informe",
            f"RSC-Argus-Informe.{extension}",
            file_filter,
            options=QFileDialog.Option.DontUseNativeDialog
        )

        if not filename:
            return

        if not filename.lower().endswith(
            "." + extension
        ):
            filename += "." + extension

        try:

            if extension == "pdf":

                printer = QPrinter(
                    QPrinter.PrinterMode.HighResolution
                )

                printer.setOutputFormat(
                    QPrinter.OutputFormat.PdfFormat
                )

                printer.setOutputFileName(filename)

                self.print_with_footer(printer)

                if not Path(filename).is_file():
                    raise OSError("No se generó el PDF.")

            elif extension == "html":

                Path(filename).write_text(
                    self.build_html(),
                    encoding="utf-8"
                )

            elif extension == "xlsx":

                self.export_excel(filename)

            elif extension == "csv":

                with open(
                    filename,
                    "w",
                    encoding="utf-8-sig",
                    newline=""
                ) as file:

                    writer = csv.writer(file)
                    writer.writerow(self.HEADERS)

                    for row in self.get_rows():

                        writer.writerow([
                            self.safe_cell(value)
                            for value in row
                        ])

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error de generación",
                str(error)
            )

            return

        self.report_generated.emit(filename)

        QMessageBox.information(
            self,
            "RSC Argus",
            f"Informe generado correctamente:\n\n{filename}"
        )
