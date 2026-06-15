from PyQt6.QtCore import Qt, QThread, pyqtSignal, QPropertyAnimation, QEasingCurve, QRect
from PyQt6.QtGui import QFont, QDragEnterEvent, QDropEvent
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QFileDialog, QSizePolicy, QScrollArea, QProgressBar
)

from engine.scanner import Scanner, ScanResult, FileScanWorker
from ui.styles import get_theme
from ui.widgets.result_card import ResultCard
from ui.widgets.glass_cards import GlassCard

class DragDropFrame(GlassCard):
    file_dropped = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setObjectName("card")
        self.setMinimumHeight(200)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        self.icon_label = QLabel("📥")
        self.icon_label.setFont(QFont("Inter", 48))
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.icon_label)

        self.text_label = QLabel("Drag and Drop File Here")
        self.text_label.setFont(QFont("Inter", 16, QFont.Weight.Bold))
        self.text_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.text_label)

        self.sub_label = QLabel("or click to browse")
        self.sub_label.setProperty("class", "caption")
        self.sub_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.sub_label)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet("background-color: rgba(79, 140, 255, 0.2); border: 2px dashed #00D4FF;")
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet("") # Revert to QSS default

    def dropEvent(self, event: QDropEvent):
        self.setStyleSheet("")
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls:
                path = urls[0].toLocalFile()
                self.file_dropped.emit(path)

    def mousePressEvent(self, event):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select File to Scan",
            "",
            "Executable Files (*.exe *.dll *.scr *.sys *.com);;All Files (*.*)"
        )
        if path:
            self.file_dropped.emit(path)

class ScanFilePage(QWidget):
    quarantine_requested = pyqtSignal(object)
    scan_completed = pyqtSignal(object)

    def __init__(self, scanner: Scanner, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._scanner = scanner
        self._selected_file: str | None = None
        self._thread: QThread | None = None
        self._worker: FileScanWorker | None = None
        self._last_result: ScanResult | None = None
        self._setup_ui()

    def set_scanner(self, scanner: Scanner) -> None:
        """Inject scanner after deferred initialization."""
        self._scanner = scanner

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(24)

        title = QLabel("Quick Scan")
        title.setProperty("class", "heading")
        layout.addWidget(title)

        subtitle = QLabel("Drop a suspicious file to analyze it instantly with the Tri-Engine architecture.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        # Drag and Drop Zone
        self._drop_zone = DragDropFrame()
        self._drop_zone.file_dropped.connect(self._on_file_selected)
        layout.addWidget(self._drop_zone)

        # Selected File Indicator
        self._file_label = QLabel("")
        self._file_label.setFont(QFont("Inter", 12))
        self._file_label.setStyleSheet("color: #00D4FF; font-weight: bold;")
        self._file_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._file_label)

        # Action Buttons
        self._scan_btn = QPushButton("INITIATE SCAN")
        self._scan_btn.setProperty("class", "primary")
        self._scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_btn.setFixedHeight(50)
        self._scan_btn.setFont(QFont("Inter", 14, QFont.Weight.Bold))
        self._scan_btn.setEnabled(False)
        self._scan_btn.clicked.connect(self._start_scan)
        layout.addWidget(self._scan_btn)

        # Scan Progress Ring (Bar for now)
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.hide()
        layout.addWidget(self._progress_bar)

        self._status_label = QLabel("")
        self._status_label.setFont(QFont("Inter", 12))
        self._status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._status_label)

        self._result_container = QVBoxLayout()
        self._result_container.setSpacing(12)
        layout.addLayout(self._result_container)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _on_file_selected(self, path: str) -> None:
        self._selected_file = path
        fname = path.split("/")[-1].split("\\")[-1]
        self._file_label.setText(f"Target: {fname}")
        self._drop_zone.text_label.setText("File Loaded")
        self._drop_zone.icon_label.setText("✅")
        self._scan_btn.setEnabled(True)

    def _start_scan(self) -> None:
        if not self._selected_file:
            return

        self._clear_results()
        self._scan_btn.setEnabled(False)
        self._progress_bar.show()
        self._progress_bar.setValue(50) # Indeterminate simulation
        
        self._status_label.setText("Scanning with Tri-Engine Architecture...")
        self._status_label.setStyleSheet(f"color: {self._tm.c('accent')}; font-weight: bold;")

        self._thread = QThread()
        self._worker = FileScanWorker(self._scanner, self._selected_file)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_scan_done)
        self._worker.error.connect(self._on_scan_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _on_scan_done(self, result: ScanResult) -> None:
        self._last_result = result
        self._scan_btn.setEnabled(True)
        self._progress_bar.setValue(100)

        status_msg = {
            "SAFE": "File is safe. No threats detected.",
            "WARNING": "Suspicious behavior detected. Review recommended.",
            "MALWARE": "MALWARE DETECTED. Immediate quarantine recommended.",
            "SUSPICIOUS": "Suspicious signature. Review required.",
            "ERROR": "Scan error occurred.",
        }

        self._status_label.setText(status_msg.get(result.status, "Scan complete"))
        self._status_label.setStyleSheet(f"color: {self._tm.status_color(result.status)}; font-weight: bold; font-size: 14px;")

        card = ResultCard(
            file_name=result.file_name,
            file_path=result.file_path,
            status=result.status,
            risk=result.risk,
            source=result.source,
            details=result.details,
        )
        card.quarantine_clicked.connect(
            lambda fp: self.quarantine_requested.emit(self._last_result)
        )
        self._result_container.addWidget(card)
        self.scan_completed.emit(result)

    def _on_scan_error(self, error_msg: str) -> None:
        self._scan_btn.setEnabled(True)
        self._progress_bar.hide()
        self._status_label.setText(f"Error: {error_msg}")
        self._status_label.setStyleSheet(f"color: {self._tm.c('danger')};")

    def _clear_results(self) -> None:
        while self._result_container.count():
            child = self._result_container.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
