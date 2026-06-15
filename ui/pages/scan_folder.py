from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QDragEnterEvent, QDropEvent
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QFileDialog, QProgressBar, QScrollArea, QSizePolicy,
)

from engine.scanner import Scanner, ScanResult, FolderScanWorker
from ui.styles import get_theme
from ui.widgets.result_card import ResultCard
from ui.widgets.glass_cards import GlassCard
import os

class FolderDragDropFrame(GlassCard):
    folder_dropped = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setObjectName("card")
        self.setMinimumHeight(200)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(12)
        
        self.icon_label = QLabel("📂")
        self.icon_label.setFont(QFont("Inter", 48))
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.icon_label)

        self.text_label = QLabel("Drag & Drop Target Folder")
        self.text_label.setFont(QFont("Inter", 16, QFont.Weight.Bold))
        self.text_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.text_label)

        self.sub_label = QLabel("or click here to search local directories")
        self.sub_label.setProperty("class", "caption")
        self.sub_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.sub_label)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls and os.path.isdir(urls[0].toLocalFile()):
                event.acceptProposedAction()
                self.setStyleSheet("background-color: rgba(0, 212, 255, 0.15); border: 2px dashed #00D4FF; border-radius: 20px;")
                return
        event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet("")

    def dropEvent(self, event: QDropEvent):
        self.setStyleSheet("")
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls:
                path = urls[0].toLocalFile()
                if os.path.isdir(path):
                    self.folder_dropped.emit(path)

    def mousePressEvent(self, event):
        path = QFileDialog.getExistingDirectory(
            self,
            "Select Folder to Scan"
        )
        if path:
            self.folder_dropped.emit(path)


class ScanFolderPage(QWidget):
    quarantine_requested = pyqtSignal(object)
    scan_batch_completed = pyqtSignal(list)

    def __init__(self, scanner: Scanner, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._scanner = scanner
        self._selected_folder: str | None = None
        self._thread: QThread | None = None
        self._worker: FolderScanWorker | None = None
        self._results: list[ScanResult] = []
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

        # Header
        title = QLabel("Custom Scan")
        title.setProperty("class", "heading")
        layout.addWidget(title)

        subtitle = QLabel("Select or drop custom folders to inspect files with deep heuristics.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        # Drag and Drop Folder picker
        self._drop_zone = FolderDragDropFrame()
        self._drop_zone.folder_dropped.connect(self._on_folder_selected)
        layout.addWidget(self._drop_zone)

        # Selected Folder Indicator
        self._folder_label = QLabel("Target: None")
        self._folder_label.setFont(QFont("Inter", 12))
        self._folder_label.setStyleSheet("color: #00D4FF; font-weight: bold;")
        self._folder_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._folder_label)

        # Control Row (Scan & Cancel Buttons)
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(14)

        self._scan_btn = QPushButton("INITIATE FOLDER SCAN")
        self._scan_btn.setProperty("class", "primary")
        self._scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_btn.setFixedHeight(50)
        self._scan_btn.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        self._scan_btn.setEnabled(False)
        self._scan_btn.clicked.connect(self._start_scan)
        btn_layout.addWidget(self._scan_btn, 2)

        self._cancel_btn = QPushButton("CANCEL")
        self._cancel_btn.setProperty("class", "danger")
        self._cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._cancel_btn.setFixedHeight(50)
        self._cancel_btn.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._cancel_scan)
        btn_layout.addWidget(self._cancel_btn, 1)

        layout.addLayout(btn_layout)

        # Scan Status and Progress Indicator
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.setVisible(False)
        layout.addWidget(self._progress_bar)

        self._progress_label = QLabel("")
        self._progress_label.setFont(QFont("Inter", 12))
        self._progress_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._progress_label)

        # Summary Metrics Row (Visible post scan or during scan)
        self._summary_card = QFrame()
        self._summary_card.setObjectName("card")
        self._summary_card.setVisible(False)
        self._summary_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 16px;")
        summary_layout = QHBoxLayout(self._summary_card)
        summary_layout.setContentsMargins(20, 16, 20, 16)
        summary_layout.setSpacing(24)

        self._sum_total = QLabel("Total Files: 0")
        self._sum_total.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self._sum_total.setStyleSheet("background: transparent; color: white;")
        summary_layout.addWidget(self._sum_total)

        self._sum_safe = QLabel("Safe: 0")
        self._sum_safe.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self._sum_safe.setStyleSheet(f"color: {self._tm.c('safe')}; background: transparent;")
        summary_layout.addWidget(self._sum_safe)

        self._sum_warn = QLabel("Warning: 0")
        self._sum_warn.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self._sum_warn.setStyleSheet(f"color: {self._tm.c('warning')}; background: transparent;")
        summary_layout.addWidget(self._sum_warn)

        self._sum_mal = QLabel("Malware: 0")
        self._sum_mal.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self._sum_mal.setStyleSheet(f"color: {self._tm.c('danger')}; background: transparent;")
        summary_layout.addWidget(self._sum_mal)

        summary_layout.addStretch()
        layout.addWidget(self._summary_card)

        # Results area
        self._results_container = QVBoxLayout()
        self._results_container.setSpacing(10)
        
        # We put result cards inside this layout
        self._scroll_results = QScrollArea()
        self._scroll_results.setWidgetResizable(True)
        self._scroll_results.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_results.setMinimumHeight(250)
        
        self._results_content = QWidget()
        self._results_layout = QVBoxLayout(self._results_content)
        self._results_layout.setContentsMargins(0, 0, 0, 0)
        self._results_layout.setSpacing(10)
        self._results_layout.addStretch()
        
        self._scroll_results.setWidget(self._results_content)
        layout.addWidget(self._scroll_results)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _on_folder_selected(self, path: str) -> None:
        self._selected_folder = path
        display_path = path if len(path) < 60 else "..." + path[-57:]
        self._folder_label.setText(f"Target Folder: {display_path}")
        self._drop_zone.text_label.setText("Folder Loaded Successfully")
        self._drop_zone.icon_label.setText("✅")
        self._scan_btn.setEnabled(True)

    def _start_scan(self) -> None:
        if not self._selected_folder:
            return

        self._clear_results()
        self._results = []
        self._scan_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._progress_bar.setVisible(True)
        self._progress_bar.setMaximum(0) # Indeterminate initially
        self._progress_bar.setValue(0)
        self._summary_card.setVisible(False)
        self._progress_label.setText("Initializing Tri-Engine custom directories lookup...")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('accent')}; font-weight: bold;")

        self._thread = QThread()
        self._worker = FolderScanWorker(self._scanner, self._selected_folder)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished.connect(self._on_finished)
        self._worker.error.connect(self._on_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _cancel_scan(self) -> None:
        if self._worker:
            self._worker.cancel()
        self._cancel_btn.setEnabled(False)
        self._progress_label.setText("Cancelling scan operation...")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('warning')};")

    def _on_progress(self, current: int, total: int, result: ScanResult) -> None:
        if total > 0:
            self._progress_bar.setMaximum(total)
            self._progress_bar.setValue(current)
            self._progress_label.setText(f"Scanning {current}/{total} — {result.file_name}")
        else:
            self._progress_label.setText(f"Scanning file #{current} — {result.file_name}")

        self._results.append(result)

        card = ResultCard(
            file_name=result.file_name,
            file_path=result.file_path,
            status=result.status,
            risk=result.risk,
            source=result.source,
            details=result.details,
        )
        card.quarantine_clicked.connect(
            lambda fp: self.quarantine_requested.emit(result)
        )
        idx = self._results_layout.count() - 1
        self._results_layout.insertWidget(max(0, idx), card)

        sb = self._scroll_results.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_finished(self, results: list) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._progress_bar.setVisible(False)

        total = len(results)
        safe = sum(1 for r in results if r.status == "SAFE")
        warn = sum(1 for r in results if r.status in ("WARNING", "SUSPICIOUS"))
        mal = sum(1 for r in results if r.status == "MALWARE")

        self._progress_label.setText(f"Custom scan finished successfully. {total} executable(s) analyzed.")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('safe')}; font-weight: bold;")

        self._sum_total.setText(f"Total Files: {total}")
        self._sum_safe.setText(f"Safe: {safe}")
        self._sum_warn.setText(f"Warning: {warn}")
        self._sum_mal.setText(f"Malware: {mal}")
        self._summary_card.setVisible(True)

        self.scan_batch_completed.emit(results)

    def _on_error(self, msg: str) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._progress_bar.setVisible(False)
        self._progress_label.setText(f"Error during scan: {msg}")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('danger')};")

    def _clear_results(self) -> None:
        while self._results_layout.count() > 1:
            child = self._results_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        self._progress_label.setText("")
        self._progress_label.setStyleSheet("")
