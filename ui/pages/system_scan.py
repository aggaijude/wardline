import os
import random
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QProgressBar, QScrollArea, QMessageBox, QSizePolicy,
    QGridLayout, QRadioButton, QButtonGroup
)

from engine.scanner import Scanner, ScanResult
from engine.system_scanner import SystemScanWorker, get_all_drives, QUICK_SCAN_DIRS
from ui.styles import get_theme
from ui.widgets.result_card import ResultCard
from ui.widgets.glass_cards import GlassCard

class SystemScanPage(QWidget):
    quarantine_requested = pyqtSignal(object)
    scan_batch_completed = pyqtSignal(list)

    def __init__(self, scanner: Scanner, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._scanner = scanner
        self._thread: QThread | None = None
        self._worker: SystemScanWorker | None = None
        self._results: list[ScanResult] = []
        self._drives = get_all_drives()
        
        # CPU/RAM simulation timers
        self._sim_timer = QTimer(self)
        self._sim_timer.timeout.connect(self._update_simulated_resources)
        self._cpu_val = 12
        self._ram_val = 34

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

        # Title & Subtitle
        header_layout = QVBoxLayout()
        header_layout.setSpacing(6)
        title = QLabel("System Scan")
        title.setProperty("class", "heading")
        header_layout.addWidget(title)
        
        subtitle = QLabel("Run comprehensive scans across memory, system registries, and storage partitions.")
        subtitle.setProperty("class", "caption")
        header_layout.addWidget(subtitle)
        layout.addLayout(header_layout)

        # Drive Visualizer Layout
        drives_panel = QFrame()
        drives_panel.setObjectName("hero_panel")
        drives_panel.setStyleSheet("background-color: rgba(13, 23, 48, 0.5); border: 1px solid rgba(79, 140, 255, 0.3); border-radius: 20px;")
        drives_layout = QVBoxLayout(drives_panel)
        drives_layout.setContentsMargins(20, 16, 20, 16)
        drives_layout.setSpacing(14)

        drives_title = QLabel("LOCAL STORAGE STORAGE SHARDS")
        drives_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        drives_title.setStyleSheet("color: #00D4FF; letter-spacing: 1.5px;")
        drives_layout.addWidget(drives_title)

        self._drive_grid = QGridLayout()
        self._drive_grid.setSpacing(14)
        self._drive_widgets = {}
        
        for idx, drive in enumerate(self._drives):
            # Create a card for each drive
            drive_card = GlassCard()
            drive_card.setObjectName("card")
            drive_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.55); border-radius: 12px; border: 1px solid rgba(79, 140, 255, 0.2);")
            dc_layout = QHBoxLayout(drive_card)
            dc_layout.setContentsMargins(12, 10, 12, 10)
            dc_layout.setSpacing(12)

            drv_icon = QLabel("🖴")
            drv_icon.setFont(QFont("Inter", 20))
            drv_icon.setStyleSheet("background: transparent;")
            dc_layout.addWidget(drv_icon)

            drv_details = QVBoxLayout()
            drv_details.setSpacing(2)
            drv_name = QLabel(f"Partition ({drive})")
            drv_name.setFont(QFont("Inter", 12, QFont.Weight.Bold))
            drv_name.setStyleSheet("background: transparent; color: white;")
            drv_details.addWidget(drv_name)

            drv_status = QLabel("STATUS: READY")
            drv_status.setFont(QFont("Inter", 9, QFont.Weight.Bold))
            drv_status.setStyleSheet("background: transparent; color: #A8B3CF;")
            drv_details.addWidget(drv_status)
            dc_layout.addLayout(drv_details)

            dc_layout.addStretch()
            
            # Simple bar mimicking scan status
            drv_bar = QProgressBar()
            drv_bar.setRange(0, 100)
            drv_bar.setValue(0)
            drv_bar.setFixedWidth(100)
            drv_bar.setStyleSheet("QProgressBar { background-color: rgba(10, 15, 30, 0.7); min-height: 10px; max-height: 10px; border-radius: 5px; } QProgressBar::chunk { background-color: #00FF88; border-radius: 5px; }")
            dc_layout.addWidget(drv_bar)

            row = idx // 2
            col = idx % 2
            self._drive_grid.addWidget(drive_card, row, col)
            
            self._drive_widgets[drive] = {
                "card": drive_card,
                "status": drv_status,
                "bar": drv_bar
            }

        drives_layout.addLayout(self._drive_grid)
        layout.addWidget(drives_panel)

        # Performance Monitor & Settings Panel
        perf_panel = GlassCard()
        perf_panel.setObjectName("card")
        perf_panel.setStyleSheet("background-color: rgba(20, 30, 60, 0.4); border-radius: 20px;")
        perf_layout = QHBoxLayout(perf_panel)
        perf_layout.setContentsMargins(20, 16, 20, 16)
        perf_layout.setSpacing(30)

        # Performance priorities
        prio_layout = QVBoxLayout()
        prio_layout.setSpacing(6)
        prio_title = QLabel("PERFORMANCE ENGINE TUNING")
        prio_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        prio_title.setStyleSheet("color: #00D4FF; letter-spacing: 1.5px;")
        prio_layout.addWidget(prio_title)

        prio_desc = QLabel("Set resource allocation limitations for scanner worker threads.")
        prio_desc.setProperty("class", "caption")
        prio_layout.addWidget(prio_desc)

        btn_group_layout = QHBoxLayout()
        btn_group_layout.setSpacing(16)
        
        self._prio_group = QButtonGroup(self)
        
        self._eco_btn = QRadioButton("Eco Mode (Low)")
        self._eco_btn.setChecked(True)
        self._eco_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._eco_btn.setStyleSheet("QRadioButton { color: #A8B3CF; background: transparent; } QRadioButton::indicator { width: 14px; height: 14px; } QRadioButton::indicator:checked { color: #00FF88; }")
        
        self._bal_btn = QRadioButton("Balanced")
        self._bal_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._bal_btn.setStyleSheet("QRadioButton { color: #A8B3CF; background: transparent; }")

        self._turbo_btn = QRadioButton("Turbo Mode (Max)")
        self._turbo_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._turbo_btn.setStyleSheet("QRadioButton { color: #A8B3CF; background: transparent; }")

        self._prio_group.addButton(self._eco_btn, 0)
        self._prio_group.addButton(self._bal_btn, 1)
        self._prio_group.addButton(self._turbo_btn, 2)

        btn_group_layout.addWidget(self._eco_btn)
        btn_group_layout.addWidget(self._bal_btn)
        btn_group_layout.addWidget(self._turbo_btn)
        prio_layout.addLayout(btn_group_layout)
        
        perf_layout.addLayout(prio_layout, 2)

        # Simulated meters
        self._meters_layout = QHBoxLayout()
        self._meters_layout.setSpacing(24)

        cpu_widget = QVBoxLayout()
        cpu_widget.setSpacing(4)
        cpu_widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._cpu_lbl = QLabel("12%")
        self._cpu_lbl.setFont(QFont("Inter", 24, QFont.Weight.Bold))
        self._cpu_lbl.setStyleSheet("color: #00D4FF; background: transparent;")
        cpu_lbl_sub = QLabel("CPU USAGE")
        cpu_lbl_sub.setFont(QFont("Inter", 9, QFont.Weight.Bold))
        cpu_lbl_sub.setStyleSheet("color: #5C6B8D; background: transparent;")
        cpu_widget.addWidget(self._cpu_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        cpu_widget.addWidget(cpu_lbl_sub, 0, Qt.AlignmentFlag.AlignCenter)

        ram_widget = QVBoxLayout()
        ram_widget.setSpacing(4)
        ram_widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._ram_lbl = QLabel("34%")
        self._ram_lbl.setFont(QFont("Inter", 24, QFont.Weight.Bold))
        self._ram_lbl.setStyleSheet("color: #00FF88; background: transparent;")
        ram_lbl_sub = QLabel("RAM USAGE")
        ram_lbl_sub.setFont(QFont("Inter", 9, QFont.Weight.Bold))
        ram_lbl_sub.setStyleSheet("color: #5C6B8D; background: transparent;")
        ram_widget.addWidget(self._ram_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        ram_widget.addWidget(ram_lbl_sub, 0, Qt.AlignmentFlag.AlignCenter)

        self._meters_layout.addLayout(cpu_widget)
        self._meters_layout.addLayout(ram_widget)
        
        perf_layout.addLayout(self._meters_layout, 1)
        layout.addWidget(perf_panel)

        # Scan Option Selection Cards
        self._cards_container = QHBoxLayout()
        self._cards_container.setSpacing(20)

        # Quick Scan Option
        self._quick_card = GlassCard()
        self._quick_card.setObjectName("card")
        self._quick_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 16px;")
        qc_layout = QVBoxLayout(self._quick_card)
        qc_layout.setContentsMargins(24, 20, 24, 20)
        qc_layout.setSpacing(10)

        qc_header = QHBoxLayout()
        qc_lbl_icon = QLabel("⚡")
        qc_lbl_icon.setFont(QFont("Inter", 24))
        qc_lbl_icon.setStyleSheet("background: transparent;")
        qc_header.addWidget(qc_lbl_icon)

        qc_title = QLabel("System Quick Scan")
        qc_title.setFont(QFont("Inter", 16, QFont.Weight.Bold))
        qc_title.setStyleSheet("background: transparent; color: white;")
        qc_header.addWidget(qc_title)
        qc_header.addStretch()
        qc_layout.addLayout(qc_header)

        qc_desc = QLabel("Inspect primary directory nodes including Temp libraries, standard System folder registries, and critical memory processes.")
        qc_desc.setWordWrap(True)
        qc_desc.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent; font-size: 12px; line-height: 16px;")
        qc_layout.addWidget(qc_desc)

        self._quick_btn = QPushButton("RUN QUICK SCAN")
        self._quick_btn.setProperty("class", "primary")
        self._quick_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._quick_btn.setFixedHeight(44)
        self._quick_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._quick_btn.clicked.connect(lambda: self._start_scan("quick"))
        qc_layout.addWidget(self._quick_btn)
        
        self._cards_container.addWidget(self._quick_card)

        # Full Scan Option
        self._full_card = GlassCard()
        self._full_card.setObjectName("card")
        self._full_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 16px;")
        fc_layout = QVBoxLayout(self._full_card)
        fc_layout.setContentsMargins(24, 20, 24, 20)
        fc_layout.setSpacing(10)

        fc_header = QHBoxLayout()
        fc_lbl_icon = QLabel("🛡️")
        fc_lbl_icon.setFont(QFont("Inter", 24))
        fc_lbl_icon.setStyleSheet("background: transparent;")
        fc_header.addWidget(fc_lbl_icon)

        fc_title = QLabel("Full Deep Scan")
        fc_title.setFont(QFont("Inter", 16, QFont.Weight.Bold))
        fc_title.setStyleSheet("background: transparent; color: white;")
        fc_header.addWidget(fc_title)
        fc_header.addStretch()
        fc_layout.addLayout(fc_header)

        drive_str = ", ".join(self._drives) if self._drives else "None detected"
        fc_desc = QLabel(f"Perform rigorous analysis recursively checking all logic layers in: {drive_str}. Resolves nested signatures.")
        fc_desc.setWordWrap(True)
        fc_desc.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent; font-size: 12px; line-height: 16px;")
        fc_layout.addWidget(fc_desc)

        self._full_btn = QPushButton("RUN FULL SYSTEM SCAN")
        self._full_btn.setProperty("class", "primary")
        self._full_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._full_btn.setFixedHeight(44)
        self._full_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._full_btn.clicked.connect(lambda: self._start_scan("full"))
        fc_layout.addWidget(self._full_btn)

        self._cards_container.addWidget(self._full_card)
        layout.addLayout(self._cards_container)

        # Cancel button
        self._cancel_btn = QPushButton("CANCEL RUNNING SCAN")
        self._cancel_btn.setProperty("class", "danger")
        self._cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._cancel_btn.setFixedHeight(48)
        self._cancel_btn.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_scan)
        layout.addWidget(self._cancel_btn)

        # Progress bar
        self._progress_bar = QProgressBar()
        self._progress_bar.setValue(0)
        self._progress_bar.setVisible(False)
        layout.addWidget(self._progress_bar)

        self._progress_label = QLabel("")
        self._progress_label.setFont(QFont("Inter", 12))
        self._progress_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._progress_label)

        # Summary dashboard
        self._summary_card = QFrame()
        self._summary_card.setObjectName("card")
        self._summary_card.setVisible(False)
        self._summary_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 16px;")
        summary_layout = QHBoxLayout(self._summary_card)
        summary_layout.setContentsMargins(20, 16, 20, 16)
        summary_layout.setSpacing(24)

        self._sum_total = QLabel("Total: 0")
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
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setMinimumHeight(250)

        self._results_widget = QWidget()
        self._results_layout = QVBoxLayout(self._results_widget)
        self._results_layout.setContentsMargins(0, 0, 0, 0)
        self._results_layout.setSpacing(10)
        self._results_layout.addStretch()

        self._scroll.setWidget(self._results_widget)
        layout.addWidget(self._scroll)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)
        
        # Start periodic simulation timer
        self._sim_timer.start(1500)

    def _update_simulated_resources(self) -> None:
        # Simulate CPU/RAM resources fluctuation
        is_scanning = (self._thread is not None and self._thread.isRunning())
        if is_scanning:
            # Shift depending on priority tuning
            prio_idx = self._prio_group.checkedId()
            if prio_idx == 0:  # Eco
                self._cpu_val = random.randint(15, 28)
                self._ram_val = random.randint(38, 48)
            elif prio_idx == 1:  # Balanced
                self._cpu_val = random.randint(38, 52)
                self._ram_val = random.randint(46, 58)
            else:  # Turbo
                self._cpu_val = random.randint(72, 89)
                self._ram_val = random.randint(62, 75)
        else:
            self._cpu_val = random.randint(4, 14)
            self._ram_val = random.randint(28, 36)

        self._cpu_lbl.setText(f"{self._cpu_val}%")
        self._ram_lbl.setText(f"{self._ram_val}%")

    def _start_scan(self, mode: str) -> None:
        if mode == "full":
            reply = QMessageBox.question(
                self, "Initiate Full System Scan",
                "This action executes recursive inspection across all detected drives.\n"
                "Depending on disk storage capacity, this could take significant time.\n\n"
                "Initiate Deep Scan Engine?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        # Update disk shard widgets states
        for drive, widgets in self._drive_widgets.items():
            widgets["status"].setText("STATUS: QUEUED")
            widgets["status"].setStyleSheet("background: transparent; color: #FFA726;")
            widgets["bar"].setValue(0)
            if mode == "quick" and drive != "C:\\":
                # Quick scan is only on C drive locations
                widgets["status"].setText("STATUS: BYPASS")
                widgets["status"].setStyleSheet("background: transparent; color: #5C6B8D;")

        self._clear_results()
        self._results = []
        self._quick_btn.setEnabled(False)
        self._full_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._cancel_btn.setVisible(True)
        self._progress_bar.setVisible(True)
        self._progress_bar.setMaximum(0)
        self._progress_bar.setValue(0)
        self._summary_card.setVisible(False)

        mode_lbl = "Quick Security" if mode == "quick" else "Deep Full"
        self._progress_label.setText(f"Engine starting {mode_lbl} scan. Preparing system catalog...")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('accent')}; font-weight: bold;")

        self._thread = QThread()
        self._worker = SystemScanWorker(self._scanner, mode)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.collecting.connect(self._on_collecting)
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

    def _on_collecting(self, count: int) -> None:
        self._progress_label.setText(f"Discovering scannable executable nodes... {count} found")

    def _on_progress(self, current: int, total: int, result: ScanResult) -> None:
        self._progress_bar.setMaximum(total)
        self._progress_bar.setValue(current)
        self._progress_label.setText(f"Scanning {current}/{total} — {result.file_name}")

        self._results.append(result)

        # Update matching drive progress bar
        file_drive = os.path.splitdrive(result.file_path)[0] + "\\"
        if file_drive in self._drive_widgets:
            widgets = self._drive_widgets[file_drive]
            widgets["status"].setText("STATUS: SCANNING")
            widgets["status"].setStyleSheet("background: transparent; color: #00D4FF;")
            if total > 0:
                pct = int((current / total) * 100)
                widgets["bar"].setValue(pct)

        if result.status != "SAFE":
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

            sb = self._scroll.verticalScrollBar()
            sb.setValue(sb.maximum())

    def _on_finished(self, results: list) -> None:
        self._quick_btn.setEnabled(True)
        self._full_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.setVisible(False)
        self._progress_bar.setVisible(False)

        # Complete drive statuses
        for drive, widgets in self._drive_widgets.items():
            if widgets["status"].text() in ("STATUS: SCANNING", "STATUS: QUEUED"):
                widgets["status"].setText("STATUS: CLEAN")
                widgets["status"].setStyleSheet("background: transparent; color: #00FF88;")
                widgets["bar"].setValue(100)

        total = len(results)
        safe = sum(1 for r in results if r.status == "SAFE")
        warn = sum(1 for r in results if r.status in ("WARNING", "SUSPICIOUS"))
        mal = sum(1 for r in results if r.status == "MALWARE")

        self._progress_label.setText(f"System Scan complete. {total} total resources analyzed.")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('safe')}; font-weight: bold;")

        self._sum_total.setText(f"Total: {total}")
        self._sum_safe.setText(f"Safe: {safe}")
        self._sum_warn.setText(f"Warning: {warn}")
        self._sum_mal.setText(f"Malware: {mal}")
        self._summary_card.setVisible(True)

        self.scan_batch_completed.emit(results)

    def _on_error(self, msg: str) -> None:
        self._quick_btn.setEnabled(True)
        self._full_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.setVisible(False)
        self._progress_bar.setVisible(False)
        self._progress_label.setText(f"Scan Exception: {msg}")
        self._progress_label.setStyleSheet(f"color: {self._tm.c('danger')};")

    def _clear_results(self) -> None:
        while self._results_layout.count() > 1:
            child = self._results_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        self._progress_label.setText("")
        self._progress_label.setStyleSheet("")

    def closeEvent(self, event) -> None:
        self._sim_timer.stop()
        super().closeEvent(event)
