import os
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QDragEnterEvent, QDropEvent
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QFileDialog, QScrollArea, QSizePolicy, QProgressBar
)

from engine.sandbox import SandboxAnalyzer, SandboxReport, SandboxWorker
from ui.styles import get_theme
from ui.widgets.glass_cards import GlassCard

class SandboxDragDropFrame(GlassCard):
    file_dropped = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setObjectName("card")
        self.setMinimumHeight(180)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(10)
        
        self.icon_label = QLabel("🛡️")
        self.icon_label.setFont(QFont("Inter", 40))
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.icon_label)

        self.text_label = QLabel("Drag & Drop File for Static Sandbox Analysis")
        self.text_label.setFont(QFont("Inter", 14, QFont.Weight.Bold))
        self.text_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.text_label)

        self.sub_label = QLabel("Executable files are safely analyzed without execution")
        self.sub_label.setProperty("class", "caption")
        self.sub_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.sub_label)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet("background-color: rgba(79, 140, 255, 0.15); border: 2px dashed #00D4FF; border-radius: 20px;")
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
                self.file_dropped.emit(path)

    def mousePressEvent(self, event):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select File for Sandbox Analysis",
            "",
            "Executable Files (*.exe *.dll *.scr *.sys *.com);;All Files (*.*)"
        )
        if path:
            self.file_dropped.emit(path)


class BehaviorCard(QFrame):
    def __init__(self, category: str, detail: str, severity: str, parent=None):
        super().__init__(parent)
        self.setObjectName("result_card")
        self.setStyleSheet("background-color: rgba(20, 30, 60, 0.6); border-radius: 12px; border: 1px solid rgba(79, 140, 255, 0.15);")
        tm = get_theme()
        color = tm.severity_color(severity)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        bar = QFrame()
        bar.setFixedWidth(4)
        bar.setStyleSheet(f"background-color: {color}; border-top-left-radius: 12px; border-bottom-left-radius: 12px;")
        layout.addWidget(bar)

        content = QVBoxLayout()
        content.setContentsMargins(14, 10, 14, 10)
        content.setSpacing(4)

        row = QHBoxLayout()
        cat_label = QLabel(category)
        cat_label.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        cat_label.setStyleSheet("background: transparent; color: white;")
        row.addWidget(cat_label)
        row.addStretch()

        badge = QLabel(f"  {severity.upper()}  ")
        badge.setStyleSheet(
            f"background-color: {color}; color: #050B18; border-radius: 6px; "
            f"padding: 2px 10px; font-size: 10px; font-weight: 800;"
        )
        row.addWidget(badge)
        content.addLayout(row)

        det_label = QLabel(detail)
        det_label.setStyleSheet(f"color: {tm.c('text_secondary')}; font-size: 11px; background: transparent;")
        det_label.setWordWrap(True)
        content.addWidget(det_label)

        layout.addLayout(content, 1)
        self.setMinimumHeight(56)


class SandboxViewPage(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._analyzer = SandboxAnalyzer()
        self._selected_file: str | None = None
        self._thread: QThread | None = None
        self._worker: SandboxWorker | None = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(24)

        # Header
        title = QLabel("Sandbox Sandbox")
        title.setObjectName("sandbox_title")
        title.setText("Virtual Sandbox")
        title.setProperty("class", "heading")
        layout.addWidget(title)

        subtitle = QLabel("Analyze suspicious applications inside an isolated static virtual environment to map binary dependencies and anomalies.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        # Drag and Drop File Picker
        self._drop_zone = SandboxDragDropFrame()
        self._drop_zone.file_dropped.connect(self._on_file_selected)
        layout.addWidget(self._drop_zone)

        # Selected File label
        self._file_label = QLabel("No File Selected")
        self._file_label.setFont(QFont("Inter", 12))
        self._file_label.setStyleSheet("color: #00D4FF; font-weight: bold;")
        self._file_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._file_label)

        # Execute Button
        self._analyze_btn = QPushButton("RUN SANDBOX VIRTUALIZATION")
        self._analyze_btn.setProperty("class", "primary")
        self._analyze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._analyze_btn.setFixedHeight(50)
        self._analyze_btn.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        self._analyze_btn.setEnabled(False)
        self._analyze_btn.clicked.connect(self._start_analysis)
        layout.addWidget(self._analyze_btn)

        # Status & Progress indicators
        self._status_label = QLabel("")
        self._status_label.setFont(QFont("Inter", 12))
        self._status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_label.setStyleSheet(f"color: {self._tm.c('text_muted')};")
        layout.addWidget(self._status_label)

        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.setVisible(False)
        layout.addWidget(self._progress_bar)

        # Scrolling report view
        self._scroll_report = QScrollArea()
        self._scroll_report.setWidgetResizable(True)
        self._scroll_report.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_report.setMinimumHeight(300)

        self._report_widget = QWidget()
        self._report_layout = QVBoxLayout(self._report_widget)
        self._report_layout.setContentsMargins(0, 0, 0, 0)
        self._report_layout.setSpacing(16)
        self._report_layout.addStretch()

        self._scroll_report.setWidget(self._report_widget)
        layout.addWidget(self._scroll_report)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _on_file_selected(self, path: str) -> None:
        self._selected_file = path
        fname = path.split("/")[-1].split("\\")[-1]
        self._file_label.setText(f"Target Binary: {fname}")
        self._drop_zone.text_label.setText("Binary Loaded Successfully")
        self._drop_zone.icon_label.setText("✅")
        self._analyze_btn.setEnabled(True)

    def _start_analysis(self) -> None:
        if not self._selected_file:
            return

        self._clear_report()
        self._analyze_btn.setEnabled(False)
        self._progress_bar.setVisible(True)
        self._progress_bar.setValue(50)
        self._status_label.setText("Spawning virtual environment. Reading static headers...")
        self._status_label.setStyleSheet(f"color: {self._tm.c('accent')}; font-weight: bold;")

        self._thread = QThread()
        self._worker = SandboxWorker(self._analyzer, self._selected_file)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_done)
        self._worker.error.connect(self._on_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _on_done(self, report: SandboxReport) -> None:
        self._analyze_btn.setEnabled(True)
        self._progress_bar.setVisible(False)

        color = self._tm.risk_level_color(report.risk_level)
        self._status_label.setText(
            f"Static Analysis Complete — Risk Level: {report.risk_level} ({report.risk_score:.0%})"
        )
        self._status_label.setStyleSheet(f"color: {color}; font-weight: bold; font-size: 14px;")

        self._render_report(report)

    def _on_error(self, msg: str) -> None:
        self._analyze_btn.setEnabled(True)
        self._progress_bar.setVisible(False)
        self._status_label.setText(f"Sandbox Error: {msg}")
        self._status_label.setStyleSheet(f"color: {self._tm.c('danger')};")

    def _render_report(self, report: SandboxReport) -> None:
        layout = self._report_layout
        idx = 0

        # Risk Score Hero Card
        risk_card = QFrame()
        risk_card.setObjectName("card")
        risk_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 16px; border: 1px solid rgba(79, 140, 255, 0.25);")
        rc_layout = QVBoxLayout(risk_card)
        rc_layout.setContentsMargins(20, 16, 20, 16)
        rc_layout.setSpacing(10)

        color = self._tm.risk_level_color(report.risk_level)

        risk_row = QHBoxLayout()
        risk_icon = QLabel("📊")
        risk_icon.setFont(QFont("Inter", 24))
        risk_icon.setStyleSheet("background: transparent;")
        risk_row.addWidget(risk_icon)

        risk_text = QLabel(f"Risk Score Assessment: {report.risk_score:.0%}")
        risk_text.setFont(QFont("Inter", 16, QFont.Weight.Bold))
        risk_text.setStyleSheet(f"color: {color}; background: transparent;")
        risk_row.addWidget(risk_text)
        risk_row.addStretch()

        level_badge = QLabel(f"  {report.risk_level}  ")
        level_badge.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        level_badge.setStyleSheet(
            f"background-color: {color}; color: #050B18; border-radius: 6px; "
            f"padding: 4px 14px;"
        )
        risk_row.addWidget(level_badge)
        rc_layout.addLayout(risk_row)

        info_text = (
            f"File: {report.file_name}  |  "
            f"Size: {report.file_size:,} bytes  |  "
            f"PE Formatted: {'Yes' if report.is_pe else 'No'}  |  "
            f"Computation Time: {report.analysis_time:.2f}s"
        )
        info = QLabel(info_text)
        info.setStyleSheet(f"color: {self._tm.c('text_secondary')}; font-size: 11px; background: transparent;")
        rc_layout.addWidget(info)

        layout.insertWidget(idx, risk_card)
        idx += 1

        # Severity Grid
        sevs = report.severity_counts
        if any(v > 0 for v in sevs.values()):
            sev_card = QFrame()
            sev_card.setObjectName("card")
            sev_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.45); border-radius: 12px;")
            sc_layout = QHBoxLayout(sev_card)
            sc_layout.setContentsMargins(16, 12, 16, 12)
            sc_layout.setSpacing(24)

            for sev_name, sev_count in sevs.items():
                sev_color = self._tm.severity_color(sev_name)
                lbl = QLabel(f"{sev_name.upper()}: {sev_count}")
                lbl.setFont(QFont("Inter", 11, QFont.Weight.Bold))
                lbl.setStyleSheet(f"color: {sev_color}; background: transparent;")
                sc_layout.addWidget(lbl)

            sc_layout.addStretch()
            layout.insertWidget(idx, sev_card)
            idx += 1

        # Behaviors Timeline
        if report.behaviors:
            beh_title = QLabel(f"BEHAVIORAL DETECTED EVENTS ({len(report.behaviors)})")
            beh_title.setFont(QFont("Inter", 12, QFont.Weight.Bold))
            beh_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
            layout.insertWidget(idx, beh_title)
            idx += 1

            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            sorted_behaviors = sorted(
                report.behaviors,
                key=lambda b: sev_order.get(b.severity, 4),
            )

            for bflag in sorted_behaviors:
                card = BehaviorCard(bflag.category, bflag.detail, bflag.severity)
                layout.insertWidget(idx, card)
                idx += 1
        else:
            safe_label = QLabel("No abnormal API triggers or behaviors mapped in static code.")
            safe_label.setFont(QFont("Inter", 13, QFont.Weight.Bold))
            safe_label.setStyleSheet(f"color: {self._tm.c('safe')}; padding: 20px;")
            safe_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.insertWidget(idx, safe_label)
            idx += 1

        # Section Entropy Visualizer
        if report.sections:
            sec_title = QLabel(f"PORTABLE EXECUTABLE STRUCTURE SECTIONS ({len(report.sections)})")
            sec_title.setFont(QFont("Inter", 12, QFont.Weight.Bold))
            sec_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
            layout.insertWidget(idx, sec_title)
            idx += 1

            for sec in report.sections:
                ent = sec["entropy"]
                ent_color = self._tm.c("danger") if ent > 7.0 else self._tm.c("warning") if ent > 6.5 else self._tm.c("safe")
                
                sec_frame = QFrame()
                sec_frame.setObjectName("result_card")
                sec_frame.setStyleSheet("background-color: rgba(20, 30, 60, 0.45); border-radius: 12px; border: 1px solid rgba(79, 140, 255, 0.1);")
                sl = QHBoxLayout(sec_frame)
                sl.setContentsMargins(16, 12, 16, 12)
                sl.setSpacing(20)

                n = QLabel(sec["name"])
                n.setFont(QFont("Cascadia Code", 12, QFont.Weight.Bold))
                n.setStyleSheet("background: transparent; color: white;")
                sl.addWidget(n)

                e = QLabel(f"Entropy: {ent:.3f}")
                e.setStyleSheet(f"color: {ent_color}; font-size: 11px; font-weight: bold; background: transparent;")
                sl.addWidget(e)

                # Entropy visual bar
                entropy_bar = QProgressBar()
                entropy_bar.setRange(0, 8000) # entropy is 0 to 8
                entropy_bar.setValue(int(ent * 1000))
                entropy_bar.setFixedWidth(120)
                entropy_bar.setStyleSheet(f"QProgressBar {{ background-color: rgba(10, 15, 30, 0.6); min-height: 8px; max-height: 8px; border-radius: 4px; }} QProgressBar::chunk {{ background-color: {ent_color}; border-radius: 4px; }}")
                sl.addWidget(entropy_bar)

                s = QLabel(f"Size: {sec['size']:,} B")
                s.setStyleSheet(f"color: {self._tm.c('text_secondary')}; font-size: 11px; background: transparent;")
                sl.addWidget(s)

                sl.addStretch()
                layout.insertWidget(idx, sec_frame)
                idx += 1

        # API Imports cloud
        if report.imported_apis:
            api_title = QLabel(f"IMPORTED DLL SYMBOLS ({len(report.imported_apis)})")
            api_title.setFont(QFont("Inter", 12, QFont.Weight.Bold))
            api_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
            layout.insertWidget(idx, api_title)
            idx += 1

            api_panel = QFrame()
            api_panel.setStyleSheet("background-color: rgba(10, 15, 30, 0.65); border: 1px solid rgba(79, 140, 255, 0.15); border-radius: 12px; padding: 12px;")
            api_box = QVBoxLayout(api_panel)
            
            api_text = ",  ".join(report.imported_apis[:80])
            if len(report.imported_apis) > 80:
                api_text += f" ... (+{len(report.imported_apis) - 80} more)"
            
            api_label = QLabel(api_text)
            api_label.setWordWrap(True)
            api_label.setFont(QFont("Cascadia Code", 10))
            api_label.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent; line-height: 14px;")
            api_box.addWidget(api_label)

            layout.insertWidget(idx, api_panel)
            idx += 1

    def _clear_report(self) -> None:
        while self._report_layout.count() > 1:
            child = self._report_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
