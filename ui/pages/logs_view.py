import os
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QLineEdit, QComboBox, QFrame, QScrollArea, QSizePolicy
)

from engine.scanner import ScanLogger
from ui.styles import get_theme
from ui.widgets.glass_cards import GlassCard

class TimelineLogCard(GlassCard):
    def __init__(self, entry: dict, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("result_card")
        self.setStyleSheet("background-color: rgba(20, 30, 60, 0.55); border-radius: 14px; border: 1px solid rgba(79, 140, 255, 0.15);")
        self._tm = get_theme()
        self._setup_ui(entry)

    def _setup_ui(self, entry: dict) -> None:
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Draw a left colored state bar matching log status
        status = entry.get("status", "SAFE").upper()
        color = self._tm.status_color(status)
        
        bar = QFrame()
        bar.setFixedWidth(4)
        bar.setStyleSheet(f"background-color: {color}; border-top-left-radius: 14px; border-bottom-left-radius: 14px;")
        layout.addWidget(bar)

        content = QVBoxLayout()
        content.setContentsMargins(16, 12, 16, 12)
        content.setSpacing(6)

        # Header Row: Filename, timestamp
        row1 = QHBoxLayout()
        name_lbl = QLabel(entry.get("name", "Unknown Resource"))
        name_lbl.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        name_lbl.setStyleSheet("background: transparent; color: white;")
        row1.addWidget(name_lbl)
        row1.addStretch()

        ts_lbl = QLabel(entry.get("timestamp", ""))
        ts_lbl.setFont(QFont("Inter", 11))
        ts_lbl.setStyleSheet(f"color: {self._tm.c('text_muted')}; background: transparent;")
        row1.addWidget(ts_lbl)
        content.addLayout(row1)

        # Second Row: Path representation
        path_lbl = QLabel(entry.get("path", ""))
        path_lbl.setFont(QFont("Cascadia Code", 10))
        path_lbl.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent;")
        path_lbl.setWordWrap(True)
        content.addWidget(path_lbl)

        # Metadata Row: status, risk score, engine source
        row3 = QHBoxLayout()
        row3.setSpacing(14)

        badge = QLabel(f"  {status}  ")
        badge.setStyleSheet(
            f"background-color: rgba({','.join([str(int(color[i:i+2], 16)) for i in (1, 3, 5)] if color.startswith('#') else ['0','212','255'])}, 0.2); "
            f"color: {color}; border: 1px solid {color}; border-radius: 6px; "
            f"padding: 2px 10px; font-size: 10px; font-weight: 800;"
        )
        row3.addWidget(badge)

        risk_val = entry.get("risk", "Risk: 0.00%")
        risk_lbl = QLabel(risk_val)
        risk_lbl.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        risk_lbl.setStyleSheet(f"color: {color}; background: transparent;")
        row3.addWidget(risk_lbl)

        src_val = entry.get("source", "Source: Engine")
        src_lbl = QLabel(src_val)
        src_lbl.setFont(QFont("Inter", 11))
        src_lbl.setStyleSheet(f"color: {self._tm.c('text_muted')}; background: transparent;")
        row3.addWidget(src_lbl)

        row3.addStretch()
        content.addLayout(row3)

        # Details summary
        details_val = entry.get("details", "")
        if details_val:
            det_lbl = QLabel(details_val)
            det_lbl.setFont(QFont("Inter", 11))
            det_lbl.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent;")
            det_lbl.setWordWrap(True)
            content.addWidget(det_lbl)

        layout.addLayout(content, 1)
        self.setMinimumHeight(84)


class LogsViewPage(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._parsed_logs = []
        self._setup_ui()

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(24)

        # Header Row
        title_row = QHBoxLayout()
        title = QLabel("Security Timeline")
        title.setProperty("class", "heading")
        title_row.addWidget(title)
        title_row.addStretch()

        # Refresh & Clear
        self._refresh_btn = QPushButton("REFRESH TIMELINE")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.setFixedHeight(40)
        self._refresh_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._refresh_btn.clicked.connect(self.refresh)
        title_row.addWidget(self._refresh_btn)

        self._clear_btn = QPushButton("CLEAR LOGS")
        self._clear_btn.setProperty("class", "danger")
        self._clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clear_btn.setFixedHeight(40)
        self._clear_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        self._clear_btn.clicked.connect(self._clear_logs)
        title_row.addWidget(self._clear_btn)

        layout.addLayout(title_row)

        subtitle = QLabel("Inspect real-time log triggers, heuristics tracking records, and threat mitigation actions.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        # Search & Filter Control Bar
        control_row = QHBoxLayout()
        control_row.setSpacing(14)

        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search timeline by file path or diagnostic details...")
        self._search_input.setFixedHeight(44)
        self._search_input.setFont(QFont("Inter", 12))
        self._search_input.textChanged.connect(self._apply_filters)
        control_row.addWidget(self._search_input, 3)

        self._filter = QComboBox()
        self._filter.addItems(["All Detections", "SAFE Only", "WARNING Only", "MALWARE Only", "SUSPICIOUS Only", "ERROR Only"])
        self._filter.setFixedHeight(44)
        self._filter.setFixedWidth(160)
        self._filter.currentTextChanged.connect(self._apply_filters)
        control_row.addWidget(self._filter, 1)

        layout.addLayout(control_row)

        # Entries count banner
        self._count_label = QLabel("0 timeline events indexed")
        self._count_label.setFont(QFont("Inter", 12))
        self._count_label.setStyleSheet("color: #00D4FF; font-weight: bold;")
        layout.addWidget(self._count_label)

        # Timeline entries scroll viewport
        self._scroll_timeline = QScrollArea()
        self._scroll_timeline.setWidgetResizable(True)
        self._scroll_timeline.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_timeline.setMinimumHeight(350)

        self._list_widget = QWidget()
        self._list_layout = QVBoxLayout(self._list_widget)
        self._list_layout.setContentsMargins(0, 0, 0, 0)
        self._list_layout.setSpacing(12)
        self._list_layout.addStretch()

        self._scroll_timeline.setWidget(self._list_widget)
        layout.addWidget(self._scroll_timeline)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def refresh(self) -> None:
        self._parsed_logs = []
        raw_logs = ScanLogger.read_logs()
        if raw_logs:
            lines = raw_logs.strip().split("\n")
            for line in lines:
                parsed = self._parse_log_line(line)
                if parsed:
                    self._parsed_logs.append(parsed)
        
        # Reverse to show most recent log entries first
        self._parsed_logs.reverse()
        self._apply_filters()

    def _parse_log_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line:
            return None
        
        parts = line.split(" | ")
        if len(parts) >= 6:
            ts = parts[0].strip("[]")
            path = parts[1]
            name = os.path.basename(path)
            status = parts[2]
            risk = parts[3]
            source = parts[4]
            details = " | ".join(parts[5:])
            return {
                "timestamp": ts,
                "path": path,
                "name": name,
                "status": status.upper(),
                "risk": risk,
                "source": source,
                "details": details,
                "raw": line
            }
        else:
            return {
                "timestamp": "",
                "path": "",
                "name": "Engine Notification",
                "status": "INFO",
                "risk": "Risk: 0.00%",
                "source": "System",
                "details": line,
                "raw": line
            }

    def _apply_filters(self, *args) -> None:
        # Clear existing items
        while self._list_layout.count() > 1:
            child = self._list_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

        search_query = self._search_input.text().strip().lower()
        filter_text = self._filter.currentText()
        
        target_status = ""
        if "SAFE" in filter_text:
            target_status = "SAFE"
        elif "WARNING" in filter_text:
            target_status = "WARNING"
        elif "MALWARE" in filter_text:
            target_status = "MALWARE"
        elif "SUSPICIOUS" in filter_text:
            target_status = "SUSPICIOUS"
        elif "ERROR" in filter_text:
            target_status = "ERROR"

        filtered_count = 0
        
        # Cap display at 100 recent entries to optimize layout performance
        display_limit = 100
        
        for entry in self._parsed_logs:
            # Check status filter
            if target_status and entry["status"] != target_status:
                continue
            
            # Check search filter
            if search_query:
                path_match = search_query in entry["path"].lower()
                name_match = search_query in entry["name"].lower()
                details_match = search_query in entry["details"].lower()
                if not (path_match or name_match or details_match):
                    continue
            
            filtered_count += 1
            if filtered_count <= display_limit:
                card = TimelineLogCard(entry)
                idx = self._list_layout.count() - 1
                self._list_layout.insertWidget(max(0, idx), card)

        self._count_label.setText(f"{filtered_count} event{'s' if filtered_count != 1 else ''} mapped")
        if filtered_count == 0:
            self._empty_label = QLabel("No events match current filter search nodes.")
            self._empty_label.setFont(QFont("Inter", 13, QFont.Weight.Bold))
            self._empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._empty_label.setStyleSheet(f"color: {self._tm.c('text_muted')}; padding: 60px;")
            self._list_layout.insertWidget(0, self._empty_label)

    def _clear_logs(self) -> None:
        ScanLogger.clear_logs()
        self._parsed_logs = []
        self._apply_filters()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()
