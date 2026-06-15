from PyQt6.QtCore import Qt, QPoint
from PyQt6.QtGui import QMouseEvent, QFont
from PyQt6.QtWidgets import QWidget, QHBoxLayout, QLabel, QPushButton, QSpacerItem, QSizePolicy, QLineEdit, QFrame

class CustomTitleBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("title_bar")
        self.setFixedHeight(64)
        self.parent = parent
        self.drag_position = QPoint()

        self._setup_ui()

    def _setup_ui(self):
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 0, 12, 0)
        layout.setSpacing(16)

        # Title
        self.title_label = QLabel("Livware Security")
        self.title_label.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        self.title_label.setStyleSheet("color: #FFFFFF;")
        layout.addWidget(self.title_label)

        layout.addSpacing(20)

        # Search bar
        self.search_bar = QLineEdit()
        self.search_bar.setPlaceholderText("Search features, settings, or logs...")
        self.search_bar.setFixedWidth(280)
        self.search_bar.setFixedHeight(36)
        layout.addWidget(self.search_bar)

        # Spacer
        layout.addSpacerItem(QSpacerItem(0, 0, QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum))

        # Badges
        self.protection_badge = QLabel("🛡️ SYSTEM PROTECTED")
        self.protection_badge.setObjectName("title_badge")
        self.protection_badge.setFixedSize(160, 36)
        self.protection_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.protection_badge.setStyleSheet("""
            QLabel {
                background-color: rgba(79, 140, 255, 0.1); 
                color: #4F8CFF; 
                border: 1px solid rgba(79, 140, 255, 0.25);
                border-radius: 8px; 
                font-size: 11px; 
                font-weight: bold;
                letter-spacing: 0.5px;
            }
        """)
        layout.addWidget(self.protection_badge)

        self.threat_counter = QLabel("🔴 0 THREATS")
        self.threat_counter.setObjectName("title_badge")
        self.threat_counter.setFixedSize(110, 36)
        self.threat_counter.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.threat_counter.setStyleSheet("""
            QLabel {
                background-color: rgba(255, 90, 90, 0.1); 
                color: #FF5A5A; 
                border: 1px solid rgba(255, 90, 90, 0.25);
                border-radius: 8px; 
                font-size: 11px; 
                font-weight: bold;
                letter-spacing: 0.5px;
            }
        """)
        layout.addWidget(self.threat_counter)

        # Profile / Notifications
        self.notif_btn = QPushButton("🔔")
        self.notif_btn.setObjectName("title_bar_btn")
        self.notif_btn.setFixedSize(36, 36)
        layout.addWidget(self.notif_btn)

        self.profile_btn = QPushButton("👤 Admin")
        self.profile_btn.setObjectName("title_bar_btn")
        self.profile_btn.setFixedSize(80, 36)
        layout.addWidget(self.profile_btn)

        # Divider
        div = QFrame()
        div.setFrameShape(QFrame.Shape.VLine)
        div.setFixedSize(2, 24)
        div.setStyleSheet("background-color: rgba(79, 140, 255, 0.2); border: none;")
        layout.addWidget(div, 0, Qt.AlignmentFlag.AlignVCenter)

        # Window Buttons
        self.min_btn = QPushButton("─")
        self.min_btn.setObjectName("window_min_btn")
        self.min_btn.setFixedSize(36, 36)
        self.min_btn.clicked.connect(self._minimize_window)
        layout.addWidget(self.min_btn)

        self.max_btn = QPushButton("☐")
        self.max_btn.setObjectName("window_max_btn")
        self.max_btn.setFixedSize(36, 36)
        self.max_btn.clicked.connect(self._maximize_window)
        layout.addWidget(self.max_btn)

        self.close_btn = QPushButton("✕")
        self.close_btn.setObjectName("window_close_btn")
        self.close_btn.setFixedSize(36, 36)
        self.close_btn.clicked.connect(self._close_window)
        layout.addWidget(self.close_btn)

    def _minimize_window(self):
        if self.parent:
            self.parent.showMinimized()

    def _maximize_window(self):
        if self.parent:
            if self.parent.isMaximized():
                self.parent.showNormal()
                self.max_btn.setText("☐")
            else:
                self.parent.showMaximized()
                self.max_btn.setText("🗗")

    def _close_window(self):
        if self.parent:
            self.parent.close()

    def mousePressEvent(self, event: QMouseEvent):
        if event.button() == Qt.MouseButton.LeftButton:
            self.drag_position = event.globalPosition().toPoint() - self.parent.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event: QMouseEvent):
        if event.buttons() == Qt.MouseButton.LeftButton:
            self.parent.move(event.globalPosition().toPoint() - self.drag_position)
            event.accept()
