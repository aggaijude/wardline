from PyQt6.QtCore import Qt, QPropertyAnimation, QEasingCurve, QObject, QEvent
from PyQt6.QtWidgets import QGraphicsOpacityEffect, QWidget

class FadeAnimation(QObject):
    """
    Utility class to apply smooth fade-in/fade-out animations to any QWidget.
    """
    def __init__(self, widget: QWidget, duration: int = 300, parent=None):
        super().__init__(parent)
        self.widget = widget
        self.effect = QGraphicsOpacityEffect(self.widget)
        self.widget.setGraphicsEffect(self.effect)
        
        self.anim = QPropertyAnimation(self.effect, b"opacity")
        self.anim.setDuration(duration)
        self.anim.setEasingCurve(QEasingCurve.Type.InOutQuad)

    def fade_in(self):
        self.anim.stop()
        self.anim.setStartValue(self.effect.opacity())
        self.anim.setEndValue(1.0)
        self.anim.start()

    def fade_out(self, hide_on_finished=False):
        self.anim.stop()
        self.anim.setStartValue(self.effect.opacity())
        self.anim.setEndValue(0.0)
        if hide_on_finished:
            self.anim.finished.connect(lambda: self.widget.hide())
        self.anim.start()


class PulseAnimation(QObject):
    """
    Creates a continuous pulsing opacity animation (breathing effect) 
    useful for highlighting critical status widgets (e.g. Threat warnings).
    """
    def __init__(self, widget: QWidget, duration: int = 1000, min_opacity: float = 0.3, max_opacity: float = 1.0, parent=None):
        super().__init__(parent)
        self.widget = widget
        self.effect = QGraphicsOpacityEffect(self.widget)
        self.widget.setGraphicsEffect(self.effect)
        
        self.anim = QPropertyAnimation(self.effect, b"opacity")
        self.anim.setDuration(duration)
        self.anim.setStartValue(max_opacity)
        self.anim.setKeyValueAt(0.5, min_opacity)
        self.anim.setEndValue(max_opacity)
        self.anim.setLoopCount(-1)  # Infinite looping
        self.anim.setEasingCurve(QEasingCurve.Type.SineCurve)

    def start(self):
        self.anim.start()

    def stop(self):
        self.anim.stop()
        self.effect.setOpacity(1.0)
