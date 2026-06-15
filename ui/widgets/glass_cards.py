from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QFrame

class GlassCard(QFrame):
    """
    A premium cyber glassmorphism card that uses clean QSS styling for border, 
    background gradients, and smooth interactivity without heavy GPU shadow composition.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("card")

    def enterEvent(self, event):
        super().enterEvent(event)

    def leaveEvent(self, event):
        super().leaveEvent(event)
