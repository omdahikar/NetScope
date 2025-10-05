"""
A dialog window to display the reassembled TCP stream content.
"""
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QTextEdit, QDialogButtonBox
from PyQt6.QtGui import QFont

class StreamDialog(QDialog):
    def __init__(self, client_data, server_data, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Follow TCP Stream")
        self.setGeometry(150, 150, 900, 600)

        layout = QVBoxLayout(self)
        
        self.text_edit = QTextEdit()
        self.text_edit.setReadOnly(True)
        self.text_edit.setFont(QFont("Courier New", 10))
        
        # Try to decode data as text, replacing errors
        client_text = client_data.decode('utf-8', errors='replace')
        server_text = server_data.decode('utf-8', errors='replace')

        # Use rich text to color the client and server conversation
        self.text_edit.setHtml(
            f"<pre style='white-space: pre-wrap; word-wrap: break-word;'><font color='red'>{client_text}</font></pre>"
            f"<hr>"
            f"<pre style='white-space: pre-wrap; word-wrap: break-word;'><font color='blue'>{server_text}</font></pre>"
        )

        layout.addWidget(self.text_edit)

        # Add an OK button
        button_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        button_box.accepted.connect(self.accept)
        layout.addWidget(button_box)