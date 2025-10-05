"""
The bottom pane, showing the raw hexadecimal and ASCII representation of the packet.
"""
from PyQt6.QtWidgets import QWidget, QTextEdit, QHBoxLayout
from PyQt6.QtGui import QFont

def format_hexdump(data: bytes) -> (str, str):
    """Generates formatted hex and ASCII strings from raw bytes."""
    hex_lines = []
    ascii_lines = []
    
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        
        # Hex part
        hex_chunk = ' '.join(f'{b:02x}' for b in chunk)
        hex_lines.append(f'{i:08x}: {hex_chunk:<48}') # Pad to align columns
        
        # ASCII part
        ascii_chunk = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
        ascii_lines.append(ascii_chunk)
        
    return '\n'.join(hex_lines), '\n'.join(ascii_lines)

class PacketBytesView(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Use a monospace font for proper alignment
        font = QFont("Courier New", 10)

        self.hex_view = QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(font)
        self.hex_view.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)

        self.ascii_view = QTextEdit()
        self.ascii_view.setReadOnly(True)
        self.ascii_view.setFont(font)
        self.ascii_view.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)

        layout.addWidget(self.hex_view)
        layout.addWidget(self.ascii_view)
        
        # Basic synchronization of scrollbars
        self.hex_view.verticalScrollBar().valueChanged.connect(self.ascii_view.verticalScrollBar().setValue)
        self.ascii_view.verticalScrollBar().valueChanged.connect(self.hex_view.verticalScrollBar().setValue)

    def update_bytes(self, packet_data: dict):
        raw_data = packet_data.get("raw")
        if raw_data:
            hex_str, ascii_str = format_hexdump(raw_data)
            self.hex_view.setText(hex_str)
            self.ascii_view.setText(ascii_str)
        else:
            self.clear_bytes()
            
    def clear_bytes(self):
        self.hex_view.clear()
        self.ascii_view.clear()