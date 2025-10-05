"""
A UI panel (QTreeWidget) for displaying discovered network devices.
"""
from PyQt6.QtWidgets import QTreeWidget, QTreeWidgetItem, QMenu
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor

class DeviceListView(QTreeWidget):
    device_trusted = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setHeaderLabels(["Status", "MAC Address", "IP Address"])
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self.show_context_menu)
        self.items = {}

    def update_device(self, device_info: dict):
        # --- DIAGNOSTIC PRINT STATEMENT 3 ---
        print(f"!!! DeviceListView: Updating UI for device {device_info['mac']}")
        
        mac = device_info['mac']
        ip = device_info['ip']
        status = device_info['status']

        if mac in self.items:
            item = self.items[mac]
            item.setText(0, status)
            item.setText(2, ip)
        else:
            item = QTreeWidgetItem(self, [status, mac, ip])
            self.items[mac] = item

        if status == "New":
            item.setForeground(0, QColor("orange"))
        else:
            item.setForeground(0, QColor("lightgreen"))

        for i in range(self.columnCount()):
            self.resizeColumnToContents(i)

    def show_context_menu(self, pos):
        item = self.itemAt(pos)
        if not item:
            return

        mac = item.text(1)
        status = item.text(0)

        menu = QMenu(self)
        if status == "New":
            trust_action = QAction(f"Trust Device ({mac})", self)
            trust_action.triggered.connect(lambda: self.device_trusted.emit(mac))
            menu.addAction(trust_action)
        
        menu.exec(self.viewport().mapToGlobal(pos))

    def clear_devices(self):
        self.clear()
        self.items.clear()