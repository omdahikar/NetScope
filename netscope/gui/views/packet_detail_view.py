"""
The middle pane, showing a hierarchical tree view of the selected packet's layers.
"""
from PyQt6.QtWidgets import QTreeWidget, QTreeWidgetItem

class PacketDetailView(QTreeWidget):
    def __init__(self):
        super().__init__()
        self.setHeaderLabels(["Field", "Value"])
        self.setColumnCount(2)

    def update_details(self, packet_data: dict):
        self.clear()
        if not packet_data or "layers" not in packet_data:
            return

        for layer in packet_data["layers"]:
            layer_item = QTreeWidgetItem(self, [layer.get("name", "Unknown Layer")])
            if "fields" in layer and isinstance(layer["fields"], dict):
                for field, value in layer["fields"].items():
                    field_item = QTreeWidgetItem(layer_item, [str(field), str(value)])
                    layer_item.addChild(field_item)
        
        self.expandAll()
        self.resizeColumnToContents(0)

    def clear_details(self):
        self.clear()