



# """
# The top pane of the UI, displaying a real-time list of captured packets.
# This version adds a sort method to the model to enable column sorting.
# """
# from PyQt6.QtWidgets import QTableView, QAbstractItemView
# from PyQt6.QtCore import QAbstractTableModel, Qt, QModelIndex

# class PacketTableModel(QAbstractTableModel):
#     def __init__(self, data, headers):
#         super().__init__()
#         self._data = data
#         self._headers = headers

#     def rowCount(self, parent=QModelIndex()):
#         return len(self._data)

#     def columnCount(self, parent=QModelIndex()):
#         return len(self._headers)

#     def data(self, index, role=Qt.ItemDataRole.DisplayRole):
#         if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
#             return None
        
#         row = index.row()
#         col = index.column()
#         key = self._headers[col].lower()
#         return self._data[row]["summary"].get(key, "")

#     def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
#         if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
#             return self._headers[section]
#         return None

#     def sort(self, column, order):
#         """Sorts the table."""
#         self.layoutAboutToBeChanged.emit()
        
#         header_key = self._headers[column].lower()
        
#         # Use a lambda function for sorting. Handle numeric sort for 'length'.
#         is_numeric = header_key == 'length'
        
#         try:
#             self._data.sort(
#                 key=lambda x: int(x['summary'].get(header_key, 0)) if is_numeric else x['summary'].get(header_key, ""),
#                 reverse=(order == Qt.SortOrder.DescendingOrder)
#             )
#         except Exception as e:
#             print(f"Error during sort: {e}") # Handle potential conversion errors
        
#         self.layoutChanged.emit()


# class PacketListView(QTableView):
#     def __init__(self, parent=None):
#         super().__init__(parent)
#         self.main_window = parent  # Store a direct reference to MainWindow
#         self._headers = ["Timestamp", "Source", "Destination", "Protocol", "Length", "Info"]
#         self.all_packets = []
#         self.displayed_packets = []
        
#         self.model = PacketTableModel(self.displayed_packets, self._headers)
#         self.setModel(self.model)

#         self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
#         self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
#         self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
#         self.verticalHeader().setVisible(False)
#         self.horizontalHeader().setStretchLastSection(True)
#         self.setSortingEnabled(True) # This will now work correctly

#     def add_packet_batch(self, processed_packets: list):
#         self.all_packets.extend(processed_packets)
#         filter_function = self.main_window.filter_function
        
#         packets_to_display = []
#         for raw_packet, parsed_data in processed_packets:
#             if filter_function(raw_packet):
#                 packets_to_display.append(parsed_data)
        
#         if packets_to_display:
#             self.model.beginInsertRows(QModelIndex(), len(self.displayed_packets), len(self.displayed_packets) + len(packets_to_display) - 1)
#             self.displayed_packets.extend(packets_to_display)
#             self.model.endInsertRows()

#     def apply_filter(self, filter_function):
#         self.model.beginResetModel()
#         self.displayed_packets.clear()
#         for raw_packet, parsed_data in self.all_packets:
#             if filter_function(raw_packet):
#                 self.displayed_packets.append(parsed_data)
#         self.model.endResetModel()

#     def get_packet_data(self, index: QModelIndex) -> dict | None:
#         if index.isValid() and 0 <= index.row() < len(self.displayed_packets):
#             return self.displayed_packets[index.row()]
#         return None
    
#     def get_all_raw_packets(self) -> list:
#         return [raw for raw, parsed in self.all_packets]
        
#     def clear_packets(self):
#         self.model.beginResetModel()
#         self.all_packets.clear()
#         self.displayed_packets.clear()
#         self.model.endResetModel()





















"""
The top pane of the UI, displaying a real-time list of captured packets.
This version adds a right-click context menu for "Follow TCP Stream".
"""
from PyQt6.QtWidgets import QTableView, QAbstractItemView, QMenu
from PyQt6.QtCore import QAbstractTableModel, Qt, QModelIndex, pyqtSignal
from PyQt6.QtGui import QAction

class PacketTableModel(QAbstractTableModel):
    def __init__(self, data, headers):
        super().__init__()
        self._data = data
        self._headers = headers

    def rowCount(self, parent=QModelIndex()):
        return len(self._data)

    def columnCount(self, parent=QModelIndex()):
        return len(self._headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
            return None
        row, col = index.row(), index.column()
        key = self._headers[col].lower()
        return self._data[row]["summary"].get(key, "")

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self._headers[section]
        return None

    def sort(self, column, order):
        self.layoutAboutToBeChanged.emit()
        header_key = self._headers[column].lower()
        is_numeric = header_key == 'length'
        try:
            self._data.sort(
                key=lambda x: int(x['summary'].get(header_key, 0)) if is_numeric else x['summary'].get(header_key, ""),
                reverse=(order == Qt.SortOrder.DescendingOrder)
            )
        except Exception as e:
            print(f"Error during sort: {e}")
        self.layoutChanged.emit()


class PacketListView(QTableView):
    follow_stream_requested = pyqtSignal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.main_window = parent
        self._headers = ["Timestamp", "Source", "Destination", "Protocol", "Length", "Info"]
        self.all_packets = []
        self.displayed_packets = []
        
        self.model = PacketTableModel(self.displayed_packets, self._headers)
        self.setModel(self.model)

        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setStretchLastSection(True)
        self.setSortingEnabled(True)

    def contextMenuEvent(self, event):
        menu = QMenu(self)
        index = self.indexAt(event.pos())
        if not index.isValid():
            return

        packet_data = self.get_packet_data(index)
        protocol = packet_data['summary'].get('protocol', '')
        
        if protocol in ["TCP", "HTTP", "HTTPS", "TLS"] or (
            self.get_raw_packet_for_displayed_index(index.row()) and
            self.get_raw_packet_for_displayed_index(index.row()).haslayer("TCP")
        ):
            follow_action = QAction("Follow TCP Stream", self)
            raw_packet_obj = self.get_raw_packet_for_displayed_index(index.row())
            if raw_packet_obj:
                master_index = next(
                    (i for i, (r, p) in enumerate(self.all_packets) if r is raw_packet_obj and p is packet_data),
                    None
                )
                if master_index is not None:
                    follow_action.triggered.connect(lambda: self.follow_stream_requested.emit(master_index))
                    menu.addAction(follow_action)
        menu.exec(event.globalPos())

    def get_raw_packet_for_displayed_index(self, displayed_row_index):
        if 0 <= displayed_row_index < len(self.displayed_packets):
            displayed_data = self.displayed_packets[displayed_row_index]
            # Find the corresponding raw packet from the master list
            for raw, parsed in self.all_packets:
                if parsed is displayed_data:
                    return raw
        return None

    def add_packet_batch(self, processed_packets: list):
        self.all_packets.extend(processed_packets)
        filter_function = self.main_window.filter_function
        packets_to_display = [parsed for raw, parsed in processed_packets if filter_function(raw)]
        if packets_to_display:
            self.model.beginInsertRows(QModelIndex(), len(self.displayed_packets), len(self.displayed_packets) + len(packets_to_display) - 1)
            self.displayed_packets.extend(packets_to_display)
            self.model.endInsertRows()

    def apply_filter(self, filter_function):
        self.model.beginResetModel()
        self.displayed_packets.clear()
        self.displayed_packets.extend([parsed for raw, parsed in self.all_packets if filter_function(raw)])
        self.model.endResetModel()

    def get_packet_data(self, index: QModelIndex) -> dict | None:
        if index.isValid() and 0 <= index.row() < len(self.displayed_packets):
            return self.displayed_packets[index.row()]
        return None
    
    def get_all_raw_packets(self) -> list:
        return [raw for raw, parsed in self.all_packets]
        
    def clear_packets(self):
        self.model.beginResetModel()
        self.all_packets.clear()
        self.displayed_packets.clear()
        self.model.endResetModel()