"""
Defines the main window of the NetScope application.
This is the final consolidated version with all features.
"""
from PyQt6.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QToolBar, QSplitter,
                             QComboBox, QLabel, QFileDialog, QLineEdit, QCompleter,
                             QDockWidget, QMessageBox)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QAction
from scapy.config import conf
from scapy.all import TCP, IP, ARP

from netscope.core.capture import CaptureThread
from netscope.core.parser import parse_packet
from netscope.core.device_manager import DeviceManager
from netscope.core.pcap_manager import save_capture, load_capture
from netscope.core.filter import compile_filter
from netscope.core.geoip import geoip_lookup

from netscope.gui.stream_dialog import StreamDialog
from netscope.gui.graph_window import GraphWindow
from netscope.gui.map_window import MapWindow
from netscope.gui.views.packet_list_view import PacketListView
from netscope.gui.views.packet_detail_view import PacketDetailView
from netscope.gui.views.packet_bytes_view import PacketBytesView
from netscope.gui.views.device_list_view import DeviceListView

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NetScope - Network Analyzer")
        self.setGeometry(100, 100, 1200, 800)

        self.capture_thread = None
        self.filter_function = lambda packet: True
        self.device_manager = DeviceManager()

        self.graph_window = None
        self.map_window = None
        self.mapped_ips = set()
        self.mapped_edges = set()

        self.create_toolbar()
        self.setup_central_widget()
        self.setup_device_list_dock()
        self.create_menubar()
        self.connect_signals()

    def setup_central_widget(self):
        self.packet_list_view = PacketListView(parent=self)
        self.packet_detail_view = PacketDetailView()
        self.packet_bytes_view = PacketBytesView()
        v_splitter = QSplitter(Qt.Orientation.Vertical)
        h_splitter = QSplitter(Qt.Orientation.Horizontal)
        h_splitter.addWidget(self.packet_detail_view)
        h_splitter.addWidget(self.packet_bytes_view)
        v_splitter.addWidget(self.packet_list_view)
        v_splitter.addWidget(h_splitter)
        self.setCentralWidget(v_splitter)

    def setup_device_list_dock(self):
        self.device_dock = QDockWidget("Network Devices", self)
        self.device_list_view = DeviceListView()
        self.device_dock.setWidget(self.device_list_view)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, self.device_dock)

    def connect_signals(self):
        self.packet_list_view.selectionModel().selectionChanged.connect(self.on_packet_selected)
        self.packet_list_view.follow_stream_requested.connect(self.handle_follow_stream)
        self.device_manager.device_updated.connect(self.device_list_view.update_device)
        self.device_manager.new_device_alert.connect(self.show_new_device_notification)
        self.device_list_view.device_trusted.connect(self.device_manager.trust_device)

    def create_menubar(self):
        menubar = self.menuBar()
        view_menu = menubar.addMenu("View")
        view_menu.addAction(self.device_dock.toggleViewAction())
        view_menu.addSeparator()
        show_map_action = QAction("Show GeoIP Map", self)
        show_map_action.triggered.connect(self.show_map)
        view_menu.addAction(show_map_action)
        tools_menu = menubar.addMenu("Tools")
        show_graph_action = QAction("Show I/O Graph", self)
        show_graph_action.triggered.connect(self.show_graph)
        tools_menu.addAction(show_graph_action)

    def create_toolbar(self):
        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)
        toolbar.addWidget(QLabel(" Interface: "))
        self.iface_combo = QComboBox()
        self.populate_interfaces()
        toolbar.addWidget(self.iface_combo)
        self.start_action = QAction("Start", self)
        self.start_action.triggered.connect(self.start_capture)
        toolbar.addAction(self.start_action)
        self.stop_action = QAction("Stop", self)
        self.stop_action.triggered.connect(self.stop_capture)
        self.stop_action.setEnabled(False)
        toolbar.addAction(self.stop_action)
        # (Other toolbar actions...)
        clear_action = QAction("Clear", self)
        clear_action.triggered.connect(self.clear_capture)
        toolbar.addAction(clear_action)
        save_action = QAction("Save", self)
        save_action.triggered.connect(self.save_capture_dialog)
        toolbar.addAction(save_action)
        load_action = QAction("Load", self)
        load_action.triggered.connect(self.load_capture_dialog)
        toolbar.addAction(load_action)
        toolbar.addSeparator()
        toolbar.addWidget(QLabel(" Filter: "))
        self.filter_bar = QLineEdit()
        self.filter_bar.setPlaceholderText("e.g., ip.addr == 8.8.8.8")
        filter_suggestions = [ "tcp", "udp", "arp", "icmp", "http", "dns", "ip.addr == ", "ip.src == ", "ip.dst == " ]
        completer = QCompleter(filter_suggestions, self)
        self.filter_bar.setCompleter(completer)
        self.filter_bar.returnPressed.connect(self.apply_filter)
        toolbar.addWidget(self.filter_bar)
        
    def populate_interfaces(self):
        self.iface_combo.clear()
        for iface in conf.ifaces.values():
            if iface.ip and iface.ip != '127.0.0.1':
                self.iface_combo.addItem(iface.description, iface.name)

    def show_new_device_notification(self, mac, ip):
        QMessageBox.warning(self, "New Device Detected", f"A new device has appeared on your network.\n\nMAC: {mac}\nIP: {ip}")

    def add_packet_batch(self, packet_batch: list):
        processed_packets = []
        for raw_packet in packet_batch:
            self.device_manager.process_packet(raw_packet)
            parsed_data = parse_packet(raw_packet)
            if parsed_data:
                processed_packets.append((raw_packet, parsed_data))
        
        if processed_packets:
            self.packet_list_view.add_packet_batch(processed_packets)
            if self.graph_window and self.graph_window.isVisible():
                self.graph_window.add_packets(processed_packets)
            if self.map_window and self.map_window.isVisible():
                self._plot_packets_on_map(processed_packets)

    def _plot_packets_on_map(self, packet_list):
        if not (self.map_window and self.map_window.isVisible()):
            return
        mode = self.map_window.mode_combo.currentText()
        for _, parsed_data in packet_list:
            summary = parsed_data.get('summary', {})
            src_ip = summary.get('source')
            dst_ip = summary.get('destination')

            checks = []
            if mode == "Destinations Only":
                checks = [(dst_ip, "dst")]
            elif mode == "Sources Only":
                checks = [(src_ip, "src")]
            else:
                checks = [(src_ip, "src"), (dst_ip, "dst")]

            src_loc = geoip_lookup.get_location(src_ip) if src_ip else None
            dst_loc = geoip_lookup.get_location(dst_ip) if dst_ip else None

            for ip, role in checks:
                if ip and ip not in self.mapped_ips:
                    location = src_loc if ip == src_ip else dst_loc
                    if location is None:
                        location = geoip_lookup.get_location(ip)
                    if location:
                        self.mapped_ips.add(ip)
                        role_label = "Source IP" if role == "src" else "Destination IP"
                        city = location.get('city') or 'Unknown'
                        country = location.get('country') or 'Unknown'
                        popup = f"<b>{ip}</b> ({role_label})<br>{city}, {country}"
                        self.map_window.add_marker(location['lat'], location['lon'], popup, role)

            if mode == "Both" and src_loc and dst_loc and src_ip != dst_ip:
                edge = (src_ip, dst_ip)
                if edge not in self.mapped_edges:
                    self.mapped_edges.add(edge)
                    self.map_window.add_connection(src_loc['lat'], src_loc['lon'], dst_loc['lat'], dst_loc['lon'])

    def clear_capture(self):
        self.packet_list_view.clear_packets()
        self.packet_detail_view.clear_details()
        self.packet_bytes_view.clear_bytes()
        self.mapped_ips.clear()
        self.mapped_edges.clear()
        if self.graph_window:
            self.graph_window.clear_graph()
        if self.map_window and self.map_window.isVisible():
            self.map_window.clear_map()
        self.device_list_view.clear_devices()
        self.device_manager.clear_session()

    def show_graph(self):
        if not self.graph_window or not self.graph_window.isVisible():
            self.graph_window = GraphWindow(self)
        self.graph_window.show()

    def show_map(self):
        if not self.map_window or not self.map_window.isVisible():
            self.map_window = MapWindow(self)
            self.map_window.mode_changed.connect(self.on_map_mode_changed)
            self.map_window.map_initialized.connect(self._replot_all_on_map)
        self.map_window.show()
        if self.map_window.map_ready:
            self._replot_all_on_map()

    def on_map_mode_changed(self):
        self.mapped_ips.clear()
        self.mapped_edges.clear()

    def _replot_all_on_map(self):
        self.mapped_ips.clear()
        self.mapped_edges.clear()
        if self.packet_list_view.all_packets:
            self._plot_packets_on_map(self.packet_list_view.all_packets)
    def handle_follow_stream(self, packet_index):
        # (Follow stream logic...)
        if not (0 <= packet_index < len(self.packet_list_view.all_packets)): return
        selected_raw_packet, _ = self.packet_list_view.all_packets[packet_index]
        if not (selected_raw_packet.haslayer(TCP) and selected_raw_packet.haslayer(IP)): return
        src_ip, dst_ip = selected_raw_packet[IP].src, selected_raw_packet[IP].dst
        src_port, dst_port = selected_raw_packet[TCP].sport, selected_raw_packet[TCP].dport
        stream_packets = [p for p, _ in self.packet_list_view.all_packets if p.haslayer(TCP) and p.haslayer(IP) and ((((p[IP].src == src_ip and p[IP].dst == dst_ip and p[TCP].sport == src_port and p[TCP].dport == dst_port)) or (p[IP].src == dst_ip and p[IP].dst == src_ip and p[TCP].sport == dst_port and p[TCP].dport == src_port)))]
        client_to_server = sorted([p for p in stream_packets if p[IP].src == src_ip], key=lambda p: p[TCP].seq)
        server_to_client = sorted([p for p in stream_packets if p[IP].src == dst_ip], key=lambda p: p[TCP].seq)
        client_payload = b"".join(bytes(p[TCP].payload) for p in client_to_server)
        server_payload = b"".join(bytes(p[TCP].payload) for p in server_to_client)
        dialog = StreamDialog(client_payload, server_payload, self)
        dialog.exec()

    def start_capture(self):
        selected_interface = self.iface_combo.currentData()
        if not selected_interface: return
        self.start_action.setEnabled(False)
        self.stop_action.setEnabled(True)
        self.iface_combo.setEnabled(False)
        self.clear_capture()
        self.capture_thread = CaptureThread(interface=selected_interface)
        self.capture_thread.packet_batch_captured.connect(self.add_packet_batch)
        self.capture_thread.start()

    def stop_capture(self):
        if self.capture_thread and self.capture_thread.isRunning():
            self.capture_thread.stop()
            self.capture_thread.wait()
        self.start_action.setEnabled(True)
        self.stop_action.setEnabled(False)
        self.iface_combo.setEnabled(True)

    def apply_filter(self):
        filter_text = self.filter_bar.text()
        self.filter_function = compile_filter(filter_text)
        self.packet_list_view.apply_filter(self.filter_function)

    def on_packet_selected(self, selected, deselected):
        try:
            selected_index = selected.indexes()[0]
            packet_data = self.packet_list_view.get_packet_data(selected_index)
            if packet_data:
                self.packet_detail_view.update_details(packet_data)
                self.packet_bytes_view.update_bytes(packet_data)
        except IndexError:
            self.packet_detail_view.clear_details()
            self.packet_bytes_view.clear_bytes()

    def save_capture_dialog(self):
        filepath, _ = QFileDialog.getSaveFileName(self, "Save Capture", "", "PCAP Files (*.pcap)")
        if filepath:
            packets_to_save = self.packet_list_view.get_all_raw_packets()
            save_capture(filepath, packets_to_save)

    def load_capture_dialog(self):
        self.stop_capture()
        filepath, _ = QFileDialog.getOpenFileName(self, "Load Capture", "", "PCAP Files (*.pcap)")
        if filepath:
            packets = load_capture(filepath)
            self.clear_capture()
            self.add_packet_batch(packets)
            self.apply_filter()

    def closeEvent(self, event):
        self.stop_capture()
        if self.map_window and self.map_window.isVisible(): self.map_window.close()
        if self.graph_window and self.graph_window.isVisible(): self.graph_window.close()
        event.accept()