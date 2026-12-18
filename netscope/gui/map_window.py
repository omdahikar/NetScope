"""
A dialog window to display a real-time GeoIP map of network traffic.
Supports filtering by Both (Source & Destination), Destinations Only, or Sources Only,
and queues markers until the map finishes loading.
"""
import folium
import os
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QComboBox, QLabel
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtCore import pyqtSlot, QTimer, pyqtSignal


class MapWindow(QDialog):
    mode_changed = pyqtSignal()
    map_initialized = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Live GeoIP Map")
        self.setGeometry(200, 200, 1000, 700)

        self.map_ready = False
        self._pending_js = []

        layout = QVBoxLayout(self)

        controls_layout = QHBoxLayout()
        controls_layout.addWidget(QLabel("Map Filter:"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["Both", "Destinations Only", "Sources Only"])
        self.mode_combo.currentIndexChanged.connect(self.clear_map)
        controls_layout.addWidget(self.mode_combo)
        controls_layout.addStretch()
        layout.addLayout(controls_layout)

        self.web_view = QWebEngineView()
        self.web_view.loadFinished.connect(self.on_load_finished)
        layout.addWidget(self.web_view)

        self.initial_load_map()

    def initial_load_map(self):
        """Generates and loads the initial blank map."""
        try:
            js_path = os.path.abspath(os.path.join('netscope', 'gui', 'web_assets', 'leaflet.js'))
            css_path = os.path.abspath(os.path.join('netscope', 'gui', 'web_assets', 'leaflet.css'))
            with open(css_path, 'r', encoding='utf-8') as f:
                leaflet_css = f.read()
            with open(js_path, 'r', encoding='utf-8') as f:
                leaflet_js = f.read()
        except FileNotFoundError:
            self.web_view.setHtml("<h1>Error: Missing local map assets.</h1>")
            return

        self.map = folium.Map(location=[20, 0], zoom_start=2, tiles="OpenStreetMap")
        self.map_js_name = self.map.get_name()
        html_data = self.map.get_root().render()

        inline_css = f"<style>{leaflet_css}</style>"
        inline_js = f"<script>{leaflet_js}</script>"
        html_data = html_data.replace(
            '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css"/>',
            inline_css,
        )
        html_data = html_data.replace(
            '<script src="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js"></script>',
            inline_js,
        )

        self.web_view.setHtml(html_data)

    def clear_map(self):
        """Clears all markers by reloading the map and notifies the main window."""
        self.map_ready = False
        self._pending_js.clear()
        self.initial_load_map()
        self.mode_changed.emit()

    @pyqtSlot(bool)
    def on_load_finished(self, success):
        if success:
            QTimer.singleShot(100, self.initialize_map)

    def initialize_map(self):
        self.map_ready = True
        css_injection_js = (
            "var style=document.createElement('style');style.type='text/css';"
            "style.innerHTML=`.leaflet-tile-pane{filter:invert(100%) hue-rotate(180deg) brightness(92%) contrast(92%) saturate(65%);}"
            ".css-icon{display:flex;justify-content:center;align-items:center;}"
            ".gps_ring{width:18px;height:18px;border-radius:50%;background:rgba(0,240,255,0.45);border:2px solid #00f0ff;animation:pulsate 2s ease-out infinite;}"
            ".gps_ring_src{background:rgba(59,130,246,0.45);border-color:#3b82f6;}"
            ".gps_ring_dst{background:rgba(245,158,11,0.45);border-color:#f59e0b;}"
            ".gps_ring_both{background:rgba(16,185,129,0.45);border-color:#10b981;}"
            "@keyframes pulsate{0%{transform:scale(0.6,0.6);opacity:0.4;}50%{opacity:1.0;}100%{transform:scale(1.25,1.25);opacity:0.4;}}`;"
            "document.getElementsByTagName('head')[0].appendChild(style);"
        )
        self.web_view.page().runJavaScript(css_injection_js)
        for js_code in self._pending_js:
            self.web_view.page().runJavaScript(js_code)
        self._pending_js.clear()
        self.map_initialized.emit()

    @pyqtSlot(float, float, str, str)
    def add_marker(self, lat, lon, popup_text, role="both"):
        popup_escaped = popup_text.replace("\\", "\\\\").replace("'", "\\'")
        ring_cls = {
            "src": "gps_ring gps_ring_src",
            "dst": "gps_ring gps_ring_dst",
            "both": "gps_ring gps_ring_both",
        }.get(role, "gps_ring")
        js_code = (
            f"var newMarker=L.marker([{lat},{lon}],{{icon:L.divIcon({{className:'css-icon',"
            f"html:'<div class=\"{ring_cls}\"></div>'}})}}).addTo({self.map_js_name});"
            f"newMarker.bindPopup('{popup_escaped}');"
        )
        if not self.map_ready:
            self._pending_js.append(js_code)
            return
        self.web_view.page().runJavaScript(js_code)

    def add_connection(self, src_lat, src_lon, dst_lat, dst_lon, color="#00f0ff"):
        js_code = (
            f"L.polyline([[{src_lat},{src_lon}],[{dst_lat},{dst_lon}]],"
            f"{{color:'{color}',weight:1.5,opacity:0.55,dashArray:'4,6'}}).addTo({self.map_js_name});"
        )
        if not self.map_ready:
            self._pending_js.append(js_code)
            return
        self.web_view.page().runJavaScript(js_code)

    def closeEvent(self, event):
        event.accept()
