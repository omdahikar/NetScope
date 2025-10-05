

"""
A dialog window to display a real-time GeoIP map of network traffic.
This version adds a user-selectable filter for mapping sources, destinations, or both.
"""
import folium
import os
from pathlib import Path
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QComboBox, QLabel
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtCore import QUrl, pyqtSlot, QTimer, pyqtSignal

class MapWindow(QDialog):
    # --- NEW: Signal to notify the main window when the mode changes ---
    mode_changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Live GeoIP Map")
        self.setGeometry(200, 200, 1000, 700)

        self.map_ready = False
        
        # Main layout
        layout = QVBoxLayout(self)
        
        # --- NEW: Create a horizontal layout for the filter controls ---
        controls_layout = QHBoxLayout()
        controls_layout.addWidget(QLabel("Map Filter:"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["Destinations Only", "Sources Only", "Both"])
        self.mode_combo.currentIndexChanged.connect(self.clear_map)
        controls_layout.addWidget(self.mode_combo)
        controls_layout.addStretch() # Pushes controls to the left
        layout.addLayout(controls_layout)

        self.web_view = QWebEngineView()
        layout.addWidget(self.web_view)

        self.initial_load_map()

    def initial_load_map(self):
        """Generates and loads the initial blank map."""
        try:
            js_path = os.path.abspath(os.path.join('netscope', 'gui', 'web_assets', 'leaflet.js'))
            css_path = os.path.abspath(os.path.join('netscope', 'gui', 'web_assets', 'leaflet.css'))
            with open(css_path, 'r', encoding='utf-8') as f: leaflet_css = f.read()
            with open(js_path, 'r', encoding='utf-8') as f: leaflet_js = f.read()
        except FileNotFoundError:
            self.web_view.setHtml("<h1>Error: Missing local map assets.</h1>")
            return

        self.map = folium.Map(location=[20, 0], zoom_start=2, tiles="CartoDB dark_matter")
        self.map_js_name = self.map.get_name()
        html_data = self.map.get_root().render()
        
        inline_css = f"<style>{leaflet_css}</style>"
        inline_js = f"<script>{leaflet_js}</script>"
        html_data = html_data.replace('<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css"/>', inline_css)
        html_data = html_data.replace('<script src="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js"></script>', inline_js)

        self.web_view.loadFinished.connect(self.on_load_finished)
        self.web_view.setHtml(html_data)

    # --- NEW: Method to clear and reload the map ---
    def clear_map(self):
        """Clears all markers by reloading the map and notifies the main window."""
        print("Map mode changed, clearing map...")
        self.map_ready = False
        self.initial_load_map()
        self.mode_changed.emit()

    @pyqtSlot(bool)
    def on_load_finished(self, success):
        if success:
            QTimer.singleShot(100, self.initialize_map)

    def initialize_map(self):
        self.map_ready = True
        # CSS for pulsing animation is injected here (code is the same as before)
        css_injection_js = "var style=document.createElement('style');style.type='text/css';style.innerHTML=`.css-icon{display:flex;justify-content:center;align-items:center;}.gps_ring{width:20px;height:20px;border-radius:50%;background:orange;border:3px solid #ffc107;animation:pulsate 2s ease-out infinite;}@keyframes pulsate{0%{transform:scale(0.1, 0.1);opacity:0.0;}50%{opacity:1.0;}100%{transform:scale(1.2, 1.2);opacity:0.0;}}`;document.getElementsByTagName('head')[0].appendChild(style);"
        self.web_view.page().runJavaScript(css_injection_js)

    @pyqtSlot(float, float, str)
    def add_marker(self, lat, lon, popup_text):
        if not self.map_ready:
            return
        popup_text = popup_text.replace("'", "\\'")
        js_code = f"var newMarker=L.marker([{lat},{lon}],{{icon:L.divIcon({{className:'css-icon',html:'<div class=\"gps_ring\"></div>'}})}}).addTo({self.map_js_name});newMarker.bindPopup('{popup_text}');"
        self.web_view.page().runJavaScript(js_code)

    def closeEvent(self, event):
        event.accept()