"""
A dialog window to display a real-time I/O graph of network traffic.
"""
from PyQt6.QtWidgets import QDialog, QVBoxLayout
from PyQt6.QtCore import QTimer
import pyqtgraph as pg
from collections import deque
import time

# This is the corrected class name
class GraphWindow(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Real-Time I/O Graph")
        self.setGeometry(200, 200, 800, 400)

        # Use a deque for efficient time-windowed data
        self.time_window = 30  # seconds
        self.packet_timestamps = deque()

        layout = QVBoxLayout(self)
        self.plot_widget = pg.PlotWidget()
        layout.addWidget(self.plot_widget)

        # Configure the plot
        self.plot_widget.setBackground('w')
        self.plot_widget.setLabel('left', 'Packets / Second')
        self.plot_widget.setLabel('bottom', 'Time (s) from start')
        self.plot_widget.showGrid(x=True, y=True)
        self.plot_data = self.plot_widget.plot(pen=pg.mkPen('b', width=2))

        # Data for plotting
        self.x_data = deque(maxlen=self.time_window)
        self.y_data = deque(maxlen=self.time_window)
        self.start_time = time.time()

        # Timer to update the graph periodically
        self.timer = QTimer(self)
        self.timer.setInterval(1000)  # Update every 1 second
        self.timer.timeout.connect(self.update_plot)
        self.timer.start()

    def add_packets(self, processed_packets: list):
        """Receives a list of new packet tuples (raw, parsed)."""
        current_time = time.time()
        for _, parsed_data in processed_packets:
            # We add the absolute timestamp for calculation purposes
            self.packet_timestamps.append(current_time)

    def update_plot(self):
        """Called every second to calculate packets/sec and update the graph."""
        current_time = time.time()
        
        # Count how many timestamps fall within the last second
        one_second_ago = current_time - 1
        packets_in_last_second = sum(1 for ts in self.packet_timestamps if ts > one_second_ago)

        # Remove old timestamps that are outside our 30-second view window
        while self.packet_timestamps and self.packet_timestamps[0] < current_time - self.time_window:
            self.packet_timestamps.popleft()

        # Add new data point to the graph
        time_elapsed = current_time - self.start_time
        self.x_data.append(time_elapsed)
        self.y_data.append(packets_in_last_second)
        
        # Prune data points that have scrolled off the left side of the graph
        while self.x_data and self.x_data[0] < time_elapsed - self.time_window:
            self.x_data.popleft()
            self.y_data.popleft()

        self.plot_data.setData(list(self.x_data), list(self.y_data))

    def clear_graph(self):
        """Resets the graph data for a new capture session."""
        self.packet_timestamps.clear()
        self.x_data.clear()
        self.y_data.clear()
        self.start_time = time.time()
        self.plot_data.setData([], [])

    def closeEvent(self, event):
        """Ensure the timer stops when the window is closed."""
        self.timer.stop()
        event.accept()