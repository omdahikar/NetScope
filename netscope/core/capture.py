










"""
Handles the low-level packet capturing process in a dedicated thread using batching.
This version includes a timeout loop to ensure the stop button is always responsive.
"""
from PyQt6.QtCore import QThread, pyqtSignal
from scapy.all import sniff

class CaptureThread(QThread):
    """
    A dedicated QThread for sniffing packets that sends them to the GUI in batches.
    """
    # Signal now emits a LIST of raw Scapy packets
    packet_batch_captured = pyqtSignal(list)

    def __init__(self, interface: str, batch_size=50, parent=None):
        super().__init__(parent)
        self.interface = interface
        self.batch_size = batch_size
        self._is_running = True
        self.packet_buffer = []

    def run(self):
        """
        The main worker method of the thread.
        Loops the sniff command with a timeout to remain responsive to the stop signal.
        """
        while self._is_running:
            # The timeout is the key to making the stop button responsive.
            # The thread will wake up at least once per second to check the _is_running flag.
            sniff(
                iface=self.interface,
                prn=self.collect_packet,
                stop_filter=lambda p: not self._is_running,
                store=False,
                timeout=1
            )
            # After each sniff timeout, flush any packets that were collected
            self.flush_buffer()

    def collect_packet(self, packet):
        """
        Collects packets into a buffer. Flushes the buffer when full.
        """
        # This check is technically redundant because of stop_filter, but it's good practice.
        if self._is_running:
            self.packet_buffer.append(packet)
            if len(self.packet_buffer) >= self.batch_size:
                self.flush_buffer()

    def flush_buffer(self):
        """Emits the buffered packets and clears the buffer."""
        if self.packet_buffer:
            batch_to_send = self.packet_buffer[:]
            self.packet_buffer.clear()
            self.packet_batch_captured.emit(batch_to_send)

    def stop(self):
        """
        Sets the flag to stop the packet sniffing loop.
        """
        self._is_running = False