"""
Initializes and runs the core PyQt6 application instance.
"""
import sys
from PyQt6.QtWidgets import QApplication
from netscope.gui.main_window import MainWindow

def main():
    """
    The main function that sets up and runs the NetScope application.
    """
    # Create the QApplication instance
    app = QApplication(sys.argv)
    app.setApplicationName("NetScope")
    app.setOrganizationName("NetScopeProject")

    # Create and show the main window
    window = MainWindow()
    window.show()

    # Start the Qt event loop
    return app.exec()