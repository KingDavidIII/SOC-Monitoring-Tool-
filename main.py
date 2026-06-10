from detector import start_detectors
from gui import start_gui
from logger import log_message
import threading

if __name__ == "__main__":
    log_message("Starting SOC Monitoring System...", "INFO")

    # Start detectors in background threads
    start_detectors()

    # Start GUI (blocking call)
    start_gui()