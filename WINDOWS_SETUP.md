# EVILFILER - Windows Setup Guide

## Overview
EVILFILER now supports both Linux and Windows platforms with full functionality.

## Prerequisites for Windows

### 1. Python 3.8+
Download and install Python from: https://www.python.org/downloads/
- **Important**: Check "Add Python to PATH" during installation

### 2. Required Tools

#### Metasploit Framework
- Download from: https://www.metasploit.com/download
- Install the Windows installer (.msi)
- Add Metasploit bin directory to PATH:
  - Default path: `C:\metasploit-framework\bin`
  - Open System Properties → Environment Variables
  - Add to PATH: `C:\metasploit-framework\bin`

#### Apktool
- Download from: https://ibotpeaches.github.io/Apktool/
- Download both:
  - `apktool.bat` (wrapper script)
  - `apktool.jar` (actual tool)
- Place both files in:
  - `C:\Windows\System32\` (requires admin), OR
  - Create a folder like `C:\apktool\` and add to PATH

#### Java JDK (for jarsigner)
- Download from: https://www.oracle.com/java/technologies/downloads/
- Install Java JDK 8 or higher
- Verify: Run `java -version` in CMD
- jarsigner is included with JDK

### 3. PySide6 Installation
```cmd
pip install PySide6
```

## Installation Steps

### 1. Clone or Extract the Project
```cmd
cd C:\Users\YourName\Desktop
mkdir gui_app
cd gui_app
```

### 2. Install Python Dependencies
```cmd
python -m pip install PySide6
```

### 3. Run the Application
```cmd
python main.py
```

## Platform Differences

### Linux vs Windows

| Feature | Linux | Windows |
|---------|-------|---------|
| Password prompt | Required (sudo) | Not required |
| Package manager | apt/pacman/dnf | Manual install |
| Network detection | `ip a` command | `ipconfig` command |
| Tool check | `which` / `command -v` | `where` command |
| Paths | Forward slashes `/` | Backslashes `\` (auto-handled) |

## Verifying Installation

After installing all prerequisites, run the app and click "Check Requirements":

```cmd
python main.py
```

Expected output in logs:
```
[*] Platform detected: Windows
[*] Running on Windows - no password required
[+] msfconsole is already installed
[+] msfvenom is already installed
[+] apktool is already installed
```

## Troubleshooting

### "Command not found" errors
- Ensure all tools are added to PATH
- Restart CMD/PowerShell after changing PATH
- Verify with: `where msfconsole`, `where apktool`

### Java/jarsigner issues
- Install full JDK (not just JRE)
- Verify: `jarsigner -help`
- Add JDK bin to PATH: `C:\Program Files\Java\jdk-XX\bin`

### PySide6 import errors
```cmd
pip install --upgrade PySide6
```

### Permission issues
- Run CMD as Administrator for initial setup
- For normal use, admin rights not required

## Building Executables (Optional)

To create a standalone .exe:

```cmd
pip install pyinstaller
pyinstaller --onefile --windowed --name EVILFILER main.py
```

Output will be in `dist\EVILFILER.exe`

## Notes

- **Educational Purpose Only**: This tool is for learning Android security
- **Antivirus**: May be flagged as false positive due to Metasploit integration
- **Firewall**: Allow Python through Windows Firewall for network features
- **Admin Rights**: Not required to run the app, but tools like Metasploit may need it

## Support

For issues specific to Windows:
- Check tool versions: `msfvenom --version`, `apktool --version`
- Verify Python: `python --version`
- Check PATH: `echo %PATH%`

Built by: **Mr-AshishKSingh**
