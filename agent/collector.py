"""
collector.py - reads the list of installed software.

Windows : the "Uninstall" registry keys (same list as Apps & Features)
Linux   : dpkg, rpm, snap and flatpak (whichever exist)
macOS   : apps inside /Applications

Every item is returned as a dict:
    {"name", "version", "publisher", "install_date", "category"}
"""
import platform
import re
import socket

CATEGORY_RULES = [
    ("Browsers", ["chrome", "firefox", "edge", "brave", "opera", "safari", "chromium", "vivaldi", "tor browser"]),
    ("Security", ["defender", "antivirus", "avast", "avg", "norton", "mcafee", "kaspersky", "malwarebytes",
                  "firewall", "ufw", "clamav", "openssl", "gnupg", "wireshark", "nmap", "bitdefender", "fail2ban"]),
    ("Dev tools", ["python", "visual studio", "vscode", "git", "node", "npm", "java", "jdk", "jre",
                   "docker", "gcc", "g++", "make", "cmake", "pycharm", "intellij", "eclipse", "android studio",
                   "postman", "sqlite", "mysql", "postgres", "mongodb", "pip", "golang", "rust", "cargo",
                   "notepad++", "sublime", "vim", "xampp", "anaconda", "jupyter", "ruby", "php"]),
    ("Office", ["office", "word", "excel", "powerpoint", "outlook", "libreoffice", "openoffice", "onenote",
                "acrobat", "adobe reader", "foxit", "wps", "evince", "zoom", "teams", "slack", "thunderbird"]),
    ("System", ["driver", "runtime", "redistributable", "microsoft visual c++", ".net", "framework", "kernel",
                "linux-", "systemd", "bash", "coreutils", "zip", "7-zip", "winrar", "update", "firmware",
                "intel", "nvidia", "amd", "realtek", "bios", "grub", "udev", "dbus", "apt", "dpkg", "base-"]),
]


def categorize(name, publisher=""):
    """Short keywords must match a whole word; longer ones may match inside a word."""
    text = f"{name} {publisher}".lower()
    tokens = set(re.split(r"[^a-z0-9+#.]+", text))
    for category, words in CATEGORY_RULES:
        for w in words:
            if (" " in w or len(w) >= 6) and w in text:
                return category
            if w in tokens:
                return category
    return "Other"


def system_info():
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
    }


# ---------------------------------------------------------------- Windows
def _windows():
    import winreg

    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0),
    ]

    def val(key, name):
        try:
            return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    items, seen = [], set()
    for hive, path, flag in paths:
        try:
            root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(root)[0]):
            try:
                sub = winreg.OpenKey(root, winreg.EnumKey(root, i))
            except OSError:
                continue
            name = val(sub, "DisplayName")
            if not name or val(sub, "SystemComponent") == 1 or val(sub, "ParentKeyName"):
                continue
            version = str(val(sub, "DisplayVersion") or "")
            key = (name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            items.append({
                "name": str(name),
                "version": version,
                "publisher": str(val(sub, "Publisher") or ""),
                "install_date": str(val(sub, "InstallDate") or ""),
            })
    return items


def collect():

    raw = _windows()

    for item in raw:
        item["category"] = categorize(item["name"], item["publisher"])
    raw.sort(key=lambda i: i["name"].lower())
    return raw


if __name__ == "__main__":
    # Quick test: python collector.py
    data = collect()
    print(system_info())
    print(f"{len(data)} items found")
    for row in data[:15]:
        print(row)