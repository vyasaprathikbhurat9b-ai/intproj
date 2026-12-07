"""
baseline.py - minimum acceptable versions.

After a scan, every program is compared with this list. A program that is
older than the version written here is marked "Outdated".
Edit BASELINE to match the software your lab approves.
"""
import re

# program name (lowercase) -> minimum version
BASELINE = {
    "google chrome": "125.0",
    "mozilla firefox": "125.0",
    "7-zip": "23.01",
    "notepad++": "8.6",
    "visual studio code": "1.85",
    "microsoft visual studio code": "1.85",
    "python": "3.11",
    "git": "2.40",
    "vlc media player": "3.0.18",
}


def version_key(text):
    """Turn '3.12.4' into (3, 12, 4) so versions can be compared as numbers."""
    return tuple(int(n) for n in re.findall(r"\d+", text or "")[:4])


def is_outdated(name, version):
    """True if this program is listed in BASELINE and its version is lower."""
    n = (name or "").lower().strip()
    for key, minimum in BASELINE.items():
        if n == key or n.startswith(key + " "):
            return bool(version) and version_key(version) < version_key(minimum)
    return False