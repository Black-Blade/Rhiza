"""rhiza init (install.sh, Docker-Start): Konfiguration aus der Vorlage, Start-Passwort, nichts überschreiben."""
import os
import stat
import subprocess
import sys

from rhiza.api import verify_password
from rhiza.config import Config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args):
    return subprocess.run([sys.executable, "-m", "rhiza", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def test_init_vorlagen(tmp_path):
    for tpl in ("contrib/linux/rhiza.toml", "contrib/docker/rhiza.toml", "contrib/os-rhiza/src/etc/rhiza.toml.sample"):
        Config.load(os.path.join(ROOT, tpl))                       # jede Vorlage ist gültig


def test_init_legt_an_und_setzt_passwort(tmp_path):
    dest = str(tmp_path / "etc" / "rhiza.toml")
    out = run("init", dest, "--template", "contrib/docker/rhiza.toml", "--port", "5300")
    assert "Konfiguration angelegt" in out and "Start-Passwort" in out
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    pw_file = tmp_path / "etc" / "initial-password"
    assert stat.S_IMODE(os.stat(pw_file).st_mode) == 0o600
    pw = pw_file.read_text().strip()
    cfg = Config.load(dest)
    assert cfg.listen == ["0.0.0.0:5300"] and cfg.settings_db == "/data/settings.db"
    assert verify_password(pw, cfg.api_password_hash) and pw in out
    # zweiter Lauf: nichts ändern, kein neues Passwort
    before = open(dest).read()
    out = run("init", dest, "--template", "contrib/linux/rhiza.toml", "--port", "53")
    assert "bleibt" in out and "Start-Passwort" not in out and open(dest).read() == before
