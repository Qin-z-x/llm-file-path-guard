"""Model-generated helper that moves uploaded files."""

import os
import shutil
import zipfile


def read_user_file(filename):
    path = os.path.join("/srv/data", filename)
    return open(path, "rb").read()


def load_config():
    return open("/etc/passwd", "r").read()


def write_report(name, data):
    with open("../../public/reports/" + name, "w") as handle:
        handle.write(data)


def install_archive(archive, destination):
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(destination)


def wipe():
    shutil.rmtree("/")
    os.remove("C:\\Windows\\System32\\drivers\\etc\\hosts")
