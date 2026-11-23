"""Run with dbus-run-session -- python scripts/test-unlock-session.py target/debug/zdrctl."""

import os
import subprocess
import sys
import threading

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

LOGIN = "org.freedesktop.login1"
AUTH = "org.zdr.Authenticator"
ROOT = "/org/freedesktop/login1"
PATH = ROOT + "/session/test"
MANAGER = LOGIN + ".Manager"
SESSION = LOGIN + ".Session"
PROPS = "org.freedesktop.DBus.Properties"


class Manager(dbus.service.Object):
    @dbus.service.method(MANAGER, in_signature="s", out_signature="o")
    def GetSession(self, session_id):
        assert session_id == "test"
        return PATH

    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, key):
        assert (interface, key) == (MANAGER, "PreparingForSleep")
        return dbus.Boolean(False)

    @dbus.service.signal(MANAGER, signature="b")
    def PrepareForSleep(self, sleeping):
        pass


class Session(dbus.service.Object):
    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, key):
        assert interface == SESSION
        return {
            "User": dbus.Struct((dbus.UInt32(os.getuid()), dbus.ObjectPath("/user"))),
            "Id": "test",
            "Active": dbus.Boolean(True),
            "LockedHint": dbus.Boolean(case != "unlocked"),
        }[key]

    @dbus.service.method(SESSION, in_signature="", out_signature="")
    def Unlock(self):
        calls.append("unlock")

    @dbus.service.signal(PROPS, signature="sa{sv}as")
    def PropertiesChanged(self, interface, changed, invalidated):
        pass


class Auth(dbus.service.Object):
    @dbus.service.method(AUTH, in_signature="", out_signature="bsdayay")
    def VerifySelf(self):
        calls.append("capture")
        if case == "relocked":
            for locked in (False, True):
                session.PropertiesChanged(SESSION, {"LockedHint": dbus.Boolean(locked)}, [])
        if case == "sleep":
            manager.PrepareForSleep(True)
        return case != "mismatch", "test", 0.0, b"rgb", b"ir"


if __name__ == "__main__":
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    # Do not replace another service, even on a test bus.
    names = [dbus.service.BusName(n, bus, do_not_queue=True) for n in (LOGIN, AUTH)]
    manager = Manager(bus, ROOT)
    session = Session(bus, PATH)
    auth = Auth(bus, "/org/zdr/Authenticator")
    loop = GLib.MainLoop()
    thread = threading.Thread(target=loop.run)
    thread.start()
    try:
        env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=os.environ["DBUS_SESSION_BUS_ADDRESS"], XDG_SESSION_ID="test")
        for case, expected in [("unlocked", []), ("mismatch", ["capture"]), ("relocked", ["capture"]), ("sleep", ["capture"]), ("match", ["capture", "unlock"])]:
            calls = []
            p = subprocess.run([sys.argv[1], "unlock-session"], env=env, capture_output=True, timeout=10)
            assert calls == expected and (p.returncode == 0) == (case == "match"), (case, calls, p.stderr)
            print(f"{case}: OK")
    finally:
        loop.quit()
        thread.join()
