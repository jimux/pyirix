"""The asset importer and appsync: nothing outside, nothing of IRIX lost."""
import os

import pytest

from pyirix.indigo import importer
from pyirix.indigo.__main__ import main
from pyirix.indigo.appsync import PAGES_REL, run_appsync, scan_desktop_entries


def _desktop(folder, app_id, name, extra="Categories=Network;"):
    folder.mkdir(exist_ok=True)
    (folder / f"{app_id}.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName={name}\nExec=true\n{extra}\n")


@pytest.fixture
def root(tmp_path):
    """A data root with IRIX's own WebTools page."""
    page = tmp_path / "root" / PAGES_REL / "WebTools"
    page.mkdir(parents=True)
    (page / "Netscape").symlink_to("/usr/bin/X11/netscape")
    return tmp_path / "root"


def test_irix_entries_stay_on_a_shared_page(root, tmp_path):
    _desktop(tmp_path / "apps", "netscape", "Netscape")
    for _ in range(2):
        run_appsync(str(root), dirs=[str(tmp_path / "apps")])
        page = root / PAGES_REL / "WebTools"
        assert os.readlink(page / "Netscape") == "/usr/bin/X11/netscape"
        assert sorted(os.listdir(page)) == ["Netscape", "Netscape (2)"]
        assert (page / "Netscape (2)").resolve() == root / "hostapps/bin/netscape"


def test_an_app_that_is_gone_leaves_its_page(root, tmp_path):
    _desktop(tmp_path / "apps", "gimp", "Gimp", "Categories=Graphics;")
    run_appsync(str(root), dirs=[str(tmp_path / "apps")])
    assert os.listdir(root / PAGES_REL / "MediaTools") == ["Gimp"]
    run_appsync(str(root), dirs=[])
    assert os.listdir(root / PAGES_REL / "MediaTools") == []


def test_copies_of_launchers_are_replaced_too(root, tmp_path):
    _desktop(tmp_path / "apps", "gimp", "Gimp")
    run_appsync(str(root), dirs=[str(tmp_path / "apps")], single_page="HostApps")
    entry = root / PAGES_REL / "HostApps" / "Gimp"
    script = entry.read_text()
    entry.unlink()
    entry.write_text(script)
    run_appsync(str(root), dirs=[str(tmp_path / "apps")], single_page="HostApps")
    assert os.listdir(entry.parent) == ["Gimp"] and entry.is_symlink()


def test_a_user_entry_hides_the_system_entry(tmp_path):
    _desktop(tmp_path / "system", "xterm", "XTerm")
    _desktop(tmp_path / "user", "xterm", "XTerm", "NoDisplay=true")
    dirs = [str(tmp_path / "system"), str(tmp_path / "user")]
    assert scan_desktop_entries(dirs[:1]) and not scan_desktop_entries(dirs)


FONTS = "usr/lib/X11/fonts"


def test_an_absolute_link_stays_below_the_data_root(tmp_path):
    outside, first, second = (tmp_path / n for n in ("outside", "first", "second"))
    outside.mkdir()
    (first / FONTS).mkdir(parents=True)
    (first / FONTS / "misc").symlink_to(outside)
    (second / FONTS / "misc" / "deep").mkdir(parents=True)
    (second / FONTS / "misc" / "a.pcf").write_bytes(b"font")
    dest = tmp_path / "root"
    _, _, stats = importer.run_import([str(first), str(second)], dest=str(dest),
                                      run_poststeps=False)
    assert [st.errors for st in stats] == [0, 0]
    assert os.listdir(outside) == []
    assert (dest / str(outside)[1:] / "a.pcf").read_bytes() == b"font"
    assert (dest / str(outside)[1:] / "deep").is_dir()


def test_import_with_errors_does_not_end_with_success(tmp_path, capsys):
    (tmp_path / "src" / FONTS).mkdir(parents=True)
    (tmp_path / "src" / FONTS / "a.pcf").write_bytes(b"font")
    dest = tmp_path / "root"
    command = ["import", str(tmp_path / "src"), "--dest", str(dest), "--no-poststeps"]
    assert main(command) == 0
    (dest / FONTS / "a.pcf").unlink()
    (dest / FONTS / "a.pcf").mkdir()            # a file cannot be written there
    assert main(command) == 1
    assert f"error: {FONTS}/a.pcf: " in capsys.readouterr().err
