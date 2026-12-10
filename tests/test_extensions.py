import json

from browserecon.extensions import classify, profile_extensions, summarize


def test_classify_location_codes():
    assert classify({"location": 1, "from_webstore": True}) == "user-installed"
    assert classify({"location": 1, "from_webstore": False}) == "user-installed"
    assert classify({"location": 4}) == "sideloaded"
    assert classify({"location": 8}) == "sideloaded"
    assert classify({"location": 3}) == "external"
    assert classify({"location": 9}) == "policy"
    assert classify({"location": 5}) == "built-in"
    assert classify({"location": 10, "was_installed_by_default": True}) == "built-in"
    assert classify({"location": 6, "was_installed_by_default": True}) == "pre-installed"
    assert classify({"disable_reasons": [8192]}) == "residual"


def test_profile_extensions_merges_prefs_and_folders(tmp_path):
    prof = tmp_path / "Default"
    for ext_id, name in (("a" * 32, "__MSG_appName__"), ("b" * 32, "Hand copied")):
        d = prof / "Extensions" / ext_id / "1.0_0"
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps(
            {"name": name, "version": "1.0", "default_locale": "en"}), encoding="utf-8")
    loc = prof / "Extensions" / ("a" * 32) / "1.0_0" / "_locales" / "en"
    loc.mkdir(parents=True)
    (loc / "messages.json").write_text(json.dumps({"appName": {"message": "Store Ext"}}), encoding="utf-8")
    (prof / "Secure Preferences").write_text(json.dumps({"extensions": {"settings": {
        "a" * 32: {"location": 1, "from_webstore": True, "first_install_time": "13410000000000000",
                   "disable_reasons": []},
        "c" * 32: {"location": 5, "manifest": {"name": "PDF Viewer"}},
        "d" * 32: {"disable_reasons": [8192]}}}}), encoding="utf-8")
    exts = {e["id"][0]: e for e in profile_extensions(prof)}
    assert exts["a"]["name"] == "Store Ext" and exts["a"]["category"] == "user-installed"
    assert exts["a"]["added"] and exts["a"]["enabled"] and exts["a"]["install_time_utc"].startswith("2025-")
    assert exts["b"]["category"] == "folder only" and exts["b"]["added"]
    assert exts["c"]["category"] == "built-in" and not exts["c"]["on_disk"]
    assert exts["d"]["category"] == "residual"
    assert summarize(list(exts.values())) == {"user_installed": 1, "built_in": 1,
                                              "folder_only": 1, "residual": 1}
