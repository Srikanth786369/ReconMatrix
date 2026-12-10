"""URL-collection timeout resilience: a tool that times out after streaming URLs must keep
its partial haul (not return zero), and one timing-out tool must not erase another's
results. Reproduces the reported `gau`/`waymore` "timed out with zero items" failure."""

from __future__ import annotations

from pathlib import Path

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.plugins.urls.gau import GauPlugin
from reconmatrix.plugins.urls.waybackurls import WaybackurlsPlugin
from reconmatrix.plugins.urls.waymore import WaymorePlugin

_STREAMED = "https://ex.com/a\nhttps://ex.com/b\nhttps://ex.com/c\n"


def _timed_out(path: Path, content: str, line_count: int) -> RawOutput:
    path.write_text(content)
    # A real timeout: non-zero exit, timed_out=True, but output was streamed first.
    return RawOutput(
        plugin_name="t", log_path=path, exit_code=-1, duration_seconds=240.0,
        line_count=line_count, timed_out=True,
    )


def test_gau_keeps_partial_output_on_timeout(tmp_path: Path) -> None:
    raw = _timed_out(tmp_path / "gau.log", _STREAMED, line_count=3)
    plugin = GauPlugin()
    assert plugin.validate(raw) is True  # partial timeout is acceptable
    urls = [u.normalized_url for u in plugin.parse(raw)]
    assert urls == ["https://ex.com/a", "https://ex.com/b", "https://ex.com/c"]
    assert plugin.timeout_hint() and "gau" in plugin.timeout_hint()


def test_waybackurls_keeps_partial_output_on_timeout(tmp_path: Path) -> None:
    raw = _timed_out(tmp_path / "waybackurls.log", _STREAMED, line_count=3)
    plugin = WaybackurlsPlugin()
    assert plugin.validate(raw) is True
    assert len(list(plugin.parse(raw))) == 3


def test_waymore_keeps_partial_output_file_on_timeout(tmp_path: Path) -> None:
    # waymore writes URLs to <raw_dir>/waymore-urls.txt, not stdout.
    (tmp_path / "waymore-urls.txt").write_text(_STREAMED)
    log = tmp_path / "waymore.log"
    log.write_text("progress: querying commoncrawl…\n")  # stdout has progress, not URLs
    raw = RawOutput(
        plugin_name="waymore", log_path=log, exit_code=-1, duration_seconds=240.0,
        line_count=1, timed_out=True,
    )
    plugin = WaymorePlugin()
    assert plugin.validate(raw) is True  # output file has content despite the timeout
    assert len(list(plugin.parse(raw))) == 3


def test_timeout_with_no_output_is_a_genuine_failure(tmp_path: Path) -> None:
    # A timeout that streamed nothing must still fail (so --resume retries it).
    empty = _timed_out(tmp_path / "gau.log", "", line_count=0)
    assert GauPlugin().validate(empty) is False
    assert WaybackurlsPlugin().validate(empty) is False
    (tmp_path / "waymore-urls.txt").write_text("")
    wm_log = tmp_path / "waymore.log"
    wm_log.write_text("")
    wm_raw = RawOutput(plugin_name="waymore", log_path=wm_log, exit_code=-1,
                       duration_seconds=240.0, line_count=0, timed_out=True)
    assert WaymorePlugin().validate(wm_raw) is False


def test_clean_failure_without_timeout_discards_output(tmp_path: Path) -> None:
    # A non-timeout failure (e.g. bad flags) is not a partial result.
    raw = RawOutput(plugin_name="gau", log_path=tmp_path / "x.log", exit_code=2,
                    duration_seconds=1.0, line_count=5, timed_out=False)
    (tmp_path / "x.log").write_text(_STREAMED)
    assert GauPlugin().validate(raw) is False
