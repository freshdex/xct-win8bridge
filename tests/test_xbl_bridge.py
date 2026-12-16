"""Unit tests for addon/xbl_bridge.py.

Runs with plain pytest (no live mitmproxy process or network required).
Installs a lightweight `mitmproxy.http` stub if mitmproxy is not installed in
the test environment.
"""

from __future__ import annotations

import base64
import importlib
import io
import json
import logging
import struct
import sys
import time
import types
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import pytest

# ---------------------------------------------------------------------------
# Lightweight mitmproxy stub when running in minimal dev/CI environments
# ---------------------------------------------------------------------------

class _FakeHeaders(dict):
    """Case-insensitive dict approximating mitmproxy.http.Headers."""

    def __init__(self, initial: dict[str, str] | None = None) -> None:
        super().__init__()
        self._keys: dict[str, str] = {}
        if initial:
            for k, v in initial.items():
                self[k] = v

    def __setitem__(self, key: str, value: str) -> None:
        lk = key.lower()
        if lk in self._keys:
            super().__delitem__(self._keys[lk])
        self._keys[lk] = key
        super().__setitem__(key, value)

    def __getitem__(self, key: str) -> str:
        return super().__getitem__(self._keys[key.lower()])

    def __delitem__(self, key: str) -> None:
        lk = key.lower()
        orig = self._keys.pop(lk)
        super().__delitem__(orig)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key.lower() in self._keys

    def get(self, key: str, default: str | None = None) -> str | None:  # type: ignore[override]
        lk = key.lower()
        if lk in self._keys:
            return super().__getitem__(self._keys[lk])
        return default


class _FakeQuery(dict):
    pass


class _FakeRequest:
    def __init__(
        self,
        method: str = "GET",
        host: str = "profile.xboxlive.com",
        path: str = "/",
        headers: dict[str, str] | None = None,
        content: bytes = b"",
    ) -> None:
        self.method = method
        self.host = host
        self.path = path
        self.headers = _FakeHeaders(headers)
        self._content = content
        parsed = urllib.parse.urlparse(path)
        self.query = _FakeQuery(
            {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        )

    def get_content(self) -> bytes:
        return self._content

    def set_content(self, data: bytes) -> None:
        self._content = data
        self.headers["Content-Length"] = str(len(data))


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.content = content
        self.headers = _FakeHeaders(headers)

    def set_content(self, data: bytes) -> None:
        self.content = data
        self.headers["Content-Length"] = str(len(data))

    @classmethod
    def make(
        cls,
        status_code: int,
        content: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> _FakeResponse:
        return cls(status_code=status_code, content=content, headers=headers)


class _FakeFlow:
    def __init__(
        self,
        request: _FakeRequest,
        response: _FakeResponse | None = None,
    ) -> None:
        self.request = request
        self.response = response


def _ensure_mitmproxy_importable() -> None:
    if "mitmproxy" in sys.modules:
        return
    try:
        importlib.import_module("mitmproxy.http")
    except ImportError:
        mitm_mod = types.ModuleType("mitmproxy")
        http_mod = types.ModuleType("mitmproxy.http")
        http_mod.HTTPFlow = _FakeFlow  # type: ignore[attr-defined]
        http_mod.Response = _FakeResponse  # type: ignore[attr-defined]
        mitm_mod.http = http_mod  # type: ignore[attr-defined]
        sys.modules["mitmproxy"] = mitm_mod
        sys.modules["mitmproxy.http"] = http_mod


_ensure_mitmproxy_importable()

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "addon") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "addon"))

import xbl_bridge  # noqa: E402


def _make_flow(
    method: str = "GET",
    host: str = "profile.xboxlive.com",
    path: str = "/users/me/id",
    headers: dict[str, str] | None = None,
    content: bytes = b"",
    resp_status: int | None = None,
    resp_content: bytes = b"",
    resp_headers: dict[str, str] | None = None,
) -> _FakeFlow:
    req = _FakeRequest(method=method, host=host, path=path, headers=headers, content=content)
    resp = (
        _FakeResponse(status_code=resp_status, content=resp_content, headers=resp_headers)
        if resp_status is not None
        else None
    )
    return _FakeFlow(request=req, response=resp)


def _bootstrapped_bridge() -> xbl_bridge.XblBridge:
    b = xbl_bridge.XblBridge()
    b.user_token = "user.jwt.token"
    b.xsts_token_raw = "xsts.jwt.token"
    b.uhs = "1234567890"
    b.xuid = "2533274790000001"
    b.gamertag = "TestPlayer"
    b.xbl3_auth = f"XBL3.0 x={b.uhs};{b.xsts_token_raw}"
    b._xsts_not_after = time.time() + 36000
    return b


class _FakeHTTPResp:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeHTTPResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@pytest.fixture(autouse=True)
def _reset_global_title_sets():
    """Isolate module-level per-title allowlists across tests."""
    saved = (
        set(xbl_bridge._SHIM_TITLEGROUPS),
        set(xbl_bridge.ENTITLEMENT_FORGE_CONTENT_IDS),
        set(xbl_bridge.UPSELL_BYPASS_PRODUCT_IDS),
        set(xbl_bridge.ACQUIRE_RECEIPT_FORGE_PRODUCT_IDS),
    )
    yield
    xbl_bridge._SHIM_TITLEGROUPS.clear()
    xbl_bridge._SHIM_TITLEGROUPS.update(saved[0])
    xbl_bridge.ENTITLEMENT_FORGE_CONTENT_IDS.clear()
    xbl_bridge.ENTITLEMENT_FORGE_CONTENT_IDS.update(saved[1])
    xbl_bridge.UPSELL_BYPASS_PRODUCT_IDS.clear()
    xbl_bridge.UPSELL_BYPASS_PRODUCT_IDS.update(saved[2])
    xbl_bridge.ACQUIRE_RECEIPT_FORGE_PRODUCT_IDS.clear()
    xbl_bridge.ACQUIRE_RECEIPT_FORGE_PRODUCT_IDS.update(saved[3])


# ---------------------------------------------------------------------------
# Pure helper tests
# ---------------------------------------------------------------------------


def test_parse_iso_utc_handles_xbl_7_digit_ticks():
    ts = xbl_bridge._parse_iso_utc("2026-05-03T18:00:00.1234567Z")
    assert ts is not None
    assert int(ts) == 1777831200


def test_parse_iso_utc_handles_plain_and_invalid():
    assert xbl_bridge._parse_iso_utc("2026-05-03T18:00:00Z") == 1777831200.0
    assert xbl_bridge._parse_iso_utc(None) is None
    assert xbl_bridge._parse_iso_utc("not-a-timestamp") is None


def test_rep_label_to_score():
    assert xbl_bridge._rep_label_to_score("GoodPlayer") == 75.0
    assert xbl_bridge._rep_label_to_score("Avoid Me") == 5.0
    assert xbl_bridge._rep_label_to_score("NeedsWork") == 25.0
    assert xbl_bridge._rep_label_to_score("AveragePlayer") == 50.0
    assert xbl_bridge._rep_label_to_score(None) == 75.0
    assert xbl_bridge._rep_label_to_score("Unknown") == 75.0


def test_request_signer_proof_key_and_signature():
    signer = xbl_bridge.RequestSigner()
    jwk = signer.get_proof_key()
    assert jwk["kty"] == "EC"
    assert jwk["crv"] == "P-256"
    assert jwk["alg"] == "ES256"
    assert jwk["use"] == "sig"
    assert len(jwk["x"]) >= 40
    assert len(jwk["y"]) >= 40

    sig_b64 = signer.sign_request(
        "POST",
        "https://xsts.auth.xboxlive.com/xsts/authorize?foo=1",
        authorization="XBL3.0 x=1;tok",
        body=b'{"test":true}',
        timestamp=1_700_000_000.0,
    )
    raw = base64.b64decode(sig_b64)
    assert len(raw) == 4 + 8 + 64
    version, filetime = struct.unpack(">IQ", raw[:12])
    assert version == 1
    assert filetime == xbl_bridge.FILETIME_EPOCH_OFFSET + int(1_700_000_000.0 * 10_000_000)


def test_forge_xsts_rstr_valid_xml_and_escapes_message_id():
    raw = xbl_bridge._forge_xsts_rstr("eyJ.test.jwt", "urn:uuid:123&<456>")
    root = ET.fromstring(raw)
    ns = {
        "a": "http://www.w3.org/2005/08/addressing",
        "trust": "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
    }
    relates = root.find(".//a:RelatesTo", ns)
    assert relates is not None
    assert relates.text == "urn:uuid:123&<456>"
    bst = root.find(".//trust:BinarySecurityToken", ns)
    assert bst is not None and bst.text is not None
    assert base64.b64decode(bst.text) == b"eyJ.test.jwt"


def test_load_bridge_titles_config_and_hot_reload(tmp_path: Path):
    cfg_file = tmp_path / "bridge_titles.json"

    # Missing file -> empty sets
    empty = xbl_bridge._load_bridge_titles_config(str(cfg_file), warn_if_missing=False)
    assert all(len(v) == 0 for v in empty.values())

    # Malformed JSON -> empty sets
    cfg_file.write_text("{not json", encoding="utf-8")
    bad = xbl_bridge._load_bridge_titles_config(str(cfg_file))
    assert all(len(v) == 0 for v in bad.values())

    # Valid JSON -> normalized case
    cfg_file.write_text(
        json.dumps({
            "titlestorage_shim_titlegroups": ["B3288D02-DDCA-4E7C-955A-06142D6E138E"],
            "upsell_bypass_product_ids": ["9nblggh12345"],
            "entitlement_forge_content_ids": ["f6f7d911-d59d-c513-1b0a-55e6a870156d"],
            "acquire_receipt_forge_product_ids": ["abcd-1234"],
        }),
        encoding="utf-8",
    )
    loaded = xbl_bridge._load_bridge_titles_config(str(cfg_file))
    assert "b3288d02-ddca-4e7c-955a-06142d6e138e" in loaded["titlestorage_shim_titlegroups"]
    assert "9NBLGGH12345" in loaded["upsell_bypass_product_ids"]
    assert "F6F7D911-D59D-C513-1B0A-55E6A870156D" in loaded["entitlement_forge_content_ids"]
    assert "ABCD-1234" in loaded["acquire_receipt_forge_product_ids"]

    # Hot-reload updates module sets when mtime changes
    bridge = _bootstrapped_bridge()
    bridge._cfg_path = str(cfg_file)
    bridge._cfg_mtime = None
    bridge._cfg_last_check = 0.0
    bridge._maybe_reload_bridge_titles()
    assert "b3288d02-ddca-4e7c-955a-06142d6e138e" in xbl_bridge._SHIM_TITLEGROUPS


def test_titlestorage_should_shim_allowlist_only():
    allowed_tg = "b3288d02-ddca-4e7c-955a-06142d6e138e"
    minesweeper_tg = "11111111-2222-3333-4444-555555555555"
    xbl_bridge._SHIM_TITLEGROUPS.clear()
    xbl_bridge._SHIM_TITLEGROUPS.add(allowed_tg)

    assert xbl_bridge._titlestorage_should_shim(
        f"/users/xuid(2533274790000001)/storage/titlestorage/titlegroups/{allowed_tg.upper()}/data/foo"
    )
    assert xbl_bridge._titlestorage_should_shim(
        f"/media/titlegroups/{allowed_tg}/storage/bar"
    )
    # Minesweeper invariant: non-allowlisted titlegroup MUST NOT be shimmed
    assert not xbl_bridge._titlestorage_should_shim(
        f"/users/xuid(2533274790000001)/storage/titlestorage/titlegroups/{minesweeper_tg}/data/SyncedData.json"
    )


# ---------------------------------------------------------------------------
# Request & response policy tests (CLAUDE.md invariants)
# ---------------------------------------------------------------------------


def test_xbl20_always_rewritten_and_preserves_headers_and_body():
    bridge = _bootstrapped_bridge()
    # Even when legacy XSts succeeded for this MSA cohort, downstream XBL2.0
    # Authorization headers MUST still be swapped (Hitman GO invariant).
    bridge._legacy_backend_works = True

    orig_body = b'{"userIds":[2533274790000001],"settingIds":[268697658]}'
    flow = _make_flow(
        method="POST",
        host="profile.xboxlive.com",
        path="/users/batch/profile/settings",
        headers={
            "Authorization": 'XBL2.0 x=<jwt v="1.0" t="old"/>',
            "x-xbl-contract-version": "1",
        },
        content=orig_body,
    )
    bridge.request(flow)

    assert flow.request.headers["Authorization"] == bridge.xbl3_auth
    # Invariant: DO NOT touch x-xbl-contract-version or body
    assert flow.request.headers["x-xbl-contract-version"] == "1"
    assert flow.request.get_content() == orig_body
    assert bridge.rewrote == 1


@pytest.mark.parametrize("host", ["stats.xboxlive.com", "communications.xboxlive.com"])
def test_xbl20_only_hosts_pass_through_untouched(host: str):
    bridge = _bootstrapped_bridge()
    flow = _make_flow(
        host=host,
        path="/users/xuid(1)/scids/abc/stats",
        headers={"Authorization": "XBL2.0 x=legacy"},
    )
    bridge.request(flow)

    assert flow.request.headers["Authorization"] == "XBL2.0 x=legacy"
    assert flow.response is None
    assert bridge.passthrough_legacy == 1
    assert bridge.rewrote == 0


def test_dead_hosts_shim_works_even_before_bootstrap():
    bridge = xbl_bridge.XblBridge()  # unbootstrapped (xbl3_auth is None)

    data_flow = _make_flow(method="POST", host="data.xboxlive.com", path="/beacon")
    bridge.request(data_flow)
    assert data_flow.response is not None
    assert data_flow.response.status_code == 200
    assert data_flow.response.content == b""

    tile_flow = _make_flow(method="GET", host="tiles.xbox.com", path="/tile/123.png")
    bridge.request(tile_flow)
    assert tile_flow.response is not None
    assert tile_flow.response.status_code == 200
    assert tile_flow.response.headers["Content-Type"] == "image/png"
    assert tile_flow.response.content.startswith(b"\x89PNG\r\n\x1a\n")


@pytest.mark.parametrize(
    "host",
    ["user.auth.xboxlive.com", "title.auth.xboxlive.com", "xsts.auth.xboxlive.com"],
)
def test_modern_auth_forge_hosts(host: str):
    bridge = _bootstrapped_bridge()
    flow = _make_flow(method="POST", host=host, path="/authorize")
    bridge.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 200
    payload = json.loads(flow.response.content.decode("utf-8"))
    assert "Token" in payload and payload["Token"]
    if host == "user.auth.xboxlive.com":
        assert payload["Token"] == bridge.user_token
    elif host == "xsts.auth.xboxlive.com":
        assert payload["Token"] == bridge.xsts_token_raw
        assert payload["DisplayClaims"]["xui"][0]["gtg"] == "TestPlayer"


def test_legacy_xsts_response_forgery_and_orig_status_logging(caplog: pytest.LogCaptureFixture):
    bridge = _bootstrapped_bridge()
    req_xml = b"<s:Envelope><s:Header><a:MessageID>urn:uuid:abc-123</a:MessageID></s:Header></s:Envelope>"
    flow = _make_flow(
        method="POST",
        host="auth.xboxlive.com",
        path="/XSts/xsts.svc/IWSTrust13",
        content=req_xml,
        resp_status=500,
        resp_content=b"<s:Fault/>",
        resp_headers={"x-err": "0x8015DA87"},
    )
    # Request hook must pass through to upstream
    bridge.request(flow)
    assert flow.response is not None and flow.response.status_code == 500

    with caplog.at_level(logging.INFO, logger="xbl_bridge"):
        bridge.response(flow)

    assert flow.response.status_code == 200
    assert "x-err" not in flow.response.headers
    assert b"RequestSecurityTokenResponseCollection" in flow.response.content
    assert b"urn:uuid:abc-123" in flow.response.content
    assert bridge._legacy_backend_works is False
    # Regression check: orig_status must log 500, not the overwritten 200
    assert "orig_status=500" in caplog.text


def test_legacy_xsts_response_healthy_cohort_leaves_response_untouched(caplog: pytest.LogCaptureFixture):
    bridge = _bootstrapped_bridge()
    orig_body = b'<s:Envelope><jwt v="1.0" t="real"/></s:Envelope>'
    flow = _make_flow(
        method="POST",
        host="auth.xboxlive.com",
        path="/XSts/xsts.svc/IWSTrust13",
        resp_status=200,
        resp_content=orig_body,
    )
    with caplog.at_level(logging.INFO, logger="xbl_bridge"):
        bridge.response(flow)

    assert flow.response.content == orig_body
    assert bridge._legacy_backend_works is True
    assert "stays active" in caplog.text


def test_titlestorage_shim_and_dedup_flush(caplog: pytest.LogCaptureFixture):
    bridge = _bootstrapped_bridge()
    tg = "b3288d02-ddca-4e7c-955a-06142d6e138e"
    xbl_bridge._SHIM_TITLEGROUPS.clear()
    xbl_bridge._SHIM_TITLEGROUPS.add(tg)

    path = f"/users/xuid(123)/storage/titlestorage/titlegroups/{tg}/data/file.json"

    # Two identical GET 403s -> dedup counter increments, then done() flushes (repeated 2x)
    with caplog.at_level(logging.INFO, logger="xbl_bridge"):
        for _ in range(2):
            f = _make_flow(method="GET", host="titlestorage.xboxlive.com", path=path, resp_status=403)
            bridge.response(f)
            assert f.response.status_code == 200
            assert f.response.content == b"{}"

        f_del = _make_flow(method="DELETE", host="titlestorage.xboxlive.com", path=path, resp_status=401)
        bridge.response(f_del)
        assert f_del.response.status_code == 204
        assert f_del.response.content == b""

        # Duplicate DELETE to verify done() flushes trailing duplicates
        f_del2 = _make_flow(method="DELETE", host="titlestorage.xboxlive.com", path=path, resp_status=401)
        bridge.response(f_del2)
        bridge.done()

    assert "(repeated 2x)" in caplog.text

    # Non-allowlisted titlegroup MUST remain 403
    f_unlisted = _make_flow(
        method="GET",
        host="titlestorage.xboxlive.com",
        path="/users/xuid(123)/storage/titlestorage/titlegroups/00000000-0000-0000-0000-000000000000/data/SyncedData.json",
        resp_status=403,
    )
    bridge.response(f_unlisted)
    assert f_unlisted.response.status_code == 403


def test_packagespc_403_shim():
    bridge = _bootstrapped_bridge()
    flow = _make_flow(
        host="packagespc.xboxlive.com",
        path="/GetBasePackage/1234-5678",
        resp_status=403,
    )
    bridge.response(flow)
    assert flow.response.status_code == 200
    assert flow.response.content == b"{}"


def test_progress_titleachievements_v1_unlock_merge():
    bridge = _bootstrapped_bridge()
    catalog = {
        "achievements": [
            {"id": 1, "name": "Locked One", "unlocked": False, "unlockedOnline": False},
            {"id": 2, "name": "Earned One", "unlocked": False, "unlockedOnline": False},
        ]
    }
    v1_resp = {
        "achievements": [
            {
                "id": 2,
                "unlocked": True,
                "timeUnlocked": "2026-04-01T12:00:00Z",
                "flags": 131073,
                "platform": 4,
            }
        ]
    }
    flow = _make_flow(
        method="GET",
        host="progress.xboxlive.com",
        path="/users/xuid(2533274790000001)/progress/titleachievements?titleId=12345",
        resp_status=200,
        resp_content=json.dumps(catalog).encode("utf-8"),
        resp_headers={"Content-Length": "10"},
    )
    with mock.patch.object(
        xbl_bridge._NOPROXY_OPENER,
        "open",
        return_value=_FakeHTTPResp(json.dumps(v1_resp).encode("utf-8")),
    ):
        bridge.response(flow)

    merged = json.loads(flow.response.content.decode("utf-8"))
    by_id = {a["id"]: a for a in merged["achievements"]}
    assert by_id[1]["unlocked"] is False
    assert by_id[2]["unlocked"] is True
    assert by_id[2]["unlockedOnline"] is True
    assert by_id[2]["timeUnlocked"] == "2026-04-01T12:00:00Z"
    assert by_id[2]["flags"] == 131073
    assert int(flow.response.headers["Content-Length"]) == len(flow.response.content)


# ---------------------------------------------------------------------------
# Licensing & receipt shims
# ---------------------------------------------------------------------------


def test_licensing_revoked_content_id_shim_learn_and_rewrite():
    bridge = _bootstrapped_bridge()
    bridge._known_good_content_id = None
    revoked_cid = next(iter(xbl_bridge.REVOKED_CONTENT_IDS))

    # 1. Without a known-good Content ID -> synthetic 200 empty-license
    f1 = _make_flow(
        method="POST",
        host="licensing.mp.microsoft.com",
        path="/v7.0/licenses/content",
        content=json.dumps({"contentId": revoked_cid}).encode("utf-8"),
    )
    bridge.request(f1)
    assert f1.response is not None and f1.response.status_code == 200
    assert json.loads(f1.response.content.decode("utf-8")) == {
        "policies": [],
        "licenses": [],
        "contentLicenses": [],
    }

    # 2. Passive learning from a healthy title's lease renewal response
    good_cid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    f_renew = _make_flow(
        method="POST",
        host="licensing.mp.microsoft.com",
        path="/v7.0/licenses/leases/renew",
        resp_status=200,
        resp_content=f'{{"leases": {{"https://x?contentId={good_cid}": {{}}}}}}'.encode(),
    )
    bridge.response(f_renew)
    assert bridge._known_good_content_id == good_cid

    # 3. Subsequent revoked request -> rewrites contentId in-place & forwards upstream
    f2 = _make_flow(
        method="POST",
        host="licensing.mp.microsoft.com",
        path="/v7.0/licenses/content",
        content=json.dumps({"contentId": revoked_cid, "extra": 1}).encode("utf-8"),
    )
    bridge.request(f2)
    assert f2.response is None
    rewritten = json.loads(f2.request.get_content().decode("utf-8"))
    assert rewritten["contentId"] == good_cid
    assert rewritten["extra"] == 1


def test_licensing_entitlement_forge_by_content_id_and_product_id():
    bridge = _bootstrapped_bridge()
    xbl_bridge.ENTITLEMENT_FORGE_CONTENT_IDS.add("11111111-1111-1111-1111-111111111111")
    xbl_bridge.UPSELL_BYPASS_PRODUCT_IDS.add("9NBLGGH99999")

    # Match via contentId
    f1 = _make_flow(
        method="POST",
        host="licensing.mp.microsoft.com",
        path="/v7.0/licenses/content",
        content=json.dumps({"contentId": "11111111-1111-1111-1111-111111111111"}).encode(),
        resp_status=200,
        resp_content=json.dumps({"satisfactionFailure": {"reason": "NoEntitlement"}}).encode(),
    )
    bridge.response(f1)
    assert "satisfactionFailure" not in json.loads(f1.response.content.decode())

    # Match via remediationProductSkus[].productId
    f2 = _make_flow(
        method="POST",
        host="licensing.mp.microsoft.com",
        path="/v7.0/licenses/content",
        content=b"{}",
        resp_status=200,
        resp_content=json.dumps({
            "satisfactionFailure": {
                "remediationProductSkus": [{"productId": "9nblggh99999"}]
            }
        }).encode(),
    )
    bridge.response(f2)
    assert "satisfactionFailure" not in json.loads(f2.response.content.decode())


def test_license_dump_flag_not_burned_by_unrelated_dead_backend_host():
    bridge = _bootstrapped_bridge()
    f_ping = _make_flow(
        method="GET",
        host="ping.wordament.net",
        path="/status",
        resp_status=503,
        resp_content=b"offline",
    )
    bridge.response(f_ping)
    assert bridge._license_xml_dumped is False


def test_acquire_receipt_forge_allowlist_and_xml_escaping():
    bridge = _bootstrapped_bridge()
    pid = "12345678-1234-1234-1234-1234567890AB"
    xbl_bridge.ACQUIRE_RECEIPT_FORGE_PRODUCT_IDS.add(pid)

    f = _make_flow(
        method="GET",
        host="licensingwindows.mp.microsoft.com",
        path=f"/Licensing/License/AcquireReceipt/6.2/0?productId={pid}",
        resp_status=200,
        resp_content=b'<ReceiptResponse ErrorCode="0xc03f300a"/>',
    )
    bridge.response(f)
    root = ET.fromstring(f.response.content)
    assert root.attrib["ErrorCode"] == "0"
    app_receipt = root.find(".//AppReceipt")
    assert app_receipt is not None
    assert app_receipt.attrib["AppId"] == pid

    # Non-allowlisted productId passes through untouched
    orig = b'<ReceiptResponse ErrorCode="0xc03f300a"/>'
    f_other = _make_flow(
        method="GET",
        host="licensingwindows.mp.microsoft.com",
        path="/Licensing/License/AcquireReceipt/6.2/0?productId=00000000-0000-0000-0000-000000000000",
        resp_status=200,
        resp_content=orig,
    )
    bridge.response(f_other)
    assert f_other.response.content == orig


# ---------------------------------------------------------------------------
# Magic-host (xct-bridge.invalid) routes
# ---------------------------------------------------------------------------


def test_bridge_intercept_diag_works_when_unbootstrapped():
    bridge = xbl_bridge.XblBridge()
    flow = _make_flow(
        method="POST",
        host=xbl_bridge.BRIDGE_INTERCEPT_HOST,
        path="/xbox/diag",
        content=b"shim loaded",
    )
    bridge.request(flow)
    assert flow.response is not None
    assert flow.response.status_code == 204


def test_bridge_intercept_user_and_unknown_route():
    bridge = _bootstrapped_bridge()
    flow = _make_flow(method="GET", host=xbl_bridge.BRIDGE_INTERCEPT_HOST, path="/xbox/user")
    bridge.request(flow)
    assert flow.response.status_code == 200
    data = json.loads(flow.response.content.decode())
    assert data == {"xuid": 2533274790000001, "gamertag": "TestPlayer"}

    f404 = _make_flow(method="GET", host=xbl_bridge.BRIDGE_INTERCEPT_HOST, path="/xbox/nope")
    bridge.request(f404)
    assert f404.response.status_code == 404


def test_bridge_intercept_profile_substitutes_xuid_zero():
    bridge = _bootstrapped_bridge()
    upstream_resp = {
        "profileUsers": [{
            "settings": [
                {"id": "Gamertag", "value": "TestPlayer"},
                {"id": "Gamerscore", "value": "12345"},
                {"id": "PublicGamerpic", "value": "https://img/pic.png"},
                {"id": "XboxOneRep", "value": "GoodPlayer"},
            ]
        }]
    }
    captured_urls: list[str] = []

    def _fake_open(req, timeout=15):
        captured_urls.append(req.full_url)
        return _FakeHTTPResp(json.dumps(upstream_resp).encode())

    flow = _make_flow(
        method="GET",
        host=xbl_bridge.BRIDGE_INTERCEPT_HOST,
        path="/xbox/users/0/profile",
    )
    with mock.patch.object(xbl_bridge._NOPROXY_OPENER, "open", side_effect=_fake_open):
        bridge.request(flow)

    assert flow.response.status_code == 200
    assert f"xuid({bridge.xuid})" in captured_urls[0]
    body = json.loads(flow.response.content.decode())
    assert body["gamertag"] == "TestPlayer"
    assert body["gamerscore"] == 12345
    assert body["gamerPictureUrl"] == "https://img/pic.png"
    assert body["reputation"] == 75.0


def test_bridge_intercept_achievements_forwards_skip_max_unlocked_and_substitutes_xuid_zero():
    bridge = _bootstrapped_bridge()
    upstream_resp = {
        "achievements": [{
            "id": 7,
            "titleId": 961415123,
            "name": "First Jump",
            "description": "Jump once",
            "lockedDescription": "Try jumping",
            "gamerscore": 10,
            "unlocked": True,
            "isSecret": False,
            "imageId": 1,
            "sequence": 1,
            "timeUnlocked": "2026-05-01T00:00:00Z",
            "type": 1,
            "flags": 1,
            "unlockedOnline": True,
            "platform": 4,
            "imageUrl": "https://img/a.png",
        }],
        "pagingInfo": {"totalRecords": 20},
    }
    captured_urls: list[str] = []

    def _fake_open(req, timeout=15):
        captured_urls.append(req.full_url)
        return _FakeHTTPResp(json.dumps(upstream_resp).encode())

    flow = _make_flow(
        method="GET",
        host=xbl_bridge.BRIDGE_INTERCEPT_HOST,
        path="/xbox/users/0/title/961415123/achievements?skipItems=5&maxItems=25&unlockedOnly=true",
    )
    with mock.patch.object(xbl_bridge._NOPROXY_OPENER, "open", side_effect=_fake_open):
        bridge.request(flow)

    assert flow.response.status_code == 200
    assert f"xuid({bridge.xuid})" in captured_urls[0]
    assert "skipItems=5" in captured_urls[0]
    assert "maxItems=25" in captured_urls[0]
    assert "unlockedOnly=true" in captured_urls[0]
    data = json.loads(flow.response.content.decode())
    assert data["totalRecords"] == 20
    assert data["items"][0]["isEarned"] is True
    assert data["items"][0]["gamerscore"] == 10


def test_bridge_intercept_unlock_refreshes_proxy_cache():
    bridge = _bootstrapped_bridge()
    tid = 961415122
    bridge._achievements_cache[tid] = b"[]"
    calls: list[tuple[str, str]] = []

    def _fake_open(req, timeout=15):
        calls.append((req.get_method(), req.full_url))
        if req.get_method() == "POST":
            return _FakeHTTPResp(b"{}", status=200)
        return _FakeHTTPResp(json.dumps({
            "achievements": [{"id": 3, "name": "Earned", "unlocked": True, "gamerscore": 15}]
        }).encode())

    flow = _make_flow(
        method="POST",
        host=xbl_bridge.BRIDGE_INTERCEPT_HOST,
        path=f"/xbox/users/0/title/{tid}/achievements/3/unlock",
    )
    with mock.patch.object(xbl_bridge._NOPROXY_OPENER, "open", side_effect=_fake_open):
        bridge.request(flow)

    assert flow.response.status_code == 200
    assert calls[0][0] == "POST"
    assert f"xuid({bridge.xuid})" in calls[0][1]
    assert len(calls) == 2  # POST unlock + GET cache refresh
    cached = json.loads(bridge._achievements_cache[tid].decode())
    assert cached[0]["name"] == "Earned"


def test_token_auto_refresh_and_backoff():
    bridge = _bootstrapped_bridge()
    # Mark token as near expiry
    bridge._xsts_not_after = time.time() + 60
    bridge._last_bootstrap_attempt = 0.0

    with mock.patch.object(bridge, "_bootstrap") as mock_boot:
        assert bridge._ensure_token_ready() is True
        assert mock_boot.call_count == 1
        # Second call within retry window must not hammer bootstrap
        assert bridge._ensure_token_ready() is True
        assert mock_boot.call_count == 1


def test_suppress_connection_events_filter():
    flt = xbl_bridge._SuppressConnectionEvents()

    def _rec(msg: str) -> logging.LogRecord:
        return logging.LogRecord("mitmproxy", logging.INFO, "", 0, msg, (), None)

    assert flt.filter(_rec("127.0.0.1:5000: client connect")) is False
    assert flt.filter(_rec("HTTP/2 protocol error: Connection-specific header field present")) is False
    assert flt.filter(_rec("[xbl_bridge] bridged GET profile.xboxlive.com/users/me/id")) is True
