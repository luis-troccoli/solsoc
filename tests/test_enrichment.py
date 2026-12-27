from __future__ import annotations

from solsoc.enrichment import _extract_iocs, _is_ip, _is_domain, _is_hash, enrich_alert_text


class TestIOCDetection:
    def test_detects_external_ip(self):
        iocs = _extract_iocs("Connection from 203.0.113.45 on port 22")
        assert "203.0.113.45" in iocs["ips"]

    def test_ignores_private_ip(self):
        iocs = _extract_iocs("Login from 192.168.1.100")
        assert "192.168.1.100" not in iocs["ips"]

    def test_ignores_private_10(self):
        iocs = _extract_iocs("Traffic from 10.0.0.1")
        assert "10.0.0.1" not in iocs["ips"]

    def test_detects_hash(self):
        iocs = _extract_iocs("File hash: d41d8cd98f00b204e9800998ecf8427e")
        assert "d41d8cd98f00b204e9800998ecf8427e" in iocs["hashes"]

    def test_detects_domain(self):
        iocs = _extract_iocs("Connection to malicious.example.com")
        assert "malicious.example.com" in iocs["domains"]

    def test_is_ip(self):
        assert _is_ip("203.0.113.45")
        assert not _is_ip("not-an-ip")

    def test_is_hash_md5(self):
        assert _is_hash("d41d8cd98f00b204e9800998ecf8427e")

    def test_is_hash_sha256(self):
        assert _is_hash("a" * 64)

    def test_is_domain(self):
        assert _is_domain("malware.example.com")
        assert not _is_domain("not a domain")


class TestEnrichAlertText:
    def test_no_keys_returns_none(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
        result = enrich_alert_text("Connection from 203.0.113.45")
        assert result is None

    def test_empty_text_returns_none(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake_key")
        result = enrich_alert_text("")
        assert result is None
