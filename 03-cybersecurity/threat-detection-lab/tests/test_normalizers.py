"""Normalizer contract tests: parsing, ordering and refusal to guess."""
import unittest
from pathlib import Path

import normalizers

EX = Path(__file__).resolve().parents[1] / "examples"


class LinuxAuth(unittest.TestCase):
    def test_failed_password(self):
        line = ("Dec  5 10:20:00 srv-app-01 sshd[3100]: Failed password for "
                "svc_backup from 198.51.100.37 port 40000 ssh2")
        event, = normalizers.linux_auth([line], 2026)
        self.assertEqual(event["class_uid"], 3002)
        self.assertEqual(event["outcome"], "failure")
        self.assertEqual(event["actor.user"], "svc_backup")
        self.assertEqual(event["src_ip"], "198.51.100.37")
        self.assertEqual(event["ts"], "2026-12-05T10:20:00Z")

    def test_invalid_user_is_still_attributed(self):
        line = ("Dec  5 10:20:44 srv-app-01 sshd[3110]: Failed password for "
                "invalid user admin from 198.51.100.37 port 40100 ssh2")
        event, = normalizers.linux_auth([line], 2026)
        self.assertEqual(event["actor.user"], "admin")

    def test_sudo_extracts_command_and_sensitive_path(self):
        line = ("Dec  5 10:34:02 srv-app-01 sudo[3320]: j.mendez : TTY=pts/1 ; "
                "PWD=/home/j.mendez ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
        event, = normalizers.linux_auth([line], 2026)
        self.assertEqual(event["class_uid"], 1007)
        self.assertEqual(event["actor.user"], "j.mendez")
        self.assertEqual(event["target.user"], "root")
        self.assertEqual(event["file.path"], "/etc/shadow")

    def test_sudo_denial_is_a_failure(self):
        line = ("Dec  5 10:32:00 srv-app-01 sudo[3300]: j.mendez : 3 incorrect "
                "password attempts ; TTY=pts/1 ; PWD=/h ; USER=root ; "
                "COMMAND=/bin/bash")
        event, = normalizers.linux_auth([line], 2026)
        self.assertEqual(event["event_code"], "sudo_denied")
        self.assertEqual(event["outcome"], "failure")

    def test_unparsable_line_is_rejected(self):
        with self.assertRaises(normalizers.TelemetryError):
            normalizers.linux_auth(["not a syslog line"], 2026)

    def test_year_is_supplied_not_inferred(self):
        line = ("Dec  5 10:20:00 h sshd[1]: Failed password for u from "
                "198.51.100.1 port 1 ssh2")
        first, = normalizers.linux_auth([line], 2025)
        second, = normalizers.linux_auth([line], 2026)
        self.assertNotEqual(first["time"], second["time"])


class WebAccess(unittest.TestCase):
    def test_combined_log_format(self):
        line = ('198.51.100.37 - - [05/Dec/2026:10:05:01 +0000] '
                '"GET /app?file=../etc/passwd HTTP/1.1" 200 2048 "-" "curl/8"')
        event, = normalizers.web_access([line], "srv-web-01")
        self.assertEqual(event["class_uid"], 4002)
        self.assertEqual(event["http.status"], 200)
        self.assertEqual(event["bytes_out"], 2048)
        self.assertEqual(event["http.user_agent"], "curl/8")

    def test_dash_byte_count(self):
        line = ('203.0.113.1 - - [05/Dec/2026:10:00:00 +0000] '
                '"HEAD / HTTP/1.1" 304 -')
        event, = normalizers.web_access([line], "srv-web-01")
        self.assertEqual(event["bytes_out"], 0)

    def test_timezone_is_converted_to_utc(self):
        line = ('203.0.113.1 - - [05/Dec/2026:04:00:00 -0600] '
                '"GET / HTTP/1.1" 200 1')
        event, = normalizers.web_access([line], "srv-web-01")
        self.assertEqual(event["ts"], "2026-12-05T10:00:00Z")


class Structured(unittest.TestCase):
    def test_windows_event_mapping(self):
        line = ('{"TimeCreated":"2026-12-05T10:46:00Z","EventID":1102,'
                '"Computer":"dc-01","SubjectUserName":"a.torres"}')
        event, = normalizers.windows_security([line])
        self.assertEqual(event["class_uid"], 3001)
        self.assertEqual(event["activity_name"], "Audit Log Cleared")

    def test_unmapped_event_id_is_rejected(self):
        with self.assertRaises(normalizers.TelemetryError):
            normalizers.windows_security(
                ['{"TimeCreated":"2026-12-05T10:00:00Z","EventID":9999}'])

    def test_firewall_action_validation(self):
        with self.assertRaises(normalizers.TelemetryError):
            normalizers.firewall(
                ['{"ts":"2026-12-05T10:00:00Z","action":"maybe"}'])

    def test_firewall_outcome(self):
        line = ('{"ts":"2026-12-05T10:50:00Z","device":"fw-edge-01",'
                '"action":"allow","src_ip":"10.20.5.30","dst_ip":"203.0.113.77",'
                '"dst_port":443,"proto":"tcp","bytes_out":1000}')
        event, = normalizers.firewall([line])
        self.assertEqual(event["outcome"], "allowed")
        self.assertEqual(event["bytes_out"], 1000)


class Fixtures(unittest.TestCase):
    def test_bundled_dataset_normalizes(self):
        events = normalizers.normalize({
            "linux_auth": EX / "auth.log",
            "web_access": EX / "access.log",
            "windows_security": EX / "windows-security.jsonl",
            "firewall": EX / "firewall.jsonl"}, year=2026)
        self.assertGreater(len(events), 100)
        self.assertEqual([e["time"] for e in events],
                         sorted(e["time"] for e in events))
        self.assertEqual(set(normalizers.CLASSES) >= {e["class_uid"]
                                                      for e in events}, True)

    def test_every_event_uses_the_canonical_contract(self):
        events = normalizers.normalize({"linux_auth": EX / "auth.log"},
                                       year=2026)
        reference = set(events[0])
        for event in events:
            self.assertEqual(set(event), reference)


if __name__ == "__main__":
    unittest.main()
