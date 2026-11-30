"""Contract test: tron must read kitchen-microsegmenter's policy format exactly as nftables will
enforce it. The fixture is a vendored copy of kitchen-microsegmenter/examples/kitchen.json — if that
format changes, re-vendor it and this test tells you whether tron still agrees with the firewall."""
import json
import pathlib
import unittest

from tron.grid import classify

POLICY = json.loads((pathlib.Path(__file__).parent / "fixtures/microseg-kitchen.json").read_text())


class MicrosegContract(unittest.TestCase):
    def test_reads_the_microseg_format_extra_keys_and_all(self):
        f = POLICY["flows"][0]
        c = {"src_zone": f["src_zone"], "dst_zone": f["dst_zone"], "port": f["port"], "proto": f.get("proto", "tcp")}
        self.assertEqual(classify(POLICY, c)["verdict"], "sanctioned")

    def test_protocol_is_part_of_the_sanction(self):
        # nftables only accepts the sanctioned protocol. If tron ignored proto, a UDP packet on a
        # TCP-sanctioned port would look "sanctioned" to tron while the firewall drops it.
        f = POLICY["flows"][0]
        other = "udp" if f.get("proto", "tcp") == "tcp" else "tcp"
        c = {"src_zone": f["src_zone"], "dst_zone": f["dst_zone"], "port": f["port"], "proto": other}
        self.assertNotEqual(classify(POLICY, c)["verdict"], "sanctioned")

    def test_missing_proto_defaults_to_tcp_on_both_sides(self):
        f = POLICY["flows"][0]
        c = {"src_zone": f["src_zone"], "dst_zone": f["dst_zone"], "port": f["port"]}
        expected = "sanctioned" if f.get("proto", "tcp") == "tcp" else "unsanctioned"
        self.assertEqual(classify(POLICY, c)["verdict"], expected)


    def test_an_unaudited_uptier_flow_is_not_sanctioned(self):
        # kitchen-microsegmenter lints this as `uptier-flow` and refuses to generate rules, so the
        # firewall never accepts it. tron must not call that traffic "sanctioned".
        policy = dict(POLICY, flows=POLICY["flows"] + [{"src_zone": "iot", "dst_zone": "pos", "port": 443}])
        self.assertIn("iot", policy["zones"]); self.assertIn("pos", policy["zones"])
        c = {"src_zone": "iot", "dst_zone": "pos", "port": 443, "proto": "tcp"}
        self.assertEqual(classify(policy, c)["verdict"], "intrusion")

    def test_an_audited_uptier_flow_is_sanctioned(self):
        policy = dict(POLICY, flows=POLICY["flows"] + [
            {"src_zone": "iot", "dst_zone": "pos", "port": 443, "audited_exception": True}])
        c = {"src_zone": "iot", "dst_zone": "pos", "port": 443}
        self.assertEqual(classify(policy, c)["verdict"], "sanctioned")

    def test_observed_protocol_case_and_null_are_normalised(self):
        f = POLICY["flows"][0]
        base = {"src_zone": f["src_zone"], "dst_zone": f["dst_zone"], "port": f["port"]}
        self.assertEqual(classify(POLICY, dict(base, proto=f.get("proto", "tcp").upper()))["verdict"], "sanctioned")
        if f.get("proto", "tcp") == "tcp":
            self.assertEqual(classify(POLICY, dict(base, proto=None))["verdict"], "sanctioned")

    def test_policy_protocols_microseg_rejects_are_not_sanctioned(self):
        # microseg refuses "TCP", null or "icmp" in a policy (invalid-field), so no rule exists
        for bad in ("TCP", None, "icmp"):
            with self.subTest(proto=bad):
                policy = dict(POLICY, flows=[{"src_zone": "boh", "dst_zone": "boh", "port": 9, "proto": bad}])
                c = {"src_zone": "boh", "dst_zone": "boh", "port": 9, "proto": "tcp"}
                self.assertNotEqual(classify(policy, c)["verdict"], "sanctioned")


if __name__ == "__main__":
    unittest.main()
