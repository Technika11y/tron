"""Exit codes mean what they say: 0 clean, 1 intrusion (or blind spot with --fail-on-blind),
2 unreadable input."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ENV = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(__file__), "..", "src"))
POLICY = {"zones": {"boh": "boh", "pos": "pos"},
          "flows": [{"src_zone": "boh", "dst_zone": "pos", "port": 443, "audited_exception": True}]}


def tmp(text):
    fh = tempfile.NamedTemporaryFile("w", delete=False)
    fh.write(text)
    fh.close()
    return fh.name


def patrol(policy_text, observed_text, *flags):
    p, o = tmp(policy_text), tmp(observed_text)
    try:
        return subprocess.run([sys.executable, "-m", "tron.cli", "patrol", p, o, *flags],
                              capture_output=True, text=True, env=ENV)
    finally:
        os.unlink(p); os.unlink(o)


class Cli(unittest.TestCase):
    def test_blind_spot_passes_by_default_and_fails_when_asked(self):
        obs = json.dumps({"src_zone": "ghost", "dst_zone": "pos", "port": 443}) + "\n"
        self.assertEqual(patrol(json.dumps(POLICY), obs).returncode, 0)
        self.assertEqual(patrol(json.dumps(POLICY), obs, "--fail-on-blind").returncode, 1)

    def test_malformed_input_is_exit_2(self):
        good_obs = json.dumps({"src_zone": "boh", "dst_zone": "pos", "port": 443}) + "\n"
        for pol, obs in (("{oops", good_obs), (json.dumps([1]), good_obs),
                         (json.dumps({"zones": ["boh"], "flows": []}), good_obs),
                         (json.dumps({"zones": {}, "flows": ["x"]}), good_obs),
                         (json.dumps(POLICY), "not json\n"), (json.dumps(POLICY), "[1, 2]\n")):
            with self.subTest(pol=pol, obs=obs):
                r = patrol(pol, obs)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
