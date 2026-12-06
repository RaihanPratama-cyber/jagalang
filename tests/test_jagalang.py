import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from jagalang import run_program, tokenize, Parser, JagaError

SOC = open(os.path.join(os.path.dirname(__file__), "..", "examples", "soc.jaga")).read()
ATTACK = {"attachment_name": "undangan.apk", "country": "NL", "failed_logins": 9,
          "home_country": "ID", "hour": 2, "hours_since_home_login": 1,
          "is_admin": True, "success_after_failures": True}
CLEAN = {"attachment_name": "laporan.pdf", "country": "ID", "failed_logins": 1,
         "home_country": "ID", "hour": 10, "hours_since_home_login": 20,
         "is_admin": False, "success_after_failures": False}

class TestJaga(unittest.TestCase):
    def test_attack_fires_all_rules(self):
        r = run_program(SOC, ATTACK)
        self.assertEqual(len(r.alerts), 4)
        self.assertEqual(sum(a.score for a in r.alerts), 240)
    def test_clean_fires_none(self):
        self.assertEqual(run_program(SOC, CLEAN).alerts, [])
    def test_trace_explains(self):
        r = run_program(SOC, ATTACK)
        self.assertTrue(any("9 >= 5.0" in t for a in r.alerts for t in a.trace))
    def test_arithmetic_precedence(self):
        r = run_program("print 2 + 3 * 4", {})
        self.assertEqual(r.output, ["14.0"])
    def test_let_and_var(self):
        r = run_program("let x = 7\nprint x * 6", {})
        self.assertEqual(r.output, ["42.0"])
    def test_not_and_or(self):
        src = 'rule "r" severity low when not banned and (risk > 10 or vip == true) then alert "a" score 1 end'
        self.assertEqual(len(run_program(src, {"banned": False, "risk": 3, "vip": True}).alerts), 1)
        self.assertEqual(len(run_program(src, {"banned": True, "risk": 99, "vip": True}).alerts), 0)
    def test_contains_case_insensitive(self):
        src = 'rule "r" severity low when contains(name, ".APK") then alert "a" score 1 end'
        self.assertEqual(len(run_program(src, {"name": "x.apk"}).alerts), 1)
    def test_count_list(self):
        src = 'rule "r" severity low when count(ips) >= 3 then alert "a" score 1 end'
        self.assertEqual(len(run_program(src, {"ips": [1, 2, 3]}).alerts), 1)
    def test_unknown_field_raises(self):
        with self.assertRaises(JagaError):
            run_program("print nope", {})
    def test_syntax_error_raises(self):
        with self.assertRaises(JagaError):
            run_program('rule "r" severity high when true alert "a" score 1 end', {})
    def test_division_by_zero(self):
        with self.assertRaises(JagaError):
            run_program("print 1 / 0", {})
    def test_comments_ignored(self):
        r = run_program("# hello\nprint 1 # trailing", {})
        self.assertEqual(r.output, ["1.0"])
    def test_string_equality(self):
        src = 'rule "r" severity low when country == "ID" then alert "a" score 5 end'
        self.assertEqual(run_program(src, {"country": "ID"}).alerts[0].score, 5)

if __name__ == "__main__":
    unittest.main()
