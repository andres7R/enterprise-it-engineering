import unittest
from studio import parse_csv,csv_export
from streamlit.testing.v1 import AppTest
from pathlib import Path

class StudioTests(unittest.TestCase):
    def test_parser(self):
        self.assertEqual(parse_csv(b"a,b\nx,y\n",["a","b"]),[{"a":"x","b":"y"}])
    def test_bad_header(self):
        with self.assertRaises(ValueError):
            parse_csv(b"x\n1\n",["a"])
    def test_formula(self):
        self.assertIn("'=1+1",csv_export([{"a":"=1+1"}]))
    def test_demo_render(self):
        app=AppTest.from_file(str(Path(__file__).resolve().parents[1]/"studio.py")).run(timeout=30)
        self.assertEqual(len(app.exception),0)
        self.assertEqual(app.metric[0].value,"3")
        self.assertEqual(app.metric[3].value,"3")
