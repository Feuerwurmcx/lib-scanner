"""Like use.py, and runs the Rust program uv once."""
import sqlite3
import subprocess

import sqlparse

assert sqlparse.format("select 1") == "select 1"
con = sqlite3.connect(":memory:")
assert con.execute("select 1 + 1").fetchone() == (2,)
con.close()
subprocess.run(["uv", "--version"], check=True)
