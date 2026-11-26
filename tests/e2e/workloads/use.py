"""Uses sqlparse and sqlite3 (in memory); starts no subprocess."""
import sqlite3

import sqlparse

assert sqlparse.format("select 1") == "select 1"
con = sqlite3.connect(":memory:")
assert con.execute("select 1 + 1").fetchone() == (2,)
con.close()
