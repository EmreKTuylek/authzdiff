"""Start VAmPI (vulnerable mode) on 127.0.0.1:5000 without the Werkzeug debugger.

Usage: <vampi>/.venv/Scripts/python bench/run_vampi.py <vampi dir>
app.py itself binds 0.0.0.0 with debug=True; this runs the same file with those two values
changed, so the debugger console is never reachable from the network.
"""
import os
import sys

root = os.path.abspath(sys.argv[1])
os.chdir(root)
sys.path.insert(0, root)
os.environ.setdefault("vulnerable", "1")
os.environ.setdefault("tokentimetolive", "86400")  # default 60 s expires mid-benchmark
src = open("app.py", encoding="utf-8").read()
src = src.replace("host='0.0.0.0'", "host='127.0.0.1'").replace("debug=True", "debug=False")
exec(compile(src, os.path.join(root, "app.py"), "exec"), {"__name__": "__main__"})
