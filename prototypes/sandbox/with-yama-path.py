#!/usr/bin/python3
"""Test helper: with-yama-path.py MODULE.py YAMA_FILE [ARGS...]

Imports a broker module, points its YAMA_PATH at YAMA_FILE and runs its main() with ARGS. The brokers
have no command-line option for this: the path is a module constant, and only a test changes it."""
import importlib.util, sys

path, yama = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("broker_under_test", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.YAMA_PATH = yama
sys.argv = [path] + sys.argv[3:]
mod.main()
