"""Smoke test for the scorer math and the two rule emulations: python bench/test_score.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from score import auth_analyzer, autorize, label_for, metrics  # noqa: E402

# 2 TP, 1 FP, 1 FN, 1 TN -> precision 2/3, recall 2/3, F1 2/3
m = metrics([(True, True), (True, True), (False, True), (True, False), (False, False)])
assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 1, 1), m
assert abs(m["precision"] - 2 / 3) < 1e-9 and abs(m["recall"] - 2 / 3) < 1e-9
assert abs(m["f1"] - 2 / 3) < 1e-9

# 1 TP, 0 FP, 3 FN -> precision 1, recall 0.25, F1 0.4
m = metrics([(True, True), (True, False), (True, False), (True, False)])
assert m["precision"] == 1 and m["recall"] == 0.25 and abs(m["f1"] - 0.4) < 1e-9

# nothing predicted: precision undefined, F1 0
m = metrics([(True, False), (False, False)])
assert m["precision"] is None and m["recall"] == 0 and m["f1"] == 0

assert autorize((200, "x"), (403, "x")) == "Enforced!"
assert autorize((200, "x"), (200, "x")) == "Bypassed!"
assert autorize((200, "x"), (200, "y")) == "Is enforced???"
assert auth_analyzer((200, "a" * 100), (200, "a" * 100)) == "SAME"
assert auth_analyzer((200, "a" * 100), (200, "b" * 105)) == "SIMILAR"
assert auth_analyzer((200, "a" * 100), (200, "b" * 106)) == "DIFFERENT"
assert auth_analyzer((200, "x"), (401, "x")) == "DIFFERENT"

labels = [{"pattern": "/a/\\d+", "identity": "B", "vulnerable": True},
          {"pattern": "/a/\\d+", "identity": "anon", "vulnerable": False},
          {"pattern": "/b", "identity": "*", "vulnerable": False}]
assert label_for(labels, "http://h/a/7", "B") is True
assert label_for(labels, "http://h/a/7", "anon") is False
assert label_for(labels, "http://h/b", "anon") is False

print("ok")
