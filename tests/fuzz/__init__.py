"""Fuzzing of the parsers that take bytes from the network (release checklist R10).

`gen.py` is the seeded generator and the mutators; `tests/test_fuzz_parsers.py` drives every parser with it. Everything
is deterministic from one seed, so a failure prints the seed and the case and can be replayed with the same two numbers.
"""
