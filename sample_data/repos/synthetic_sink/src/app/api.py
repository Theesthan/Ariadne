"""Synthetic-sink fixture. Parsed, never executed.

`ariadne_fixture_lib` is not a real distribution and ARIADNE-SYNTH-0001 is not a
real advisory. The catalog entry behind this fixture is marked synthetic, and the
trace has to carry that label so a reader never mistakes it for a reviewed
real-world mapping.
"""
from ariadne_fixture_lib import unsafe_eval
from fastapi import FastAPI

app = FastAPI()


@app.post("/compute")
def compute(expr: str) -> str:
    return unsafe_eval(expr)
