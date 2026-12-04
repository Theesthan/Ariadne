"""Multiple-entrypoint fixture. Parsed, never executed.

Two independent entrypoints (a Flask route and a __main__ guarded CLI function)
both reach `PIL.ImageMath.eval`. A third route reaches nothing.
"""
from PIL import ImageMath
from flask import Flask

app = Flask(__name__)


@app.route("/evaluate")
def evaluate_expression() -> str:
    return str(ImageMath.eval("a+b", a=1, b=2))


@app.route("/health")
def health() -> dict:
    return {"ok": True}


def cli_main() -> str:
    return str(ImageMath.eval("a*2", a=3))


if __name__ == "__main__":
    cli_main()
