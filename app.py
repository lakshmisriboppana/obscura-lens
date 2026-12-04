import os

from flask import Flask, jsonify, render_template, request

from analyzer import analyze_input

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB request cap


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Request body must be a JSON object."), 400

    def field(name):
        value = data.get(name, "")
        return value if isinstance(value, str) else ""

    trusted = data.get("trusted", [])
    if not isinstance(trusted, list):
        trusted = []

    result = analyze_input(field("url"), field("text"), field("html"), field("note"), trusted[:500])
    return jsonify(result)


@app.errorhandler(413)
def too_large(_e):
    return jsonify(error="Input is too large (1 MB max)."), 413


@app.errorhandler(500)
def server_error(_e):
    return jsonify(error="Internal error while analyzing."), 500


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
