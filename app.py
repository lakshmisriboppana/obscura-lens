from flask import Flask, render_template, request, jsonify
from analyzer import analyze_input

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json(force=True)
    url = data.get("url", "")
    text = data.get("text", "")
    html = data.get("html", "")
    note = data.get("note", "")

    result = analyze_input(url, text, html, note)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)
