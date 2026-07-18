from flask import Flask, request, jsonify
from flask_cors import CORS
from analyzer.apk_analyzer import analyze_apk
from analyzer.pdf_analyzer import analyze_pdf
from analyzer.risk_engine import calculate_risk
import os

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


@app.route("/")
def home():
    return jsonify({
        "message": "ScanShield Backend Running",
        "status": "success"
    })


@app.route("/analyze", methods=["POST"])
def analyze():

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    filepath = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(filepath)

    try:
        if file.filename.lower().endswith(".apk"):
            result = analyze_apk(filepath)

        elif file.filename.lower().endswith(".pdf"):
            result = analyze_pdf(filepath)

        else:
            return jsonify({"error": "Unsupported file type"}), 400

        result.update(calculate_risk(result))

        return jsonify(result)

    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


if __name__ == "__main__":if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
    app.run(debug=True)