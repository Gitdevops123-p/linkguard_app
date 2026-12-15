import os
import socket

from flask import Flask, jsonify, render_template, request

from checks import assess

app = Flask(__name__)

# Kubernetes will set these later. The defaults are for your laptop.
INFRA = {
    "pod": os.getenv("POD_NAME", socket.gethostname()),
    "zone": os.getenv("ZONE", "local"),
    "version": os.getenv("APP_VERSION", "0.1.0"),
}


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/")
def home():
    return render_template("index.html", infra=INFRA)


@app.post("/api/check")
def check():
    body = request.get_json(silent=True)
    link = body.get("link") if isinstance(body, dict) else None
    if not isinstance(link, str):
        return jsonify(error="Enter a link or domain"), 400
    try:
        return jsonify(assess(link))
    except ValueError as problem:
        return jsonify(error=str(problem)), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
