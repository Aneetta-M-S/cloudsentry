from flask import Flask, render_template
import json

app = Flask(__name__)

@app.route('/')
def dashboard():
    with open('report.json') as f:
        report = json.load(f)
    return render_template('dashboard.html', report=report)

if __name__ == '__main__':
    app.run(debug=True, port=5000)