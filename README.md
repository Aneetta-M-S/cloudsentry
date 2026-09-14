# CloudSentry — AWS Security Posture Scanner

A Python-based security scanner that connects to an AWS account, checks for common misconfigurations across S3, EC2 security groups, and IAM, and generates a scored report with a web dashboard.

## Features
- Detects publicly accessible S3 buckets (Block Public Access + bucket policy checks)
- Detects security groups with SSH (port 22) open to 0.0.0.0/0
- Detects IAM users without MFA enabled
- Generates a weighted security score (0–100) based on finding severity
- Outputs a structured JSON report
- Flask web dashboard to visualize findings

## Tech stack
- Python, boto3 (AWS SDK)
- Flask (dashboard)
- AWS IAM, S3, EC2

## Setup
1. Clone this repo
2. Create a virtual environment: `python3 -m venv venv && source venv/bin/activate`
3. Install dependencies: `pip install -r requirements.txt`
4. Configure AWS credentials: `aws configure`
5. Run the scanner: `python scanner.py`
6. Launch the dashboard: `python app.py`
7. Open `http://127.0.0.1:5000`

## Screenshots
![Dashboard](screenshot.png)


