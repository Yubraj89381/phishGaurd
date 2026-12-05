# PhishGuard — URL phishing detection website

A local Flask web application inspired by the screenshots supplied in the conversation. It includes:
- Landing page and demo admin login
- CSV/XLS/XLSX dataset upload
- Model training: Gradient Boosting, Random Forest, Extra Trees, Decision Tree, Logistic Regression and SVM
- URL scanning and SAFE/UNSAFE results
- Model performance metrics, charts and scan history
- 34 lexical URL features extracted from a URL

## 1. Requirements
Install Python 3.10 or newer. Open a terminal in this folder and run:

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate
pip install -r requirements.txt
```

## 2. Start the website
```bash
python app.py
```
Open http://127.0.0.1:5000

Demo login:
- Username: `admin`
- Password: `admin123`

Change these credentials before deploying anywhere public. You can set `ADMIN_USER`, `ADMIN_PASSWORD`, and `SECRET_KEY` as environment variables.

## 3. Prepare a dataset
Upload a CSV or Excel file with at least:
- `url`: the full website URL
- `label`: `1` for phishing/malicious and `0` for legitimate/safe

Accepted label text includes phishing/malicious/unsafe and legitimate/benign/safe. At least 20 valid rows and both classes are required. More data, representative sources and careful labeling are strongly recommended.

Example CSV:

```csv
url,label
https://example.com,0
http://account-verify-example.test/login,1
```

After login, choose **Upload** and select the dataset. The app extracts the 34 URL features and trains all six models. The models are evaluated on a stratified 20% holdout split. Performance results appear under Performance and Graphs.

## 4. Scan URLs
Open Scanner, select a trained model, enter a URL and press Analyze URL.

## Important limitations
This is a functional educational prototype, not a production-grade anti-phishing service. It uses URL-string features only; it does not fetch website content, inspect certificates, follow redirects, or check live threat-intelligence feeds. Model performance depends entirely on the quality and representativeness of the uploaded dataset. A model's SAFE result is not a guarantee that a site is safe. Never visit suspicious links just to test them. Do not expose this development server to the public internet without adding secure authentication, HTTPS, CSRF protection, upload limits, monitoring and deployment hardening.


## 5. Compare two datasets (new feature)
The Upload page now requires **two files at once**: Dataset A and Dataset B. Both must contain `url` and `label` columns, with 0 = legitimate and 1 = phishing.

For a controlled comparison, the app applies the same:
- 34 URL feature definitions
- Six machine-learning algorithms
- 80/20 stratified train/test split
- `random_state=42`

Each dataset is trained and evaluated independently. The Performance page displays Dataset A and Dataset B metrics side by side, and Graphs compares their accuracy and F1 scores. The Scanner lets you select whether to use the model trained on Dataset A or Dataset B.

**Research interpretation:** This feature compares each dataset's own holdout performance. It does not by itself measure cross-dataset generalization. For that, train on A and test on B, then train on B and test on A; these are separate experiments and should be reported separately.

## Windows quick start (corrected package)
Recommended: Python 3.12. Open the extracted project folder in VS Code. Run `START_WINDOWS.bat` from File Explorer, or use the following PowerShell commands:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000. Login with admin / admin123. Upload the two CSV files already extracted into `datasets/`. Training all six models on both datasets may take considerable time; watch the terminal and do not close it. No trained models are included in the original archive. Graphs require internet access for Chart.js. The application runs locally with debug mode disabled. Do not use Live Server for this Flask application.

The corrected layout places HTML in `templates/` and CSS in `static/`. Runtime data and trained models are stored in `data/` and `models/`.
