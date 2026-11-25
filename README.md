# SecureDocs — Secure Document Management System
CS3002 Information Security | Local educational prototype

## Run on Windows (PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py --init
.\.venv\Scripts\python.exe app.py
```
Open http://127.0.0.1:8000, sign in as `admin` with the password entered during initialization, and create two ordinary users from the admin dashboard. On Linux/macOS use `python3 -m venv .venv` and `.venv/bin/python` instead. Python 3.10+ recommended. Run initialization only once per runtime directory.

Upload a synthetic file, share it with the second user as viewer or editor, and verify or download it. Downloads use a generic `document.bin` filename; rename locally to the original extension. The owner can revoke sharing and delete the document. Administrators can inspect the audit chain but cannot automatically download others' files.

## Automated tests
```powershell
.\.venv\Scripts\python.exe test_security.py
```
The test suite creates a temporary isolated database, random keys, synthetic accounts and files; it does not modify your normal workspace. Evidence is saved in `evidence/test_output.txt` from a real execution. For the manual demonstration follow `docs/demo.md`.

## Structure
- `app.py`: web interface, authentication, ACL, encryption, audit and storage.
- `test_security.py`: controlled regression and adversarial scenarios.
- `docs/`: architecture, design and testing report, presentation, demonstration guide.
- `test_data/`: fictional document.
- `evidence/`: actual test output and response-render screenshots (see evidence/README.md).

## Security scope
Local loopback only. Do not expose this development HTTP server to a network. A production deployment needs HTTPS, secure cookies, rate limiting, MFA, a managed key store, transactional storage, stronger audit anchoring and independent review. Runtime keys, database and files must not be committed. The test credentials are fictional and only used in isolated tests.

## GitHub
Suggested repository: `securedocs-information-security`. Create an empty repository under your own account, then from this folder run `git init`, `git add .`, `git commit -m "Initial SecureDocs prototype"`, `git branch -M main`, `git remote add origin YOUR_REPOSITORY_URL`, and `git push -u origin main`. No remote repository has been created by this package.

## Credits and references
Prepared for CS3002 by Nimrah Shahid (23F-0734), Masooma Mirza (23F-0876), and Eman Ziad (23P-0561). ChatGPT assisted in drafting the prototype, tests and documentation; the group should review, reproduce and explain the work before submission and follow university disclosure rules.
- Python standard library: https://docs.python.org/3/library/ (http.server, sqlite3, hashlib, hmac, secrets, email, unittest)
- PyCA cryptography, AESGCM: https://cryptography.io/en/latest/hazmat/primitives/aead/
- SQLite: https://www.sqlite.org/docs.html
- NIST SP 800-38D: https://csrc.nist.gov/pubs/sp/800/38/d/final
- RFC 7914: https://www.rfc-editor.org/rfc/rfc7914
- RFC 2104: https://www.rfc-editor.org/rfc/rfc2104
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/

The suite also checks multipart binary upload, exact byte recovery and deletion using an HTTP client. This is not a live browser interaction test.
