# Demonstration guide
1. Start the server as described in README. Sign in as admin and create two ordinary test users with unique passwords of at least 12 characters. Never use real documents.
2. Sign out and sign in as the first user. Upload `test_data/sample.txt`. Verify integrity and download. Copy the download URL for a controlled test.
3. In a separate browser profile, sign in as the second user. Paste the URL; expect 403. Upload a separate document and copy its URL. As the first user, paste that URL; expect 403.
4. As owner, share the first document with the second user as viewer. Confirm download succeeds, but delete is not permitted (automated test sends a direct POST).
5. Change grant to editor and replace the content. Revoke access and retry download from the second profile; expect 403. Previously saved copies remain readable.
6. Run `python test_security.py` separately. Show the actual ciphertext exposure, integrity failure and audit tampering checks in the terminal. These destructive tests use temporary data only.
7. Sign in as admin and inspect the audit trail. Explain why admin status does not grant document access. Show architecture and discuss limitations.
