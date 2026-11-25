"""Local teaching prototype. Run with python app.py."""
from email.parser import BytesParser
from email.policy import default
import os, sqlite3, secrets, hashlib, hmac, json, uuid, io, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
ROOT=Path(os.environ.get('SECUREDOCS_DATA', Path(__file__).parent/'runtime'))
ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
(ROOT/'blobs').mkdir(exist_ok=True,mode=0o700)
(ROOT/'keys').mkdir(exist_ok=True,mode=0o700)
def key(name):
    p=ROOT/'keys'/name
    if not p.exists():
        try:
            with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f: f.write(secrets.token_bytes(32))
        except FileExistsError: pass
    return p.read_bytes()
ENC=key('encryption'); LOG=key('audit')
def db():
    c=sqlite3.connect(ROOT/'metadata.db'); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
with db() as c:
    c.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, owner TEXT REFERENCES users(name), name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS grants(doc TEXT REFERENCES docs(id) ON DELETE CASCADE, user TEXT REFERENCES users(name), role TEXT CHECK(role IN ('viewer','editor')), PRIMARY KEY(doc,user));
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user TEXT REFERENCES users(name), csrf TEXT, expires INTEGER);
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, payload TEXT, mac TEXT);''')
def password(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1,dklen=32).hex()
def add_user(name,p,role='user'):
    s=secrets.token_hex(16)
    with db() as c: c.execute('INSERT INTO users VALUES(?,?,?,?)',(name,s,password(p,s),role))
def audit(actor,action,target,result):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); last=c.execute('SELECT seq,mac FROM audit ORDER BY seq DESC LIMIT 1').fetchone(); n=last['seq']+1 if last else 1; prev=last['mac'] if last else 'GENESIS'
        payload=json.dumps(dict(seq=n,time=int(time.time()),actor=actor,action=action,target=target,result=result),sort_keys=True,separators=(',',':'))
        mac=hmac.new(LOG,(prev+payload).encode(),hashlib.sha256).hexdigest(); c.execute('INSERT INTO audit VALUES(?,?,?)',(n,payload,mac))
def verify_audit():
    prev='GENESIS'
    with db() as c:
        rows=c.execute('SELECT * FROM audit ORDER BY seq').fetchall()
    for n,r in enumerate(rows,1):
        expected=hmac.new(LOG,(prev+r['payload']).encode(),hashlib.sha256).hexdigest()
        if r['seq']!=n or not hmac.compare_digest(expected,r['mac']): return False
        prev=r['mac']
    return True

def protect(doc,data):
    nonce=secrets.token_bytes(12); return nonce+AESGCM(ENC).encrypt(nonce,data,doc.encode())
def recover(doc,data): return AESGCM(ENC).decrypt(data[:12],data[12:],doc.encode())
def permission(c,doc,user):
    d=c.execute('SELECT * FROM docs WHERE id=?',(doc,)).fetchone()
    if not d:return None,None
    if d['owner']==user:return d,'owner'
    g=c.execute('SELECT role FROM grants WHERE doc=? AND user=?',(doc,user)).fetchone(); return d,g['role'] if g else None
STYLE='''body{font:16px system-ui;background:#edf2f6;color:#172b3a;margin:0}main{max-width:940px;margin:35px auto;background:white;padding:32px;border-radius:14px}h1{color:#174b65}a{color:#12678a}input,select,button{padding:9px;margin:4px;border:1px solid #aab9c4;border-radius:5px}button{background:#174b65;color:white;cursor:pointer}article{border-top:1px solid #dbe3e9;padding:15px 0}small{color:#526775}pre{white-space:pre-wrap;overflow-wrap:anywhere}'''
def page(title,body): return f'<!doctype html><html><head><meta charset="utf-8"><title>{escape(title)}</title><style>{STYLE}</style></head><body><main><small>SECUREDOCS / CS3002</small><h1>{escape(title)}</h1>{body}</main></body></html>'
class Handler(BaseHTTPRequestHandler):
    def reply(self,status,body,headers=()):
        if isinstance(body,str): body=body.encode(); content='text/html; charset=utf-8'
        else: content='application/octet-stream'
        self.send_response(status); self.send_header('Content-Type',content); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"); self.send_header('Content-Length',str(len(body)))
        for k,v in headers:self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def redirect(self,headers=()): self.reply(303,'Redirecting', [('Location','/'),*headers])
    def session(self):
        token=''
        for item in self.headers.get('Cookie','').split(';'):
            k,_,v=item.strip().partition('=')
            if k=='sid': token=v
        with db() as c: return c.execute('SELECT sessions.*,users.role FROM sessions JOIN users ON users.name=sessions.user WHERE token=? AND expires>?',(hashlib.sha256(token.encode()).hexdigest(),int(time.time()))).fetchone()
    def do_GET(self): self.handle_request(False)
    def do_POST(self): self.handle_request(True)
    def handle_request(self,post):
        path=urlsplit(self.path).path; s=self.session(); user=s['user'] if s else 'anonymous'; f={}
        if post:
            try:
                length=int(self.headers.get('Content-Length','0'))
                if length<0 or length>8*1024*1024: return self.reply(413,'Request too large')
                raw=self.rfile.read(length)
                ct=self.headers.get('Content-Type','')
                if ct.startswith('multipart/form-data'):
                    msg=BytesParser(policy=default).parsebytes(('Content-Type: '+ct+'\r\nMIME-Version: 1.0\r\n\r\n').encode()+raw)
                    for part in msg.iter_parts():
                        field=part.get_param('name',header='content-disposition'); payload=part.get_payload(decode=True)
                        if field=='file' and part.get_filename(): f['file_data']=payload; f['file_name']=part.get_filename()
                        elif field: f[field]=payload.decode()
                else: f={k:v[0] for k,v in parse_qs(raw.decode(),keep_blank_values=True).items()}
            except Exception:return self.reply(400,'Bad request')
        if path=='/login' and post:
            with db() as c: u=c.execute('SELECT * FROM users WHERE name=?',(f.get('name',''),)).fetchone()
            if not u or not hmac.compare_digest(u['hash'],password(f.get('password',''),u['salt'])): audit(user,'login','account','denied'); return self.reply(401,page('Login failed','<a href="/">Try again</a>'))
            token=secrets.token_urlsafe(32)
            with db() as c:c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),u['name'],secrets.token_urlsafe(24),int(time.time())+3600))
            audit(u['name'],'login','account','allowed'); return self.redirect([('Set-Cookie',f'sid={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600')])
        if not s:
            if path=='/' and not post:return self.reply(200,page('Sign in','<form method="post" action="/login"><input name="name" placeholder="Username" required><input type="password" name="password" placeholder="Password" required><button>Sign in</button></form>'))
            return self.reply(401,'Authentication required')
        if post and not hmac.compare_digest(f.get('csrf',''),s['csrf']):return self.reply(403,'CSRF check failed')
        def form(action,fields,label): return f'<form method="post" enctype="multipart/form-data" action="{action}"><input type="hidden" name="csrf" value="{s["csrf"]}">{fields}<button>{label}</button></form>'
        if path=='/' and not post:
            body=f'<p>Signed in as <b>{escape(user)}</b> ({escape(s["role"])})</p>'+form('/logout','','Sign out')
            body+='<h2>Upload document</h2>'+form('/upload','<input type="file" name="file" required>','Upload encrypted file')
            body+='<h2>Available documents</h2>'
            with db() as c:
                for d in c.execute('SELECT * FROM docs').fetchall():
                    _,role=permission(c,d['id'],user)
                    if not role:continue
                    i=d['id']; body+=f'<article><b>{escape(d["name"])}</b> · {role}<p><a href="/download/{i}">Download</a> | <a href="/verify/{i}">Verify integrity</a></p>'
                    if role in ('owner','editor'):body+=form('/replace/'+i,'<input type="file" name="file" required>','Replace')
                    if role=='owner':body+=form('/share/'+i,'<input name="user" required placeholder="Recipient"><select name="role"><option>viewer</option><option>editor</option></select>','Share')+form('/revoke/'+i,'<input name="user" required placeholder="Recipient">','Revoke')+form('/delete/'+i,'','Delete')
                    body+='</article>'
            if s['role']=='admin': body+='<h2>Audit administration</h2><a href="/audit">Review audit trail</a>'+form('/create-user','<input name="name" required placeholder="Username"><input name="password" type="password" required placeholder="Password">','Create user')
            return self.reply(200,page('Document workspace',body))
        if post and path=='/logout':
            with db() as c:c.execute('DELETE FROM sessions WHERE token=?',(s['token'],))
            audit(user,'logout','account','allowed'); return self.redirect([('Set-Cookie','sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict')])
        if path=='/audit' and not post:
            if s['role']!='admin':return self.reply(403,'Forbidden')
            with db() as c: rows=c.execute('SELECT payload FROM audit ORDER BY seq').fetchall()
            return self.reply(200,page('Audit trail',f'<p>Chain integrity: {"VALID" if verify_audit() else "INVALID"}</p><pre>'+escape('\n'.join(r['payload'] for r in rows))+'</pre><a href="/">Back</a>'))
        if path=='/create-user' and post:
            if s['role']!='admin':return self.reply(403,'Forbidden')
            try:
                name=f['name'].strip(); p=f['password']; assert name and len(name)<=64 and len(p)>=12; add_user(name,p)
            except (KeyError,AssertionError,sqlite3.IntegrityError):return self.reply(400,'Invalid or duplicate account')
            audit(user,'create_user',name,'allowed'); return self.redirect()
        if path=='/upload' and post:
            name=f.get('file_name',f.get('name','')).strip(); data=f.get('file_data',f.get('data','').encode())
            if not name or len(name)>120 or not data:return self.reply(400,'Invalid document')
            i=uuid.uuid4().hex; (ROOT/'blobs'/i).write_bytes(protect(i,data))
            with db() as c:c.execute('INSERT INTO docs VALUES(?,?,?)',(i,user,name))
            audit(user,'upload',i,'allowed'); return self.redirect()
        parts=path.strip('/').split('/')
        if len(parts)!=2:return self.reply(404,'Not found')
        action,i=parts
        rules={'download':(False,('owner','editor','viewer')),'verify':(False,('owner','editor','viewer')),'replace':(True,('owner','editor')),'share':(True,('owner',)),'revoke':(True,('owner',)),'delete':(True,('owner',))}
        if action not in rules or rules[action][0]!=post:return self.reply(404,'Not found')
        with db() as c:d,role=permission(c,i,user)
        if role not in rules[action][1]:audit(user,action,i,'denied'); return self.reply(403,'Forbidden')
        blob=ROOT/'blobs'/i
        if action in ('download','verify'):
            try:data=recover(i,blob.read_bytes())
            except Exception:audit(user,action,i,'integrity_failure'); return self.reply(409,page('Integrity failure','Document cannot be authenticated.'))
            audit(user,action,i,'allowed')
            if action=='verify':return self.reply(200,page('Integrity verified','<p>Authenticated encryption tag is valid.</p><a href="/">Back</a>'))
            return self.reply(200,data,[('Content-Disposition','attachment; filename="document.bin"')])
        if action=='replace':
            data=f.get('file_data',f.get('data','').encode())
            if not data:return self.reply(400,'Empty document')
            tmp=blob.with_suffix('.'+uuid.uuid4().hex); tmp.write_bytes(protect(i,data)); os.replace(tmp,blob)
        elif action=='share':
            recipient=f.get('user',''); newrole=f.get('role','')
            if newrole not in ('editor','viewer') or recipient==user:return self.reply(400,'Invalid grant')
            try:
                with db() as c:c.execute('INSERT INTO grants VALUES(?,?,?) ON CONFLICT(doc,user) DO UPDATE SET role=excluded.role',(i,recipient,newrole))
            except sqlite3.IntegrityError:return self.reply(400,'Unknown recipient')
        elif action=='revoke':
            with db() as c:c.execute('DELETE FROM grants WHERE doc=? AND user=?',(i,f.get('user','')))
        elif action=='delete':
            with db() as c:c.execute('DELETE FROM docs WHERE id=?',(i,))
            blob.unlink(missing_ok=True)
        audit(user,action,i,'allowed'); return self.redirect()
if __name__=='__main__':
    import argparse,getpass
    p=argparse.ArgumentParser(); p.add_argument('--init',action='store_true'); p.add_argument('--port',type=int,default=8000); a=p.parse_args()
    if a.init:
        pw=getpass.getpass('New admin password (12+ characters): ')
        if len(pw)<12:raise SystemExit('Password too short')
        add_user('admin',pw,'admin'); print('Administrator created.')
    else: print(f'SecureDocs: http://127.0.0.1:{a.port}'); ThreadingHTTPServer(('127.0.0.1',a.port),Handler).serve_forever()
