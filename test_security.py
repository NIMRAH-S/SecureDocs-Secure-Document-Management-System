"""Run only against a temporary, isolated local instance."""
import tempfile, os, threading, urllib.request, urllib.error, urllib.parse, http.cookiejar, re, unittest
from pathlib import Path
TEMP=tempfile.TemporaryDirectory(); os.environ['SECUREDOCS_DATA']=TEMP.name
import app
from http.server import ThreadingHTTPServer
server=ThreadingHTTPServer(('127.0.0.1',0),app.Handler); threading.Thread(target=server.serve_forever,daemon=True).start(); BASE='http://127.0.0.1:'+str(server.server_port)
class Client:
    def __init__(self,name):
        self.op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())); self.request('/login',dict(name=name,password='synthetic-demo-password')); _,body=self.request('/'); self.csrf=re.search('name="csrf" value="([^"]+)',body.decode()).group(1)
    def request(self,path,data=None):
        if data is not None:
            if hasattr(self,'csrf'):data=dict(data,csrf=self.csrf)
            data=urllib.parse.urlencode(data).encode()
        try:
            with self.op.open(BASE+path,data) as r:return r.status,r.read()
        except urllib.error.HTTPError as e:return e.code,e.read()
class SecurityTests(unittest.TestCase):
    def test_all(self):
        for n in ('alice','bob','charlie','admin'):app.add_user(n,'synthetic-demo-password','admin' if n=='admin' else 'user')
        a,b,c,admin=[Client(n) for n in ('alice','bob','charlie','admin')]
        message=b'Synthetic confidential document 123'; self.assertEqual(a.request('/upload',dict(name='sample.txt',data=message.decode()))[0],200)
        with app.db() as db:i=db.execute('SELECT id FROM docs').fetchone()[0]
        path='/download/'+i
        def check(label,actual,expected):
            self.assertEqual(actual,expected); print(f'{label}: expected={expected!r}; actual={actual!r}; PASS',flush=True)
        # Exercise the browser's multipart wire format with non-text bytes.
        binary=b"\x00\xff\x80PDF-like\r\n\x00"
        boundary='SecureDocsTestBoundary'
        body=(f'--{boundary}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{a.csrf}\r\n--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="binary.bin"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()+binary+f'\r\n--{boundary}--\r\n'.encode()
        req=urllib.request.Request(BASE+'/upload',data=body,headers={'Content-Type':'multipart/form-data; boundary='+boundary})
        with a.op.open(req) as response: check('Multipart binary upload',response.status,200)
        with app.db() as db: binary_id=db.execute('SELECT id FROM docs WHERE name=?',('binary.bin',)).fetchone()[0]
        check('Binary round trip',a.request('/download/'+binary_id),(200,binary))
        check('Binary deletion',a.request('/delete/'+binary_id,{})[0],200)
        check('Positive owner retrieval',a.request(path),(200,message)); check('1 Unauthorized access',b.request(path)[0],403)
        c.request('/upload',dict(name='other.txt',data='Other synthetic content'))
        with app.db() as db:other=db.execute('SELECT id FROM docs WHERE owner="charlie"').fetchone()[0]
        check('2 Identifier manipulation',a.request('/download/'+other)[0],403)
        blob=app.ROOT/'blobs'/i; original=blob.read_bytes(); check('3 Storage exposure: plaintext absent',message in original,False)
        altered=bytearray(original); altered[-1]^=1; blob.write_bytes(altered); check('4 Modified blob',a.request(path)[0],409); blob.write_bytes(original)
        a.request('/share/'+i,dict(user='bob',role='viewer')); check('Viewer download',b.request(path)[0],200); check('5 Privilege misuse',b.request('/delete/'+i,{})[0],403); check('Admin cannot read',admin.request(path)[0],403)
        a.request('/share/'+i,dict(user='bob',role='editor')); check('Editor replacement',b.request('/replace/'+i,dict(data='edited content'))[0],200); check('Owner sees edit',a.request(path),(200,b'edited content'))
        a.request('/revoke/'+i,dict(user='bob')); check('6 Revocation',b.request(path)[0],403); check('Audit intact',app.verify_audit(),True)
        with app.db() as db:db.execute('UPDATE audit SET payload=? WHERE seq=1',('tampered',))
        check('7 Audit alteration',app.verify_audit(),False)
        check('Owner deletion',a.request('/delete/'+i,{})[0],200); check('Deleted blob absent',blob.exists(),False)
if __name__=='__main__': unittest.main(verbosity=2)
