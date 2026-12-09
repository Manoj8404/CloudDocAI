import os, sqlite3, uuid, re, io, secrets
from pathlib import Path
from collections import Counter
from flask import Flask, request, session, redirect, url_for, render_template, abort, send_file, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from pypdf import PdfReader
from docx import Document
BASE=Path(os.getenv('DATA_DIR','data')); BASE.mkdir(parents=True,exist_ok=True)
app=Flask(__name__); app.config.update(SECRET_KEY=os.getenv('SECRET_KEY') or secrets.token_hex(32),MAX_CONTENT_LENGTH=16*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.getenv('SECURE_COOKIE')=='1')
BUCKET=os.getenv('S3_BUCKET')
def db():
 c=sqlite3.connect(BASE/'app.db'); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,password TEXT); CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY,owner INTEGER,name TEXT,size INTEGER,body TEXT,summary TEXT,category TEXT,keywords TEXT); CREATE TABLE IF NOT EXISTS logs(owner INTEGER,event TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);')
def storage(key,data=None,delete=False):
 if BUCKET:
  import boto3
  s=boto3.client('s3',endpoint_url=os.getenv('S3_ENDPOINT') or None)
  if delete: return s.delete_object(Bucket=BUCKET,Key=key)
  if data is not None: return s.put_object(Bucket=BUCKET,Key=key,Body=data)
  return s.get_object(Bucket=BUCKET,Key=key)['Body'].read()
 p=BASE/key
 if delete: return p.unlink(missing_ok=True)
 if data is not None: return p.write_bytes(data)
 return p.read_bytes()
STOP=set('the a an is are was were of to in and or for on with this that it as by be from at what how which who when where can does do'.split())
def words(t): return [w for w in re.findall(r'[a-z]{3,}',t.lower()) if w not in STOP]
def sentences(t): return [s.strip() for s in re.split(r'(?<=[.!?])\s+|\n+',t) if s.strip()]
def analyze(t):
 counts=Counter(words(t)); ss=sentences(t); ranked=sorted(range(len(ss)),key=lambda i:sum(counts[w] for w in words(ss[i]))/max(1,len(words(ss[i]))),reverse=True)[:3]
 cats={'Education':'student course exam university learning','Finance':'invoice payment budget tax revenue','Technology':'software cloud computer network system data','Legal':'agreement contract law legal policy','Healthcare':'patient medical health hospital treatment'}
 scores={k:sum(counts[w] for w in v.split()) for k,v in cats.items()}; cat=max(scores,key=scores.get)
 return ' '.join(ss[i] for i in sorted(ranked))[:2000],cat if scores[cat] else 'Other',', '.join(w for w,n in counts.most_common(10))
def extract(name,b):
 if name.endswith('.pdf'): return '\n'.join(p.extract_text() or '' for p in PdfReader(io.BytesIO(b)).pages[:200])
 if name.endswith('.docx'): return '\n'.join(p.text for p in Document(io.BytesIO(b)).paragraphs)
 return b.decode('utf-8-sig')
@app.before_request
def guard():
 if 'csrf' not in session: session['csrf']=secrets.token_hex(24)
 if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(400)
 if request.endpoint not in ('login','register','health','static') and not session.get('uid'): return redirect(url_for('login'))
def log(c,event): c.execute('INSERT INTO logs(owner,event) VALUES(?,?)',(session['uid'],event))
@app.route('/health')
def health(): return {'status':'ok'}
@app.route('/login',methods=['GET','POST'])
@app.route('/register',methods=['GET','POST'])
def login():
 register=request.path=='/register'
 if request.method=='POST':
  email=request.form.get('email','').strip().lower(); pw=request.form.get('password','')
  with db() as c:
   if register:
    if '@' not in email or len(pw)<8: flash('Use a valid email and at least 8 password characters.')
    else:
     try: c.execute('INSERT INTO users(email,password) VALUES(?,?)',(email,generate_password_hash(pw))); return redirect('/login')
     except sqlite3.IntegrityError: flash('Account already exists.')
   else:
    u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
    if u and check_password_hash(u['password'],pw): session.clear(); session['uid']=u['id']; return redirect('/')
    flash('Invalid credentials.')
 return render_template('index.html',auth=True,register=register)
app.add_url_rule('/register',endpoint='register',view_func=login,methods=['GET','POST'])
@app.post('/logout')
def logout(): session.clear(); return redirect('/login')
@app.get('/')
def home():
 q=request.args.get('q',''); uid=session['uid']
 with db() as c:
  all_docs=c.execute('SELECT * FROM docs WHERE owner=?',(uid,)).fetchall(); logs=c.execute('SELECT * FROM logs WHERE owner=? ORDER BY rowid DESC LIMIT 10',(uid,)).fetchall()
 docs=[d for d in all_docs if q.lower() in ' '.join([d['name'],d['body'],d['category']]).lower()]
 return render_template('index.html',docs=docs,total=len(all_docs),size=sum(d['size'] for d in all_docs),categories=Counter(d['category'] for d in all_docs),logs=logs,q=q,cloud=bool(BUCKET))
@app.post('/upload')
def upload():
 f=request.files.get('file'); name=secure_filename(f.filename or '') if f else ''
 if not name.lower().endswith(('.pdf','.docx','.txt')): flash('Select PDF, DOCX or TXT.'); return redirect('/')
 b=f.read(); key=uuid.uuid4().hex
 try:
  t=extract(name.lower(),b)[:500000]
  if not t.strip(): raise ValueError('No readable text')
  summary,cat,kw=analyze(t); storage(key,b)
  with db() as c: c.execute('INSERT INTO docs VALUES(?,?,?,?,?,?,?,?)',(key,session['uid'],name,len(b),t,summary,cat,kw)); log(c,'Uploaded '+name)
 except Exception: flash('Upload failed: check file format, readable text and storage configuration.'); return redirect('/')
 return redirect('/')
def owned(key):
 with db() as c: d=c.execute('SELECT * FROM docs WHERE id=? AND owner=?',(key,session['uid'])).fetchone()
 if not d: abort(404)
 return d
@app.route('/doc/<key>',methods=['GET','POST'])
def detail(key):
 d=owned(key); answer=None
 if request.method=='POST':
  q=set(words(request.form.get('question',''))); ranked=sorted(sentences(d['body']),key=lambda s:len(q.intersection(words(s))),reverse=True); answer=' '.join(s for s in ranked[:3] if q.intersection(words(s))) or 'No relevant passage found.'
 return render_template('index.html',doc=d,answer=answer)
@app.get('/download/<key>')
def download(key):
 d=owned(key); return send_file(io.BytesIO(storage(key)),download_name=d['name'],as_attachment=True)
@app.post('/delete/<key>')
def delete(key):
 d=owned(key); storage(key,delete=True)
 with db() as c: c.execute('DELETE FROM docs WHERE id=?',(key,)); log(c,'Deleted '+d['name'])
 return redirect('/')
if __name__=='__main__': app.run(port=8000)
