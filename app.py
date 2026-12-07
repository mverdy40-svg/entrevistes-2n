import os, sqlite3, hmac, datetime, secrets
from flask import Flask, request, jsonify, render_template, session, abort
app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=os.environ.get('HTTPS','1')=='1',MAX_CONTENT_LENGTH=4096)
DB=os.environ.get('DB_PATH','reserves.sqlite3')
START=os.environ.get('START_DATE','2027-01-11')
start=datetime.date.fromisoformat(START)
assert start.weekday()==0,'START_DATE ha de ser dilluns'
slots={f'{w}-{d}-{h}':{'date':str(start+datetime.timedelta(days=w*7+d)), 'hour':h} for w in range(3) for d,hs in enumerate([[12,14],[16,17],[12,17],[17],[12,17]]) for h in hs}
def db():
 c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c
with db() as c: c.execute('CREATE TABLE IF NOT EXISTS bookings(slot TEXT PRIMARY KEY, name TEXT NOT NULL)')
def csrf():
 if not hmac.compare_digest(str(session.get('csrf','')),str(request.headers.get('X-CSRF',''))) or not session.get('csrf'): abort(403)
@app.after_request
def headers(r):
 r.headers['Cache-Control']='no-store'; r.headers['X-Content-Type-Options']='nosniff';r.headers['Referrer-Policy']='no-referrer';r.headers['X-Frame-Options']='DENY';return r
@app.get('/')
def index():
 session.setdefault('csrf',secrets.token_urlsafe(24));return render_template('index.html',csrf=session['csrf'],start=START)
@app.get('/api/slots')
def get_slots():
 with db() as c: rows=c.execute('SELECT slot,name FROM bookings').fetchall()
 admin=session.get('admin',False)
 return jsonify(slots=slots,booked={r['slot']:r['name'] if admin else True for r in rows},admin=admin)
@app.post('/api/book')
def book():
 csrf(); data=request.get_json(); slot=data.get('slot');name=str(data.get('name','')).strip()
 if slot not in slots or not 1<=len(name)<=100:return jsonify(error='Revisa el nom i l’hora.'),400
 try:
  with db() as c:c.execute('INSERT INTO bookings VALUES (?,?)',(slot,name))
 except sqlite3.IntegrityError:return jsonify(error='Aquesta hora ja està reservada. Tria’n una altra.'),409
 return jsonify(ok=True)
@app.post('/api/login')
def login():
 csrf(); password=os.environ.get('ADMIN_PASSWORD',''); supplied=str(request.get_json().get('password',''))
 if not password or not hmac.compare_digest(password,supplied):return jsonify(error='Contrasenya incorrecta.'),403
 session['admin']=True;return jsonify(ok=True)
@app.post('/api/logout')
def logout():
 csrf();session.pop('admin',None);return jsonify(ok=True)
@app.post('/api/cancel')
def cancel():
 csrf();
 if not session.get('admin'):abort(403)
 with db() as c:c.execute('DELETE FROM bookings WHERE slot=?',(request.get_json().get('slot'),))
 return jsonify(ok=True)
if __name__=='__main__':app.run(host='127.0.0.1',port=8000)
