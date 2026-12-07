import os,hmac,datetime,secrets,csv,io
from zoneinfo import ZoneInfo
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from flask import Flask,request,jsonify,render_template,session,abort,Response
app=Flask(__name__)
app.secret_key=os.environ['SECRET_KEY']
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=True,MAX_CONTENT_LENGTH=32768)
DB=os.environ['DATABASE_URL']
START=os.environ.get('START_DATE','2027-01-11')
DEFAULT={'start':START,'weeks':3,'hours':[[12,14],[16,17],[12,17],[17],[12,17]],'blocked':[],'active':True}
def db():return psycopg.connect(DB,row_factory=dict_row,sslmode='require',connect_timeout=15)
def slots(s):
 start=datetime.date.fromisoformat(s['start'])
 return {f'{start+datetime.timedelta(days=w*7+d)}T{h:02d}':{'date':str(start+datetime.timedelta(days=w*7+d)),'hour':h} for w in range(s['weeks']) for d,hs in enumerate(s['hours']) for h in hs}
with db() as c:
 c.execute('SELECT pg_advisory_xact_lock(228113)')
 c.execute('CREATE TABLE IF NOT EXISTS public.bookings (slot TEXT PRIMARY KEY, name TEXT NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS public.booking_settings (id integer PRIMARY KEY, config jsonb NOT NULL)')
 for t in ['bookings','booking_settings']:
  c.execute(f'ALTER TABLE public.{t} ENABLE ROW LEVEL SECURITY');c.execute(f'REVOKE ALL ON public.{t} FROM anon, authenticated')
 c.execute('INSERT INTO public.booking_settings VALUES (1,%s) ON CONFLICT DO NOTHING',(Jsonb(DEFAULT),))
 # Convert legacy relative identifiers to absolute dates, preserving existing reservations.
 for r in c.execute('SELECT slot FROM public.bookings').fetchall():
  k=r['slot']; parts=k.split('-')
  if len(parts)==3 and all(p.isdigit() for p in parts) and len(parts[0])<4:
   w,d,h=map(int,parts); day=datetime.date.fromisoformat(START)+datetime.timedelta(days=w*7+d)
   c.execute('UPDATE public.bookings SET slot=%s WHERE slot=%s',(f'{day}T{h:02d}',k))
def settings(c,lock=False):return c.execute('SELECT config FROM public.booking_settings WHERE id=1'+(' FOR UPDATE' if lock else '')).fetchone()['config']
def csrf():
 if not session.get('csrf') or not hmac.compare_digest(str(session['csrf']),str(request.headers.get('X-CSRF',''))):abort(403)
def admin():
 if not session.get('admin'):abort(403)
@app.after_request
def headers(r):
 r.headers['Cache-Control']='no-store';r.headers['X-Content-Type-Options']='nosniff';r.headers['Referrer-Policy']='no-referrer';r.headers['X-Frame-Options']='DENY';return r
@app.get('/')
def index():
 session.setdefault('csrf',secrets.token_urlsafe(24));return render_template('index.html',csrf=session['csrf'])
@app.get('/api/slots')
def get_slots():
 with db() as c:
  s=settings(c); rows=c.execute('SELECT slot,name FROM public.bookings ORDER BY slot').fetchall()
 a=bool(session.get('admin')); ss=slots(s)
 return jsonify(config=s,slots=ss,booked={r['slot']:r['name'] if a else True for r in rows if r['slot'] in ss},admin=a,archive=[r for r in rows if r['slot'] not in ss] if a else [])
@app.post('/api/book')
def book():
 csrf();v=request.get_json();k=v.get('slot');n=str(v.get('name','')).strip()
 try:
  with db() as c:
   s=settings(c,True)
   if k not in slots(s) or k in s['blocked'] or (not s['active'] and not session.get('admin')) or not 1<=len(n)<=100:return jsonify(error='Reserva no disponible.'),400
   if not session.get('admin') and datetime.datetime.fromisoformat(k+':00').replace(tzinfo=ZoneInfo('Europe/Madrid'))<=datetime.datetime.now(ZoneInfo('Europe/Madrid')):return jsonify(error='Aquesta hora ja ha passat.'),400
   c.execute('INSERT INTO public.bookings VALUES (%s,%s)',(k,n))
 except psycopg.errors.UniqueViolation:return jsonify(error='Aquesta hora ja està reservada.'),409
 return jsonify(ok=True)
@app.post('/api/login')
def login():
 csrf();p=os.environ.get('ADMIN_PASSWORD','');q=str(request.get_json().get('password',''))
 if not p or not hmac.compare_digest(p,q):return jsonify(error='Contrasenya incorrecta.'),403
 session['admin']=True;return jsonify(ok=True)
@app.post('/api/logout')
def logout():csrf();session.pop('admin',None);return jsonify(ok=True)
@app.post('/api/cancel')
def cancel():
 csrf();admin()
 with db() as c:
  settings(c,True);c.execute('DELETE FROM public.bookings WHERE slot=%s',(request.get_json().get('slot'),))
 return jsonify(ok=True)
@app.post('/api/settings')
def save():
 csrf();admin();v=request.get_json()
 try:
  start=datetime.date.fromisoformat(v['start']); weeks=int(v['weeks']);hours=v['hours']
  if start.weekday()!=0 or not 1<=weeks<=12 or len(hours)!=5 or any(not isinstance(h,list) or any(type(x)!=int or not 9<=x<=17 for x in h) for h in hours):raise ValueError()
  new={'start':str(start),'weeks':weeks,'hours':[sorted(set(h)) for h in hours],'blocked':[],'active':bool(v['active'])}
 except (ValueError,TypeError,KeyError):return jsonify(error='Tria un dilluns, entre 1 i 12 setmanes i hores vàlides.'),400
 with db() as c:
  old=settings(c,True); new['blocked']=[k for k in old['blocked'] if k in slots(new)]
  c.execute('UPDATE public.booking_settings SET config=%s WHERE id=1',(Jsonb(new),))
 return jsonify(ok=True)
@app.post('/api/block')
def block():
 csrf();admin();k=request.get_json().get('slot')
 with db() as c:
  s=settings(c,True)
  if k not in slots(s):return jsonify(error='Hora no vàlida.'),400
  if c.execute('SELECT 1 FROM public.bookings WHERE slot=%s',(k,)).fetchone():return jsonify(error='Primer cancel·la la reserva.'),409
  if k in s['blocked']:s['blocked'].remove(k)
  else:s['blocked'].append(k)
  c.execute('UPDATE public.booking_settings SET config=%s WHERE id=1',(Jsonb(s),))
 return jsonify(ok=True)
@app.get('/export')
def export():
 admin(); f=io.StringIO();w=csv.writer(f,delimiter=';');w.writerow(['Data','Hora','Infant','Període'])
 with db() as c:
  ss=slots(settings(c)); rows=c.execute('SELECT slot,name FROM public.bookings ORDER BY slot').fetchall()
 for r in rows:
  k=r['slot'];n=r['name'];n="'"+n if n.lstrip().startswith(('=','+','-','@')) else n
  w.writerow([k[:10],k[11:]+':00',n,'Actual' if k in ss else 'Arxivat'])
 return Response('\ufeff'+f.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=entrevistes.csv'})
