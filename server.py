"""Wayfar/Bilet — local server for the supplied non-payment demo interface."""
import argparse
import datetime as dt
import getpass
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from contextlib import closing
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from collections import defaultdict
from copy import deepcopy

ROOT = Path(__file__).resolve().parent
DB = ROOT / "data" / "bilet.sqlite3"
CAT = json.loads((ROOT / "data" / "catalog.json").read_text("utf-8"))
COOKIE = "bilet_local_session"
GUEST_TTL = 30 * 86400
ADMIN_TTL = 12 * 3600
LOCK = threading.Lock()
ATTEMPTS = defaultdict(list)
FIELDS = {"name", "bank", "bic", "currency", "purpose"}
PURPOSES = {"transport", "service", "other"}
CURRENCIES = {"EUR", "USD", "UAH", "PLN", "GBP"}
NOTES = {"none", "check", "unpaid", "not_ticket"}
EMPTY = {"prices": {}, "routes": [], "blocks": [], "bookings": [], "requests": [], "demoReviews": {}, "demoProfile": None}
CUSTOMER_CHAT = {
    "schedule":"Уточните расписание поездки.",
    "availability":"Проверьте доступность маршрута.",
    "baggage":"Есть вопрос о багаже.",
    "departure":"Уточните место отправления.",
    "status":"Уточните статус моей заявки.",
    "change":"Как изменить данные заявки?",
    "cancel":"Хочу отменить заявку.",
    "help":"Нужна помощь с сайтом.",
    "thanks":"Спасибо за помощь!"
}
ADMIN_CHAT = {
    "greeting":"Здравствуйте! Ваше обращение получено.",
    "checking":"Уточняем информацию о направлении.",
    "schedule":"Расписание необходимо проверить у перевозчика.",
    "availability":"Доступность пока не подтверждена.",
    "baggage":"Условия провоза багажа зависят от перевозчика.",
    "departure":"Место отправления уточняется после проверки доступности.",
    "request":"Выберите направление и отправьте предварительную заявку через сайт.",
    "status":"Статус заявки доступен в разделе «Мои бронирования».",
    "change":"Отправьте новую заявку с актуальными параметрами.",
    "cancel":"Обращение об отмене получено.",
    "help":"Обновите страницу и повторите действие.",
    "no_payment":"Оплата не подключена. Ничего переводить не нужно.",
    "closed":"Ваше обращение обработано.",
    "welcome":"Пожалуйста!"
}
STATIC = {"/css/styles.css": ("css/styles.css", "text/css; charset=utf-8")}
for file in ("translations", "i18n", "catalog", "core", "storage", "interface", "bookings", "app", "login", "support"):
    STATIC["/js/" + file + ".js"] = ("js/" + file + ".js", "application/javascript; charset=utf-8")
SCHEMA = """
CREATE TABLE IF NOT EXISTS account (
  id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL, salt TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, visitor TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('guest','admin')),
  csrf TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shared_data (
  id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_threads (
  id TEXT PRIMARY KEY,
  visitor TEXT NOT NULL UNIQUE,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  customer_read INTEGER NOT NULL DEFAULT 0,
  admin_read INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS support_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id TEXT NOT NULL REFERENCES support_threads(id),
  sender TEXT NOT NULL CHECK(sender IN ('customer','admin')),
  code TEXT NOT NULL,
  created INTEGER NOT NULL,
  body TEXT
);
CREATE INDEX IF NOT EXISTS support_message_thread_idx ON support_messages(thread_id,id);
CREATE INDEX IF NOT EXISTS support_thread_updated_idx ON support_threads(updated DESC);
"""
def now():
    return int(time.time())
def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()
def ts_id(prefix):
    return prefix + secrets.token_hex(10).upper()
def db():
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn
def init_db():
    with closing(db()) as c, c:
        c.executescript(SCHEMA)
        if "body" not in {r[1] for r in c.execute("PRAGMA table_info(support_messages)")}:
            c.execute("ALTER TABLE support_messages ADD COLUMN body TEXT")
        c.execute("INSERT OR IGNORE INTO shared_data VALUES(1,?)",(json.dumps(EMPTY,ensure_ascii=False),))
        c.execute("DELETE FROM sessions WHERE expires < ?",(now(),))
def digest(pw,salt):
    return hashlib.scrypt(pw.encode("utf-8"),salt=bytes.fromhex(salt),n=2**14,r=8,p=1,dklen=32).hex()
def hashed(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
def valid_int(x, lo, hi):
    return type(x) is int and lo <= x <= hi
def valid_username(x):
    return isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_.-]{3,32}",x) is not None
def valid_password(x):
    return isinstance(x,str) and 12 <= len(x) <= 128 and len(x.encode("utf-8")) <= 512
def create_admin(name,pw,*,replace=False):
    if not valid_username(name) or not valid_password(pw):
        raise ValueError("Логин: 3–32 латинских символа, цифры, ._-; пароль: 12–128 символов.")
    salt=secrets.token_hex(16); value=digest(pw,salt)
    with closing(db()) as c,c:
        if c.execute("SELECT 1 FROM account").fetchone() and not replace:
            raise ValueError("Администратор уже существует. Используйте reset-admin для смены пароля.")
        c.execute("INSERT OR REPLACE INTO account VALUES(1,?,?,?)",(name.lower(),salt,value))
        c.execute("DELETE FROM sessions WHERE role='admin'")

def new_session(c,visitor=None,role="guest"):
    token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(24)
    visitor=visitor or secrets.token_hex(20)
    ttl=ADMIN_TTL if role=="admin" else GUEST_TTL
    c.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",(hashed(token),visitor,role,csrf,now()+ttl))
    cookie=f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}"
    return {"token_hash":hashed(token),"visitor":visitor,"role":role,"csrf":csrf},cookie

def load_state(c):
    return json.loads(c.execute("SELECT payload FROM shared_data WHERE id=1").fetchone()[0])
def save_state(c,s):
    c.execute("UPDATE shared_data SET payload=? WHERE id=1",(json.dumps(s,ensure_ascii=False,separators=(",",":")),))
def catalog(s):
    routes=[{**r,"cents":s["prices"].get(r["id"],r["cents"])} for r in [*CAT["routes"],*s["routes"]]]
    return {"routes":routes,"blocked":sorted(set(CAT["blocked"])|set(s["blocks"])),"baseBlocked":CAT["blocked"]}
def public_record(x):
    return {k:v for k,v in x.items() if k!="owner"}
def default_profile():
    return {"preset":"sample_a","method":"both","fields":["name","bank","bic","currency"],"sample":{"recipient":"Получатель А","bank":"Банк пример А","cardTail":"0000","ibanTail":"0000","bicLabel":"TEST","purpose":"transport","currency":"EUR"},"information":"none"}

class Error(Exception):
    def __init__(self,message,status=400,extra=None):
        self.message=message;self.status=status;self.extra=extra or {}

def sample_label(s):
    return isinstance(s,str) and 2<=len(s.strip())<=65 and all(ch.isalpha() or ch in " .'-’" for ch in s.strip())

def profile_check(b):
    allowed={"preset","method","fields","sample","information"}
    if set(b)-allowed or b.get("preset") not in ("sample_a","sample_b") or b.get("method") not in ("both","card","iban"):raise Error("Допустимы только неплатёжные образцы.")
    fields=b.get("fields");v=b.get("sample");note=b.get("information","none")
    if not isinstance(fields,list) or len(fields)>len(FIELDS) or any(not isinstance(x,str) or x not in FIELDS for x in fields):raise Error("Некорректные поля образца.")
    if not isinstance(note,str) or (note!="none" and not re.fullmatch(r"\d{4}(?: \d{4}){0,3}",note)):raise Error("Некорректный номер карты.")
    if not isinstance(v,dict) or set(v)!={"recipient","bank","cardTail","ibanTail","bicLabel","purpose","currency"}:raise Error("Некорректный образец.")
    if not sample_label(v["recipient"]) or not sample_label(v["bank"]) or v["cardTail"]!="0000" or v["ibanTail"]!="0000":raise Error("Только условные имена и фиксированные неплатёжные образцы.")
    if not isinstance(v["bicLabel"],str) or not re.fullmatch("[A-Za-z]{2,4}",v["bicLabel"]) or not isinstance(v["purpose"],str) or v["purpose"] not in PURPOSES or not isinstance(v["currency"],str) or v["currency"] not in CURRENCIES:raise Error("Некорректный образец.")
    return {"preset":b["preset"],"method":b["method"],"fields":list(dict.fromkeys(fields)),"sample":{**v,"recipient":v["recipient"].strip(),"bank":v["bank"].strip(),"bicLabel":v["bicLabel"].upper()},"information":note}
def date_and_seats(b):
    date=b.get("date");seats=b.get("passengers")
    try:
        d=dt.date.fromisoformat(date)
        if date!=d.isoformat() or not dt.date.today()<=d<=dt.date.today()+dt.timedelta(days=365) or not valid_int(seats,1,9):raise ValueError
    except (TypeError,ValueError):
        raise Error("Проверьте дату и число пассажиров.")
    return date,seats
def find_route(state,rid):
    return next((r for r in state["routes"] if r["id"]==rid),None)
def restricted(r,state):
    return r["type"]=="air" and (r["from"] in state["blocked"] or r["to"] in state["blocked"])
def all_bookings(s,visitor=None):
    return [{**public_record(b),"demo_payment_status":s["demoReviews"].get(b["id"],{}).get("status","none"),"demo_payment_updated":s["demoReviews"].get(b["id"],{}).get("updated_at")} for b in reversed(s["bookings"]) if visitor is None or b["owner"]==visitor]
def all_requests(s,visitor=None):
    return [public_record(r) for r in reversed(s["requests"]) if visitor is None or r["owner"]==visitor]
def route_label(v):
    return isinstance(v,str) and 1<=len(v.strip())<=60 and all(ch.isalnum() or ch in " .'-’(),–/" for ch in v.strip()) and not re.search(r"\d(?:[ -]?\d){6,}",v)

def chat_text(sender, code, body=None):
    if code=="text" and isinstance(body,str):
        return body
    return (ADMIN_CHAT if sender=="admin" else CUSTOMER_CHAT).get(code,"Сообщение")

# The support channel is for travel questions, not a payment or contact exchange.
# Legacy coded messages remain readable, but new messages are typed.
def validate_support_text(value):
    if not isinstance(value,str):raise Error("Введите сообщение.")
    text=unicodedata.normalize("NFKC",value).replace("\r\n","\n").replace("\r","\n").strip()
    if not 1<=len(text)<=500 or not any(ch.isalpha() for ch in text):
        raise Error("Введите сообщение от 1 до 500 символов.")
    permitted=' .,!?:;()\n-\'’–—/"'
    if any(not (ch in permitted or ch.isdecimal() or (ch.isalpha() and any(script in unicodedata.name(ch,"") for script in ("LATIN","CYRILLIC")))) for ch in text):
        raise Error("Используйте обычный текст о поездке. Контактные данные, ссылки и платёжные реквизиты не принимаются.")
    normalized=text.casefold()
    # No links, addresses, or payment/external-contact solicitation in this demo.
    if re.search(r"(?:https?\s*[:/]|www\s*\.|(?:[a-z0-9-]+\.)+(?:com|net|org|ru|ua|io|me|co|pl|de|uk|app|site|info|xyz)\b)",normalized):
        raise Error("Ссылки в поддержке недоступны.")
    compact="".join(ch for ch in normalized if ch.isalpha())
    restricted=("оплат","платеж","платіж","платеж","перевед","перевест","переказ","перекин","скин","реквизит","реквізит","карточ","картк","картой","карту","карты","номеркар","банков","банків","банк","счёт","счет","рахунок","деньг","грош","грив","доллар","євро","евро","монобанк","приватбанк","кошелек","гаманець","крипт","телеграм","ватсап","вайбер","почта","email","telegram","whatsapp","viber","signal","cashapp","paypal","payoneer","iban","swift","bic","creditcard","debitcard","cardnumber","bank","payment","payme","transfermoney","moneytransfer","sendmoney","wallet","bitcoin","crypto","westernunion","zelle","venmo","paymentlink","virement","paiement","cartebancaire","überweisung","zahlung","bankkarte","płatno","przelew","kartapłatnicza","pago","transferencia","tarjetabancaria","bonifico","pagamento")
    if any(w in compact for w in restricted):
        raise Error("Чат предназначен для вопросов о поездках. Платёжные сведения, переводы и внешние контакты недоступны.")
    digits=[ch for ch in text if ch.isdecimal()]
    if len(digits)>8 or re.search(r"\d{5,}",text) or re.search(r"\d(?:[ ./-]?\d){8,}",text):
        raise Error("Номера счетов, карт, телефонов и другие длинные идентификаторы не принимаются.")
    return text


def chat_messages(c,tid):
    rows=c.execute("SELECT id,sender,code,created,body FROM support_messages WHERE thread_id=? ORDER BY id DESC LIMIT 200",(tid,)).fetchall()
    return [{k:m[k] for k in ("id","sender","code","created")} | {"text":chat_text(m["sender"],m["code"],m["body"])} for m in reversed(rows)]

def chat_thread(c,visitor):
    return c.execute("SELECT * FROM support_threads WHERE visitor=?",(visitor,)).fetchone()

def chat_unread(c,thread,sender):
    mark=thread["customer_read"] if sender=="admin" else thread["admin_read"]
    return c.execute("SELECT COUNT(*) FROM support_messages WHERE thread_id=? AND sender=? AND id>?",(thread["id"],sender,mark)).fetchone()[0]

def admin_thread(c,tid):
    if not isinstance(tid,str) or not re.fullmatch(r"CHAT-[0-9A-F]{20}",tid):
        raise Error("Диалог не найден.",404)
    thread=c.execute("SELECT * FROM support_threads WHERE id=?",(tid,)).fetchone()
    if not thread:raise Error("Диалог не найден.",404)
    return thread

def support_customer(c,u):
    thread=chat_thread(c,u["visitor"])
    return {"thread":thread["id"] if thread else None,"messages":chat_messages(c,thread["id"]) if thread else [],"unread":chat_unread(c,thread,"admin") if thread else 0}

def support_admin(c):
    # Read only public identifiers and message metadata; never expose visitor cookie identity.
    rows=c.execute("""SELECT t.id,t.created,t.updated,
        (SELECT COUNT(*) FROM support_messages m WHERE m.thread_id=t.id AND m.sender='customer' AND m.id>t.admin_read) AS unread,
        (SELECT m.code FROM support_messages m WHERE m.thread_id=t.id ORDER BY m.id DESC LIMIT 1) AS last_code,
        (SELECT m.sender FROM support_messages m WHERE m.thread_id=t.id ORDER BY m.id DESC LIMIT 1) AS last_sender,
        (SELECT m.body FROM support_messages m WHERE m.thread_id=t.id ORDER BY m.id DESC LIMIT 1) AS last_body
        FROM support_threads t ORDER BY t.updated DESC,t.id""").fetchall()
    threads=[{k:r[k] for k in ("id","created","updated","unread","last_code","last_sender")} | {"last_text":chat_text(r["last_sender"],r["last_code"],r["last_body"])} for r in rows]
    return {"threads":threads,"unread":sum(t["unread"] for t in threads)}

def chat_send(c,u,b,admin=False):
    expected={"thread","text"} if admin else {"text"}
    if set(b)!=expected:
        raise Error("Введите сообщение о поездке.")
    body=validate_support_text(b.get("text"))
    if admin:
        thread=admin_thread(c,b.get("thread"))
    else:
        thread=chat_thread(c,u["visitor"])
        if thread is None:
            tid=ts_id("CHAT-")
            c.execute("INSERT INTO support_threads(id,visitor,created,updated) VALUES(?,?,?,?)",(tid,u["visitor"],now(),now()))
            thread=chat_thread(c,u["visitor"])
    tid=thread["id"]
    if c.execute("SELECT COUNT(*) FROM support_messages WHERE thread_id=?",(tid,)).fetchone()[0]>=2000:
        raise Error("Достигнут предел сообщений в диалоге.",409)
    m=c.execute("INSERT INTO support_messages(thread_id,sender,code,created,body) VALUES(?,?,?,?,?)",(tid,"admin" if admin else "customer","text",now(),body))
    c.execute("UPDATE support_threads SET updated=? WHERE id=?",(now(),tid))
    return {"ok":True,"thread":tid,"message_id":m.lastrowid}

def chat_mark_read(c,u,b,admin=False):
    expected={"thread","last"} if admin else {"last"}
    last=b.get("last")
    if set(b)!=expected or not valid_int(last,0,2**63-1):raise Error("Некорректный запрос.")
    thread=admin_thread(c,b.get("thread")) if admin else chat_thread(c,u["visitor"])
    if thread is None:return {"ok":True}
    if last and not c.execute("SELECT 1 FROM support_messages WHERE id=? AND thread_id=?",(last,thread["id"])).fetchone():raise Error("Сообщение не найдено.",404)
    col="admin_read" if admin else "customer_read"
    c.execute(f"UPDATE support_threads SET {col}=MAX({col},?) WHERE id=?",(last,thread["id"]))
    return {"ok":True}

class Handler(BaseHTTPRequestHandler):
    server_version="BiletLocal/3.1"
    sys_version=""
    def common(self):
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    def send(self,status,data,ctype,cookie=None,redirect=None):
        if isinstance(data,str):data=data.encode("utf-8")
        self.send_response(status)
        self.common()
        self.send_header("Content-Type",ctype)
        if cookie:self.send_header("Set-Cookie",cookie)
        if redirect:self.send_header("Location",redirect)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def reply(self,status,obj,cookie=None):
        self.send(status,json.dumps(obj,ensure_ascii=False,separators=(",",":")),"application/json; charset=utf-8",cookie)
    def err(self,err):
        if isinstance(err,Error):self.reply(err.status,{"error":err.message,**err.extra})
        else:
            print("Server error:",type(err).__name__,flush=True)
            self.reply(500,{"error":"Ошибка сервера."})
    def find_session(self,c):
        try:
            jar=SimpleCookie();jar.load(self.headers.get("Cookie",""))
            token=jar[COOKIE].value if COOKIE in jar else None
        except Exception:return None
        if not token or len(token)>100:return None
        return c.execute("SELECT * FROM sessions WHERE token_hash=? AND expires>?",(hashed(token),now())).fetchone()
    def ensure_session(self,c):
        s=self.find_session(c)
        if s:return s,None
        return new_session(c)
    def require(self,c,admin=False,csrf=False):
        session=self.find_session(c)
        if not session:raise Error("Сессия завершилась. Обновите страницу.",401)
        if admin and session["role"]!="admin":raise Error("Требуется вход администратора.",403)
        if csrf and not hmac.compare_digest(session["csrf"],self.headers.get("X-CSRF-Token","")):
            raise Error("Обновите страницу и повторите действие.",403)
        return session
    def json_body(self):
        if self.headers.get("X-Wayfar-Client")!="1":raise Error("Недопустимый запрос.",403)
        origin=self.headers.get("Origin")
        if origin:
            u=urlsplit(origin)
            if u.scheme not in ("http","https") or u.netloc!=self.headers.get("Host"):raise Error("Недопустимый источник.",403)
        if self.headers.get("Sec-Fetch-Site")=="cross-site":raise Error("Недопустимый источник.",403)
        if self.headers.get("Content-Type","").split(";")[0]!="application/json":raise Error("Ожидается JSON.",415)
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=8192:raise ValueError()
            b=json.loads(self.rfile.read(n))
            if not isinstance(b,dict):raise ValueError()
            return b
        except (ValueError,UnicodeDecodeError):raise Error("Некорректные данные.")
    def rate(self,key,limit=8,interval=60):
        with LOCK:
            t=time.monotonic()
            # Bound storage by removing stale keys.
            if len(ATTEMPTS)>5000:
                for k in list(ATTEMPTS):
                    if not ATTEMPTS[k] or t-ATTEMPTS[k][-1]>300:del ATTEMPTS[k]
            values=[x for x in ATTEMPTS[key] if t-x<interval]
            if len(values)>=limit:raise Error("Слишком много попыток. Повторите позже.",429)
            ATTEMPTS[key]=values+[t]
    def do_GET(self):
        try:
            path=urlsplit(self.path).path
            if path in STATIC:
                file,ctype=STATIC[path]
                return self.send(200,(ROOT/"public"/file).read_bytes(),ctype)
            with closing(db()) as c,c:
                if path in ("/","/index.html","/admin","/admin/"):
                    session,cookie=self.ensure_session(c)
                    c.commit()
                    if path in ("/admin","/admin/"):
                        if session["role"]=="admin":return self.send(303,b"","text/plain",cookie,"/#admin")
                        return self.send(200,(ROOT/"data"/"login.html").read_bytes(),"text/html; charset=utf-8",cookie)
                    html=(ROOT/"public"/"index.html").read_text("utf-8")
                    if session["role"]=="admin":
                        html=html.replace("<!--ADMIN_NAV-->",(ROOT/"data"/"admin_nav.html").read_text("utf-8")).replace("<!--ADMIN_MAIN-->",(ROOT/"data"/"admin_main.html").read_text("utf-8"))
                    else:
                        html=html.replace("<!--ADMIN_NAV-->","").replace("<!--ADMIN_MAIN-->","")
                    return self.send(200,html,"text/html; charset=utf-8",cookie)
                if path=="/api/session":
                    session,cookie=self.ensure_session(c);c.commit()
                    return self.reply(200,{"admin":session["role"]=="admin","csrf":session["csrf"]},cookie)
                if not path.startswith("/api/"):raise Error("Не найдено.",404)
                u=self.require(c,admin=path.startswith("/api/admin/"))
                if path=="/api/support":return self.reply(200,support_customer(c,u))
                if path=="/api/admin/support":return self.reply(200,support_admin(c))
                if path=="/api/admin/support/thread":
                    params=parse_qs(urlsplit(self.path).query)
                    t=admin_thread(c,params.get("id",[None])[0])
                    return self.reply(200,{"thread":t["id"],"messages":chat_messages(c,t["id"]),"unread":chat_unread(c,t,"customer")})
                s=load_state(c)
                if path=="/api/state":return self.reply(200,catalog(s))
                if path=="/api/bookings":return self.reply(200,{"bookings":all_bookings(s,u["visitor"])})
                if path=="/api/requests":return self.reply(200,{"requests":all_requests(s,u["visitor"])})
                if path=="/api/demo/payment-profile":return self.reply(200,{"simulation":True,"profile":s["demoProfile"] or default_profile()})
                if path=="/api/admin/bookings":return self.reply(200,{"bookings":all_bookings(s)})
                if path=="/api/admin/requests":return self.reply(200,{"requests":all_requests(s)})
                if path=="/api/admin/demo-payments":
                    rows=[]
                    for b in s["bookings"]:
                        if b["id"] in s["demoReviews"]:
                            r=s["demoReviews"][b["id"]]
                            rows.append({"booking_id":b["id"],**r,**{k:b[k] for k in ("route","trip_date","passengers","total","currency")}})
                    rows.sort(key=lambda r:(r["status"]!="pending",r["created_at"]))
                    return self.reply(200,{"simulation":True,"reviews":rows})
                raise Error("Не найдено.",404)
        except Exception as err:self.err(err)
    def do_POST(self):
        try:
            path=urlsplit(self.path).path
            b=self.json_body()
            with closing(db()) as c,c:
                if path=="/api/admin/login":
                    u=self.require(c,csrf=True)
                    self.rate(("login",self.client_address[0]))
                    name,pw=b.get("username"),b.get("password")
                    if not valid_username(name) or not valid_password(pw):raise Error("Неверный логин или пароль.",401)
                    row=c.execute("SELECT * FROM account WHERE id=1").fetchone()
                    check=digest(pw,row["salt"] if row else "00"*16)
                    if not row or name.lower()!=row["username"] or not hmac.compare_digest(check,row["digest"]):raise Error("Неверный логин или пароль.",401)
                    c.execute("DELETE FROM sessions WHERE token_hash=?",(u["token_hash"],))
                    session,cookie=new_session(c,u["visitor"],"admin")
                    c.commit()
                    return self.reply(200,{"admin":True,"csrf":session["csrf"]},cookie)
                # All other writes are atomic and repeat the role and CSRF checks.
                c.execute("BEGIN IMMEDIATE")
                u=self.require(c,admin=path.startswith("/api/admin/"),csrf=True)
                if path=="/api/admin/logout":
                    c.execute("DELETE FROM sessions WHERE token_hash=?",(u["token_hash"],))
                    session,cookie=new_session(c,u["visitor"])
                    c.commit()
                    return self.reply(200,{"admin":False,"csrf":session["csrf"]},cookie)
                if path in ("/api/support/message","/api/admin/support/message","/api/support/read","/api/admin/support/read"):
                    admin=path.startswith("/api/admin/")
                    if path.endswith("/message"):
                        self.rate(("support",u["visitor"],admin),25,60)
                        result=chat_send(c,u,b,admin)
                    else:
                        result=chat_mark_read(c,u,b,admin)
                    c.commit()
                    return self.reply(200,result)
                s=load_state(c);state=catalog(s);result={}
                if path=="/api/admin/price":
                    r=find_route(state,b.get("id"));price=b.get("cents")
                    if not r or not valid_int(price,100,10000000):raise Error("Проверьте тариф.")
                    s["prices"][r["id"]]=price
                    result={"ok":True,**catalog(s)}
                elif path=="/api/admin/route":
                    kind,origin,dest,price=(b.get(k) for k in ("type","from","to","cents"))
                    if kind not in ("air","bus") or origin not in CAT["countries"] or dest not in CAT["countries"] or not valid_int(price,100,10000000):raise Error("Заполните все поля корректно.")
                    r={"id":"r-"+secrets.token_hex(12),"type":kind,"from":origin,"to":dest,"cents":price}
                    if restricted(r,state):raise Error("Авиабронирование ограничено.",403)
                    for k in ("fromCity","toCity","fromStop","toStop"):
                        if not route_label(b.get(k)):raise Error("Проверьте город и аэропорт / станцию.")
                        r[k]=b[k].strip()
                    dep,arr,duration=(b.get(k) for k in ("departure","arrival","duration"))
                    if not isinstance(dep,str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d",dep) or not isinstance(arr,str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d(?: \+[1-3])?",arr) or not isinstance(duration,str) or not re.fullmatch(r"\d{1,3} ч(?: \d{1,2} мин)?|\d{1,3} мин",duration.strip()):raise Error("Время: ЧЧ:ММ, прибытие допускает +1; время в пути: 2 ч 30 мин.")
                    r.update(departure=dep,arrival=arr,duration=duration.strip())
                    s["routes"].append(r);result={"ok":True,**catalog(s)}
                elif path=="/api/admin/block":
                    code,blocked=b.get("code"),b.get("blocked")
                    if code not in CAT["countries"] or type(blocked) is not bool:raise Error("Выберите страну.")
                    if not blocked and code in CAT["blocked"]:raise Error("Базовое ограничение защищено.",403)
                    if blocked and code not in CAT["blocked"] and code not in s["blocks"]:s["blocks"].append(code)
                    if not blocked:s["blocks"]=[x for x in s["blocks"] if x!=code]
                    result={"ok":True,**catalog(s)}
                elif path=="/api/request" or path=="/api/book":
                    self.rate(("order",u["visitor"]),15,60)
                    date,seats=date_and_seats(b);r=find_route(state,b.get("id"))
                    if not r:raise Error("Маршрут не найден.",404)
                    if restricted(r,state):raise Error("Авиабронирование ограничено.",403)
                    total=r["cents"]*seats
                    if path=="/api/request":
                        if r["type"]!="bus":raise Error("Запрос доступности возможен только для наземных поездок.")
                        rid=ts_id("RQ-");t=stamp()
                        s["requests"].append({"id":rid,"owner":u["visitor"],"route_id":r["id"],"route":json.dumps(r,ensure_ascii=False),"trip_date":date,"passengers":seats,"estimated_total":total,"status":"pending","created_at":t,"updated_at":t})
                        result={"ok":True,"id":rid,"status":"pending","is_ticket":False}
                    else:
                        if b.get("cents")!=r["cents"] or type(b.get("cents")) is not int:raise Error("Цена изменилась. Проверьте новый тариф.",409,{"cents":r["cents"]})
                        rid=ts_id("WF-")
                        s["bookings"].append({"id":rid,"owner":u["visitor"],"route_id":r["id"],"route":json.dumps(r,ensure_ascii=False),"trip_date":date,"passengers":seats,"total":total,"currency":"EUR","created_at":stamp()})
                        result={"ok":True,"id":rid,"total":total,"date":date,"passengers":seats,"route":r,"simulation":True,"is_ticket":False}
                elif path=="/api/admin/request-decision":
                    status=b.get("status")
                    if status not in ("available","unavailable") or status=="available" and b.get("confirmed") is not True:raise Error("Подтвердите проверку доступности у перевозчика.")
                    r=next((x for x in s["requests"] if x["id"]==b.get("id") and x["status"]=="pending"),None)
                    if not r:raise Error("Заявка не найдена или решение уже принято.",409)
                    r.update(status=status,updated_at=stamp());result={"ok":True}
                elif path=="/api/admin/demo-payment-profile":
                    profile=profile_check(b)
                    s["demoProfile"]=profile;result={"ok":True,"simulation":True,"profile":profile}
                elif path=="/api/demo/payment":
                    # Explicitly test-only; no money, payment credentials, or ticket issuance.
                    booking=next((x for x in s["bookings"] if x["id"]==b.get("id") and x["owner"]==u["visitor"]),None)
                    if not booking:raise Error("Заказ не найден.",404)
                    rid=booking["id"]
                    if rid not in s["demoReviews"]:
                        t=stamp();s["demoReviews"][rid]={"status":"pending","created_at":t,"updated_at":t}
                    result={"ok":True,"simulation":True,**s["demoReviews"][rid]}
                elif path=="/api/admin/demo-payment-decision":
                    status=b.get("status");rid=b.get("id")
                    if status not in ("approved","rejected") or not isinstance(rid,str):raise Error("Некорректное решение.")
                    r=s["demoReviews"].get(rid)
                    if not r or r["status"]!="pending":raise Error("Симуляция не найдена или решение уже принято.",409)
                    r.update(status=status,updated_at=stamp());result={"ok":True,"simulation":True}
                elif path=="/api/payment":raise Error("Реальная оплата отключена.",503)
                else:raise Error("Не найдено.",404)
                save_state(c,s);c.commit()
                return self.reply(200,result)
        except Exception as err:self.err(err)

def main():
    p=argparse.ArgumentParser(description="Bilet: локальный сервер без реальных денежных операций.")
    p.add_argument("command",nargs="?",choices=["serve","init-admin","reset-admin"],default="serve")
    p.add_argument("username",nargs="?",default="admin")
    p.add_argument("--port",type=int,default=8010)
    p.add_argument("--lan",action="store_true",help="Локальная доверенная сеть; HTTP без шифрования.")
    a=p.parse_args();init_db()
    if a.command!="serve":
        pw=getpass.getpass("Пароль (минимум 12 символов): ")
        if pw!=getpass.getpass("Повторите пароль: "):raise SystemExit("Пароли не совпадают.")
        try:create_admin(a.username,pw,replace=a.command=="reset-admin")
        except ValueError as err:raise SystemExit(str(err))
        print("Администратор настроен.");return
    # Detect accidental mixed-version extraction instead of serving the old select controls.
    html=(ROOT/"public"/"index.html").read_text("utf-8")
    js=(ROOT/"public"/"js"/"support.js").read_text("utf-8")
    if '<textarea id="supportQuestion"' not in html or '<textarea id="supportAdminReply"' not in js or 'support.js?v=text3010' not in html:
        raise SystemExit("Файлы разных версий. Распакуйте Bilet_TEXT8010.zip полностью в отдельную папку.")
    host="0.0.0.0" if a.lan else "127.0.0.1"
    print("BILET TEXT CHAT 3.1 — текстовый чат", flush=True)
    print(f"Папка сайта: {ROOT}", flush=True)
    print(f"Сайт: http://127.0.0.1:{a.port}/")
    print(f"Вход администратора: http://127.0.0.1:{a.port}/admin")
    if a.lan:print("Доверенная локальная сеть. Не открывайте сервер в интернет; HTTP не шифруется.")
    server=ThreadingHTTPServer((host,a.port),Handler)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=="__main__":main()
