"""Integration checks: HTTP auth, shared catalog, ownership, safe samples."""
import datetime as dt
import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
import server

class Client:
    def __init__(self,url):
        self.url=url
        self.jar=http.cookiejar.CookieJar()
        self.opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf=""
    def call(self,path,b=None,status=200,raw=False,csrf=True,origin=None):
        headers={}
        body=None
        if b is not None:
            body=json.dumps(b).encode()
            headers={"Content-Type":"application/json","X-Wayfar-Client":"1","X-CSRF-Token":self.csrf if csrf else "wrong"}
            if origin:headers["Origin"]=origin
        req=urllib.request.Request(self.url+path,data=body,headers=headers)
        try:
            with self.opener.open(req,timeout=10) as r:
                code=r.status;data=r.read().decode()
        except urllib.error.HTTPError as err:
            code=err.code;data=err.read().decode()
        if code!=status:raise AssertionError(f"{path}: expected {status} got {code}: {data[:150]}")
        if raw:return data
        obj=json.loads(data)
        if "csrf" in obj:self.csrf=obj["csrf"]
        return obj

class BiletTest(unittest.TestCase):
    def test_existing_database_migration(self):
        import sqlite3
        old=server.DB
        with tempfile.TemporaryDirectory() as folder:
            server.DB=Path(folder)/"old.sqlite3"
            try:
                with sqlite3.connect(server.DB) as c:
                    # Exact original three tables; no support schema yet.
                    c.executescript(server.SCHEMA.split("CREATE TABLE IF NOT EXISTS support_threads")[0])
                    original={**server.EMPTY,"prices":{"a01":12345},"blocks":["PL"]}
                    c.execute("INSERT INTO shared_data VALUES(1,?)",(json.dumps(original),))
                    c.execute("INSERT INTO account VALUES(1,'admin','old-salt','old-digest')")
                server.init_db()
                with sqlite3.connect(server.DB) as c:
                    self.assertEqual(json.loads(c.execute("SELECT payload FROM shared_data").fetchone()[0]),original)
                    self.assertEqual(c.execute("SELECT username,salt,digest FROM account").fetchone(),("admin","old-salt","old-digest"))
                    self.assertEqual(c.execute("SELECT COUNT(*) FROM support_threads").fetchone()[0],0)
            finally:server.DB=old

    def test_previous_chat_messages_survive(self):
        import sqlite3
        old=server.DB
        with tempfile.TemporaryDirectory() as folder:
            server.DB=Path(folder)/"previous.sqlite3"
            try:
                with sqlite3.connect(server.DB) as c:
                    c.executescript(server.SCHEMA.replace(",\n  body TEXT",""))
                    c.execute("INSERT INTO support_threads(id,visitor,created,updated) VALUES('CHAT-OLD','visitor-old',1,1)")
                    c.execute("INSERT INTO support_messages(thread_id,sender,code,created) VALUES('CHAT-OLD','customer','schedule',1)")
                server.init_db()
                with server.db() as c:
                    msgs=server.chat_messages(c,"CHAT-OLD")
                    self.assertEqual(msgs[0]["text"],"Уточните расписание поездки.")
                    self.assertEqual(msgs[0]["code"],"schedule")
                    self.assertIn("body",{r[1] for r in c.execute("PRAGMA table_info(support_messages)")})
            finally:server.DB=old

    def test_end_to_end(self):
        old=server.DB
        with tempfile.TemporaryDirectory() as folder:
            server.DB=Path(folder)/"test.sqlite3"
            server.ATTEMPTS.clear()
            server.init_db();server.create_admin("admin","PasswordForTesting25")
            http=server.ThreadingHTTPServer(("127.0.0.1",0),server.Handler)
            thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
            url=f"http://127.0.0.1:{http.server_port}"
            try:
                a,b,admin=[Client(url) for _ in range(3)]
                for visitor in (a,b,admin):
                    html=visitor.call("/",raw=True)
                    self.assertNotIn('id="admin"',html)
                    self.assertNotIn('class="admin-link"',html)
                    self.assertIn("Демонстрационный каталог",html)
                    self.assertFalse(visitor.call("/api/session")["admin"])
                self.assertIn("Вход администратора",a.call("/admin",raw=True))
                self.assertNotIn('id="admin"',a.call("/index.html#admin",raw=True))
                a.call("/api/admin/bookings",status=403)
                a.call("/api/admin/requests",status=403)
                a.call("/api/admin/price",{"id":"a01","cents":10000,"role":"admin"},status=403)
                a.call("/api/admin/demo-payment-profile",server.default_profile(),status=403)
                a.call("/data/bilet.sqlite3",status=404)
                a.call("/data/admin_main.html",status=404)
                a.call("/api/admin/login",{"username":"admin","password":"DefinitelyWrongPass"},status=401)
                admin.call("/api/admin/login",{"username":"admin","password":"PasswordForTesting25"},status=403,csrf=False)
                oldtoken=next(c.value for c in admin.jar if c.name==server.COOKIE)
                admin.call("/api/admin/login",{"username":"admin","password":"PasswordForTesting25"})
                newtoken=next(c.value for c in admin.jar if c.name==server.COOKIE)
                self.assertNotEqual(oldtoken,newtoken)
                self.assertIn('id="admin"',admin.call("/",raw=True))
                self.assertIn('class="admin-link"',admin.call("/",raw=True))
                self.assertIn('id="adminLogout"',admin.call("/",raw=True))
                # Real-time support: private conversations, role checks, unread counters.
                self.assertIn('id="liveSupport"',a.call("/",raw=True))
                self.assertIn('data-admin="support"',admin.call("/",raw=True))
                self.assertNotIn('data-admin="support"',a.call("/",raw=True))
                empty=a.call("/api/support")
                self.assertIsNone(empty["thread"])
                self.assertEqual(empty["messages"],[])
                self.assertNotIn("online",empty)
                a.call("/api/admin/support",status=403)
                a.call("/api/support/message",{"code":"schedule","text":"arbitrary"},status=400)
                a.call("/api/support/message",{"text":"   "},status=400)
                a.call("/api/support/message",{"text":"Здравствуйте! "+"а"*501},status=400)
                a.call("/api/support/message",{"text":"Номер карты 1234567890123456"},status=400)
                a.call("/api/support/message",{"text":"Посмотрите https://example.com"},status=400)
                a.call("/api/support/message",{"text":"Когда будет автобус?"},status=403,csrf=False)
                sent=a.call("/api/support/message",{"text":"Когда будет автобус?"})
                second=b.call("/api/support/message",{"text":"Можно взять два чемодана?"})
                self.assertNotEqual(sent["thread"],second["thread"])
                self.assertEqual([m["text"] for m in b.call("/api/support")["messages"]],["Можно взять два чемодана?"])
                summary=admin.call("/api/admin/support")
                self.assertEqual(summary["unread"],2)
                self.assertNotIn("online",summary)
                self.assertNotIn("visitor",summary["threads"][0])
                path="/api/admin/support/thread?id="+sent["thread"]
                a.call(path,status=403)
                a.call("/api/admin/support/message",{"thread":sent["thread"],"text":"Сейчас уточняем расписание."},status=403)
                review=admin.call(path)
                self.assertEqual(review["messages"][0]["text"],"Когда будет автобус?")
                self.assertEqual(review["unread"],1)
                admin.call("/api/admin/support/read",{"thread":sent["thread"],"last":sent["message_id"]})
                self.assertEqual(admin.call("/api/admin/support")["unread"],1)
                admin.call("/api/admin/support/message",{"thread":sent["thread"],"text":"Сделайте перевод на карту"},status=400)
                response=admin.call("/api/admin/support/message",{"thread":sent["thread"],"text":"Сейчас уточняем расписание."})
                after=a.call("/api/support")
                self.assertEqual(after["unread"],1)
                self.assertEqual([m["text"] for m in after["messages"]],["Когда будет автобус?","Сейчас уточняем расписание."])
                self.assertEqual(b.call("/api/support")["unread"],0)
                b.call("/api/support/read",{"last":response["message_id"]},status=404)
                a.call("/api/support/read",{"last":response["message_id"]})
                self.assertEqual(a.call("/api/support")["unread"],0)
                server.init_db()
                self.assertEqual(a.call("/api/support")["messages"][-1]["text"],"Сейчас уточняем расписание.")
                self.assertEqual(b.call("/api/support")["messages"][0]["text"],"Можно взять два чемодана?")
                state=a.call("/api/state")
                r=next(x for x in state["routes"] if x["type"]=="bus")
                admin.call("/api/admin/price",{"id":r["id"],"cents":32100},status=403,csrf=False)
                admin.call("/api/admin/price",{"id":r["id"],"cents":32100},status=403,origin="https://other.invalid")
                admin.call("/api/admin/price",{"id":r["id"],"cents":32100})
                self.assertEqual(next(x for x in b.call("/api/state")["routes"] if x["id"]==r["id"])["cents"],32100)
                q={"id":r["id"],"date":(dt.date.today()+dt.timedelta(days=2)).isoformat(),"passengers":2}
                a.call("/api/book",{**q,"cents":r["cents"]},status=409)
                booking=a.call("/api/book",{**q,"cents":32100})
                self.assertEqual(booking["total"],64200)
                self.assertFalse(booking["is_ticket"])
                self.assertEqual(len(b.call("/api/bookings")["bookings"]),0)
                self.assertEqual(len(admin.call("/api/admin/bookings")["bookings"]),1)
                self.assertNotIn("owner",a.call("/api/bookings")["bookings"][0])
                b.call("/api/demo/payment",{"id":booking["id"]},status=404)
                claim=a.call("/api/demo/payment",{"id":booking["id"]})
                self.assertTrue(claim["simulation"])
                a.call("/api/admin/demo-payment-decision",{"id":booking["id"],"status":"approved"},status=403)
                admin.call("/api/admin/demo-payment-decision",{"id":booking["id"],"status":"approved"})
                self.assertEqual(a.call("/api/bookings")["bookings"][0]["demo_payment_status"],"approved")
                req=a.call("/api/request",q)
                self.assertEqual(b.call("/api/requests")["requests"],[])
                admin.call("/api/admin/request-decision",{"id":req["id"],"status":"available"},status=400)
                admin.call("/api/admin/request-decision",{"id":req["id"],"status":"available","confirmed":True})
                self.assertEqual(a.call("/api/requests")["requests"][0]["status"],"available")
                profile=server.default_profile();profile["sample"]["recipient"]="Учебный получатель"
                admin.call("/api/admin/demo-payment-profile",profile)
                self.assertEqual(b.call("/api/demo/payment-profile")["profile"]["sample"]["recipient"],"Учебный получатель")
                profile["information"]="1234567890123456"
                admin.call("/api/admin/demo-payment-profile",profile,status=400)
                profile=server.default_profile();profile["sample"]["cardTail"]="1234567890123456"
                admin.call("/api/admin/demo-payment-profile",profile,status=400)
                profile=server.default_profile();profile["sample"]["ibanTail"]="1234"
                admin.call("/api/admin/demo-payment-profile",profile,status=400)
                a.call("/api/payment",{},status=503)
                admin.call("/api/admin/block",{"code":"PL","blocked":True})
                self.assertIn("PL",b.call("/api/state")["blocked"])
                restricted=next(x for x in state["routes"] if x["type"]=="air" and x["from"]=="PL")
                b.call("/api/book",{**q,"id":restricted["id"],"cents":restricted["cents"]},status=403)
                admin.call("/api/admin/block",{"code":"PL","blocked":False})
                admin.call("/api/admin/block",{"code":"UA","blocked":False},status=403)
                admin.call("/api/admin/route",{"type":"bus","from":"PL","to":"DE","cents":35100,"fromCity":"Краков","toCity":"Берлин","fromStop":"MDA","toStop":"ZOB","departure":"20:00","arrival":"06:00 +1","duration":"10 ч"})
                self.assertEqual(len(b.call("/api/state")["routes"]),33)
                server.init_db()
                self.assertEqual(len(b.call("/api/state")["routes"]),33)
                admin.call("/api/admin/logout",{})
                self.assertNotIn('id="admin"',admin.call("/",raw=True))
                admin.call("/api/admin/bookings",status=403)
            finally:
                http.shutdown();http.server_close();thread.join()
                server.DB=old

if __name__=="__main__":unittest.main()
