"""Nachgestellte Dienste für die Benachrichtigungen: ein Mailserver (SMTP) und ein Gotify-Server.

Beide laufen im Testprozess auf 127.0.0.1 an einem freien Port und merken sich, was bei ihnen ankommt.
Kein Test sendet an einen echten Dienst.
"""
import base64
import email
import email.policy
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeSmtp:
    """Ein Mailserver, der Meldungen annimmt. Mit ``user``/``password`` verlangt er eine Anmeldung (AUTH PLAIN)."""

    def __init__(self, user=None, password=None):
        self.user, self.password, self.messages, self.refuse = user, password, [], False
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def say(self, text):
                self.wfile.write((text + "\r\n").encode("ascii"))

            def handle(self):
                signed_in, recipients = outer.user is None, []
                self.say("220 nachgestellt ESMTP")
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    word = line.decode("utf-8", "replace").strip()
                    verb = word.split(" ", 1)[0].upper()
                    if verb in ("EHLO", "HELO"):
                        self.wfile.write(b"250-nachgestellt\r\n250 AUTH PLAIN\r\n")
                    elif verb == "AUTH":
                        try:
                            _, user, password = base64.b64decode(word.split(" ")[2]).decode("utf-8").split("\0")
                        except (IndexError, ValueError):
                            user = password = None
                        signed_in = (user, password) == (outer.user, outer.password)
                        self.say("235 2.7.0 Authentication successful" if signed_in else "535 5.7.8 Authentication credentials invalid")
                    elif verb == "MAIL":
                        if outer.refuse:
                            self.say("451 4.3.0 Temporary failure, try again later")
                        elif not signed_in:
                            self.say("530 5.7.0 Authentication required")
                        else:
                            recipients = []
                            self.say("250 OK")
                    elif verb == "RCPT":
                        recipients.append(word.split(":", 1)[1].strip().strip("<>"))
                        self.say("250 OK")
                    elif verb == "DATA":
                        self.say("354 End data with <CR><LF>.<CR><LF>")
                        body = b""
                        while True:
                            part = self.rfile.readline()
                            if not part or part == b".\r\n":
                                break
                            body += part[1:] if part.startswith(b"..") else part
                        message = email.message_from_bytes(body, policy=email.policy.default)
                        outer.messages.append({"to": recipients, "from": message["From"], "subject": message["Subject"],
                                               "text": message.get_content()})
                        self.say("250 OK")
                    elif verb == "QUIT":
                        self.say("221 Bye")
                        return
                    else:
                        self.say("250 OK")

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeGotify:
    """Ein Gotify-Server: nimmt POST /message mit dem Schlüssel einer Anwendung an und antwortet wie das Original."""
    TOKEN = "AbC.erfunden-123"

    def __init__(self):
        self.messages, self.broken = [], False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body):
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path != "/message":
                    return self.answer(404, {"error": "Not Found", "errorCode": 404, "errorDescription": "page not found"})
                if outer.broken:
                    return self.answer(500, {"error": "Internal Server Error", "errorCode": 500, "errorDescription": "database is locked"})
                if self.headers.get("X-Gotify-Key") != outer.TOKEN:
                    return self.answer(401, {"error": "Unauthorized", "errorCode": 401,
                                             "errorDescription": "you need to provide a valid access token or user credentials to access this api"})
                message = json.loads(body.decode("utf-8"))
                outer.messages.append(message)
                self.answer(200, dict(message, id=len(outer.messages), appid=1))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:{}".format(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
