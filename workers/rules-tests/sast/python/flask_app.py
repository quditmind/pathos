# Test fixture for workers/rules/pathos-sast-python.yml (Flask). Not executed.
import codecs
import io
import os
import pathlib
import pickle
import shlex
import subprocess
import urllib.parse
import xml.dom.minidom
import xml.sax
import xml.sax.handler

import flask
import ldap3
import lxml.etree
import markupsafe
import requests
import yaml
from flask import Flask, make_response, redirect, request, session
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)
BASE = "/srv/files"


@app.route("/cmd", methods=["POST"])
def cmd():
    host = request.form.get("host", "")
    # ruleid: pathos.python.command-injection
    subprocess.run("ping -c 1 " + host, shell=True)
    args = ["sh", "-c"]
    args.append("nslookup " + host)
    # ruleid: pathos.python.command-injection
    subprocess.run(args)
    # ruleid: pathos.python.command-injection
    os.system(f"traceroute {host}")
    # ok: pathos.python.command-injection
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    # ok: pathos.python.command-injection
    subprocess.run(["ping", "-c", "1", "example.org"])
    count = int(request.args.get("count", "1"))
    # ok: pathos.python.command-injection
    subprocess.run(f"ping -c {count} example.org", shell=True)
    return "done"


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "")
    # ruleid: pathos.python.code-injection
    result = eval(expr)
    # ok: pathos.python.code-injection
    fixed = eval("1 + 1")
    if not expr.isdigit():
        return "digits only"
    # ok: pathos.python.code-injection
    checked = eval(expr)
    print(result, fixed, checked)
    return "ok"


@app.route("/file")
def read_file():
    name = request.args.get("name", "")
    # ruleid: pathos.python.path-traversal
    with open(os.path.join(BASE, name)) as f:
        data = f.read()
    # ruleid: pathos.python.path-traversal
    codecs.open(f"{BASE}/{name}", "r", "utf-8")
    p = pathlib.Path(BASE) / name
    # ruleid: pathos.python.path-traversal
    p.write_text("x")
    base = pathlib.Path(BASE)
    q = base / name
    # ruleid: pathos.python.path-traversal
    if q.exists():
        print(q)
    # ok: pathos.python.path-traversal
    open(os.path.join(BASE, os.path.basename(name)))
    if ".." in name:
        return "invalid name"
    # ok: pathos.python.path-traversal
    open(os.path.join(BASE, name))
    print(data, p, q)
    return "ok"


@app.route("/file2")
def read_file_checked():
    name = request.args.get("name", "")
    base = pathlib.Path(BASE)
    target = (base / os.path.basename(name)).resolve()
    if not str(target).startswith(str(base)):
        return "invalid path"
    # ok: pathos.python.path-traversal
    return target.read_text()


@app.route("/user")
def ldap_user():
    uid = request.args.get("uid", "")
    conn = ldap3.Connection("ldap://localhost")
    # ruleid: pathos.python.ldap-injection
    conn.search("ou=users,dc=example,dc=org", f"(uid={uid})")
    # ok: pathos.python.ldap-injection
    conn.search("ou=users,dc=example,dc=org", f"(uid={escape_filter_chars(uid)})")
    return "ok"


@app.route("/employee")
def employee():
    emplid = request.args.get("id", "")
    root = lxml.etree.parse("employees.xml")
    # ruleid: pathos.python.xpath-injection
    nodes = root.xpath(f"/Employees/Employee[@emplid='{emplid}']")
    # ok: pathos.python.xpath-injection
    safe = root.xpath("/Employees/Employee[@emplid=$id]", id=emplid)
    # ok: pathos.python.xpath-injection
    quoted = root.xpath(f"/Employees/Employee[@emplid='{emplid.replace("'", "&apos;")}']")
    print(nodes, safe, quoted)
    return "ok"


@app.route("/load", methods=["POST"])
def load():
    blob = request.get_data()
    # ruleid: pathos.python.unsafe-deserialization
    obj = pickle.loads(blob)
    # ruleid: pathos.python.unsafe-deserialization
    cfg = yaml.load(request.form["config"], Loader=yaml.Loader)
    # ok: pathos.python.unsafe-deserialization
    safe = yaml.safe_load(request.form["config"])
    # ok: pathos.python.unsafe-deserialization
    local = pickle.loads(open("cache.bin", "rb").read())
    print(obj, cfg, safe, local)
    return "ok"


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    # ruleid: pathos.python.open-redirect
    return redirect(target)


@app.route("/go-checked")
def go_checked():
    target = request.args.get("next", "/")
    url = urllib.parse.urlparse(target)
    if url.netloc not in ("example.org", ""):
        return "invalid target"
    # ok: pathos.python.open-redirect
    return redirect(target)


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    # ruleid: pathos.python.trust-boundary-violation
    session["user"] = user
    # ok: pathos.python.trust-boundary-violation
    session["visits"] = 1
    return "ok"


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: pathos.python.reflected-xss
    return "<p>Hello " + name + "</p>"


@app.route("/hello-escaped")
def hello_escaped():
    name = request.args.get("name", "")
    # ok: pathos.python.reflected-xss
    return "<p>Hello " + str(markupsafe.escape(name)) + "</p>"


@app.route("/hello-header")
def hello_header():
    name = request.args.get("name", "")
    resp = make_response(("<p>static</p>", {"X-Name": name}))
    # ok: pathos.python.reflected-xss
    return resp


@app.route("/hello-body")
def hello_body():
    name = request.args.get("name", "")
    resp = make_response(("<p>" + name + "</p>", {"X-Name": "x"}))
    # ruleid: pathos.python.reflected-xss
    return resp


@app.route("/xml", methods=["POST"])
def parse_xml():
    body = request.get_data(as_text=True)
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    # ruleid: pathos.python.xxe
    doc = xml.dom.minidom.parseString(body, parser)
    safe_parser = xml.sax.make_parser()
    # ok: pathos.python.xxe
    safe = xml.dom.minidom.parseString(body, safe_parser)
    entity_parser = lxml.etree.XMLParser(resolve_entities=True)
    # ruleid: pathos.python.xxe
    tree = lxml.etree.fromstring(body, entity_parser)
    print(doc, safe, tree)
    return "ok"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    # ruleid: pathos.python.ssrf
    r = requests.get(url, timeout=5)
    # ok: pathos.python.ssrf
    fixed = requests.get("https://api.example.org/status", timeout=5)
    print(r.text, fixed.text)
    return "ok"


@app.route("/cookie")
def cookie():
    resp = make_response("ok")
    # ruleid: pathos.python.cookie-without-secure
    resp.set_cookie("theme", "dark", secure=False, httponly=True)
    # ruleid: pathos.python.cookie-without-secure
    resp.set_cookie("lang", "en")
    # ok: pathos.python.cookie-without-secure
    resp.set_cookie("sid", "x", secure=True, httponly=True, samesite="Lax")
    # ok: pathos.python.cookie-without-secure
    resp.set_cookie("old", "", expires=0)
    return resp


def buffer_flow():
    buf = io.StringIO()
    buf.write(request.args.get("q", ""))
    # ruleid: pathos.python.command-injection
    os.popen(buf.getvalue())
