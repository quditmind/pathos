# Test fixture for workers/rules/governedcode-sast-python.yml (Django). Not executed.
import random
import secrets
import subprocess

from django.http import HttpResponse, HttpResponseRedirect
from django.utils.html import escape


def search(request):
    q = request.GET.get("q", "")
    # ruleid: governedcode.python.reflected-xss
    return HttpResponse("<h1>Results for " + q + "</h1>")


def search_escaped(request):
    q = request.GET.get("q", "")
    # ok: governedcode.python.reflected-xss
    return HttpResponse("<h1>Results for " + escape(q) + "</h1>")


def back(request):
    # ruleid: governedcode.python.open-redirect
    return HttpResponseRedirect(request.POST["next"])


def run(request):
    tool = request.POST.get("tool", "")
    if tool not in ("uptime", "date"):
        return HttpResponse("unknown tool")
    # ok: governedcode.python.command-injection
    out = subprocess.run(tool, shell=True, capture_output=True)
    return HttpResponse(out.stdout)


def tokens():
    # ruleid: governedcode.python.insecure-random
    pick = random.choice(["a", "b"])
    # ok: governedcode.python.insecure-random
    token = secrets.token_urlsafe(32)
    # ok: governedcode.python.insecure-random
    rng = random.SystemRandom().random()
    return pick, token, rng


def lookup(request, User):
    name = request.GET.get("name", "")
    qs = User.objects.filter(name=name)
    # ok: governedcode.python.path-traversal
    found = qs.exists()
    return HttpResponse("yes" if found else "no")
