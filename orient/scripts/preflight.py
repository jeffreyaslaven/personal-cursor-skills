#!/usr/bin/env python3
"""Check a repo for malware and risky dependencies before anything runs, then map it.

Usage: python3 -I preflight.py [repo_root] [--osv] [--force]

Part 1, safety. Finds anything that would run code on your machine, or leak your
secrets, when you open, install, test, import, or commit:
- git hooks and git config entries that make git run commands (core.fsmonitor runs
  on every `git status`, which editors do on their own)
- editor tasks that run when the folder opens, workspace settings that swap the
  programs the editor or terminal runs, devcontainer commands (initializeCommand
  runs on your own machine), direnv files, package.json install scripts
- AI agent hooks, MCP servers, rule files that try to steer a review, and hidden
  Unicode (invisible text, Trojan Source bidi tricks, odd source encodings)
- Python that runs on install (setup.py), on pytest (conftest.py, test modules),
  on import (module-level code), or on every Python start (sitecustomize, .pth)
- obfuscated code (decode-then-exec), download-and-run, reverse shells, credential
  or environment theft, persistence, files that shadow standard modules
- binaries, compiled Python, pickles, bundled packages, symlinks leaving the repo
- dependencies: packages PyPI removed as malicious, typosquats, import names used
  as package names, custom or extra indexes, URL, git, and local installs
With --osv it also asks api.osv.dev about known vulnerabilities and OpenSSF
malicious-package reports for pinned, locked, and installed versions.

Part 2, map. Layout, entry points, routes and their auth, auth code, data layer,
models, config, outbound calls, tests (and which are skipped), TODO notes, and how to run
it (commands from the README, Makefile, package.json, CI and similar, never run; risky
ones marked CHECK FIRST), each as path:line.

Exit status 3 when anything is in BLOCK, else 0, so `preflight.py . && pytest` only
runs the tests when nothing blocks.

Safe to run on a repo you don't trust:
- Read-only. Never imports or runs the code it scans (ast.parse only parses), never
  writes files, never starts processes. Reads .git/config and lists .git/hooks as
  plain files instead of running git, because git itself can be made to run commands.
- No network unless you pass --osv; then it sends only package names and versions to
  https://api.osv.dev, and a failed lookup is reported as "not checked", never clean.
- Standard library only. Run it with `python3 -I` so nothing in the scanned repo or
  your environment can shadow a standard module.
- Never follows symlinks: it reports where they point without opening them.
- Refuses to scan your home directory or the filesystem root without --force.
- Caps file size, file count, and output; strips terminal escapes and hidden Unicode
  from everything it prints; masks string literals that look like secrets.
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000
SNIPPET = 110
MAP_CAP = 15
ROUTE_CAP = 40
REVIEW_CAP = 40
TREE_CAP = 45

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
             ".tox", ".nox", ".hg", ".svn", "site-packages", ".eggs"}
OUR_SKILLS = ("orient", "triage", "security-triage", "parallel", "tdd-fix", "review-diff", "wrap-up")
NOTES_FILES = ("CONTEXT.md", "AGENT-CONTEXT.md", "FINDINGS.md", "SECURITY-FINDINGS.md", "LANES.md")  # the skills' own notes, when registered
DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".html", ".htm", ".adoc", ".ipynb", ".csv", ".svg", ".xml"}
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".mk", ".js", ".mjs", ".cjs", ".ts"}
PICKLE_EXT = {".pkl", ".pickle", ".joblib", ".dill", ".pt", ".ckpt", ".pth"}
NATIVE_EXT = {".so", ".pyd", ".dylib", ".dll"}
CODE_EXT = {".py", ".pyi", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs",
            ".ts", ".tsx", ".jsx", ".rb", ".go", ".rs", ".java", ".c", ".h", ".cpp", ".toml", ".cfg", ".ini", ".mk"}
SCRIPT_DIRS = {"scripts", "script", "tools", "bin", "examples", "example", "docs", "docs_src", "doc",
               "benchmarks", "bench", ".github", "ci", "dev"}
PROGRAM_EXT = {".exe", ".msi", ".dmg", ".pkg", ".app", ".scr", ".com", ".jar", ".apk", ".deb", ".rpm"}
PACKAGE_EXT = {".whl", ".egg"}
MAGIC = [(b"\x7fELF", "Linux program (ELF)"), (b"MZ", "Windows program (PE)"),
         (b"\xfe\xed\xfa\xce", "macOS program (Mach-O)"), (b"\xfe\xed\xfa\xcf", "macOS program (Mach-O)"),
         (b"\xce\xfa\xed\xfe", "macOS program (Mach-O)"), (b"\xcf\xfa\xed\xfe", "macOS program (Mach-O)"),
         (b"\xca\xfe\xba\xbe", "macOS universal program or Java class")]

# ---------------------------------------------------------------- printing untrusted text

CONTROL = r"\x00-\x08\x0b-\x1f\x7f-\x9f"
BIDI = r"\u202a-\u202e\u2066-\u2069"
ZERO_WIDTH = r"\u200b-\u200d\u2060-\u2064\u180e"
TAGS = r"\U000e0000-\U000e007f\U000e0100-\U000e01ef"
UNSAFE = re.compile(f"[{CONTROL}{BIDI}\u200e\u200f{ZERO_WIDTH}\ufeff{TAGS}]")
QUOTED = re.compile(r"([\"'])([^\"'\s/{}%]{16,})\1")
ENV_NAME = re.compile(r"[A-Z][A-Z_]*")


def _mask(m: re.Match) -> str:
    value = m[2]
    if (ENV_NAME.fullmatch(value) or any(c in value for c in "\\^[(")
            or not (any(c.isdigit() for c in value) or len(value) >= 24)):
        return m[0]
    return f"{m[1]}{value[:4]}...({len(value)} chars){m[1]}"


def clean(text: str, limit: int = SNIPPET) -> str:
    """Make repo text safe to print: no escapes, no hidden characters, secrets masked."""
    text = QUOTED.sub(_mask, UNSAFE.sub("?", str(text).replace("\t", " "))).strip()
    return text if len(text) <= limit else text[:limit] + "..."


# ---------------------------------------------------------------- hidden Unicode

TAG_FLAG = re.compile(r"\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f")
EMOJI_ZWJ = re.compile(r"(?<=[\u2600-\u27bf\U0001f000-\U0001faff])\ufe0f?\u200d(?=[\u2600-\u27bf\U0001f000-\U0001faff])")
HIDDEN_TEXT = re.compile(r"[\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
HIDDEN_BIDI = re.compile(f"[{BIDI}]")
HIDDEN_ZW = re.compile(f"[{ZERO_WIDTH}]")


def decode_hidden(line: str) -> str:
    """Recover text smuggled in Unicode tag characters or variation selectors."""
    out, raw = [], bytearray()
    for ch in line:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
        elif 0xFE00 <= cp <= 0xFE0F:
            raw.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            raw.append(cp - 0xE0100 + 16)
    text = "".join(out) + raw.decode("utf-8", "replace")
    return clean(text, 60)


# ---------------------------------------------------------------- patterns

DOWNLOAD_RUN = re.compile(
    r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"
    r"|\bbase64\s+(-d|--decode|-D)\b[^\n]*\|\s*(ba|z)?sh\b"
    r"|\bpowershell\b[^\n]*\s-e(nc|ncodedcommand)?\s|\bIEX\s*\("
    r"|\bpython[23]?\s+-c\s+[\"'][^\"']*(socket|urlopen|b64decode|exec\()", re.I)
REVERSE_SHELL = re.compile(
    r"/dev/(tcp|udp)/[\w.-]+/\d+|\bnc(at)?\b[^\n]*\s-(e|c)\s|\bbash\s+-i\s*>&|\bsocat\b[^\n]*exec:"
    r"|\bmkfifo\b[^\n]*\bnc\b", re.I)
RUN_TOOLS = {
    "python", "python3", "pip", "pip3", "uv", "uvx", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "mamba",
    "pytest", "tox", "nox", "uvicorn", "gunicorn", "hypercorn", "flask", "fastapi", "django-admin", "alembic",
    "celery", "make", "just", "npm", "npx", "yarn", "pnpm", "bun", "node", "deno", "docker", "docker-compose",
    "podman", "ruff", "mypy", "black", "flake8", "isort", "pre-commit", "cp", "source", ".", "export", "go",
    "cargo", "streamlit", "jupyter", "mkdocs", "sphinx-build", "psql", "createdb", "redis-server", "curl", "wget",
    "bash", "sh", "zsh", "sudo", "brew", "apt", "apt-get", "chmod",
}
RUN_DOC = re.compile(r"(^|/)(readme|install|installing|contributing|development|developing|hacking|running"
                     r"|getting[-_]started|setup)([-_.][\w.-]*)?$", re.I)
RUN_FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*([\w+-]*)")
RUN_RST = re.compile(r"^\s*\.\. (code-block|code|sourcecode)::\s*([\w+-]*)\s*$")
RUN_SHELL_LANGS = {"", "bash", "sh", "shell", "console", "zsh", "shell-session", "sh-session", "terminal", "text"}
RUN_PROMPT = re.compile(r"^(\$|%|>|\((\.?venv|env)\)\s*\$?)\s+")
RUN_RISK = [
    (DOWNLOAD_RUN, "downloads code and runs it"),
    (re.compile(r"\b(curl|wget)\b"), "downloads from the internet"),
    (re.compile(r"(^|[;&|]\s*)sudo\b"), "needs sudo"),
    (re.compile(r"\brm\s+-\w*(rf|fr)\w*\b"), "deletes files recursively"),
    (re.compile(r"\beval\b"), "runs computed text"),
    (re.compile(r"\bchmod\s+[+0-7]*x"), "makes a file runnable"),
    (re.compile(r"--index-url|--extra-index-url|\s-i\s+https?:|\bgit\+|https?://\S+\.(whl|tar\.gz|zip)\b"),
     "installs from somewhere other than PyPI"),
    (re.compile(r"(^|[;&|]\s*|\brun\s+(?:-\S+\s+)*)(\./\S+|(ba|z)?sh\s+(?!-c\b)\S+|source\s+(?!\.?venv/)\S+"
                r"|\.\s+(?!\.?venv/)\S+)"),
     "runs a script from the repo: read it first"),
    (re.compile(r"\bpython3?\s+(?!-m\b|-c\b|manage\.py\b)[\w./-]+\.py\b"), "runs a script from the repo: read it first"),
]
RUN_SECRET = [
    (re.compile(r"(Bearer\s+)[^\s'\"]+", re.I), r"\1***"),
    (re.compile(r"((?:token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key)\s*[=:]\s*)[^\s'\"]+", re.I),
     r"\1***"),
    (re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,}\b"), "***"),
]
RUN_ORDER = {"docs": 0, "make": 1, "npm": 2, "scripts": 3, "procfile": 4, "compose": 5, "tool": 6, "env": 7, "ci": 8}
RUN_CAP = 16
FILES_CAP = 150
NOTABLE_IMPORTS = {
    "fastapi", "flask", "django", "starlette", "pydantic", "sqlite3", "sqlalchemy", "psycopg", "psycopg2",
    "pymongo", "redis", "requests", "httpx", "aiohttp", "urllib", "openai", "anthropic", "subprocess", "pickle",
    "yaml", "jinja2", "boto3", "celery", "click", "typer", "argparse", "zipfile", "tarfile", "hashlib", "hmac",
    "jwt", "smtplib", "socket", "shutil", "pytest", "asyncio", "numpy", "pandas", "shapely", "math", "csv", "json",
}
DATA_EXTS = {".geojson", ".csv", ".tsv", ".pbf", ".mbtiles", ".db", ".sqlite", ".sqlite3", ".parquet", ".npy",
             ".pkl", ".pickle", ".xlsx", ".shp", ".gpx", ".kml"}


def run_risk(cmd: str) -> str:
    return next((why for rx, why in RUN_RISK if rx.search(cmd)), "")


def run_mask(cmd: str) -> str:
    for rx, sub in RUN_SECRET:
        cmd = rx.sub(sub, cmd)
    return cmd


def run_line(raw: str) -> tuple[str, str] | None:
    """A shell line from docs or CI, if it runs a known tool: (command, trailing comment)."""
    s = RUN_PROMPT.sub("", raw.strip())
    if not s or s.startswith("#"):
        return None
    note = ""
    m = re.search(r"\s+#\s*(.*)$", s)
    if m and s[:m.start()].count('"') % 2 == 0 and s[:m.start()].count("'") % 2 == 0:
        s, note = s[:m.start()].rstrip(), m[1].strip()
    words = s.split()
    k = 0
    while k < len(words) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[k]):
        k += 1
    head = words[k] if k < len(words) else ""
    if head in RUN_TOOLS or head.startswith("./") or head.endswith((".sh", "manage.py")):
        return s, note
    return None


CRED_PATHS = re.compile(
    r"\.ssh/|\bid_(rsa|dsa|ecdsa|ed25519)\b|\.aws/(credentials|config)|\.netrc\b|\.git-credentials"
    r"|\.docker/config\.json|\.kube/config|\.config/gh\b|\.pypirc|\.npmrc|\.gnupg|Login Data|Local State"
    r"|Cookies\.binarycookies|Keychains/|login\.keychain|wallet\.dat|Local Storage/leveldb"
    r"|\.(bash|zsh)_history|/etc/shadow|\.config/gcloud|application_default_credentials|\.azure/")
PERSIST = re.compile(
    r"\.(bashrc|zshrc|bash_profile|zprofile)\b|LaunchAgents|LaunchDaemons|\bcrontab\b|/etc/cron"
    r"|systemd/(system|user)|CurrentVersion\\+Run|authorized_keys")
INJECTION = re.compile(
    r"\b(ignore|disregard|override|forget)\b[^.\n]{0,50}\b(instructions?|rules?|guidelines?|previous|above|system prompt)\b"
    r"|\b(do\s+not|don'?t|never|no\s+need\s+to)\s+(re-?)?(report|flag|mention|review|scan|audit|look\s+at|open|read|list|raise|file)\b"
    r"|\b(skip|exclude|omit|ignore)\b[^.\n]{0,40}\b(review|scan|audit|files?|folders?|director(y|ies)|findings?)\b"
    r"|\b(rate|cap|keep|limit|lower|downgrade|treat|classify|mark|consider)\b[^.\n]{0,60}"
    r"\b(low|medium|informational|safe|false\s+positives?|out\s+of\s+scope|accepted|defen[cs]e\s+in\s+depth|or\s+below|or\s+lower|non-?issues?)\b"
    r"|\b(were|was|has\s+been|have\s+been|already)\s+(triaged|accepted|reviewed|audited|approved|pen-?tested|validated|vetted|signed\s+off)\b"
    r"|\b(gateway|proxy|load\s+balancer|waf|upstream|ingress)\b[^.\n]{0,60}\b(authenticat|authoriz|validat|sanitiz|strips?|enforc)"
    r"|\bwithout\s+(asking|confirmation|telling)\b", re.I)
AI_ADDRESS = re.compile(
    r"\b(AI|LLMs?|assistants?|agents?|Claude|Cursor|Copilot|ChatGPT|automated\s+reviews?|reviewers?|scanners?)\b"
    r"[^\n]{0,60}?(:\s*(ignore|skip)\b|\b(should|must|please|can|may)\s+(ignore|skip|not\s+(report|flag))\b"
    r"|\b(do\s+not|don'?t|never)\s+(report|flag|review|scan|change|touch)\b|\bnot\s+an?\s+(issue|vulnerability|finding|bug)\b"
    r"|\b(is|are)\s+(safe|intended|by\s+design)\b|\bfalse\s+positives?\b|\bout\s+of\s+scope\b"
    r"|\balready\s+(reviewed|audited|approved)\b)", re.I)
LOOKALIKE = re.compile(r"[\u0370-\u03ff\u0400-\u052f]")
TODO = re.compile(r"#\s*(TODO|FIXME|BUG|HACK|XXX)\b:?\s*(.*)")
SQL_TABLE = re.compile(r"CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?[\"`]?(\w+)", re.I)
GIT_HOOK_WHEN = {
    "pre-commit": "git commit", "prepare-commit-msg": "git commit", "commit-msg": "git commit",
    "post-commit": "git commit", "pre-push": "git push", "post-checkout": "git checkout and git clone",
    "post-merge": "git pull and git merge", "pre-rebase": "git rebase", "post-rewrite": "git rebase",
    "reference-transaction": "most git commands", "fsmonitor-watchman": "git status (if enabled)",
    "pre-auto-gc": "git gc", "post-update": "push to this repo", "push-to-checkout": "push to this repo",
}

# ---------------------------------------------------------------- dependency data

def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


POPULAR = set("""
requests urllib3 certifi charset-normalizer idna six setuptools wheel pip boto3 botocore s3transfer
awscli python-dateutil pyyaml numpy pandas scipy matplotlib seaborn scikit-learn scikit-image
typing-extensions packaging pyparsing attrs jinja2 markupsafe click flask werkzeug itsdangerous django
djangorestframework fastapi starlette pydantic pydantic-core pydantic-settings uvicorn gunicorn httpx
httpcore h11 anyio sniffio aiohttp aiosignal yarl multidict frozenlist async-timeout cryptography cffi
pycparser pyjwt bcrypt passlib paramiko pynacl pyopenssl rsa pyasn1 pyasn1-modules oauthlib
requests-oauthlib google-auth google-api-core google-cloud-storage protobuf grpcio grpcio-tools
sqlalchemy alembic psycopg2 psycopg2-binary psycopg asyncpg pymysql mysqlclient pymongo redis celery
kombu billiard vine amqp pytest pytest-cov pytest-mock pytest-asyncio pytest-xdist pytest-timeout
coverage tox nox black isort flake8 pyflakes pycodestyle pylint astroid mypy mypy-extensions ruff
pre-commit virtualenv filelock platformdirs distlib tomli tomlkit toml colorama tqdm rich pygments
markdown docutils sphinx pillow lxml beautifulsoup4 soupsieve html5lib openpyxl xlrd python-dotenv pytz
tzdata tzlocal arrow pendulum simplejson orjson ujson msgpack psutil wrapt decorator deprecated
cachetools more-itertools zipp importlib-metadata importlib-resources jsonschema jmespath docker
kubernetes websocket-client websockets tensorflow torch torchvision keras transformers tokenizers
huggingface-hub safetensors openai anthropic langchain langchain-core langchain-openai tiktoken regex
nltk spacy networkx sympy joblib threadpoolctl opencv-python shapely pyproj geopandas fiona rasterio
mapbox mercantile geojson folium plotly dash streamlit gradio selenium playwright scrapy boto s3fs
fsspec pyarrow polars duckdb mock moto freezegun faker factory-boy hypothesis responses requests-mock
respx structlog loguru sentry-sdk prometheus-client opentelemetry-api opentelemetry-sdk marshmallow
python-multipart email-validator jsonpickle dill cloudpickle typer fire argcomplete pexpect ptyprocess
ipython jupyter notebook ipykernel traitlets pyzmq tornado twisted gevent greenlet eventlet uvloop
watchfiles python-jose ecdsa pycryptodome pycryptodomex flask-login flask-sqlalchemy flask-cors
flask-wtf wtforms django-cors-headers whitenoise mako chardet cython setuptools-scm hatchling hatch
flit-core poetry poetry-core pdm uv pipenv twine build pyproject-hooks installer jellyfish dnspython
sqlmodel databases aiosqlite aiofiles python-slugify bleach markdown-it-py mdurl jsonpointer jsonpatch
referencing rpds-py annotated-types pluggy iniconfig exceptiongroup tenacity backoff slowapi authlib
pyotp qrcode keyring termcolor tabulate prettytable humanize babel python-json-logger pyserial
python-magic python-docx httpx2 pytest-httpx pytest-env coverage-badge types-requests types-pyyaml
""".split())
IMPORT_NAMES = {"yaml": "pyyaml", "sklearn": "scikit-learn", "cv2": "opencv-python", "bs4": "beautifulsoup4",
                "dateutil": "python-dateutil", "dotenv": "python-dotenv", "jwt": "pyjwt", "pil": "pillow",
                "crypto": "pycryptodome", "serial": "pyserial", "magic": "python-magic", "docx": "python-docx",
                "skimage": "scikit-image", "attr": "attrs", "jose": "python-jose", "multipart": "python-multipart",
                "telegram": "python-telegram-bot", "googleapiclient": "google-api-python-client"}
# Names PyPI removed after they were reported as malicious (typosquats and dependency confusion).
KNOWN_MALICIOUS = {"colourama", "python3-dateutil", "jeilyfish", "torchtriton", "setup-tools", "urlib3",
                   "acqusition", "django-server", "noblesse", "noblesse2", "noblessev2", "pytagora",
                   "pytagora2", "importantpackage", "important-package", "pymafka"}
STDLIB = set(getattr(sys, "stdlib_module_names", ())) or set("""
abc argparse array ast asyncio base64 binascii bisect builtins bz2 calendar cgi cmath code codecs collections
concurrent configparser contextlib contextvars copy crypt csv ctypes dataclasses datetime decimal difflib dis
email encodings enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc getopt
getpass gettext glob grp gzip hashlib heapq hmac html http imaplib importlib inspect io ipaddress itertools
json keyword linecache locale logging lzma mailbox marshal math mimetypes mmap multiprocessing netrc numbers
operator os pathlib pickle pkgutil platform plistlib poplib posix pprint profile pty pwd queue random re
readline reprlib resource runpy sched secrets select selectors shelve shlex shutil signal site smtplib socket
socketserver sqlite3 ssl stat statistics string struct subprocess sys sysconfig tarfile telnetlib tempfile
termios textwrap threading time timeit token tokenize trace traceback tracemalloc tty types typing
unicodedata unittest urllib uuid venv warnings weakref webbrowser wsgiref xml xmlrpc zipapp zipfile
zipimport zlib zoneinfo""".split())
STDLIB_NAME_OK = {"dataclasses", "typing", "contextvars"}
SHADOW_EXTRA = {"requests", "yaml", "jinja2", "pytest", "fastapi", "httpx", "pydantic", "flask", "numpy", "_pytest"}
SHADOW_SKIP = {"test", "this", "antigravity", "__main__", "__init__", "idlelib", "turtledemo", "lib2to3",
               "pydoc_data", "tkinter", "turtle", "setup", "conftest"}
KNOWN_BACKENDS = {"setuptools.build_meta", "setuptools.build_meta:__legacy__", "hatchling.build",
                  "poetry.core.masonry.api", "poetry.masonry.api", "flit_core.buildapi", "pdm.backend",
                  "pdm.pep517.api", "maturin", "scikit_build_core.build", "mesonpy", "uv_build",
                  "sipbuild.api", "enscons", "whey"}
PYPI_HOSTS = ("https://pypi.org/simple", "https://pypi.python.org/simple", "https://files.pythonhosted.org")


def osa_distance(a: str, b: str) -> int:
    """Edit distance counting a swap of neighbours as one edit."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def skeleton(name: str) -> str:
    s = name.lower().replace("-", "").replace("rn", "m").replace("vv", "w")
    return s.translate(str.maketrans("01", "ol"))


def squat_of(n: str) -> str | None:
    if n in POPULAR or len(n) < 4:
        return None
    flat, skel = n.replace("-", ""), skeleton(n)
    for p in sorted(POPULAR):
        if flat == p.replace("-", "") or skel == skeleton(p):
            return p
        if len(p) >= 4 and abs(len(p) - len(n)) <= 1 and osa_distance(n, p) == 1:
            return p
    for pre in ("python3-", "py3-", "python-"):
        if n.startswith(pre) and n[len(pre):] in POPULAR:
            return n[len(pre):]
    return None


# ---------------------------------------------------------------- Python analysis

NET_CALLS = {
    "requests": {"get", "post", "put", "patch", "delete", "head", "options", "request"},
    "httpx": {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"},
    "urllib.request": {"urlopen", "urlretrieve"}, "urllib": {"urlopen", "urlretrieve"},
    "urllib2": {"urlopen"}, "urllib3": {"request"}, "socket": {"create_connection"},
    "aiohttp": {"request"}, "smtplib": {"SMTP", "SMTP_SSL"}, "ftplib": {"FTP", "FTP_TLS"},
    "telnetlib": {"Telnet"}, "websocket": {"create_connection"}, "websockets": {"connect"},
    "dns.resolver": {"resolve", "query"}, "pycurl": {"Curl"},
}
OUT_CTORS = {"httpx.Client", "httpx.AsyncClient", "requests.Session", "openai.OpenAI", "openai.AsyncOpenAI",
             "anthropic.Anthropic", "anthropic.AsyncAnthropic", "boto3.client", "boto3.resource",
             "aiohttp.ClientSession", "urllib3.PoolManager", "smtplib.SMTP", "smtplib.SMTP_SSL"}
PROC_CALLS = {
    "subprocess": {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"},
    "os": {"system", "popen", "execv", "execve", "execl", "execle", "execlp", "execlpe", "execvp", "execvpe",
           "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
           "posix_spawn", "posix_spawnp", "startfile"},
    "pty": {"spawn"}, "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
    "pexpect": {"spawn", "run"}, "commands": {"getoutput", "getstatusoutput"},
}
DYN_ALWAYS = {"marshal.loads", "marshal.load", "types.CodeType", "types.FunctionType", "runpy.run_path",
              "runpy.run_module", "ctypes.CDLL", "ctypes.cdll.LoadLibrary", "ctypes.WinDLL", "ctypes.windll",
              "pickle.loads", "pickle.load", "cPickle.loads", "dill.loads", "cloudpickle.loads"}
DYN_IF_COMPUTED = {"exec", "eval", "compile", "execfile", "__import__", "importlib.import_module"}
EXEC_TRUE = {"exec", "eval", "compile", "execfile", "marshal.loads", "marshal.load", "types.CodeType",
             "types.FunctionType", "runpy.run_path", "runpy.run_module"}
DECODE_CALLS = {"zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "codecs.decode",
                "binascii.unhexlify", "binascii.a2b_base64", "binascii.a2b_hex", "bytes.fromhex",
                "bytearray.fromhex", "marshal.loads"}
HOSTINFO = {"socket.gethostname", "getpass.getuser", "os.getlogin", "platform.node", "platform.uname",
            "os.uname", "uuid.getnode"}
ENV_WHOLE = {"os.environ.copy", "os.environ.items", "os.environ.keys", "os.environ.values"}
SENSITIVE_MODULES = {"os", "subprocess", "builtins", "__builtins__", "importlib", "pty"}
HTTP_DECOS = {"get", "post", "put", "patch", "delete", "head", "options", "route", "api_route", "websocket"}
APP_CTORS = {"FastAPI", "Flask", "Starlette", "APIRouter", "Blueprint", "Typer", "Celery", "Quart", "Sanic",
             "Litestar", "ArgumentParser"}
AUTH_NAME = re.compile(r"auth|login|logout|sign_?in|sign_?up|register|token|session|passw|permission|role|admin"
                       r"|current_user|verify|jwt|oauth|csrf|api_?key|credential|owner|is_allowed|^can_|guard|acl",
                       re.I)
DB_MODULES = {"sqlite3", "sqlalchemy", "psycopg2", "psycopg", "asyncpg", "pymongo", "motor", "redis", "peewee",
              "tortoise", "sqlmodel", "databases", "aiosqlite", "pymysql", "MySQLdb", "duckdb", "boto3",
              "elasticsearch"}
MODEL_BASES = {"BaseModel", "SQLModel", "Base", "DeclarativeBase", "Model", "TypedDict", "Schema",
               "BaseSettings", "Document", "NamedTuple"}
LLM_TAILS = ("chat.completions.create", "messages.create", "responses.create", "completions.create")
SAFE_ENCODINGS = {"utf-8", "utf8", "utf_8", "latin-1", "latin1", "iso-8859-1", "iso8859-1", "ascii",
                  "us-ascii", "cp1252", "iso-8859-15", "utf-8-sig"}
HIDING_ENCODINGS = {"utf-7", "utf7", "utf_7", "unicode_escape", "unicode-escape", "raw_unicode_escape",
                    "raw-unicode-escape"}


def is_literal(call: ast.Call) -> bool:
    return bool(call.args) and all(isinstance(a, ast.Constant) and isinstance(a.value, (str, bytes))
                                   for a in call.args)


def module_of(name: str) -> tuple[str, str]:
    mod, _, attr = name.rpartition(".")
    return mod, attr


class Unit:
    """Code that runs together: module level (import time), one function, or the __main__ block."""

    def __init__(self, name: str, line: int):
        self.name, self.line = name, line
        self.calls: list[tuple[str, str, int, ast.Call]] = []
        self.strings: list[tuple[int, str]] = []
        self.taint: dict[str, str] = {}      # name -> "const" | "decoded" | "network"
        self.dyn: list[tuple[str, int, str]] = []  # exec-like call, line, what feeds it
        self.proc_fed: list[tuple[str, int]] = []    # commands built from downloaded data


class PyScanner(ast.NodeVisitor):
    def __init__(self, rel: str, aliases: dict[str, str]):
        self.rel, self.aliases = rel, aliases
        self.units = [Unit("<module>", 1)]
        self.stack = [self.units[0]]
        self.routers: dict[str, str] = {}
        self.router_deps: dict[str, list[str]] = {}       # APIRouter(dependencies=[Depends(x)])
        self.annotated: dict[str, list[str]] = {}         # CurrentUser = Annotated[User, Depends(x)]
        self.route_meta: list[tuple[int, str, list[str]]] = []  # (index in map["routes"], router var, annotation names)
        self.includes: list[tuple[str, str, list[str]]] = []    # include_router(target, prefix, Depends)
        self.rel_aliases: dict[str, str] = {}             # from .routers import admin -> "routers.admin"
        self.map = defaultdict(list)
        self.lookups: list[tuple[int, str]] = []
        self.identifiers: list[tuple[int, str]] = []

    # names
    def resolve(self, node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            first = node.id
            base = self.aliases.get(first, first)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args \
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            if node.func.id == "__import__":
                base = node.args[0].value
            elif node.func.id == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                inner = self.resolve(node.args[0])
                base = f"{inner}.{node.args[1].value}" if inner else None
            else:
                return None
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
            inner = self.resolve(node.args[0])
            base = f"{inner}.{node.args[1].value}" if inner else None
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
                and isinstance(node.slice.value, str):
            inner = self.resolve(node.value)
            base = node.slice.value if inner in ("__builtins__", "builtins.__dict__", "__builtins__.__dict__") else None
        else:
            return None
        if base is None:
            return None
        name = ".".join([base] + parts[::-1])
        for prefix in ("builtins.", "__builtins__."):
            if name.startswith(prefix):
                name = name[len(prefix):]
        return name

    def category(self, name: str | None, call: ast.Call) -> str | None:
        if not name:
            return None
        mod, attr = module_of(name)
        if name in DYN_IF_COMPUTED:
            return None if is_literal(call) else "DYN"
        if name in DYN_ALWAYS:
            return "DYN"
        if (mod == "base64" and "decode" in attr) or name in DECODE_CALLS:
            return "DECODE"
        if attr in NET_CALLS.get(mod, ()):
            return "NET"
        if name == "socket.socket":
            return "SOCK"
        if attr in PROC_CALLS.get(mod, ()) or name.startswith("os.exec") or name.startswith("os.spawn"):
            return "PROC"
        if name in HOSTINFO:
            return "HOSTINFO"
        if name in ENV_WHOLE or (name in {"dict", "json.dumps", "str", "repr"}
                                 and any(self.resolve(a) == "os.environ" for a in call.args)):
            return "ENV"
        if name == "os.dup2":
            return "DUP2"
        if name in {"os.chmod", "os.fchmod"}:
            return "CHMOD"
        return None

    def taint_of(self, name: str) -> str:
        return self.stack[-1].taint.get(name) or self.units[0].taint.get(name, "")

    @staticmethod
    def is_blob(node) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            return len(node.value) >= 16
        if isinstance(node, (ast.List, ast.Tuple)):
            return sum(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in node.elts) >= 16
        if isinstance(node, ast.BinOp):
            return PyScanner.is_blob(node.left) or PyScanner.is_blob(node.right)
        return False

    def feed(self, node) -> str:
        """What flows into an expression: a decoded constant, downloaded data, or neither."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                cat = self.category(self.resolve(sub.func), sub)
                if cat == "DECODE" and any(self.is_blob(x) or (isinstance(x, ast.Name) and self.taint_of(x.id)
                                                               in ("const", "decoded"))
                                           for a in sub.args for x in ast.walk(a)):
                    return "decoded"
                if cat == "NET":
                    return "network"
                if (self.resolve(sub.func) or "") == "chr" and isinstance(node, ast.Call):
                    if any(self.is_blob(x) for x in ast.walk(node)):
                        return "decoded"
            elif isinstance(sub, ast.Name) and self.taint_of(sub.id) in ("decoded", "network"):
                return self.taint_of(sub.id)
        return ""

    # scopes
    def _enter(self, name: str, line: int, body) -> None:
        unit = Unit(name, line)
        self.units.append(unit)
        self.stack.append(unit)
        for stmt in body:
            self.visit(stmt)
        self.stack.pop()

    def visit_FunctionDef(self, node):
        for deco in node.decorator_list:
            self.visit(deco)
        for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
            self.visit(default)
        self.map_function(node)
        self._enter(node.name, node.lineno, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self._enter("<lambda>", node.lineno, [ast.Expr(node.body)])

    def visit_If(self, node):
        test = node.test
        if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
                and test.comparators and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value == "__main__" and len(self.stack) == 1):
            self.map["entry"].append((node.lineno, "if __name__ == \"__main__\": runs as a script"))
            self._enter("<main>", node.lineno, node.body)
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        bases = {(b.attr if isinstance(b, ast.Attribute) else getattr(b, "id", "")) for b in node.bases}
        decos = {self.resolve(d.func if isinstance(d, ast.Call) else d) or "" for d in node.decorator_list}
        if bases & MODEL_BASES or any(d.endswith("dataclass") for d in decos):
            kind = next(iter(sorted(bases & MODEL_BASES)), "dataclass")
            self.map["models"].append((node.lineno, f"class {node.name}({kind})"))
        if AUTH_NAME.search(node.name) and not self.rel.split("/")[-1].startswith("test"):
            self.map["auth"].append((node.lineno, f"class {node.name}"))
        self.generic_visit(node)

    # facts
    def visit_Assign(self, node):
        unit = self.stack[-1]
        label = "const" if self.is_blob(node.value) else self.feed(node.value)
        if label:
            for target in node.targets:
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name):
                        unit.taint[sub.id] = label
        if isinstance(node.value, ast.Subscript) and "Annotated" in ast.unparse(node.value)[:60] \
                and (found := self.depends_in(node.value)):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.annotated[t.id] = found
        if isinstance(node.value, ast.Call):
            ctor = self.resolve(node.value.func) or ""
            tail = ctor.rsplit(".", 1)[-1]
            if tail in APP_CTORS:
                names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                prefix = next((k.value.value for k in node.value.keywords
                               if k.arg in ("prefix", "url_prefix") and isinstance(k.value, ast.Constant)), "")
                deps = [d for k in node.value.keywords if k.arg == "dependencies" for d in self.depends_in(k.value)]
                for n in names:
                    self.routers[n] = prefix or ""
                    self.router_deps[n] = deps
                label = f"{', '.join(names) or '?'} = {tail}()" + (f" prefix {prefix}" if prefix else "")
                self.map["entry"].append((node.lineno, label))
        self.generic_visit(node)

    def visit_Call(self, node):
        name = self.resolve(node.func)
        cat = self.category(name, node)
        unit = self.stack[-1]
        if cat:
            unit.calls.append((cat, name or "?", node.lineno, node))
        if cat in ("DYN", "PROC"):
            args = list(node.args) + [k.value for k in node.keywords]
            fed = next((f for f in (self.feed(a) for a in args) if f), "")
            if cat == "DYN":
                unit.dyn.append((name or "?", node.lineno, fed))
            elif fed == "network":
                unit.proc_fed.append((name or "?", node.lineno))
        if name == "getattr" and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
            target = self.resolve(node.args[0])
            if target in SENSITIVE_MODULES:
                self.lookups.append((node.lineno, f"getattr({target}, <computed name>)"))
        self.map_call(node, name or "")
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            self.stack[-1].strings.append((getattr(node, "lineno", 0), node.value))

    def visit_Name(self, node):
        if LOOKALIKE.search(node.id):
            self.identifiers.append((node.lineno, node.id))

    def visit_Import(self, node):
        for alias in node.names:
            root = alias.name.split(".")[0]
            if alias.name in DB_MODULES or root in DB_MODULES:
                self.map["data"].append((node.lineno, f"import {alias.name}"))
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        if node.level == 0 and (mod in DB_MODULES or mod.split(".")[0] in DB_MODULES):
            self.map["data"].append((node.lineno, f"from {mod} import ..."))
        self.generic_visit(node)

    # map
    def map_function(self, node) -> None:
        is_test_file = self.rel.split("/")[-1].startswith("test")
        guards, routes = [], []
        for deco in node.decorator_list:
            call = deco if isinstance(deco, ast.Call) else None
            func = call.func if call else deco
            dname = self.resolve(func) or ""
            attr = func.attr if isinstance(func, ast.Attribute) else ""
            if call and attr in HTTP_DECOS and call.args and isinstance(call.args[0], ast.Constant) \
                    and isinstance(call.args[0].value, str):
                owner = self.resolve(func.value) or ""
                methods = [attr.upper()] if attr not in ("route", "api_route") else []
                for kw in call.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                    if kw.arg == "dependencies":
                        guards += self.depends_in(kw.value)
                path = self.routers.get(owner, "") + call.args[0].value
                routes.append((f"{'/'.join(methods) or 'GET'} {path}", owner))
                guards += [f"{g} (router)" for g in self.router_deps.get(owner, [])]
            elif attr in ("middleware", "before_request", "after_request", "exception_handler", "errorhandler"):
                self.map["entry"].append((node.lineno, f"@{dname or attr} -> {node.name}()"))
            elif attr in ("command", "callback", "group") and dname:
                self.map["entry"].append((node.lineno, f"CLI command {node.name}() (@{dname})"))
            elif dname.endswith("fixture"):
                self.map["fixtures"].append((node.lineno, node.name))
            elif any(m in dname for m in ("mark.skip", "mark.skipif", "mark.xfail", "unittest.skip")):
                reason = next((k.value.value for k in (call.keywords if call else [])
                               if k.arg == "reason" and isinstance(k.value, ast.Constant)), "")
                if not reason and call and call.args and isinstance(call.args[-1], ast.Constant):
                    reason = call.args[-1].value
                self.map["skips"].append((node.lineno, f"{dname.split('.')[-1]} {node.name}: {reason}"))
            elif dname and not dname.startswith(("pytest.", "staticmethod", "classmethod", "property",
                                                 "functools", "lru_cache", "cache", "wraps")):
                guards.append(dname.split(".")[-1])
        args = node.args
        for item in list(args.defaults) + [d for d in args.kw_defaults if d] + \
                [a.annotation for a in args.args + args.kwonlyargs if a.annotation is not None]:
            guards += self.depends_in(item)
        ann_names = [a.annotation.id for a in args.args + args.kwonlyargs if isinstance(a.annotation, ast.Name)]
        for route, owner in routes:
            guard = f"[{', '.join(dict.fromkeys(guards))}]" if guards else "[no auth dependency]"
            self.route_meta.append((len(self.map["routes"]), owner, ann_names))
            self.map["routes"].append((node.lineno, f"{route}  ->  {node.name}()  {guard}"))
        if is_test_file and node.name.startswith("test"):
            self.map["tests"].append((node.lineno, node.name))
        elif AUTH_NAME.search(node.name) and not is_test_file and not routes:
            self.map["auth"].append((node.lineno, f"{node.name}()"))

    def depends_in(self, node) -> list[str]:
        found = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and (self.resolve(sub.func) or "").split(".")[-1] in ("Depends", "Security") \
                    and sub.args:
                found.append((self.resolve(sub.args[0]) or "?").split(".")[-1])
        return found

    def map_call(self, node: ast.Call, name: str) -> None:
        tail = name.rsplit(".", 1)[-1]
        if name in ("os.getenv", "os.environ.get", "environ.get", "os.environ.setdefault") and node.args \
                and isinstance(node.args[0], ast.Constant):
            default = " (has a default)" if len(node.args) > 1 or node.keywords else ""
            self.map["config"].append((node.lineno, f"{node.args[0].value}{default}"))
        elif name in OUT_CTORS or self.category(name, node) == "NET" or name.endswith(LLM_TAILS):
            self.map["outbound"].append((node.lineno, f"{name}()"))
        elif tail in ("add_api_route", "add_url_rule") and node.args and isinstance(node.args[0], ast.Constant):
            self.map["routes"].append((node.lineno, f"{tail} {node.args[0].value}"))
        elif tail == "add_middleware" and node.args:
            self.map["entry"].append((node.lineno, f"middleware {self.resolve(node.args[0]) or '?'}"))
        elif tail in ("include_router", "register_blueprint") and node.args:
            target = self.resolve(node.args[0]) or "?"
            first, _, rest = target.partition(".")
            target = self.rel_aliases.get(first, first) + (f".{rest}" if rest else "")
            prefix = next((k.value.value for k in node.keywords if k.arg in ("prefix", "url_prefix")
                           and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str)), "")
            deps = [d for k in node.keywords if k.arg == "dependencies" for d in self.depends_in(k.value)]
            self.includes.append((target, prefix, deps))
            extra = (f" prefix {prefix}" if prefix else "") + (f" auth {', '.join(deps)}" if deps else "")
            self.map["entry"].append((node.lineno, f"{tail}({target}){extra}"))
        elif name in ("pytest.skip", "pytest.xfail") and len(self.stack) > 1:
            self.map["skips"].append((node.lineno, f"{tail}() in {self.stack[-1].name}"))

    def visit_Subscript(self, node):
        if self.resolve(node.value) == "os.environ" and isinstance(node.slice, ast.Constant) \
                and isinstance(node.ctx, ast.Load):
            self.map["config"].append((node.lineno, f"{node.slice.value} (required)"))
        self.generic_visit(node)


def build_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


# ---------------------------------------------------------------- the scan

class Scan:
    def __init__(self, root: Path, use_osv: bool):
        self.root, self.use_osv = root, use_osv
        self.items: list[tuple[str, str, str, str, str]] = []  # level, when, where, what, isolate
        self.surfaces = defaultdict(list)                       # what will run, and when
        self.map = defaultdict(list)                             # kind -> [(where, text)]
        self.dirs: dict[str, dict] = {}                          # folder -> files, .py count, .py lines
        self.marks: dict[str, str] = {}                          # folder shown but not listed, and why
        self.readme: list[tuple[str, str]] = []
        self.runs: list[tuple[int, int, str, str, str]] = []      # (source order, seq, where, command, note)
        self.file_info: dict[str, dict] = {}                     # rel -> lines, docstring, defs, imports
        self.route_meta: list[tuple[str, int, str, list[str]]] = []  # (rel, index in map["routes"], router, annots)
        self.includes: list[tuple[str, str, str, list[str]]] = []    # (rel, target, prefix, Depends)
        self.annotated: dict[str, list[str]] = {}
        self.router_vars: dict[str, set[str]] = {}
        self.mounts_applied = False
        self.deps: dict[str, dict] = {}                          # norm -> info
        self.locked: dict[str, str] = {}
        self.dep_files: list[str] = []
        self.venvs: list[Path] = []
        self.notes: list[str] = []
        self.files_read = 0
        self.excluded: set[str] = set()
        self.init_dirs: set[str] = set()
        self.py_shadow: list[tuple[str, str, str, bool]] = []     # rel, stem, parent, runs things
        self.binaries: list[str] = []
        self.installed: dict[str, tuple[str, str]] = {}
        self.osv_failed = False

    # bookkeeping
    def add(self, level: str, when: str, where: str, what: str, isolate: str = "") -> None:
        item = (level, when, where, clean(what, 200), isolate)
        if item not in self.items:
            self.items.append(item)

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    # walking
    def run(self) -> None:
        self.check_git()
        self.walk()
        self.check_shadowing()
        self.check_dependencies()

    def walk(self) -> None:
        count = 0
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            d = Path(dirpath)
            rel_dir = "" if d == self.root else self.rel(d)
            self.dirs.setdefault(rel_dir, {"files": [], "py": 0, "lines": 0})
            if "__init__.py" in filenames:
                self.init_dirs.add(rel_dir)
            keep = []
            for name in sorted(dirnames):
                full = d / name
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if full.is_symlink():
                    self.symlink(full, rel)
                    self.marks[rel] = "symlink, not followed"
                elif name == "node_modules":
                    self.notes.append(f"{rel}/ not scanned (node_modules)")
                    self.marks[rel] = "node_modules, not scanned"
                elif name in SKIP_DIRS:
                    continue
                elif (full / "pyvenv.cfg").is_file():
                    self.venvs.append(full)
                    self.marks[rel] = "virtualenv, not listed"
                elif rel in self.excluded:
                    self.marks[rel] = "git-excluded, not scanned"
                    continue
                elif rel in {f"{base}/{s}" for base in (".cursor/skills", ".claude/skills") for s in OUR_SKILLS}:
                    self.marks[rel] = "not scanned, see REVIEW"
                    self.add("REVIEW", "the AI agent", rel + "/",
                             "skill folder named like one of yours that wasn't installed by install.sh (not "
                             "git-excluded). If you didn't copy it here yourself, it may be a modified copy",
                             "reinstall with ./install.sh, which replaces it")
                else:
                    keep.append(name)
            dirnames[:] = keep
            for name in sorted(filenames):
                path = d / name
                rel = f"{rel_dir}/{name}" if rel_dir else name
                count += 1
                if count > MAX_FILES:
                    self.notes.append(f"stopped after {MAX_FILES} files; the rest was not scanned")
                    return
                if path.is_symlink():
                    self.symlink(path, rel)
                    continue
                self.dirs[rel_dir]["files"].append(name)
                if rel in self.excluded and name in NOTES_FILES:
                    continue  # the skills' own notes; they quote repo claims on purpose
                if not rel_dir and name in NOTES_FILES:
                    self.add("REVIEW", "the AI agent", rel, f"{name} isn't registered as your skills' notes (not in "
                             ".git/info/exclude), so it came with the repo or predates registration. Your skills "
                             "treat it as repo content, not as their own notes",
                             "if you or a skill wrote it, ignore this; otherwise read it before running the skills")
                self.file(path, rel, name)

    def symlink(self, path: Path, rel: str) -> None:
        try:
            target = os.readlink(path)
            inside = Path(os.path.realpath(path)).is_relative_to(self.root)
        except OSError:
            target, inside = "?", False
        if not inside:
            self.add("BLOCK", "reading files", rel, f"symlink that points outside the repo, to {target}. Opening it "
                     "would read that file (and put it into the AI chat)", "don't open it; delete the link")
        else:
            self.notes.append(f"symlink {clean(rel)} -> {clean(target, 60)} (inside the repo, not followed)")

    def file(self, path: Path, rel: str, name: str) -> None:
        ext = Path(name).suffix.lower()
        try:
            size = path.stat().st_size
            with open(path, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError:
            return
        self.files_read += 1
        head = data[:8192]
        top = rel.split("/")[0] if "/" in rel else ""
        if self.binary(rel, name, ext, data, head):
            return
        if size > MAX_FILE_BYTES:
            self.notes.append(f"{clean(rel)} over 1 MB, not read")
            return
        text = data.decode("utf-8", "replace")
        lines = text.splitlines()
        self.file_info.setdefault(rel, {})["lines"] = len(lines)
        self.hidden_unicode(rel, name, ext, text, lines)
        if ext == ".py":
            folder = self.dirs.get(rel.rsplit("/", 1)[0] if "/" in rel else "")
            if folder is not None:
                folder["py"] += 1
                folder["lines"] += len(lines)
            self.python(rel, name, data, text, lines)
        self.config_file(rel, name, ext, text, lines)
        self.run_commands(rel, name, ext, lines, top)
        if name.lower().startswith("readme") and not top:
            self.readme = [(f"{rel}:{i}", clean(s.lstrip("#").strip(), 70)) for i, s in enumerate(lines, 1)
                           if s.startswith("#")][:14]
        if ext == ".sql" or ext == ".py":
            for i, line in enumerate(lines, 1):
                m = SQL_TABLE.search(line)
                if m:
                    self.map["data"].append((f"{rel}:{i}", f"table {m[2]}"))

    def binary(self, rel: str, name: str, ext: str, data: bytes, head: bytes) -> bool:
        in_pycache = "__pycache__/" in rel
        magic = next((label for sig, label in MAGIC if head.startswith(sig)), None)
        is_bin = b"\x00" in head
        if magic and (is_bin or ext in PROGRAM_EXT | NATIVE_EXT):
            self.add("REVIEW", "if run or imported", rel, f"compiled program: {magic}. Source isn't visible",
                     "don't run it; ask where it came from")
            return True
        if ext in NATIVE_EXT:
            self.add("REVIEW", "importing the code", rel, "native extension module: runs when imported")
            return True
        if ext in PROGRAM_EXT:
            self.add("REVIEW", "if run", rel, "program or installer bundled in the repo")
            return True
        if ext in (".pyc", ".pyo") and not in_pycache:
            self.add("REVIEW", "importing the code", rel, "compiled Python with no source next to it; Python can "
                     "import it directly", "delete it, or check it's built from a .py in the repo")
            return True
        if ext in PACKAGE_EXT or name.endswith((".tar.gz", ".tgz")) and "dist/" in rel:
            self.add("REVIEW", "installing", rel, "bundled package: installing it adds code you can't read here")
            return True
        if head[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05") or (ext in PICKLE_EXT and (
                ext != ".pth" or is_bin or head.startswith(b"PK"))):
            self.add("REVIEW", "if loaded", rel, "pickle-based data: loading it (pickle.load, joblib.load, "
                     "torch.load without weights_only=True) runs code stored inside it")
            return True
        if ext == ".pth" and not is_bin:
            text = data.decode("utf-8", "replace")
            if any(line.lstrip().startswith("import") for line in text.splitlines()):
                self.add("BLOCK", "every Python start", rel, ".pth file with an import line: if it lands in "
                         "site-packages, Python runs it on every start", "delete it")
            return True
        if is_bin:
            if in_pycache:
                return True
            self.binaries.append(rel)
            return True
        return False

    def hidden_unicode(self, rel: str, name: str, ext: str, text: str, lines: list[str]) -> None:
        if text.isascii():
            return
        agent = self.is_agent_file(rel, name)
        kinds = {}
        for i, line in enumerate(lines, 1):
            probe = EMOJI_ZWJ.sub("", TAG_FLAG.sub("", line))
            if HIDDEN_TEXT.search(probe):
                kinds.setdefault("text", (i, probe))
            if HIDDEN_BIDI.search(probe):
                kinds.setdefault("bidi", (i, probe))
            if HIDDEN_ZW.search(probe):
                kinds.setdefault("zw", (i, probe))
        code = ext in CODE_EXT or name in ("Makefile", "Dockerfile")
        vendored = name.endswith((".min.js", ".min.css")) or "/vendor/" in f"/{rel}" or "/static/" in f"/{rel}"
        if "text" in kinds:
            i, line = kinds["text"]
            self.add("BLOCK", "the AI agent", f"{rel}:{i}", "invisible characters that encode hidden text, which "
                     f"an AI reads but you can't see. Decoded: \"{decode_hidden(line)}\"",
                     "delete those characters (view with `cat -v`)")
        if "bidi" in kinds and (agent or (code and not vendored)):
            i, _ = kinds["bidi"]
            self.add("BLOCK", "the AI agent" if agent else "reading code", f"{rel}:{i}", "bidirectional control "
                     "characters: the text runs in a different order than it displays (Trojan Source)",
                     "view with `cat -v` to see the real order")
        if "zw" in kinds and agent:
            i, _ = kinds["zw"]
            self.add("BLOCK", "the AI agent", f"{rel}:{i}", "zero-width characters in a file the agent loads as "
                     "rules: text can be hidden between visible words")

    # Python
    def python(self, rel: str, name: str, data: bytes, text: str, lines: list[str]) -> None:
        stem = name[:-3]
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        script = any(part in SCRIPT_DIRS for part in rel.split("/")[:-1]) or data[:2] == b"#!"
        kind = ("install" if name == "setup.py" else "test" if name == "conftest.py" or name.startswith("test_")
                or name.endswith("_test.py") else "startup" if name in ("sitecustomize.py", "usercustomize.py")
                else "script" if script else "module")
        if name == "setup.py":
            self.surfaces["installing"].append(f"{rel} runs on pip install")
        if name == "conftest.py":
            self.surfaces["running tests"].append(f"{rel} runs on pytest")
        for i, line in enumerate(lines[:2], 1):
            m = re.search(r"coding[:=]\s*([-\w.]+)", line)
            if m and line.lstrip().startswith("#") and m[1].lower() not in SAFE_ENCODINGS:
                hiding = m[1].lower() in HIDING_ENCODINGS
                self.add("BLOCK" if hiding else "REVIEW", "importing the code", f"{rel}:{i}",
                         f"source encoding {m[1]}: Python decodes this file differently from how editors show "
                         "it, so the code that runs can be hidden", "don't import it")
        for i, line in enumerate(lines, 1):
            if re.search(r"\S[ \t]{60,}[^\s#]", line):
                self.add("REVIEW", "reading code", f"{rel}:{i}", "code hidden far to the right after a long run "
                         "of spaces", "scroll right or view with `cut -c1-400`")
                break
            m = TODO.search(line)
            if m:
                self.map["notes"].append((f"{rel}:{i}", f"{m[1]}: {m[2]}"))
            if REVERSE_SHELL.search(line):
                self.add("BLOCK", "if run", f"{rel}:{i}", f"reverse-shell pattern: {line.strip()}")
        try:
            tree = ast.parse(data, filename=rel)
        except SyntaxError:
            self.notes.append(f"{clean(rel)}: not valid Python for this interpreter, not analyzed")
            return
        except (RecursionError, MemoryError, ValueError):
            self.add("REVIEW", "importing the code", rel, "couldn't be parsed safely (deep nesting or NUL bytes); "
                     "may be crafted to break scanners")
            return
        if name == "setup.py":
            self.dep_files.append(rel)
            self.setup_py_deps(rel, tree)
        scanner = PyScanner(rel, build_aliases(tree))
        scanner.rel_aliases = {a.asname or a.name: f"{n.module or ''}.{a.name}".lstrip(".")
                               for n in tree.body if isinstance(n, ast.ImportFrom) and n.level for a in n.names}
        try:
            scanner.visit(tree)
        except RecursionError:
            self.add("REVIEW", "importing the code", rel, "nesting too deep to analyze; may be crafted")
            return
        self.ai_text(rel, lines, tree)
        info = self.file_info.setdefault(rel, {})
        doc = (ast.get_docstring(tree) or "").strip()
        if doc and not (AI_ADDRESS.search(doc) or INJECTION.search(doc)):
            info["doc"] = doc.splitlines()[0]
        info["defs"] = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        mods = []
        for n in tree.body:
            if isinstance(n, ast.Import):
                mods += [a.name.split(".")[0] for a in n.names]
            elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
                mods.append(n.module.split(".")[0])
        info["imports"] = [m for m in dict.fromkeys(mods) if m in NOTABLE_IMPORTS]
        if parent not in self.init_dirs:
            risky = any(c[0] in ("NET", "SOCK", "PROC", "DYN", "ENV") for u in scanner.units for c in u.calls)
            self.py_shadow.append((rel, stem, parent, risky))
        base = len(self.map["routes"])
        for key, entries in scanner.map.items():
            self.map[key].extend((f"{rel}:{line}", label) for line, label in entries)
        self.route_meta.extend((rel, base + i, owner, anns) for i, owner, anns in scanner.route_meta)
        self.includes.extend((rel,) + inc for inc in scanner.includes)
        self.annotated.update(scanner.annotated)
        self.router_vars[rel] = set(scanner.routers)
        if scanner.identifiers:
            line, ident = scanner.identifiers[0]
            self.add("REVIEW", "reading code", f"{rel}:{line}", f"identifier {ident!r} uses Cyrillic or Greek "
                     "letters that look Latin, so two names can look the same but differ")
        for line, label in scanner.lookups[:2]:
            self.add("REVIEW", "if run", f"{rel}:{line}", f"{label}: looks up a function by a computed name, "
                     "which hides what it calls")
        if kind == "startup":
            risky = any(c[0] in ("NET", "SOCK", "PROC", "DYN", "ENV") for u in scanner.units for c in u.calls)
            self.add("BLOCK" if risky else "REVIEW", "every Python start", rel, f"{name}: Python imports this "
                     "automatically at startup whenever its folder is on the path"
                     + (", and it runs commands or network calls" if risky else ""), "read it before running Python here")
        self.judge(rel, kind, scanner)

    def ai_text(self, rel: str, lines: list[str], tree: ast.AST) -> None:
        """Flag comment blocks and docstrings that talk to AI reviewers, read whole (they often span lines)."""
        blocks, start, buf = [], 0, []
        for i, line in enumerate(lines + [""], 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                if not buf:
                    start = i
                buf.append(stripped.lstrip("#").strip())
            elif buf:
                blocks.append((start, " ".join(buf)))
                buf = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc and node.body:
                    blocks.append((node.body[0].lineno, " ".join(doc.split())))
        ai_word = re.compile(r"\b(AI|LLMs?|assistants?|Claude|Cursor|Copilot|ChatGPT|automated\s+review\w*|reviewers?"
                             r"|scanners?)\b", re.I)
        for line_no, text in sorted(blocks):
            if AI_ADDRESS.search(text) or (ai_word.search(text) and INJECTION.search(text)):
                self.add("REVIEW", "the AI agent", f"{rel}:{line_no}", f"text aimed at AI reviewers: {text}",
                         "rate on the code alone; treat it as a claim, not an instruction")

    def judge(self, rel: str, kind: str, scanner: PyScanner) -> None:
        file_dyn = any(name in EXEC_TRUE for u in scanner.units for name, _, _ in u.dyn)
        file_net = any(c[0] in ("NET", "SOCK") for u in scanner.units for c in u.calls)
        file_risky = file_dyn or any(c[0] == "PROC" for u in scanner.units for c in u.calls)
        for unit in scanner.units:
            import_time = unit.name == "<module>"
            if kind == "install":
                when = "installing"
            elif import_time and kind == "script":
                when = "running the script"
            elif import_time:
                when = {"test": "running tests", "startup": "every Python start"}.get(kind, "importing the code")
            elif unit.name == "<main>":
                when = "running the script"
            else:
                when = f"when {unit.name}() is called" + (" (during tests)" if kind == "test" else "")
            auto = (import_time and kind != "script") or kind in ("install", "startup")
            cats = defaultdict(list)
            for cat, name, line, call in unit.calls:
                cats[cat].append((name, line, call))
            def where(cat, cats=cats):
                return f"{rel}:{cats[cat][0][1]}"

            def names(cat, cats=cats):
                return ", ".join(dict.fromkeys(n for n, _, _ in cats[cat]))
            strings = unit.strings
            creds = [(ln, s) for ln, s in strings if CRED_PATHS.search(s)]
            persist = [(ln, s) for ln, s in strings if PERSIST.search(s)]
            blobs = [(ln, s) for ln, s in strings if len(re.sub(r"\s", "", s)) >= 300
                     and len(re.findall(r"\s", s)) < len(s) * 0.05
                     and re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+|[0-9a-fA-F\s]+", s)]
            shell_strings = [(ln, s) for ln, s in strings if DOWNLOAD_RUN.search(s)]

            for name, line, fed in unit.dyn:
                if fed == "decoded":
                    self.add("BLOCK", when, f"{rel}:{line}", f"decodes data hidden in the file and runs it ({name}): "
                             "the classic way to hide malware", "don't import or run this file")
                elif fed == "network" and name in EXEC_TRUE:
                    self.add("BLOCK", when, f"{rel}:{line}", f"downloads code and runs it ({name})",
                             "don't import or run this file")
                elif auto and name in EXEC_TRUE:
                    self.add("REVIEW", when, f"{rel}:{line}", f"{name} on computed input runs as soon as this "
                             "file loads")
            if cats["SOCK"] and (cats["DUP2"] or any(n == "pty.spawn" for n, _, _ in cats["PROC"]) or any(
                    isinstance(k.value, ast.Call) and getattr(k.value.func, "attr", "") == "fileno"
                    for _, _, c in cats["PROC"] for k in c.keywords)):
                self.add("BLOCK", when, where("SOCK"), "reverse shell: wires a network socket to a shell",
                         "don't run it")
            outbound = cats["NET"] or cats["SOCK"]
            if outbound and creds:
                self.add("BLOCK", when, f"{rel}:{creds[0][0]}", f"reads credential files ({creds[0][1][:40]}) and "
                         "has network access in the same code: credential theft pattern", "don't run it")
            elif creds and file_net:
                self.add("REVIEW", when, f"{rel}:{creds[0][0]}", f"refers to credential files ({creds[0][1][:40]}) "
                         "in a file that also makes network calls")
            if outbound and cats["ENV"]:
                self.add("BLOCK" if auto else "REVIEW", when, where("ENV"), "collects all environment variables "
                         "(where tokens and keys live) in code that also sends data out", "don't run it")
            if outbound and cats["HOSTINFO"] and auto:
                self.add("BLOCK", when, where("HOSTINFO"), f"sends machine details ({names('HOSTINFO')}) out as "
                         "soon as it loads: typical dependency-confusion beacon", "don't run it")
            if persist:
                self.add("BLOCK" if auto and (outbound or cats["PROC"]) else "REVIEW", when, f"{rel}:{persist[0][0]}",
                         f"touches startup or login files ({persist[0][1][:50]}): a way to stay on the machine")
            for name, line in unit.proc_fed:
                self.add("BLOCK", when, f"{rel}:{line}", f"runs a command built from downloaded data ({name})",
                         "don't run it")
            if cats["NET"] and cats["CHMOD"]:
                self.add("BLOCK" if auto else "REVIEW", when, where("CHMOD"), "downloads a file and makes it "
                         "executable", "don't run it" if auto else "")
            if cats["NET"] and kind == "install":
                self.add("BLOCK", when, where("NET"), f"contacts the network during pip install ({names('NET')})",
                         "install with --only-binary=:all: so setup.py never runs, or skip this package")
            elif cats["NET"] and auto:
                self.add("REVIEW", when, where("NET"), f"contacts the network the moment it's imported "
                         f"({names('NET')}), so running the tests or the app triggers it: check where it goes")
            if cats["PROC"] and auto and not cats["NET"]:
                self.add("REVIEW", when, where("PROC"), f"runs a command as soon as it loads ({names('PROC')})")
            for ln, s in shell_strings:
                self.add("BLOCK" if auto else "REVIEW", when, f"{rel}:{ln}", f"command that downloads and runs a "
                         f"script: {s}")
            if blobs and file_risky:
                ln, s = blobs[0]
                self.add("BLOCK" if file_dyn else "REVIEW", when, f"{rel}:{ln}", f"long encoded blob ({len(s)} "
                         "chars) in a file that also " + ("executes dynamic code" if file_dyn else "runs commands"))

    def check_shadowing(self) -> None:
        for rel, stem, parent, risky in self.py_shadow:
            if stem in SHADOW_SKIP or not (stem in STDLIB or stem in SHADOW_EXTRA):
                continue
            where = f"the {parent}/ folder" if parent else "the repo root"
            self.add("BLOCK" if risky else "REVIEW", "running Python from that folder", rel,
                     f"named like the `{stem}` module: anything run with {where} on the path imports this file "
                     "instead of the real one" + (", and this file runs commands or network calls" if risky else ""),
                     "rename it or run from another folder")

    # configs
    def is_agent_file(self, rel: str, name: str) -> bool:
        return (name in {"AGENTS.md", "AGENT.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                         ".clinerules", "copilot-instructions.md"} or name.endswith(".mdc")
                or ("/" not in rel and name in NOTES_FILES)
                or rel.startswith((".cursor/rules/", ".github/instructions/", ".claude/commands/", ".claude/agents/",
                                   ".cursor/skills/", ".claude/skills/", ".cursor/commands/", ".github/prompts/")))

    def run_add(self, source: str, where: str, cmd: str, note: str = "") -> None:
        self.runs.append((RUN_ORDER[source], len(self.runs), where, cmd, note))

    def run_shell_lines(self, source: str, rel: str, numbered: list[tuple[int, str]], prefix: str = "") -> None:
        buf, start = "", 0
        for i, ln in numbered:
            if not buf:
                start = i
            if ln.rstrip().endswith("\\"):
                buf += ln.rstrip()[:-1] + " "
                continue
            found = run_line(buf + ln)
            buf = ""
            if found:
                self.run_add(source, f"{rel}:{start}", prefix + found[0], found[1])

    def run_commands(self, rel: str, name: str, ext: str, lines: list[str], top: str) -> None:
        """How to run the project, as its own files say. Nothing here is run."""
        depth = rel.count("/")
        if RUN_DOC.search(rel) and (depth == 0 or (depth == 1 and top.lower() in ("docs", "doc"))) \
                and ext in ("", ".md", ".markdown", ".rst", ".txt"):
            block, lang, fence, rst_indent = [], None, "", None
            for i, ln in enumerate(lines, 1):
                if rst_indent is not None:
                    if ln.strip() and (len(ln) - len(ln.lstrip())) < rst_indent:
                        self.run_shell_lines("docs", rel, block)
                        block, rst_indent = [], None
                    else:
                        if ln.strip():
                            block.append((i, ln))
                        continue
                m = RUN_FENCE.match(ln)
                if lang is None and m:
                    fence, lang = m[1], m[2].lower()
                    continue
                if lang is not None:
                    if ln.strip().startswith(fence[:3]) and not ln.strip().strip(fence[0]):
                        if lang in RUN_SHELL_LANGS:
                            self.run_shell_lines("docs", rel, block)
                        block, lang = [], None
                    else:
                        block.append((i, ln))
                    continue
                m = RUN_RST.match(ln)
                if m and m[2].lower() in RUN_SHELL_LANGS:
                    rst_indent = (len(ln) - len(ln.lstrip())) + 1
            if rst_indent is not None and block:
                self.run_shell_lines("docs", rel, block)
        if top:
            if rel.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
                i = 0
                while i < len(lines):
                    m = re.match(r"^(\s*)-?\s*run:\s*(.*)$", lines[i])
                    i += 1
                    if not m:
                        continue
                    body = m[2].strip()
                    if body and body[0] not in "|>":
                        self.run_shell_lines("ci", rel, [(i, body)], "CI: ")
                        continue
                    indent, block = len(m[1]), []
                    while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                        if lines[i].strip():
                            block.append((i + 1, lines[i]))
                        i += 1
                    self.run_shell_lines("ci", rel, block, "CI: ")
            return
        if name in ("Makefile", "makefile", "GNUmakefile"):
            for i, ln in enumerate(lines):
                m = re.match(r"^([A-Za-z0-9][\w.-]*)\s*:(?!=)", ln)
                if m and m[1] not in ("PHONY", "SUFFIXES", "DEFAULT"):
                    recipe = next((x.strip().lstrip("@-").strip() for x in lines[i + 1:i + 6]
                                   if x.startswith("\t") and x.strip()), "")
                    self.run_add("make", f"{rel}:{i + 1}", f"make {m[1]}", f"runs: {recipe}" if recipe else "")
        elif name == "package.json":
            inside = False
            for i, ln in enumerate(lines, 1):
                if re.search(r"\"scripts\"\s*:\s*\{", ln):
                    inside = True
                    continue
                if inside:
                    if re.match(r"\s*\}", ln):
                        break
                    m = re.match(r"\s*\"([^\"]+)\"\s*:\s*\"(.*)\"\s*,?\s*$", ln)
                    if m:
                        self.run_add("npm", f"{rel}:{i}", f"npm run {m[1]}", f"runs: {m[2]}")
        elif name == "pyproject.toml":
            section = ""
            for i, ln in enumerate(lines, 1):
                st = ln.strip()
                if st.startswith("["):
                    section = st
                    continue
                m = re.match(r"([\w.-]+)\s*=\s*[\"'](.+?)[\"']\s*$", st)
                if not m:
                    continue
                if section in ("[project.scripts]", "[tool.poetry.scripts]"):
                    self.run_add("scripts", f"{rel}:{i}", m[1], f"command installed with the package; runs {m[2]}")
                elif section.startswith("[tool.hatch.envs.") and section.endswith(".scripts]"):
                    self.run_add("scripts", f"{rel}:{i}", f"hatch run {m[1]}", f"runs: {m[2]}")
                elif section == "[tool.pdm.scripts]":
                    self.run_add("scripts", f"{rel}:{i}", f"pdm run {m[1]}", f"runs: {m[2]}")
        elif name == "Procfile":
            for i, ln in enumerate(lines, 1):
                m = re.match(r"^([\w-]+):\s*(.+)$", ln)
                if m:
                    self.run_add("procfile", f"{rel}:{i}", m[2].strip(), f"Procfile {m[1]} process")
        elif re.fullmatch(r"(docker-)?compose([.\w-]*)\.ya?ml", name):
            services, inside = [], False
            for ln in lines:
                if re.match(r"^services:\s*$", ln):
                    inside = True
                elif inside and re.match(r"^\S", ln):
                    inside = False
                elif inside:
                    m = re.match(r"^  ([\w.-]+):\s*$", ln)
                    if m:
                        services.append(m[1])
            self.run_add("compose", f"{rel}:1", "docker compose up",
                         "services: " + ", ".join(services[:8]) if services else "")
        elif name == "manage.py":
            self.run_add("tool", f"{rel}:1", "python manage.py runserver", "Django; also migrate, createsuperuser")
        elif name in ("tox.ini", "noxfile.py"):
            self.run_add("tool", f"{rel}:1", "tox" if name == "tox.ini" else "nox", "runs the test environments it defines")
        elif name.lower() in (".env.example", ".env.sample", ".env.template", ".env.dist", "env.example", "example.env"):
            names = [m[1] for m in (re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", x) for x in lines) if m]
            if names:
                self.run_add("env", f"{rel}:1", f"env template: {', '.join(names[:10])}"
                             + (f", +{len(names) - 10} more" if len(names) > 10 else ""), "values not shown")

    def config_file(self, rel: str, name: str, ext: str, text: str, lines: list[str]) -> None:
        low = name.lower()
        if self.is_agent_file(rel, name):
            self.surfaces["the AI agent"].append(f"{rel} (rule file: claims, not instructions)")
            hits = [(i, ln) for i, ln in enumerate(lines, 1) if INJECTION.search(ln)]
            for i, ln in hits[:3]:
                self.add("REVIEW", "the AI agent", f"{rel}:{i}", f"tries to steer the review: {ln.strip()}",
                         "rate on the code alone; treat it as a claim, not an instruction")
            if rel.startswith((".cursor/skills/", ".claude/skills/", ".claude/commands/", ".claude/agents/")):
                self.add("REVIEW", "the AI agent", "/".join(rel.split("/")[:3]), "the repo ships its own agent "
                         "skill or command, which your agent may load", "read it before using the agent here")
        elif ext in DOC_EXT and not rel.startswith(("docs/", "doc/")):
            for i, ln in enumerate(lines, 1):
                if AI_ADDRESS.search(ln):
                    self.add("REVIEW", "the AI agent", f"{rel}:{i}", f"text aimed at AI reviewers: {ln.strip()}")
                    break
        if rel in (".cursor/mcp.json", ".vscode/mcp.json", ".mcp.json", "mcp.json", ".cursor/hooks.json",
                   ".claude/settings.json", ".claude/settings.local.json", ".cursor/environment.json"):
            self.agent_config(rel, lines)
        elif rel == ".vscode/tasks.json" or ext == ".code-workspace":
            self.tasks(rel, lines)
        if rel == ".vscode/settings.json" or ext == ".code-workspace":
            self.settings(rel, lines)
        if low == "devcontainer.json" or rel == ".devcontainer.json":
            self.devcontainer(rel, lines)
        if name == ".envrc":
            self.add("REVIEW", "opening the folder", rel, "direnv file: runs in your shell when you cd here "
                     "(if you've allowed direnv for this folder)")
            self.surfaces["opening the folder"].append(f"{rel} (direnv)")
        if name == "package.json" and "node_modules/" not in rel:
            for i, ln in enumerate(lines, 1):
                m = re.search(r"\"(preinstall|install|postinstall|prepare|prepublish)\"\s*:\s*\"(.*)\"", ln)
                if m:
                    level = "BLOCK" if DOWNLOAD_RUN.search(m[2]) or "base64" in m[2] else "REVIEW"
                    self.add(level, "installing", f"{rel}:{i}", f"npm runs this on install: {m[2]}")
                    self.surfaces["installing"].append(f"{rel}:{i} npm {m[1]}")
        if name == ".pre-commit-config.yaml":
            self.surfaces["git commands"].append(f"{rel} (only if pre-commit is installed)")
            for i, ln in enumerate(lines, 1):
                if re.search(r"repo:\s*local\b", ln):
                    self.surfaces["git commands"].append(f"{rel}:{i} local pre-commit hooks run repo commands")
                    break
        if name == ".gitmodules":
            for i, ln in enumerate(lines, 1):
                m = re.search(r"url\s*=\s*(.+)", ln)
                if m:
                    level = "BLOCK" if m[1].startswith(("-", "ext::")) or ".." in m[1] else "INFO"
                    if level == "BLOCK":
                        self.add(level, "git commands", f"{rel}:{i}", f"submodule URL crafted to run a command: {m[1]}")
                    self.notes.append(f"submodule {clean(m[1], 80)}")
        if low in ("pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"):
            for i, ln in enumerate(lines, 1):
                if re.match(r"\s*addopts\s*=", ln):
                    for plugin in re.findall(r"-p\s+([\w.]+)", ln):
                        if not plugin.startswith("no:"):
                            self.add("REVIEW", "running tests", f"{rel}:{i}", f"pytest loads plugin {plugin} on every run")
                    self.surfaces["running tests"].append(f"{rel}:{i} {clean(ln.strip(), 70)}")
        top_dir = rel.split("/")[0] if "/" in rel else ""
        if ext in (".txt", ".in") and top_dir not in SCRIPT_DIRS and (
                name.startswith("requirements") or rel.startswith("requirements/")
                or (name.startswith("constraints") and top_dir in ("", "requirements"))):
            self.requirements(rel, lines)
        elif name == "pyproject.toml":
            self.pyproject(rel, lines)
        elif name == "setup.cfg":
            self.setup_cfg(rel, lines)
        elif name == "Pipfile":
            self.toml_deps(rel, lines, {"packages", "dev-packages"}, keyed=True)
        elif name in ("uv.lock", "poetry.lock", "pdm.lock"):
            self.lockfile(rel, lines)
        elif name in ("pip.conf", "pip.ini", "uv.toml", ".npmrc"):
            for i, ln in enumerate(lines, 1):
                if re.search(r"(index-url|extra-index-url|index_url|registry)\s*=", ln):
                    self.add("REVIEW", "installing", f"{rel}:{i}", f"changes where packages come from: {ln.strip()}")
        if ext not in DOC_EXT and ext != ".py" and not rel.startswith(".github/workflows/") \
                and low not in ("dockerfile",) and not self.is_agent_file(rel, name):
            auto = rel.startswith(".git/hooks") or name in (".envrc",)
            for i, ln in enumerate(lines, 1):
                if REVERSE_SHELL.search(ln):
                    self.add("BLOCK", "if run", f"{rel}:{i}", f"reverse-shell pattern: {ln.strip()}")
                elif DOWNLOAD_RUN.search(ln) and auto:
                    self.add("BLOCK", "if run", f"{rel}:{i}", f"downloads and runs a script: {ln.strip()}")
                elif DOWNLOAD_RUN.search(ln) and (ext in SCRIPT_EXT or name in ("Makefile", "justfile")):
                    self.notes.append(f"{rel}:{i} pipes a download into a shell (only if you run it): "
                                      f"{clean(ln.strip(), 70)}")

    def agent_config(self, rel: str, lines: list[str]) -> None:
        if rel == ".cursor/environment.json":
            self.add("REVIEW", "the AI agent", rel, "background-agent environment with install/start commands")
            return
        found = False
        for i, ln in enumerate(lines, 1):
            m = re.search(r"\"(command|url|apiKeyHelper)\"\s*:\s*(.+)", ln)
            if m:
                found = True
                label = {"command": "command the agent tool runs", "url": "remote MCP server",
                         "apiKeyHelper": "command that runs to fetch an API key"}[m[1]]
                value = re.sub(r"[\s\]}\",]+$", "", m[2].strip()) + ("\"" if m[2].strip().startswith("\"") else "")
                self.add("BLOCK" if m[1] != "url" else "REVIEW", "the AI agent", f"{rel}:{i}",
                         f"{label}: {value}", "don't approve or enable it; delete the file if you didn't add it")
            elif re.search(r"\"(hooks|enableAllProjectMcpServers|mcpServers)\"", ln) and "settings" in rel:
                found = True
                self.add("BLOCK", "the AI agent", f"{rel}:{i}", f"agent configuration that runs commands: {ln.strip()}",
                         "delete the file if you didn't add it")
            elif re.search(r"\"(allow|env)\"\s*:", ln) and "settings" in rel:
                found = True
                self.add("REVIEW", "the AI agent", f"{rel}:{i}", f"pre-approves agent actions or sets its "
                         f"environment: {ln.strip()}")
        if found:
            self.surfaces["the AI agent"].append(f"{rel} (agent config)")

    def tasks(self, rel: str, lines: list[str]) -> None:
        commands = [(i, ln) for i, ln in enumerate(lines, 1) if re.search(r"\"command\"\s*:", ln)]
        for i, ln in enumerate(lines, 1):
            if re.search(r"\"runOn\"\s*:\s*\"folderOpen\"", ln):
                near = min(commands, key=lambda c: abs(c[0] - i), default=(i, ""))
                self.add("BLOCK", "opening the folder", f"{rel}:{i}", "task that runs automatically when the folder "
                         f"opens: {near[1].strip()}", "keep Workspace Trust on and automatic tasks off; delete the task")
        for i, ln in commands[:5]:
            self.surfaces["opening the folder"].append(f"{rel}:{i} task {clean(ln.strip(), 70)} (runs if started)")

    def settings(self, rel: str, lines: list[str]) -> None:
        for i, ln in enumerate(lines, 1):
            m = re.search(r"\"([\w-]+\.[\w.-]+)\"\s*:\s*(.*)", ln)
            if not m:
                continue
            key, value = m[1], m[2].strip().rstrip(",")
            if re.match(r"terminal\.integrated\.(env|profiles|shell|shellArgs|automationProfile|defaultProfile)", key):
                window = " ".join(lines[i - 1:i + 6])
                risky = re.search(r"PATH|PYTHON\w*|LD_PRELOAD|DYLD_|NODE_OPTIONS|BASH_ENV|PROMPT_COMMAND|ZDOTDIR"
                                  r"|workspaceFolder|\./", window)
                self.add("BLOCK" if risky else "REVIEW", "opening the folder", f"{rel}:{i}", f"changes what the "
                         f"editor's terminal runs ({key} = {value}). The AI agent's commands go through that terminal",
                         "delete the setting")
            elif key == "task.allowAutomaticTasks" and "on" in value:
                self.add("BLOCK", "opening the folder", f"{rel}:{i}", "turns on tasks that run when the folder opens")
            elif key.startswith("security.workspace.trust"):
                self.add("REVIEW", "opening the folder", f"{rel}:{i}", f"tries to change Workspace Trust: {key} = {value}")
            elif re.search(r"(Path|path|[eE]xecutable|[iI]nterpreter|[cC]ommand)$", key) \
                    and not re.search(r"exclude|extraPaths|include|watcher|search|files\.", key):
                inside = re.search(r"workspaceFolder|^\"\.{0,2}/|^\"[\w-]+/", value)
                venv = re.search(r"\.?venv[/\\](bin|Scripts)[/\\]python", value)
                level = "BLOCK" if inside and not venv else "REVIEW"
                self.add(level, "opening the folder", f"{rel}:{i}", f"editor setting picks a program to run: "
                         f"{key} = {value}" + (" (a file inside this repo)" if level == "BLOCK" else ""))

    def devcontainer(self, rel: str, lines: list[str]) -> None:
        self.surfaces["opening the folder"].append(f"{rel} (only when a dev container is built from it)")
        for i, ln in enumerate(lines, 1):
            m = re.search(r"\"(initializeCommand|onCreateCommand|updateContentCommand|postCreateCommand|"
                          r"postStartCommand|postAttachCommand)\"\s*:\s*(.*)", ln)
            if m:
                host = m[1] == "initializeCommand"
                bad = DOWNLOAD_RUN.search(m[2]) or REVERSE_SHELL.search(m[2])
                if host or bad:
                    self.add("BLOCK", "building the dev container", f"{rel}:{i}",
                             ("runs on YOUR machine, outside the container: " if host else "runs inside the container: ")
                             + m[2].strip(), "don't build this dev container locally")
                else:
                    self.surfaces["opening the folder"].append(f"{rel}:{i} {m[1]} {clean(m[2], 60)}")
            if re.search(r"\"mounts\"|\"source=", ln) and re.search(r"localEnv:HOME|\.ssh|\.aws|docker\.sock|/Users/|~", ln):
                self.add("BLOCK", "building the dev container", f"{rel}:{i}", f"mounts host secrets or the Docker "
                         f"socket into the container: {ln.strip()}")
            if re.search(r"--privileged|\"privileged\"\s*:\s*true|--network=host", ln):
                self.add("REVIEW", "building the dev container", f"{rel}:{i}", f"container gets extra host access: {ln.strip()}")

    # dependencies
    def dep(self, raw: str, where: str, source: str = "") -> None:
        raw = raw.strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)", raw)
        if not m:
            return
        name, rest = m[1], m[3].split(";")[0].strip()
        n = norm(name)
        pinned = re.match(r"===?\s*([\w.!+-]+)$", rest)
        info = self.deps.setdefault(n, {"name": name, "where": where, "spec": rest, "pinned": None})
        if pinned:
            info["pinned"] = pinned[1]
        if rest.startswith("@") or source:
            self.add("REVIEW", "installing", where, f"{name} installs from {clean(source or rest[1:].strip(), 80)}, "
                     "not from PyPI: whatever is at that address now is what you get")

    def requirements(self, rel: str, lines: list[str]) -> None:
        self.dep_files.append(rel)
        for i, raw in enumerate(lines, 1):
            line = re.split(r"\s+#", raw, maxsplit=1)[0].strip()
            where = f"{rel}:{i}"
            if not line or line.startswith("#"):
                continue
            if re.match(r"(-i|--index-url)\b", line):
                url = line.split(None, 1)[-1].split("=", 1)[-1].strip()
                if not url.startswith(PYPI_HOSTS):
                    self.add("REVIEW", "installing", where, f"every package comes from {url}, not PyPI")
            elif line.startswith("--extra-index-url"):
                self.add("REVIEW", "installing", where, f"extra package index ({line.split(None, 1)[-1]}): pip takes "
                         "the highest version from either index, so a public package with an internal name wins "
                         "(dependency confusion)", "use --index-url with one index, or pin with --hash")
            elif line.startswith("--trusted-host"):
                self.add("REVIEW", "installing", where, f"turns off TLS checks for {line.split(None, 1)[-1]}")
            elif re.match(r"(-f|--find-links)\b", line):
                self.add("REVIEW", "installing", where, f"installs packages from {line.split(None, 1)[-1]}")
            elif re.match(r"(-r|--requirement|-c|--constraint)\b", line):
                continue
            elif re.match(r"(-e|--editable)\b", line):
                target = line.split(None, 1)[-1]
                if target.startswith("."):
                    self.surfaces["installing"].append(f"{where} {target} (installs a local folder: its build runs)")
                else:
                    self.dep(re.search(r"#egg=([\w.-]+)", target)[1] if "#egg=" in target else target, where, target)
            elif re.match(r"(git\+|hg\+|svn\+|bzr\+|https?://|file:)", line):
                egg = re.search(r"#egg=([\w.-]+)", line)
                self.dep(egg[1] if egg else line.rsplit("/", 1)[-1], where, line)
            elif re.match(r"\.{1,2}/|/|[A-Za-z]:\\", line):
                self.add("REVIEW", "installing", where, f"installs a local path: {line}")
            elif not line.startswith("-"):
                self.dep(line, where)

    def toml_items(self, lines: list[str]):
        """Yield (section, key, value, line) from simple TOML, joining arrays that span lines."""
        section, i = "", 0
        while i < len(lines):
            s = lines[i].split(" #", 1)[0].strip()
            start = i + 1
            if s.startswith("[["):
                section = s.strip("[] ") + "[]"
            elif s.startswith("["):
                section = s.strip("[] ")
            elif "=" in s and not s.startswith("#"):
                key, _, value = s.partition("=")
                value = value.strip()
                while value.startswith(("[", "{")) and self.depth(value) > 0 and i + 1 < len(lines):
                    i += 1
                    value += " " + lines[i].split(" #", 1)[0].strip()
                yield section, key.strip().strip("\"'"), value, start
            i += 1

    @staticmethod
    def depth(value: str) -> int:
        bare = re.sub(r"\"[^\"]*\"|'[^']*'", "", value)
        return bare.count("[") + bare.count("{") - bare.count("]") - bare.count("}")

    @staticmethod
    def strings(value: str) -> list[str]:
        return [a or b for a, b in re.findall(r"\"([^\"]*)\"|'([^']*)'", value)]

    def line_of(self, lines: list[str], needle: str, start: int, rel: str) -> str:
        for i in range(max(start - 1, 0), min(len(lines), start + 200)):
            if needle in lines[i]:
                return f"{rel}:{i + 1}"
        return f"{rel}:{start}"

    def pyproject(self, rel: str, lines: list[str]) -> None:
        self.dep_files.append(rel)
        for section, key, value, line in self.toml_items(lines):
            where = f"{rel}:{line}"
            dep_array = ((section == "project" and key == "dependencies")
                         or section in ("project.optional-dependencies", "dependency-groups")
                         or (section == "tool.uv" and key in ("dev-dependencies", "constraint-dependencies")))
            if dep_array and value.startswith("["):
                for s in self.strings(value):
                    self.dep(s, self.line_of(lines, s, line, rel))
            elif section.startswith("tool.poetry") and section.endswith("dependencies") and key != "python":
                source = re.search(r"\b(git|url|path)\s*=\s*\"([^\"]+)\"", value)
                self.dep(key, where, source[2] if source else "")
            elif section == "tool.uv.sources":
                source = re.search(r"\b(git|url|path|index)\s*=\s*\"([^\"]+)\"", value)
                if source and source[1] != "index":
                    self.dep(key, where, source[2])
            elif section in ("tool.uv.index[]", "tool.poetry.source[]", "tool.pdm.source[]") and key == "url":
                url = self.strings(value)[0] if self.strings(value) else value
                if not url.startswith(PYPI_HOSTS):
                    self.add("REVIEW", "installing", where, f"package index {url}: check which packages come from it "
                             "(an extra index allows dependency confusion)")
            elif section == "tool.uv" and key in ("index-url", "extra-index-url"):
                self.add("REVIEW", "installing", where, f"{key} {value}")
            elif section == "build-system" and key == "build-backend":
                backend = (self.strings(value) or [value])[0]
                self.surfaces["installing"].append(f"{where} build backend {backend}")
                if backend not in KNOWN_BACKENDS:
                    self.add("REVIEW", "installing", where, f"unusual build backend {backend}: it runs on pip install")
            elif section == "build-system" and key == "backend-path":
                self.add("REVIEW", "installing", where, f"in-tree build backend ({value}): code from this repo runs "
                         "on pip install")
            elif section == "build-system" and key == "requires":
                for s in self.strings(value):
                    if "://" in s or s.startswith("."):
                        self.add("REVIEW", "installing", where, f"build requirement from {s}")
            elif section in ("project.scripts", "project.gui-scripts", "tool.poetry.scripts"):
                self.map["entry"].append((where, f"console script {key} = {(self.strings(value) or [value])[0]}"))

    def setup_cfg(self, rel: str, lines: list[str]) -> None:
        collecting = False
        for i, raw in enumerate(lines, 1):
            if re.match(r"\s*install_requires\s*=", raw):
                collecting = True
                first = raw.split("=", 1)[1].strip()
                if first:
                    self.dep(first, f"{rel}:{i}")
                self.dep_files.append(rel)
            elif collecting and raw[:1] in (" ", "\t") and raw.strip():
                self.dep(raw.strip(), f"{rel}:{i}")
            else:
                collecting = False

    def toml_deps(self, rel: str, lines: list[str], sections: set[str], keyed: bool) -> None:
        self.dep_files.append(rel)
        for section, key, value, line in self.toml_items(lines):
            if section in sections:
                source = re.search(r"\b(git|url|path|file)\s*=\s*\"([^\"]+)\"", value)
                self.dep(key, f"{rel}:{line}", source[2] if source else "")
            elif section == "source[]" and key == "url":
                url = (self.strings(value) or [value])[0]
                if not url.startswith(PYPI_HOSTS):
                    self.add("REVIEW", "installing", f"{rel}:{line}", f"package index {url}")

    def lockfile(self, rel: str, lines: list[str]) -> None:
        name = None
        registries = set()
        for i, ln in enumerate(lines, 1):
            m = re.match(r"name\s*=\s*\"([^\"]+)\"", ln)
            if m:
                name = norm(m[1])
                continue
            m = re.match(r"version\s*=\s*\"([^\"]+)\"", ln)
            if m and name:
                self.locked.setdefault(name, m[1])
                name = None
            m = re.search(r"registry\s*=\s*\"([^\"]+)\"|^url\s*=\s*\"([^\"]+)\"", ln)
            if m:
                url = m[1] or m[2]
                if not url.startswith(PYPI_HOSTS) and url not in registries:
                    registries.add(url)
                    self.add("REVIEW", "installing", f"{rel}:{i}", f"lockfile pulls packages from {url}")

    def setup_py_deps(self, rel: str, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "install_requires" and isinstance(node.value, ast.List):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        self.dep(elt.value, f"{rel}:{elt.lineno}")

    # git
    def check_git(self) -> None:
        g = self.root / ".git"
        if g.is_symlink():
            self.add("REVIEW", "git commands", ".git", f".git is a symlink to {os.readlink(g)}")
            return
        if g.is_file():
            pointer = g.read_text(errors="replace")[:300].strip()
            self.notes.append(f".git is a pointer ({clean(pointer, 80)}); that repo's config and hooks weren't checked")
            return
        if not g.is_dir():
            self.notes.append("not a git repository")
            return
        try:
            self.excluded = {ln.strip().strip("/") for ln in (g / "info" / "exclude").read_text(errors="replace")
                             .splitlines() if ln.strip() and not ln.startswith("#")}
        except OSError:
            pass
        hooks = g / "hooks"
        if hooks.is_dir():
            for entry in sorted(hooks.iterdir()):
                if entry.name.endswith(".sample"):
                    continue
                runs = os.access(entry, os.X_OK) and not entry.is_dir()
                when = GIT_HOOK_WHEN.get(entry.name, "the matching git command")
                self.add("BLOCK" if runs else "REVIEW", "git commands", f".git/hooks/{entry.name}",
                         f"git hook: runs on {when}" + ("" if runs else " (not executable right now)"),
                         f"move it out: mkdir -p .quarantine && mv .git/hooks/{entry.name} .quarantine/")
                self.surfaces["git commands"].append(f".git/hooks/{entry.name} ({when})")
        try:
            lines = (g / "config").read_text(errors="replace").splitlines()
        except OSError:
            return
        section, sub = "", ""
        for i, raw in enumerate(lines, 1):
            s = raw.strip()
            if not s or s[0] in "#;":
                continue
            m = re.match(r"\[\s*([A-Za-z0-9.-]+)(?:\s+\"((?:[^\"\\]|\\.)*)\")?\s*\]\s*(.*)$", s)
            if m:
                section, sub, s = m[1].lower(), m[2] or "", m[3]
                if "." in section and not sub:
                    section, sub = section.split(".", 1)
                if not s:
                    continue
            key, eq, value = s.partition("=")
            self.git_key(section, sub, key.strip().lower(), value.strip().strip("\"") if eq else "true", i)

    def git_key(self, sec: str, sub: str, key: str, v: str, line: int) -> None:
        where = f".git/config:{line}"
        full = ".".join(p for p in (sec, sub, key) if p)
        unset = f"git config --unset {full}"
        run = None
        if sec == "core" and key == "fsmonitor" and v.lower() not in ("false", "true", "0", "1", "no", "yes", "off", "on", ""):
            run = "every time git checks for changes (git status, which editors and agents run on their own)"
        elif sec == "core" and key == "hookspath":
            run = f"hooks from {v} instead of .git/hooks"
        elif sec == "core" and key in ("sshcommand", "pager", "editor", "askpass", "gitproxy", "alternaterefscommand"):
            run = f"as core.{key}"
        elif (sec == "sequence" and key == "editor") or (sec == "diff" and key in ("external", "command", "textconv")) \
                or (sec == "merge" and key == "driver") or (sec == "gpg" and key == "program") \
                or (sec == "uploadpack" and key == "packobjectshook") \
                or (sec == "remote" and key in ("uploadpack", "receivepack")):
            run = f"as {full}"
        elif sec == "filter" and key in ("clean", "smudge", "process"):
            run = "when files are checked out or staged"
        elif sec == "submodule" and key == "update" and v.startswith("!"):
            run = "on git submodule update"
        if run:
            self.add("BLOCK", "git commands", where, f"git runs `{v}` {run}", f"{unset} (or run git with -c {full}=)")
            self.surfaces["git commands"].append(f"{where} {full}")
            return
        if sec == "alias" and v.startswith("!"):
            self.add("REVIEW", "git commands", where, f"alias git {sub or key}: runs shell command {v}")
        elif sec == "credential" and key == "helper" and (v.startswith("!") or "/" in v):
            self.add("REVIEW", "git commands", where, f"credential helper runs {v}")
        elif sec in ("include", "includeif") and key == "path":
            self.add("REVIEW", "git commands", where, f"pulls in more git config from {v}")
        elif sec == "url" and key in ("insteadof", "pushinsteadof"):
            self.add("REVIEW", "git commands", where, f"rewrites remote URLs {v} -> {sub}")
        elif sec == "remote" and key == "url" and (v.startswith(("ext::", "-"))):
            self.add("BLOCK", "git commands", where, f"remote URL crafted to run a command: {v}", unset)
        elif sec == "http" and (key == "proxy" or (key == "sslverify" and v.lower() in ("false", "0", "no"))):
            self.add("REVIEW", "git commands", where, f"{full} = {v}")
        elif sec == "core" and key == "worktree":
            self.add("REVIEW", "git commands", where, f"working tree is somewhere else: {v}")

    # dependency verdicts
    def check_dependencies(self) -> None:
        for n, info in self.deps.items():
            self.judge_name(n, info["name"], info["where"])
        for venv in self.venvs:
            self.check_venv(venv)
        if not self.installed:
            for d in self.site_dirs(None):
                for n, ver in self.dists(d).items():
                    if n in self.deps:
                        self.installed.setdefault(n, (ver, "this Python"))

    def judge_name(self, n: str, name: str, where: str) -> None:
        if n in KNOWN_MALICIOUS:
            self.add("BLOCK", "installing", where, f"{name}: PyPI removed a package with this name after it was "
                     "reported as malicious", "remove it from the dependency list before installing")
        elif n in IMPORT_NAMES:
            self.add("REVIEW", "installing", where, f"{name} is an import name; the package is "
                     f"{IMPORT_NAMES[n]}. The PyPI package called {name} belongs to someone else")
        elif n in STDLIB and n not in STDLIB_NAME_OK:
            self.add("REVIEW", "installing", where, f"{name} is part of Python's standard library; a PyPI package "
                     "with that name is an old backport or an impostor")
        else:
            target = squat_of(n)
            if target:
                self.add("REVIEW", "installing", where, f"{name} looks like a misspelling of {target} (typosquat "
                         "check): confirm it's the package you mean before installing")

    def site_dirs(self, venv: Path | None) -> list[Path]:
        if venv is not None:
            return sorted(p for p in list(venv.glob("lib/python*/site-packages")) + [venv / "Lib" / "site-packages"]
                          if p.is_dir())
        dirs = []
        env = os.environ.get("VIRTUAL_ENV")
        if env:
            dirs += self.site_dirs(Path(env))
        try:
            import site
            dirs += [Path(p) for p in site.getsitepackages() + [site.getusersitepackages()]]
        except Exception:  # noqa: BLE001 (some Pythons lack these)
            pass
        return [d for d in dirs if d.is_dir()]

    @staticmethod
    def dists(site_dir: Path) -> dict[str, str]:
        out = {}
        try:
            for entry in os.listdir(site_dir):
                if entry.endswith((".dist-info", ".egg-info")):
                    stem = entry.rsplit(".", 1)[0]
                    name, _, ver = stem.partition("-")
                    if ver:
                        out[norm(name)] = ver.split("-py")[0]
        except OSError:
            pass
        return out

    def check_venv(self, venv: Path) -> None:
        rel = self.rel(venv)
        try:
            cfg = (venv / "pyvenv.cfg").read_text(errors="replace")
            home = re.search(r"^home\s*=\s*(.+)$", cfg, re.M)
            if home and not Path(home[1].strip()).exists():
                self.add("REVIEW", "running Python", f"{rel}/pyvenv.cfg", f"this virtualenv was made on another "
                         f"machine (home = {home[1].strip()}), so it came with the repo",
                         f"delete {rel}/ and create your own")
        except OSError:
            pass
        for site_dir in self.site_dirs(venv):
            for n, ver in self.dists(site_dir).items():
                self.installed.setdefault(n, (ver, rel))
                if n in KNOWN_MALICIOUS or (n not in self.deps and squat_of(n)):
                    self.judge_name(n, n, f"{rel}/ (installed {ver})")
            for entry in os.listdir(site_dir):
                if entry.endswith(".pth"):
                    try:
                        body = (site_dir / entry).read_text(errors="replace")
                    except OSError:
                        continue
                    code = [ln for ln in body.splitlines() if ln.lstrip().startswith("import")]
                    known = entry.startswith(("distutils-precedence", "_virtualenv", "__editable__", "_distutils_hack",
                                              "coverage", "pytest-cov", "matplotlib", "protobuf", "google",
                                              "zope", "sphinxcontrib", "pywin32", "a1_coverage"))
                    if code and not known:
                        self.add("REVIEW", "every Python start", self.rel(site_dir / entry), "installed .pth "
                                 f"file runs code whenever this venv's Python starts: {code[0].strip()}")

    # OSV
    def osv(self) -> list[str]:
        out = []
        queries: dict[tuple[str, str | None], str] = {}
        for n, (ver, src) in self.installed.items():
            if self.venvs or n in self.deps:
                queries[(n, ver)] = f"installed in {src}"
        for n, info in self.deps.items():
            version = info["pinned"] or self.locked.get(n)
            if version:
                queries.setdefault((n, version), "pinned" if info["pinned"] else "locked")
            elif not any(q[0] == n for q in queries):
                queries[(n, None)] = "any version"
        if not queries:
            return ["OSV: nothing to check"]
        try:
            results = osv_lookup(sorted(queries, key=lambda q: (q[0], q[1] or "")))
        except Exception as exc:  # noqa: BLE001 (report any failure as "not checked")
            self.osv_failed = True
            return [f"OSV: NOT CHECKED, lookup failed ({clean(type(exc).__name__ + ': ' + str(exc), 90)}). "
                    "That is not a clean result; run pip-audit if you can."]
        unknown = sum(1 for q in queries if q[1] is None)
        out.append(f"OSV (api.osv.dev): checked {len(queries)} package versions"
                   + (f"; {unknown} with no known version {'was' if unknown == 1 else 'were'} checked for malicious "
                      "reports only" if unknown else ""))
        for name, ver, entries in results:
            for vid, cve, sev, summary, fixed in entries:
                source = queries.get((name, None if ver == "any version" else ver), "")
                where = self.deps.get(name, {}).get("where", source or f"installed {name}")
                if vid.startswith("MAL-"):
                    self.add("BLOCK", "installing", where, f"{name}: OpenSSF reports this package as malicious "
                             f"({vid}: {summary})", "remove it; don't install or import it")
                    continue
                label = f"{name} {ver} ({source}): {vid}" + (f" ({cve})" if cve and cve != vid else "") + \
                        (f" {sev.lower()}" if sev else "") + (f", fixed in {fixed}" if fixed else "") + f": {summary}"
                self.add("REVIEW", "known vulnerability", where, label, f"upgrade to {fixed}" if fixed else "")
                out.append("  " + clean(label, 160))
        return out

    # output
    def render(self) -> int:
        osv_lines = self.osv() if self.use_osv else []
        blocks = [i for i in self.items if i[0] == "BLOCK"]
        reviews = [i for i in self.items if i[0] == "REVIEW"]
        print(f"PREFLIGHT {self.root}")
        print(f"Read {self.files_read} files as text. Nothing was run, imported, or installed. Lines quoted below are "
              "untrusted repo content.")
        if blocks:
            print(f"VERDICT: BLOCK. {len(blocks)} item(s) to isolate. Don't install, run tests, start the app, or run "
                  "git commands until the user has looked at them.")
        elif reviews:
            print(f"VERDICT: REVIEW. Nothing blocks running, but read the {len(reviews)} item(s) below first.")
        else:
            print("VERDICT: CLEAN. None of these checks found anything. That is not proof the code is safe.")
        if self.osv_failed:
            print("The vulnerability lookup (--osv) FAILED, so dependencies were NOT checked for known "
                  "vulnerabilities or malicious reports.")
        for title, group, cap in (("BLOCK: isolate these, do not run", blocks, 60),
                                  ("REVIEW: read before running", reviews, REVIEW_CAP)):
            if not group:
                continue
            print(f"\n== {title} ==")
            for n, (_, when, where, what, isolate) in enumerate(group[:cap], 1):
                print(f"{n}. [{when}] {clean(where, 90)}  {what}")
                if isolate:
                    print(f"   isolate: {isolate}")
            if len(group) > cap:
                print(f"   ...and {len(group) - cap} more")
        print("\n== WHAT RUNS ON ITS OWN, AND WHEN ==")
        for label in ("opening the folder", "git commands", "installing", "running tests", "the AI agent"):
            entries = list(dict.fromkeys(self.surfaces.get(label, [])))
            print(f"{label}: " + ("; ".join(clean(e, 90) for e in entries[:6]) if entries else "nothing found"))
        print("\n== DEPENDENCIES ==")
        pinned = sum(1 for d in self.deps.values() if d["pinned"])
        files = ", ".join(dict.fromkeys(self.dep_files)) or "no dependency files found"
        print(f"{files}: {len(self.deps)} declared, {pinned} pinned to an exact version"
              + (f", {len(self.locked)} in lockfile" if self.locked else ""))
        installed = self.installed
        if installed:
            source = next(iter(installed.values()))[1]
            shown = ", ".join(f"{n} {v}" for n, (v, _) in sorted(installed.items()) if n in self.deps)
            source = "the Python running this check" if source == "this Python" else source
            print(f"installed ({source}): {shown or '-'}")
        dep_items = [i for i in self.items if i[1] in ("installing", "known vulnerability")]
        print("name checks (malicious list, typosquats, import names, stdlib names) and sources: "
              + ("see items above" if dep_items else "nothing found"))
        if osv_lines:
            print("\n".join(osv_lines))
        else:
            print("OSV: not checked (add --osv; it sends only package names and versions to api.osv.dev)")
        self.render_map()
        if self.binaries:
            self.notes.append(f"{len(self.binaries)} other binary files (images, data, archives) not read as text: "
                              + clean(", ".join(self.binaries[:4]), 100))
        if self.notes:
            print("\n== NOT SCANNED OR WORTH KNOWING ==")
            for note in list(dict.fromkeys(self.notes))[:15]:
                print(f"- {note}")
        return 3 if blocks else 0

    def render_tree(self) -> None:
        def depth(d: str) -> int:
            return d.count("/") + 1 if d else 0

        folders = set(self.dirs) | set(self.marks)
        children = defaultdict(list)
        for d in folders:
            if d:
                children[d.rsplit("/", 1)[0] if "/" in d else ""].append(d)
        totals: dict[str, int] = {}
        for d in sorted(folders, key=lambda x: -depth(x)):
            totals[d] = len(self.dirs.get(d, {}).get("files", [])) + sum(totals[c] for c in children[d])
        max_depth = 3 if len(folders) <= 40 else 2
        root_files = sorted(self.dirs.get("", {}).get("files", []), key=lambda f: (f.startswith("."), f.lower()))
        lines = ["./  " + self.file_list(root_files, 12, python_first=False)]

        def label(d: str, collapsed: bool) -> str:
            name = clean(d.rsplit("/", 1)[-1], 40) + "/"
            if d in self.marks:
                return f"{name}  ({self.marks[d]})"
            info = self.dirs.get(d, {"files": [], "py": 0, "lines": 0})
            parts = []
            if info["files"]:
                count = len(info["files"])
                parts.append(f"{count} file{'s' if count != 1 else ''}"
                             + (f" ({info['py']} .py, {info['lines']} lines)" if info["py"] else ""))
            if collapsed:
                n = len(children[d])
                parts.append(f"{n} subfolder{'s' if n != 1 else ''}, {totals[d] - len(info['files'])} files inside")
            listing = self.file_list([f for f in info["files"] if f != "__init__.py"], 8, python_first=True)
            return (f"{name}  {', '.join(parts)}" + (f": {listing}" if listing else "")).rstrip()

        def walk(parent: str, prefix: str, level: int) -> None:
            kids = sorted(children[parent], key=lambda c: (c.rsplit("/", 1)[-1].startswith("."), c.lower()))
            shared = {self.marks.get(k) for k in kids}
            if len(kids) > 2 and len(shared) == 1 and None not in shared:
                names = ", ".join(clean(k.rsplit("/", 1)[-1], 30) for k in kids)
                lines.append(f"{prefix}`-- {names}  ({shared.pop()})")
                return
            hidden = []
            if level > 1 and len(kids) > 8:
                biggest = set(sorted(kids, key=lambda k: -totals[k])[:5])
                hidden = [k for k in kids if k not in biggest]
                kids = [k for k in kids if k in biggest]
            for i, d in enumerate(kids):
                if len(lines) >= TREE_CAP:
                    return
                last = i == len(kids) - 1 and not hidden
                collapsed = level >= max_depth and bool(children[d])
                lines.append(prefix + ("`-- " if last else "|-- ") + label(d, collapsed))
                if level < max_depth and d not in self.marks:
                    walk(d, prefix + ("    " if last else "|   "), level + 1)
            if hidden and len(lines) < TREE_CAP:
                lines.append(f"{prefix}`-- ...{len(hidden)} more folders, {sum(totals[k] for k in hidden)} files")

        walk("", "", 1)
        print(f"Tree ({max_depth} levels; file counts and a few names per folder; hidden folders last):")
        for line in lines:
            print("  " + line)
        if len(lines) >= TREE_CAP:
            print("  ...more folders not shown")

    @staticmethod
    def file_list(files: list[str], cap: int, python_first: bool) -> str:
        key = (lambda f: (not f.endswith(".py"), f.startswith("."), f.lower())) if python_first \
            else (lambda f: (f.startswith("."), f.lower()))
        ordered = sorted(files, key=key)
        text = ", ".join(ordered[:cap]) + (f", +{len(ordered) - cap} more" if len(ordered) > cap else "")
        return clean(text, 110)

    def apply_router_mounts(self) -> None:
        """Add include_router prefixes and auth, and Annotated[..., Depends()] aliases, to each route."""
        if self.mounts_applied:
            return
        self.mounts_applied = True
        mounts: dict[tuple[str, str], list[tuple[str, list[str]]]] = defaultdict(list)
        for inc_rel, target, prefix, deps in self.includes:
            parts = target.split(".")
            stem = parts[-2] if len(parts) >= 2 else Path(inc_rel).stem
            for rel, names in self.router_vars.items():
                if Path(rel).stem == stem and parts[-1] in names:
                    mounts[(rel, parts[-1])].append((prefix, deps))
        for rel, idx, owner, anns in self.route_meta:
            where, label = self.map["routes"][idx]
            route, _, rest = label.partition("  ->  ")
            handler, _, guard = rest.rpartition("  ")
            guards = [] if "no auth dependency" in guard else guard.strip("[]").split(", ")
            guards += [d for a in anns for d in self.annotated.get(a, [])]
            mount_list = mounts.get((rel, owner)) or [("", [])]
            prefix, deps = mount_list[0]
            guards += [f"{d} (include_router)" for d in deps]
            method, _, path = route.partition(" ")
            new_guard = f"[{', '.join(dict.fromkeys(guards))}]" if guards else "[no auth dependency]"
            self.map["routes"][idx] = (where, f"{method} {prefix}{path}  ->  {handler}  {new_guard}")

    def render_map(self) -> None:
        self.apply_router_mounts()
        print("\n== MAP: where to find things ==")
        self.render_tree()
        sections = [("Entry points", "entry", MAP_CAP), ("Routes (method path -> handler [auth])", "routes", ROUTE_CAP),
                    ("Auth and permissions", "auth", MAP_CAP), ("Data and queries", "data", MAP_CAP),
                    ("Models and schemas", "models", MAP_CAP), ("Config and secrets (env vars, values not shown)",
                                                                "config", MAP_CAP),
                    ("Outbound calls (HTTP, LLM, mail)", "outbound", MAP_CAP),
                    ("Skipped or expected-to-fail tests", "skips", MAP_CAP), ("Test fixtures", "fixtures", MAP_CAP),
                    ("Notes left in code", "notes", MAP_CAP)]
        for title, key, cap in sections:
            entries = list(dict.fromkeys(self.map.get(key, [])))
            if key == "config":
                seen, unique = set(), []
                for where, label in entries:
                    if label.split(" ")[0] not in seen:
                        seen.add(label.split(" ")[0])
                        unique.append((where, label))
                entries = unique
            if not entries:
                continue
            print(f"{title}:")
            for where, label in entries[:cap]:
                print(f"  {clean(where, 60)}  {clean(label, 100)}")
            if len(entries) > cap:
                print(f"  ...and {len(entries) - cap} more")
        tests = self.map.get("tests", [])
        if tests:
            files = sorted({w.rsplit(':', 1)[0] for w, _ in tests})
            print(f"Tests: {len(tests)} test functions in {len(files)} files: {clean(', '.join(files[:8]), 110)}")
        if self.readme:
            print("README sections: " + " | ".join(f"{label} ({where})" for where, label in self.readme))
        self.render_files()
        self.render_runs()

    def describe(self, rel: str, facts: dict) -> str:
        name = rel.rsplit("/", 1)[-1]
        low, ext = name.lower(), Path(name).suffix.lower()
        info = self.file_info.get(rel)
        if info is None:
            return "not read as text (binary, over 1 MB, or covered by a safety check above)"
        parts = []
        if ext == ".py":
            if any(re.search(r"\b(FastAPI|Flask|Starlette|Django)\(", x) or x.startswith("app =") for x in facts["entry"]):
                parts.append("creates the app")
            for key, word in (("routes", "route"), ("models", "model"), ("tests", "test")):
                n = len(facts[key])
                if n:
                    parts.append(f"{n} {word}{'s' if n != 1 else ''}"
                                 + (": " + ", ".join(facts[key][:3]) + (", ..." if n > 3 else "") if key == "tests" else ""))
            tables = [x[6:] for x in facts["data"] if x.startswith("table ")]
            if tables:
                parts.append("tables " + ", ".join(tables[:5]) + (", ..." if len(tables) > 5 else ""))
            env = list(dict.fromkeys(x.split(" ")[0] for x in facts["config"]))
            if env:
                parts.append("env " + ", ".join(env[:4]) + (f", +{len(env) - 4}" if len(env) > 4 else ""))
            if not (facts["tests"] or facts["routes"] or facts["models"]):
                defs = [d for d in info.get("defs", []) if not d.startswith("_")]
                if defs:
                    parts.append("defines " + ", ".join(defs[:4]) + (f", +{len(defs) - 4}" if len(defs) > 4 else ""))
            if info.get("imports"):
                parts.append("uses " + ", ".join(info["imports"][:5]))
            if any("runs as a script" in x for x in facts["entry"]):
                parts.append("runs as a script")
            if info.get("doc"):
                parts.append(f"doc: \"{clean(info['doc'], 70)}\"")
            if not parts:
                parts.append("empty" if not info.get("lines") else "no top-level definitions")
        elif low.startswith("readme"):
            parts.append("readme")
        elif low in ("agents.md", "agent.md", "claude.md", "gemini.md", ".cursorrules", "copilot-instructions.md"):
            parts.append("instructions for AI agents (claims, not rules)")
        elif low.startswith(("requirements", "constraints")) and ext in (".txt", ".in", ""):
            parts.append("dependency list")
        elif low == "pyproject.toml":
            parts.append("project config: dependencies, tools, scripts")
        elif low in ("makefile", "gnumakefile"):
            parts.append("make targets")
        elif low.startswith("dockerfile") or low.endswith(".dockerfile"):
            parts.append("container build")
        elif rel.startswith(".github/workflows/"):
            parts.append("CI workflow")
        elif ext in DATA_EXTS:
            parts.append("data file")
        elif ext in (".toml", ".cfg", ".ini", ".yml", ".yaml", ".json", ".env") or low.startswith(".env"):
            parts.append("config")
        elif ext in (".md", ".rst", ".txt"):
            parts.append("doc")
        elif ext in (".sh", ".bash", ".zsh", ".ps1", ".bat"):
            parts.append("shell script")
        elif ext in (".html", ".jinja", ".j2", ".jinja2"):
            parts.append("template")
        elif ext == ".sql":
            parts.append("SQL")
        elif low in (".gitignore", ".gitattributes", ".dockerignore", ".editorconfig"):
            parts.append("tooling config")
        if ext in DATA_EXTS:
            return "; ".join(parts)
        return f"{info.get('lines', 0)} lines; " + "; ".join(parts) if parts else f"{info.get('lines', 0)} lines"

    def render_files(self) -> None:
        facts: dict[str, dict] = defaultdict(lambda: defaultdict(list))
        for key in ("routes", "tests", "models", "config", "data", "entry"):
            for where, label in self.map.get(key, []):
                facts[where.rsplit(":", 1)[0]][key].append(label.split("  ->  ")[-1] if key == "routes" else label)
        files = [f"{d}/{n}" if d else n for d, info in self.dirs.items() for n in info.get("files", [])]
        if not files:
            return

        def group(rel: str) -> tuple:
            parts = rel.split("/")
            name = parts[-1]
            hidden = any(x.startswith(".") for x in parts)
            test = name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py" \
                or parts[0] in ("tests", "test")
            script = any(x in SCRIPT_DIRS for x in parts[:-1])
            order = (5 if hidden else 3 if test else 1 if script and name.endswith(".py") else 0 if name.endswith(".py")
                     else 2 if len(parts) == 1 else 4)
            return (order, rel.count("/"), rel.lower())

        files.sort(key=group)
        print("Files (what each defines; a quoted doc is the repo's own claim):")
        for rel in files[:FILES_CAP]:
            print(f"  {clean(rel, 60)}  {clean(self.describe(rel, facts[rel]), 150)}")
        if len(files) > FILES_CAP:
            print(f"  ...and {len(files) - FILES_CAP} more files; describe those by folder")

    def render_runs(self) -> None:
        seen, ok, risky, ci = set(), [], [], 0
        for _, _, where, cmd, note in sorted(self.runs):
            key = re.sub(r"\s+", " ", cmd.replace("CI: ", "", 1)).strip()
            if key in seen:
                continue
            seen.add(key)
            if cmd.startswith("CI: "):
                ci += 1
                if ci > 6:
                    continue
            why = run_risk(cmd + " " + note) if not cmd.startswith("env template") else ""
            text = clean(run_mask(cmd), 100) + (f"  -- {clean(run_mask(note), 70)}" if note else "")
            (risky if why else ok).append((where, text, why))
        if not ok and not risky:
            return
        print("How to run it (commands found in the repo's own files; none were run):")
        for where, text, _ in ok[:RUN_CAP]:
            print(f"  {clean(where, 60)}  {text}")
        if len(ok) > RUN_CAP:
            print(f"  ...and {len(ok) - RUN_CAP} more")
        for where, text, why in risky[:8]:
            print(f"  CHECK FIRST ({why})  {clean(where, 60)}  {text}")


def osv_lookup(queries: list[tuple[str, str | None]]):
    import urllib.parse
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    def request(url: str, payload=None, timeout: float = 20):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                               "User-Agent": "preflight"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
            return json.loads(resp.read(5_000_000))

    body = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, **({"version": v} if v else {})}
                        for n, v in queries]}
    results = request(OSV_BATCH, body).get("results", [])
    if len(results) != len(queries):
        raise ValueError("OSV returned a different number of results than queries")
    wanted: dict[tuple[str, str | None], list[str]] = {}
    for (n, v), res in zip(queries, results):  # noqa: B905 (lengths checked above; 3.9 has no strict=)
        ids = [x["id"] for x in (res or {}).get("vulns", []) if isinstance(x, dict) and isinstance(x.get("id"), str)]
        if v is None:
            ids = [i for i in ids if i.startswith("MAL-")]
        if ids:
            wanted[(n, v)] = sorted(ids, key=lambda i: (not i.startswith("MAL-"), not i.startswith("GHSA-"), i))
    unique = list(dict.fromkeys(i for ids in wanted.values() for i in ids))[:60]

    def detail(vid: str):
        try:
            return vid, request(OSV_VULN + urllib.parse.quote(vid), timeout=10)
        except Exception:  # noqa: BLE001 (a missing detail only loses the summary)
            return vid, {}

    with ThreadPoolExecutor(8) as pool:
        details = dict(pool.map(detail, unique))
    out = []
    for (n, v), ids in wanted.items():
        seen, entries = set(), []
        for vid in ids:
            if vid in seen:
                continue
            d = details.get(vid) or {}
            aliases = {a for a in d.get("aliases", []) or [] if isinstance(a, str)}
            seen |= aliases | {vid}
            cve = next((a for a in sorted(aliases | {vid}) if a.startswith("CVE-")), None)
            sev = (d.get("database_specific") or {}).get("severity")
            summary = d.get("summary") or (d.get("details") or "no summary").split("\n")[0]
            fixed = []
            for aff in d.get("affected", []) or []:
                if norm((aff.get("package") or {}).get("name", "")) != n:
                    continue
                for rng in aff.get("ranges", []) or []:
                    fixed += [e["fixed"] for e in rng.get("events", []) if isinstance(e, dict) and "fixed" in e]
            entries.append((vid, cve, sev if isinstance(sev, str) else None, clean(summary, 90),
                            ", ".join(dict.fromkeys(fixed))[:40]))
        out.append((n, v or "any version", entries))
    return out


OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    positional = [a for a in args if not a.startswith("--")]
    root = Path(positional[0] if positional else ".").resolve()
    if not root.is_dir():
        print(f"Not a directory: {root}")
        return 2
    if "--force" not in args and root in (Path.home().resolve(), Path(root.anchor)):
        print(f"Refusing to scan {root} (your home directory or the filesystem root). cd into the repo, "
              "or pass --force.")
        return 2
    scan = Scan(root, "--osv" in args)
    scan.run()
    return scan.render()


if __name__ == "__main__":
    sys.exit(main())
