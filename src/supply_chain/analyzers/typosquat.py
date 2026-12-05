"""Typosquatting detection using edit distance and keyboard proximity."""

from __future__ import annotations

from typing import Dict, List, Tuple

from supply_chain.scoring import (
    DependencyScore,
    Finding,
    FindingCategory,
    Severity,
)

KEYBOARD_NEIGHBORS: Dict[str, str] = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg",
    "y": "tugh", "u": "yijh", "i": "uojk", "o": "iplk", "p": "ol",
    "a": "qwsz", "s": "wedxza", "d": "erfcxs", "f": "rtgvcd",
    "g": "tyhbvf", "h": "yujnbg", "j": "uikmnh", "k": "iolmj",
    "l": "opk", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}

POPULAR_PYPI: List[str] = [
    "requests", "numpy", "pandas", "flask", "django", "boto3", "pillow",
    "scipy", "matplotlib", "sqlalchemy", "celery", "redis", "psycopg2",
    "pymongo", "cryptography", "pyjwt", "httpx", "aiohttp", "fastapi",
    "uvicorn", "gunicorn", "click", "rich", "typer", "pydantic",
    "pytest", "coverage", "black", "ruff", "mypy", "flake8", "pylint",
    "setuptools", "wheel", "pip", "virtualenv", "tox", "poetry",
    "sphinx", "mkdocs", "jinja2", "mako", "pyyaml", "toml", "tomli",
    "attrs", "dataclasses", "typing-extensions", "packaging", "distlib",
    "certifi", "urllib3", "charset-normalizer", "idna", "six",
    "python-dateutil", "pytz", "arrow", "pendulum", "babel",
    "beautifulsoup4", "lxml", "scrapy", "selenium", "playwright",
    "paramiko", "fabric", "ansible", "docker", "kubernetes",
    "tensorflow", "torch", "scikit-learn", "keras", "xgboost",
    "lightgbm", "catboost", "transformers", "tokenizers", "datasets",
    "pillow", "opencv-python", "imageio", "scikit-image",
    "networkx", "igraph", "graphviz", "pygraphviz",
    "sqlalchemy", "alembic", "peewee", "tortoise-orm",
    "marshmallow", "pydantic", "cattrs", "serde",
    "boto3", "botocore", "s3transfer", "aws-cdk-lib",
    "google-cloud-storage", "google-auth", "google-api-python-client",
    "azure-storage-blob", "azure-identity", "azure-core",
    "stripe", "twilio", "sendgrid", "slack-sdk",
    "celery", "dramatiq", "huey", "rq",
    "prometheus-client", "opentelemetry-api", "sentry-sdk",
    "loguru", "structlog", "python-json-logger",
    "orjson", "ujson", "msgpack", "protobuf",
    "grpcio", "websockets", "starlette",
    "httptools", "h11", "h2", "wsproto",
    "pygments", "colorama", "termcolor", "tqdm",
    "fire", "argparse", "docopt", "plac",
    "dotenv", "python-dotenv", "decouple", "environs",
    "bcrypt", "passlib", "argon2-cffi", "nacl",
    "jwt", "oauthlib", "authlib", "python-jose",
    "itsdangerous", "fernet", "hashlib",
    "markdown", "mistune", "markdown2", "commonmark",
    "tabulate", "prettytable", "texttable",
    "arrow", "humanize", "inflect", "slugify",
    "faker", "factory-boy", "hypothesis", "mimesis",
    "responses", "httpretty", "vcrpy", "trustme",
    "freezegun", "time-machine", "fakeredis",
    "psutil", "watchdog", "schedule", "apscheduler",
    "filelock", "portalocker", "lockfile",
    "chardet", "ftfy", "unidecode", "emoji",
    "phonenumbers", "pycountry", "iso3166",
    "shapely", "geopandas", "folium", "geopy",
    "sympy", "mpmath", "gmpy2",
    "cython", "cffi", "ctypes", "pybind11",
    "numba", "cupy", "dask", "vaex",
    "polars", "modin", "koalas",
    "altair", "plotly", "bokeh", "seaborn",
    "dash", "streamlit", "gradio", "panel",
    "ipython", "jupyter", "notebook", "jupyterlab",
    "nbconvert", "nbformat", "ipywidgets",
    "sqlparse", "pyparsing", "ply", "lark",
    "regex", "parse", "dateparser",
    "wrapt", "decorator", "boltons", "toolz",
    "more-itertools", "cytoolz", "funcy",
    "tenacity", "retrying", "backoff",
    "cachetools", "diskcache", "dogpile-cache",
    "pymysql", "mysqlclient", "cx-oracle", "pyodbc",
    "aiosqlite", "asyncpg", "aiomysql", "aioredis",
    "motor", "mongoengine", "pymemcache",
    "pika", "kombu", "aio-pika",
    "websocket-client", "python-socketio",
    "ftplib", "imaplib", "smtplib",
    "dnspython", "netifaces", "scapy",
    "pygit2", "gitpython", "dulwich",
    "natsort", "sortedcontainers",
    "multidict", "frozendict", "bidict",
    "appdirs", "platformdirs", "xdg",
    "tomlkit", "configparser", "dynaconf",
    "semver", "bumpversion", "versioneer",
    "pynacl", "pyopenssl", "truststore",
    "aiofiles", "anyio", "trio",
    "httpcore",
    "moto", "localstack",
    "pre-commit", "commitizen",
    "safety", "bandit", "pip-audit",
]

POPULAR_NPM: List[str] = [
    "express", "react", "vue", "angular", "next", "nuxt", "svelte",
    "lodash", "axios", "moment", "dayjs", "date-fns",
    "webpack", "vite", "esbuild", "rollup", "parcel",
    "typescript", "eslint", "prettier", "jest", "mocha",
    "chai", "sinon", "cypress", "playwright",
    "commander", "yargs", "inquirer", "chalk", "ora",
    "fs-extra", "glob", "minimatch", "chokidar",
    "uuid", "nanoid", "shortid", "cuid",
    "dotenv", "cross-env", "env-cmd",
    "jsonwebtoken", "bcrypt", "passport", "helmet",
    "cors", "body-parser", "cookie-parser", "multer",
    "mongoose", "sequelize", "knex", "prisma", "typeorm",
    "redis", "ioredis", "bull", "bullmq",
    "socket.io", "ws", "graphql", "apollo-server",
    "nodemailer", "twilio", "stripe", "aws-sdk",
    "sharp", "jimp", "canvas",
    "puppeteer", "cheerio", "jsdom",
    "debug", "winston", "pino", "bunyan", "morgan",
    "bluebird", "async", "rxjs",
    "ramda", "immer", "mobx", "redux", "zustand",
    "formik", "yup", "zod", "joi",
    "tailwindcss", "bootstrap", "material-ui",
    "styled-components", "emotion", "sass", "less",
    "d3", "chart.js", "three", "pixi.js",
    "electron", "tauri",
    "husky", "lint-staged", "commitlint",
    "concurrently", "nodemon", "pm2", "forever",
    "semver", "npm-check-updates",
]


def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            cost = 0 if c1 == c2 else 1
            curr_row.append(min(
                curr_row[j] + 1,
                prev_row[j + 1] + 1,
                prev_row[j] + cost,
            ))
        prev_row = curr_row
    return prev_row[-1]


def is_keyboard_neighbor(c1: str, c2: str) -> bool:
    return c2 in KEYBOARD_NEIGHBORS.get(c1.lower(), "")


def find_typosquat_matches(
    package_name: str, ecosystem: str = "pypi"
) -> List[Tuple[str, int, str]]:
    popular = POPULAR_PYPI if ecosystem == "pypi" else POPULAR_NPM
    matches: List[Tuple[str, int, str]] = []
    normalized = package_name.lower().replace("_", "-")

    for known in popular:
        known_norm = known.lower().replace("_", "-")
        if normalized == known_norm:
            continue
        dist = levenshtein_distance(normalized, known_norm)
        if dist <= 2:
            if dist == 1:
                reason = _describe_single_edit(normalized, known_norm)
            else:
                reason = f"edit distance {dist} from '{known}'"
            matches.append((known, dist, reason))

    return matches


def _describe_single_edit(pkg: str, known: str) -> str:
    if len(pkg) == len(known):
        for i, (a, b) in enumerate(zip(pkg, known)):
            if a != b:
                if is_keyboard_neighbor(a, b):
                    return f"keyboard neighbor swap: '{a}' -> '{b}' (position {i})"
                return f"character swap: '{a}' -> '{b}' at position {i}"
    elif len(pkg) == len(known) + 1:
        return "extra character inserted"
    elif len(pkg) == len(known) - 1:
        return "character removed"
    return "single edit distance"


def check_separator_confusion(package_name: str, ecosystem: str = "pypi") -> List[str]:
    popular = POPULAR_PYPI if ecosystem == "pypi" else POPULAR_NPM
    normalized = package_name.lower()
    swaps = []

    for sep_from, sep_to in [("-", "_"), ("_", "-"), ("-", ""), ("_", ""), (".", "-"), (".", "_")]:
        if sep_from in normalized:
            swapped = normalized.replace(sep_from, sep_to)
            for known in popular:
                if swapped == known.lower().replace("_", "-"):
                    swaps.append(known)
    return swaps


def analyze_typosquatting(dep: DependencyScore) -> None:
    matches = find_typosquat_matches(dep.name, dep.ecosystem)
    for known_pkg, distance, reason in matches:
        severity = Severity.CRITICAL if distance == 1 else Severity.HIGH
        dep.add_finding(Finding(
            category=FindingCategory.TYPOSQUAT,
            severity=severity,
            package=dep.name,
            title=f"Possible typosquat of '{known_pkg}'",
            description=(
                f"Package '{dep.name}' is {reason} of popular package '{known_pkg}'. "
                f"This could be a typosquatting attempt designed to capture mistyped installs."
            ),
            recommendation=f"Verify you intended to install '{dep.name}' and not '{known_pkg}'.",
            evidence=f"Edit distance: {distance}, Popular package: {known_pkg}",
        ))

    sep_matches = check_separator_confusion(dep.name, dep.ecosystem)
    for known_pkg in sep_matches:
        if not any(f.evidence and known_pkg in f.evidence for f in dep.findings):
            dep.add_finding(Finding(
                category=FindingCategory.TYPOSQUAT,
                severity=Severity.MEDIUM,
                package=dep.name,
                title=f"Separator confusion with '{known_pkg}'",
                description=(
                    f"Package '{dep.name}' differs from '{known_pkg}' only by separator "
                    f"characters (hyphens, underscores, dots). This may be unintentional."
                ),
                recommendation=f"Confirm '{dep.name}' is the correct package name.",
                evidence=f"Separator variant of: {known_pkg}",
            ))
