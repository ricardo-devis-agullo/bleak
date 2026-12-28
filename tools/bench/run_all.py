#!/usr/bin/env python3
"""Public, reproducible bleak/gitleaks benchmark harness.

`--prepare` downloads or builds every input from public, pinned sources. A later
plain invocation measures the prepared corpora and writes machine-readable plus
markdown-table output. The measured machine is expected to be macOS because peak
RSS is read from `/usr/bin/time -l`; GNU `time -v` is also parsed when present.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from collections import Counter, defaultdict

GITLEAKS_VERSION = "8.30.1"
GITLEAKS_TAG = "v8.30.1"
GITLEAKS_COMMIT = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"
EXPRESS_TAG = "v5.3.0"
EXPRESS_COMMIT = "cf6722bf89a86905281d9160b6482e08166b5ef0"
KUBERNETES_TAG = "v1.34.9"
KUBERNETES_COMMIT = "ad7c7374b74c04d07ea041d367ecb1a526bdf758"
VSCODE_TAG = "1.107.1"
VSCODE_COMMIT = "994fd12f8d3a5aa16f17d42c041e5809167e845a"

GITLEAKS_URL = "https://github.com/gitleaks/gitleaks.git"
EXPRESS_URL = "https://github.com/expressjs/express.git"
KUBERNETES_URL = "https://github.com/kubernetes/kubernetes.git"
VSCODE_URL = "https://github.com/microsoft/vscode.git"

MATCHING_SUFFIXES = {".js", ".mjs", ".cjs", ".css", ".json", ".map"}
SECRETISH_FIELDS = {"Secret", "Match"}
STATE_FILE = "prepare-state.json"
INTERNAL_DIRS = {"npm-work"}
INVENTORY_NAMES = [
    "npm-packages", "web-bundle", "gitleaks-repo-dir", "kubernetes", "vscode",
    "many-tiny", "huge-minified", "dense-secrets", "edge-cases",
    "archive-probe", "browser-js-probe", "express-history", "gitleaks-history",
]


def run_plain(argv, cwd=None, timeout=None):
    return subprocess.run(argv, cwd=cwd, timeout=timeout, text=True, capture_output=True)


def checked(argv, cwd=None):
    print("+ " + shlex.join(str(x) for x in argv), flush=True)
    subprocess.run([str(x) for x in argv], cwd=cwd, check=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(value):
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:16]


def percentile(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    if len(xs) == 1:
        return xs[0]
    pos = (len(xs) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(xs) - 1)
    frac = pos - lo
    return xs[lo] * (1 - frac) + xs[hi] * frac


def summarize(rows):
    walls = [r["wall_s"] for r in rows]
    rss = [r["max_rss_bytes"] for r in rows if r.get("max_rss_bytes") is not None]
    cpu = [r["user_cpu_s"] + r["system_cpu_s"] for r in rows if r.get("user_cpu_s") is not None and r.get("system_cpu_s") is not None]
    return {
        "n": len(rows),
        "median_s": statistics.median(walls) if walls else None,
        "p10_s": percentile(walls, 0.10),
        "p90_s": percentile(walls, 0.90),
        "min_s": min(walls) if walls else None,
        "max_s": max(walls) if walls else None,
        "median_rss_bytes": statistics.median(rss) if rss else None,
        "max_rss_bytes": max(rss) if rss else None,
        "median_cpu_s": statistics.median(cpu) if cpu else None,
        "failures": sum(1 for r in rows if r.get("returncode") != 0),
    }


def loadavg():
    try:
        return list(os.getloadavg())
    except OSError:
        return None


def uptime_text():
    r = run_plain(["uptime"])
    return r.stdout.strip() if r.returncode == 0 else None


def wait_for_load(label, limit, max_wait, poll=10):
    started = time.monotonic()
    first = loadavg()
    samples = []
    while True:
        current = loadavg()
        samples.append({"elapsed_s": round(time.monotonic() - started, 3), "loadavg": current})
        if current is None or current[0] < limit:
            return {
                "label": label,
                "load1_limit": limit,
                "initial_loadavg": first,
                "final_loadavg": current,
                "waited_s": round(time.monotonic() - started, 3),
                "uptime_before_group": uptime_text(),
                "samples": samples[-20:],
            }
        elapsed = time.monotonic() - started
        if elapsed >= max_wait:
            raise RuntimeError(
                f"load average stayed at or above {limit} for {max_wait} s before {label}; "
                "not starting a timed group (rerun when the machine is quieter)"
            )
        print(f"waiting for load before {label}: load1={current[0]:.2f}, elapsed={elapsed:.0f}s", flush=True)
        time.sleep(min(poll, max(1, max_wait - elapsed)))


def time_prefix():
    if sys.platform == "darwin" and Path("/usr/bin/time").exists():
        return ["/usr/bin/time", "-l"]
    if Path("/usr/bin/time").exists():
        return ["/usr/bin/time", "-v"]
    return []


def parse_time_output(stderr):
    rss = None
    user = None
    system = None
    m = re.search(r"\s*([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", stderr)
    if m:
        user = float(m.group(2))
        system = float(m.group(3))
    for line in stderr.splitlines():
        if "maximum resident set size" in line:
            try:
                rss = int(line.strip().split()[0])
            except (ValueError, IndexError):
                pass
        if "Maximum resident set size (kbytes):" in line:
            try:
                rss = int(line.rsplit(":", 1)[1].strip()) * 1024
            except (ValueError, IndexError):
                pass
        if "User time (seconds):" in line:
            try:
                user = float(line.rsplit(":", 1)[1].strip())
            except (ValueError, IndexError):
                pass
        if "System time (seconds):" in line:
            try:
                system = float(line.rsplit(":", 1)[1].strip())
            except (ValueError, IndexError):
                pass
    return rss, user, system


def scan_command(tool_path, group, report_path, depth):
    argv = [str(tool_path), group["mode"]]
    if group["mode"] in {"dir", "git"}:
        argv.append(group["source"])
    argv += [
        "-f", "json",
        "-r", str(report_path),
        "--no-banner",
        "-l", "error",
        "--exit-code", "0",
        "--max-decode-depth", str(depth),
    ]
    argv += group.get("extra_flags", [])
    return argv


def run_timed(argv, report_path=None, stdin_path=None, env_extra=None, timeout=900):
    env = os.environ.copy()
    if env_extra:
        env.update({k: str(v) for k, v in env_extra.items()})
    if report_path:
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        try:
            Path(report_path).unlink()
        except FileNotFoundError:
            pass
    timed_argv = time_prefix() + [str(x) for x in argv]
    stdin_handle = open(stdin_path, "rb") if stdin_path else None
    load_before = loadavg()
    started = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(
            timed_argv,
            stdin=stdin_handle if stdin_handle is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as e:
        proc = e
        timed_out = True
    finally:
        if stdin_handle is not None:
            stdin_handle.close()
    ended = time.perf_counter()
    stderr = (proc.stderr or b"").decode("utf-8", "replace") if hasattr(proc, "stderr") else ""
    stdout = (proc.stdout or b"").decode("utf-8", "replace") if hasattr(proc, "stdout") else ""
    rss, user_cpu, system_cpu = parse_time_output(stderr)
    result = {
        "argv": [str(x) for x in argv],
        "command": shlex.join(str(x) for x in argv),
        "wall_s": ended - started,
        "returncode": None if timed_out else proc.returncode,
        "timeout": timed_out,
        "max_rss_bytes": rss,
        "user_cpu_s": user_cpu,
        "system_cpu_s": system_cpu,
        "loadavg_before": load_before,
        "loadavg_after": loadavg(),
        "stdout_tail": stdout[-2000:],
        "stderr_tail": stderr[-4000:],
    }
    if report_path:
        p = Path(report_path)
        result["report_path"] = str(p)
        result["report_exists"] = p.exists()
        result["report_bytes"] = p.stat().st_size if p.exists() else None
    return result


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
    tmp.replace(path)


def append_jsonl(path, row):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


def load_state(root):
    p = Path(root) / STATE_FILE
    if p.exists():
        try:
            return json.load(open(p, encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def save_state(root, state):
    write_json(Path(root) / STATE_FILE, state)


def reset_dir(path):
    path = Path(path)
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def verify_repo(dest, expected_commit, expected_tag=None):
    r = run_plain(["git", "-C", str(dest), "rev-parse", "HEAD"])
    if r.returncode != 0 or r.stdout.strip() != expected_commit:
        raise RuntimeError(f"{dest} is at {r.stdout.strip() or 'no commit'}, expected {expected_commit}")
    if expected_tag:
        tag = run_plain(["git", "-C", str(dest), "rev-parse", f"{expected_tag}^{{}}"])
        if tag.returncode != 0 or tag.stdout.strip() != expected_commit:
            raise RuntimeError(f"{dest} tag {expected_tag} does not resolve to pinned commit {expected_commit}")


def ensure_shallow_repo(url, dest, tag, commit):
    dest = Path(dest)
    if not (dest / ".git").exists():
        if dest.exists():
            raise RuntimeError(f"{dest} exists but is not a git clone; remove it and rerun --prepare")
        checked(["git", "clone", "--depth", "1", "--single-branch", "--branch", tag, url, dest])
    try:
        verify_repo(dest, commit, tag)
    except RuntimeError:
        checked(["git", "-C", dest, "fetch", "--depth", "1", "origin", f"refs/tags/{tag}"])
        checked(["git", "-C", dest, "checkout", "--detach", commit])
    verify_repo(dest, commit, tag)


def ensure_full_repo(url, dest, tag, commit):
    dest = Path(dest)
    if not (dest / ".git").exists():
        if dest.exists():
            raise RuntimeError(f"{dest} exists but is not a git clone; remove it and rerun --prepare")
        checked(["git", "clone", url, dest])
    checked(["git", "-C", dest, "fetch", "--tags", "origin"])
    tag = run_plain(["git", "-C", str(dest), "rev-parse", f"{tag}^{{}}"])
    if tag.returncode != 0 or tag.stdout.strip() != commit:
        raise RuntimeError(f"pinned tag mismatch in {dest}: tag resolves to {tag.stdout.strip()}, expected {commit}")
    checked(["git", "-C", dest, "checkout", "--detach", commit])
    verify_repo(dest, commit)


def copy_matching_tree(src, dst):
    src = Path(src)
    dst = Path(dst)
    count = 0
    for path in sorted(src.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in MATCHING_SUFFIXES:
            continue
        rel = path.relative_to(src)
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, out)
        count += 1
    return count


def fake_github_token(n=0):
    body = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + f"{n:04d}"
    return "ghp" + "_" + body[:36]


def fake_aws_access_key(n=0):
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    body = "".join(alphabet[(i * 7 + n) % len(alphabet)] for i in range(16))
    return "AK" + "IA" + body


def fake_aws_secret(n=0):
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+"
    return "".join(alphabet[(i * 11 + n) % len(alphabet)] for i in range(40))


def prepare_npm(root, repo_root, state):
    root = Path(root)
    pin_dir = Path(repo_root) / "tools" / "bench" / "corpora" / "npm"
    package_json = pin_dir / "package.json"
    package_lock = pin_dir / "package-lock.json"
    if not package_json.exists() or not package_lock.exists():
        raise FileNotFoundError(f"missing pinned npm inputs in {pin_dir}")
    lock_hash = sha256_file(package_lock)
    work = root / "npm-work"
    out = root / "npm-packages"
    key = "npm-packages"
    if state.get(key, {}).get("package_lock_sha256") != lock_hash or not out.exists():
        reset_dir(work)
        shutil.copy2(package_json, work / "package.json")
        shutil.copy2(package_lock, work / "package-lock.json")
        checked(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=work)
        reset_dir(out)
        count = copy_matching_tree(work / "node_modules", out)
        state[key] = {"package_lock_sha256": lock_hash, "files": count, "format": 1}
    return {"package_lock_sha256": lock_hash}


def prepare_web_bundle(root, state):
    work = Path(root) / "npm-work" / "node_modules"
    out = Path(root) / "web-bundle"
    files = [
        (work / "react-dom" / "cjs" / "react-dom-client.production.js", "react-dom-client.production.js"),
        (work / "three" / "build" / "three.module.min.js", "three.module.min.js"),
    ]
    for src, _ in files:
        if not src.exists():
            raise FileNotFoundError(f"expected pinned npm bundle input missing: {src}")
    wanted = {name: sha256_file(src) for src, name in files}
    if state.get("web-bundle", {}).get("sha256") != wanted or not out.exists():
        reset_dir(out)
        for src, name in files:
            shutil.copy2(src, out / name)
        state["web-bundle"] = {"sha256": wanted, "format": 1}
    return {"sha256": wanted}


def prepare_repos(root):
    root = Path(root)
    print("ensuring pinned public repository clones", flush=True)
    ensure_shallow_repo(KUBERNETES_URL, root / "kubernetes", KUBERNETES_TAG, KUBERNETES_COMMIT)
    ensure_shallow_repo(VSCODE_URL, root / "vscode", VSCODE_TAG, VSCODE_COMMIT)
    ensure_full_repo(GITLEAKS_URL, root / "gitleaks-history", GITLEAKS_TAG, GITLEAKS_COMMIT)
    ensure_full_repo(EXPRESS_URL, root / "express-history", EXPRESS_TAG, EXPRESS_COMMIT)


def embedded_default_config(repo_root):
    text = (Path(repo_root) / "config" / "default_config.blood").read_text(encoding="utf-8")
    marker = "pub const DEFAULT_CONFIG: str = r#\""
    start = text.index(marker) + len(marker)
    end = text.rindex('"#')
    return text[start:end]


def prepare_gitleaks_dir(root, repo_root, state):
    root = Path(root)
    src = root / "gitleaks-history"
    out = root / "corpus-gl-tmp"
    final = root / "gitleaks-repo-dir"
    verify_repo(src, GITLEAKS_COMMIT)
    if state.get("gitleaks-repo-dir", {}).get("commit") != GITLEAKS_COMMIT or not final.exists():
        if out.exists():
            shutil.rmtree(out)
        def ignore_gl(dirpath, names):
            return {n for n in names if n in {".git", ".gitleaks.toml", ".gitleaksignore"}}
        shutil.copytree(src, out, ignore=ignore_gl, symlinks=True)
        if final.exists():
            shutil.rmtree(final)
        out.rename(final)
        state["gitleaks-repo-dir"] = {"commit": GITLEAKS_COMMIT, "format": 1}
    default_config = root / "default-gitleaks.toml"
    shutil.copy2(src / "config" / "gitleaks.toml", default_config)
    upstream_text = default_config.read_text(encoding="utf-8")
    embedded_text = embedded_default_config(repo_root)
    if embedded_text != upstream_text:
        raise RuntimeError("bleak's embedded default config is not byte-identical to the pinned upstream gitleaks config")
    state["default-config"] = {
        "sha256": sha256_file(default_config),
        "bytes": default_config.stat().st_size,
        "rules": len(re.findall(r"(?m)^\[\[rules\]\]", upstream_text)),
        "embedded_exact": True,
    }
    (root / "empty-ignore").mkdir(exist_ok=True)


def prepare_synthetic(root, state):
    root = Path(root)
    npm = root / "npm-packages"

    huge_dir = root / "huge-minified"
    huge = huge_dir / "bundle.js"
    huge_state = state.get("huge-minified", {})
    if huge_state.get("format") != 2 or not huge.exists() or huge.stat().st_size != 50_000_000:
        candidates = []
        for p in sorted(npm.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            name = p.name.lower()
            if name.endswith(".min.js") or ".production." in name or name.endswith(".umd.js"):
                candidates.append(p)
        if not candidates:
            candidates = sorted(p for p in npm.rglob("*.js") if p.is_file() and not p.is_symlink())
        if not candidates:
            raise FileNotFoundError("no npm corpus files available for huge-minified")
        reset_dir(huge_dir)
        target = 50_000_000
        written = 0
        with huge.open("wb") as w:
            i = 0
            while written < target:
                data = candidates[i % len(candidates)].read_bytes()
                piece = data + b"\n;"
                remaining = target - written
                w.write(piece[:remaining])
                written += min(len(piece), remaining)
                i += 1
        state["huge-minified"] = {"format": 2, "bytes": target, "source_files": len(candidates)}

    tiny = root / "many-tiny"
    tiny_count = sum(1 for _ in tiny.rglob("f*.txt")) if tiny.exists() else 0
    if state.get("many-tiny", {}).get("format") != 2 or tiny_count != 50000:
        reset_dir(tiny)
        filler = " deterministic filler for a many-small-files scan benchmark; no secrets here.\n"
        for i in range(50000):
            sub = tiny / f"d{i % 100:02d}"
            sub.mkdir(exist_ok=True)
            prefix = f"const fileIndex = {i:05d};"
            text = (prefix + filler)
            text = (text * ((1024 // len(text)) + 1))[:1024]
            (sub / f"f{i:05d}.txt").write_text(text, encoding="utf-8")
        state["many-tiny"] = {"format": 2, "files": 50000, "bytes_each": 1024}

    dense = root / "dense-secrets"
    dense_file = dense / "secrets.txt"
    if state.get("dense-secrets", {}).get("format") != 2 or not dense_file.exists():
        reset_dir(dense)
        lines = []
        for i in range(10000):
            lines.append(f'aws_access_key_id = "{fake_aws_access_key(i)}" # synthetic {i}\n')
            lines.append(f'aws_secret_access_key = "{fake_aws_secret(i)}" # synthetic {i}\n')
            lines.append(f'github_token = "{fake_github_token(i)}" # synthetic {i}\n')
        dense_file.write_text("".join(lines), encoding="utf-8")
        state["dense-secrets"] = {"format": 2, "lines": 30000}

    edge = root / "edge-cases"
    if state.get("edge-cases", {}).get("format") != 2 or not edge.exists():
        reset_dir(edge)
        plain = 'github_token = "%s"\n' % fake_github_token(1)
        (edge / "plain.txt").write_text(plain, encoding="utf-8")
        encoded = base64.b64encode(plain.encode()).decode()
        (edge / "base64.txt").write_text('embedded = "%s"\n' % encoded, encoding="utf-8")
        nested = base64.b64encode(base64.b64encode(plain.encode())).decode()
        (edge / "base64-nested.txt").write_text('embedded = "%s"\n' % nested, encoding="utf-8")
        (edge / "crlf.txt").write_bytes(('prefix\r\ngithub_token = "%s"\r\n' % fake_github_token(2)).encode())
        parts = [
            "x" * 100000,
            'github_token = "%s";' % fake_github_token(3),
            "y" * 300000,
            'github_token = "%s";' % fake_github_token(4),
            "z" * 500000,
            'github_token = "%s";' % fake_github_token(5),
            "w" * 100000,
        ]
        (edge / "long-line.js").write_text("".join(parts), encoding="utf-8")
        (edge / "invalid-utf8.txt").write_bytes(b'abc\xff\xfe\x80xyz\ngithub_token = "' + fake_github_token(6).encode() + b'"\n')
        (edge / "unicode.txt").write_text('é🙂 prefix\ngithub_token = "%s"\n' % fake_github_token(7), encoding="utf-8")
        (edge / "allow-comment.txt").write_text('github_token = "%s" # gitleaks:allow\n' % fake_github_token(8), encoding="utf-8")
        state["edge-cases"] = {"format": 2}

    archive = root / "archive-probe"
    if state.get("archive-probe", {}).get("format") != 2 or not (archive / "secret.zip").exists():
        reset_dir(archive)
        secret = 'github_token = "%s"\n' % fake_github_token(9)
        info = zipfile.ZipInfo("inside.txt", date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        with zipfile.ZipFile(archive / "secret.zip", "w") as z:
            z.writestr(info, secret)
        state["archive-probe"] = {"format": 2}

    browser = root / "browser-js-probe"
    if state.get("browser-js-probe", {}).get("format") != 2 or not (browser / "x.browser.js").exists():
        reset_dir(browser)
        (browser / "x.browser.js").write_text('github_token = "%s";\n' % fake_github_token(10), encoding="utf-8")
        state["browser-js-probe"] = {"format": 2}


def prepare_corpora(root, repo_root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    state = load_state(root)
    prepare_npm(root, repo_root, state)
    prepare_web_bundle(root, state)
    prepare_repos(root)
    prepare_gitleaks_dir(root, repo_root, state)
    prepare_synthetic(root, state)
    save_state(root, state)
    print(f"prepared corpora in {root}", flush=True)


def release_asset_for_platform():
    system = sys.platform
    machine = platform.machine().lower()
    if system == "darwin":
        arch = "arm64" if machine in {"arm64", "aarch64"} else "x64"
        return f"gitleaks_{GITLEAKS_VERSION}_darwin_{arch}.tar.gz"
    if system == "linux":
        arch = "arm64" if machine in {"arm64", "aarch64"} else "x64"
        return f"gitleaks_{GITLEAKS_VERSION}_linux_{arch}.tar.gz"
    raise RuntimeError(f"unsupported release platform for this harness: {system} {machine}")


def download(url, dest):
    dest = Path(dest)
    if dest.exists():
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(dest) + ".tmp")
    print(f"downloading {url}", flush=True)
    with urllib_request(url) as response, open(tmp, "wb") as out:
        shutil.copyfileobj(response, out)
    tmp.replace(dest)


def urllib_request(url):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "bleak-benchmark-harness"})
    return urllib.request.urlopen(req, timeout=60)


def prepare_release_binary(tooldir):
    tooldir = Path(tooldir)
    tooldir.mkdir(parents=True, exist_ok=True)
    asset = release_asset_for_platform()
    base = f"https://github.com/gitleaks/gitleaks/releases/download/{GITLEAKS_TAG}"
    checksums = tooldir / f"gitleaks_{GITLEAKS_VERSION}_checksums.txt"
    archive = tooldir / asset
    download(f"{base}/gitleaks_{GITLEAKS_VERSION}_checksums.txt", checksums)
    download(f"{base}/{asset}", archive)
    expected = None
    for line in checksums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1] == asset:
            expected = parts[0]
            break
    if not expected:
        raise RuntimeError(f"{asset} missing from release checksums")
    actual = sha256_file(archive)
    if actual != expected:
        raise RuntimeError(f"checksum mismatch for {asset}: got {actual}, expected {expected}")
    extract_dir = tooldir / "release"
    binary = extract_dir / "gitleaks"
    marker = extract_dir / "verified-archive-sha256"
    if not binary.exists() or not marker.exists() or marker.read_text().strip() != actual:
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_dir.mkdir(parents=True)
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(extract_dir, filter="data")
        if not binary.exists():
            raise RuntimeError(f"release archive did not contain gitleaks at expected path")
        binary.chmod(binary.stat().st_mode | 0o111)
        marker.write_text(actual + "\n", encoding="utf-8")
    return {"path": str(binary), "archive": str(archive), "archive_sha256": actual, "expected_archive_sha256": expected}


def build_bleak(repo_root, output):
    checked(["blood", "build", "-o", output], cwd=repo_root)
    return str(output)


def build_re2(corpora, output, go_binary):
    src = Path(corpora) / "gitleaks-history"
    verify_repo(src, GITLEAKS_COMMIT)
    checked([
        go_binary, "build", "-tags", "gore2regex",
        "-ldflags", f"-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version={GITLEAKS_VERSION}",
        "-o", output, ".",
    ], cwd=src)
    return str(output)


def prepare_tools(args):
    release = prepare_release_binary(Path(args.tools))
    bleak = build_bleak(args.bleak_repo, args.bleak)
    go = args.go if Path(args.go).exists() else shutil.which("go")
    if not go:
        raise RuntimeError("Go not found; install Go or pass --go")
    re2 = build_re2(args.corpora, args.gitleaks_re2, go)
    meta = {"release": release, "bleak": bleak, "re2": re2, "go": go}
    write_json(Path(args.tools) / "prepared-tools.json", meta)
    print(f"prepared tools in {args.tools}", flush=True)
    return meta


def corpus_stats(root):
    root = Path(root)
    out = {}
    for name in INVENTORY_NAMES:
        path = root / name
        if not path.exists():
            continue
        files = 0
        bytes_total = 0
        files_no_git = 0
        bytes_no_git = 0
        for p in path.rglob("*"):
            if p.is_file() and not p.is_symlink():
                try:
                    size = p.stat().st_size
                except OSError:
                    continue
                files += 1
                bytes_total += size
                rel = p.relative_to(path)
                if ".git" not in rel.parts:
                    files_no_git += 1
                    bytes_no_git += size
        item = {
            "files": files,
            "bytes": bytes_total,
            "files_excluding_git": files_no_git,
            "bytes_excluding_git": bytes_no_git,
        }
        if (path / ".git").exists():
            r = run_plain(["git", "-C", str(path), "rev-parse", "HEAD"])
            if r.returncode == 0:
                item["commit"] = r.stdout.strip()
            r = run_plain(["git", "-C", str(path), "rev-list", "--count", "HEAD"])
            if r.returncode == 0:
                item["commit_count"] = int(r.stdout.strip())
        out[name] = item
    return out


def scan_groups(root):
    root = Path(root)
    names = [
        "web-bundle", "gitleaks-repo-dir", "npm-packages", "kubernetes", "vscode",
        "many-tiny", "huge-minified", "dense-secrets", "edge-cases",
    ]
    groups = [{"id": f"dir-{name}", "corpus": name, "mode": "dir", "source": str(root / name)} for name in names]
    groups.append({
        "id": "dir-archive-probe",
        "corpus": "archive-probe",
        "mode": "dir",
        "source": str(root / "archive-probe"),
        "extra_flags": ["--max-archive-depth", "1"],
    })
    groups.append({"id": "dir-browser-js-probe", "corpus": "browser-js-probe", "mode": "dir", "source": str(root / "browser-js-probe")})
    groups.append({
        "id": "git-express-history",
        "corpus": "express-history",
        "mode": "git",
        "source": str(root / "express-history"),
        "extra_flags": ["--log-opts", EXPRESS_TAG],
    })
    groups.append({
        "id": "git-gitleaks-history",
        "corpus": "gitleaks-history",
        "mode": "git",
        "source": str(root / "gitleaks-history"),
        "extra_flags": ["--log-opts", GITLEAKS_TAG],
    })
    groups.append({
        "id": "git-gitleaks-history-explicit-default",
        "corpus": "gitleaks-history-explicit-default",
        "mode": "git",
        "source": str(root / "gitleaks-history"),
        "extra_flags": [
            "--log-opts", GITLEAKS_TAG,
            "-c", str(root / "default-gitleaks.toml"),
            "-i", str(root / "empty-ignore"),
        ],
    })
    groups.append({"id": "stdin-huge-minified", "corpus": "huge-minified/bundle.js", "mode": "stdin", "source": str(root / "huge-minified" / "bundle.js")})
    return groups


def finding_key(x):
    return (
        x.get("File", ""), x.get("Commit", ""), x.get("StartLine"), x.get("StartColumn"),
        x.get("RuleID", ""), x.get("Secret", ""),
    )


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def safe_key_example(key):
    file, commit, line, col, rule, secret = key
    return {
        "file": file,
        "commit": commit,
        "line": line,
        "column": col,
        "rule": rule,
        "secret_sha256_16": sha256_text(secret),
    }


def safe_value(field, value):
    if field in SECRETISH_FIELDS:
        return {"sha256_16": sha256_text(value), "length": len(str(value))}
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "…"
    return value


def compare_reports(reference_path, candidate_path):
    ref = json.load(open(reference_path, encoding="utf-8"))
    cand = json.load(open(candidate_path, encoding="utf-8"))
    ref_keys = Counter(finding_key(x) for x in ref)
    cand_keys = Counter(finding_key(x) for x in cand)
    only_ref = ref_keys - cand_keys
    only_cand = cand_keys - ref_keys
    exact_ref = Counter(canonical(x) for x in ref)
    exact_cand = Counter(canonical(x) for x in cand)

    ref_by_key = defaultdict(list)
    cand_by_key = defaultdict(list)
    for x in ref:
        ref_by_key[finding_key(x)].append(x)
    for x in cand:
        cand_by_key[finding_key(x)].append(x)

    field_diffs = Counter()
    field_examples = []
    compared_common = 0
    for key in sorted(ref_keys.keys() & cand_keys.keys()):
        n = min(ref_keys[key], cand_keys[key])
        xs = sorted(ref_by_key[key], key=canonical)[:n]
        ys = sorted(cand_by_key[key], key=canonical)[:n]
        compared_common += n
        for a, b in zip(xs, ys):
            fields = sorted(set(a) | set(b))
            for field in fields:
                if a.get(field) != b.get(field):
                    field_diffs[field] += 1
                    if len(field_examples) < 20:
                        example = safe_key_example(key)
                        example.update({
                            "field": field,
                            "reference": safe_value(field, a.get(field)),
                            "candidate": safe_value(field, b.get(field)),
                        })
                        field_examples.append(example)

    return {
        "reference_count": len(ref),
        "candidate_count": len(cand),
        "only_reference": sum(only_ref.values()),
        "only_candidate": sum(only_cand.values()),
        "key_multiset_equal": not only_ref and not only_cand,
        "exact_record_multiset_equal": exact_ref == exact_cand,
        "compared_common": compared_common,
        "field_difference_total": sum(field_diffs.values()),
        "field_differences": dict(field_diffs),
        "only_reference_examples": [safe_key_example(k) for k in sorted(only_ref)[:20]],
        "only_candidate_examples": [safe_key_example(k) for k in sorted(only_cand)[:20]],
        "field_examples": field_examples,
    }


def rotate(items, amount):
    if not items:
        return []
    amount %= len(items)
    return items[amount:] + items[:amount]


def measure_scan_group(group, depth, tools, correctness_tools, outdir, group_index, timeout, load_limit, load_max_wait):
    depth_name = "default" if depth == 5 else str(depth)
    bench_id = f"{group['id']}.decode-{depth_name}"
    group_dir = Path(outdir) / "scan" / bench_id
    group_dir.mkdir(parents=True, exist_ok=True)
    raw_path = group_dir / "runs.jsonl"
    if raw_path.exists():
        raw_path.unlink()

    load_gate = wait_for_load(bench_id, load_limit, load_max_wait)
    stdin_path = group["source"] if group["mode"] == "stdin" else None
    rows = []

    def one(tool, phase, round_index):
        report = group_dir / f"{tool['key']}.json"
        row = run_timed(
            scan_command(tool["path"], group, report, depth),
            report_path=report,
            stdin_path=stdin_path,
            timeout=timeout,
        )
        row.update({
            "benchmark": bench_id,
            "tool": tool["key"],
            "phase": phase,
            "round": round_index,
            "mode": group["mode"],
            "corpus": group["corpus"],
            "decode_depth": depth_name,
        })
        append_jsonl(raw_path, row)
        rows.append(row)
        return row

    pilots = []
    for i, tool in enumerate(rotate(tools, group_index)):
        print(f"pilot {bench_id} {tool['key']}", flush=True)
        pilots.append(one(tool, "warmup", i))
    measured_n = 3 if max(r["wall_s"] for r in pilots) > 5.0 else 7
    for round_index in range(measured_n):
        for tool in rotate(tools, group_index + round_index + 1):
            print(f"run {round_index + 1}/{measured_n} {bench_id} {tool['key']}", flush=True)
            one(tool, "measured", round_index)

    correctness_rows = []
    for tool in correctness_tools:
        print(f"correctness cross-check {bench_id} {tool['key']}", flush=True)
        row = one(tool, "correctness", 0)
        correctness_rows.append(row)

    summaries = {}
    for tool in tools:
        summaries[tool["key"]] = summarize([r for r in rows if r["phase"] == "measured" and r["tool"] == tool["key"]])

    reports = {}
    for tool in tools + correctness_tools:
        p = group_dir / f"{tool['key']}.json"
        if p.exists():
            reports[tool["key"]] = p

    correctness = {}
    ref_report = reports.get("gitleaks-release")
    if ref_report:
        for key, cand_report in sorted(reports.items()):
            if key == "gitleaks-release":
                continue
            try:
                correctness[key] = compare_reports(ref_report, cand_report)
                write_json(group_dir / f"correctness-{key}-vs-gitleaks-release.json", correctness[key])
            except Exception as e:
                correctness[key] = {"error": str(e)}

    result = {
        "id": bench_id,
        "group": group,
        "decode_depth": depth_name,
        "measured_n": measured_n,
        "load_gate": load_gate,
        "tools": summaries,
        "correctness_vs_release": correctness,
        "raw_path": str(raw_path),
    }
    write_json(group_dir / "summary.json", result)
    return result


def measure_startup(tools, outdir, timeout, load_limit, load_max_wait):
    startup_dir = Path(outdir) / "startup"
    empty = startup_dir / "empty"
    empty.mkdir(parents=True, exist_ok=True)
    raw_path = startup_dir / "runs.jsonl"
    if raw_path.exists():
        raw_path.unlink()
    load_gate = wait_for_load("startup", load_limit, load_max_wait)
    configs = []
    group = {"mode": "dir", "source": str(empty), "corpus": "empty", "id": "empty", "extra_flags": []}
    for tool in tools:
        configs.append({"key": f"{tool['key']}:empty-dir", "tool": tool["key"], "kind": "empty-dir", "argv": scan_command(tool["path"], group, startup_dir / f"{tool['key']}-empty.json", 5), "report": startup_dir / f"{tool['key']}-empty.json"})
        configs.append({"key": f"{tool['key']}:version", "tool": tool["key"], "kind": "version", "argv": [tool["path"], "version"], "report": None})
    rows = []
    rounds = 15
    for phase, count in [("warmup", 2), ("measured", rounds)]:
        for round_index in range(count):
            for cfg in rotate(configs, round_index + (2 if phase == "measured" else 0)):
                row = run_timed(cfg["argv"], report_path=cfg["report"], timeout=timeout)
                row.update({"tool": cfg["tool"], "config": cfg["key"], "kind": cfg["kind"], "phase": phase, "round": round_index})
                append_jsonl(raw_path, row)
                rows.append(row)
    summaries = {}
    for cfg in configs:
        summaries[cfg["key"]] = summarize([r for r in rows if r["phase"] == "measured" and r["config"] == cfg["key"]])
    result = {"measured_n": rounds, "load_gate": load_gate, "tools": summaries, "raw_path": str(raw_path)}
    write_json(startup_dir / "summary.json", result)
    return result


def measure_homebrew_crosscheck(rows, tool, outdir, timeout):
    cross_dir = Path(outdir) / "homebrew-crosscheck"
    cross_dir.mkdir(parents=True, exist_ok=True)
    raw_path = cross_dir / "runs.jsonl"
    if raw_path.exists():
        raw_path.unlink()
    for row in rows:
        group = row["group"]
        depth = 5 if row["decode_depth"] == "default" else int(row["decode_depth"])
        report = cross_dir / f"{row['id']}.json"
        stdin_path = group["source"] if group["mode"] == "stdin" else None
        print(f"homebrew correctness cross-check {row['id']}", flush=True)
        timed = run_timed(scan_command(tool["path"], group, report, depth), report_path=report, stdin_path=stdin_path, timeout=timeout)
        timed.update({"benchmark": row["id"], "tool": tool["key"], "purpose": "correctness-crosscheck-not-a-performance-measurement"})
        append_jsonl(raw_path, timed)
        ref = Path(outdir) / "scan" / row["id"] / "gitleaks-release.json"
        if ref.exists() and report.exists():
            comparison = compare_reports(ref, report)
            row.setdefault("correctness_vs_release", {})[tool["key"]] = comparison
            write_json(cross_dir / f"correctness-{row['id']}.json", comparison)
            write_json(Path(outdir) / "scan" / row["id"] / "summary.json", row)
        else:
            row.setdefault("correctness_vs_release", {})[tool["key"]] = {"error": "missing report"}
    return {"raw_path": str(raw_path)}


def measure_scaling(root, bleak_tool, outdir, timeout, load_limit, load_max_wait):
    scaling_dir = Path(outdir) / "scaling"
    scaling_dir.mkdir(parents=True, exist_ok=True)
    result = {}
    for corpus in ["npm-packages", "vscode"]:
        group = {"mode": "dir", "source": str(Path(root) / corpus), "corpus": corpus, "id": corpus, "extra_flags": []}
        configs = [{"key": f"bleak-threads-{n}", "threads": n} for n in [1, 2, 4, 8, 10]]
        raw_path = scaling_dir / f"{corpus}-runs.jsonl"
        if raw_path.exists():
            raw_path.unlink()
        load_gate = wait_for_load(f"scaling-{corpus}", load_limit, load_max_wait)
        rows = []

        def one(cfg, phase, round_index):
            report = scaling_dir / f"{corpus}-{cfg['key']}.json"
            row = run_timed(
                scan_command(bleak_tool["path"], group, report, 0),
                report_path=report,
                env_extra={"BLOOD_THREADS": cfg["threads"]},
                timeout=timeout,
            )
            row.update({"corpus": corpus, "config": cfg["key"], "threads": cfg["threads"], "phase": phase, "round": round_index})
            append_jsonl(raw_path, row)
            rows.append(row)
            return row

        pilots = []
        for i, cfg in enumerate(configs):
            print(f"scaling pilot {corpus} {cfg['key']}", flush=True)
            pilots.append(one(cfg, "warmup", i))
        measured_n = 3 if max(r["wall_s"] for r in pilots) > 5.0 else 7
        for round_index in range(measured_n):
            for cfg in rotate(configs, round_index + 1):
                print(f"scaling run {round_index + 1}/{measured_n} {corpus} {cfg['key']}", flush=True)
                one(cfg, "measured", round_index)
        summaries = {}
        for cfg in configs:
            summaries[cfg["key"]] = summarize([r for r in rows if r["phase"] == "measured" and r["config"] == cfg["key"]])
        correctness = {}
        ref = scaling_dir / f"{corpus}-bleak-threads-1.json"
        for n in [2, 4, 8, 10]:
            cand = scaling_dir / f"{corpus}-bleak-threads-{n}.json"
            if ref.exists() and cand.exists():
                correctness[f"threads-{n}-vs-1"] = compare_reports(ref, cand)
        result[corpus] = {"measured_n": measured_n, "load_gate": load_gate, "configs": summaries, "correctness_vs_threads_1": correctness, "raw_path": str(raw_path)}
    write_json(scaling_dir / "summary.json", result)
    return result


def coverage_command(tool_path, group, report_path):
    argv = [str(tool_path), group["mode"]]
    if group["mode"] in {"dir", "git"}:
        argv.append(group["source"])
    argv += [
        "-f", "json", "-r", str(report_path),
        "--no-banner", "-l", "info", "--exit-code", "0", "--max-decode-depth", "0",
    ]
    argv += group.get("extra_flags", [])
    return argv


def scanned_bytes(stderr):
    clean = re.sub(r"\x1b\[[0-9;]*m", "", stderr)
    m = re.search(r"scanned ~([\d,]+) bytes", clean)
    return int(m.group(1).replace(",", "")) if m else None


def measure_coverage(root, tools, outdir, timeout):
    cov_dir = Path(outdir) / "coverage"
    cov_dir.mkdir(parents=True, exist_ok=True)
    selected = [t for t in tools if t["key"] in {"bleak", "gitleaks-release"}]
    rows = []
    raw_path = cov_dir / "runs.jsonl"
    if raw_path.exists():
        raw_path.unlink()
    groups = scan_groups(root)
    for group_index, group in enumerate(groups):
        for tool in rotate(selected, group_index):
            stdin_path = group["source"] if group["mode"] == "stdin" else None
            print(f"coverage {group['id']} {tool['key']}", flush=True)
            report = cov_dir / f"{group['id']}-{tool['key']}.json"
            row = run_timed(coverage_command(tool["path"], group, report), report_path=report, stdin_path=stdin_path, timeout=timeout)
            row.update({
                "group": group["id"],
                "corpus": group["corpus"],
                "mode": group["mode"],
                "tool": tool["key"],
                "scanned_bytes": scanned_bytes(row["stderr_tail"]),
            })
            rows.append(row)
            append_jsonl(raw_path, row)
    by_group = {}
    for group in groups:
        item = {"mode": group["mode"], "corpus": group["corpus"]}
        vals = {}
        for tool in selected:
            matches = [r for r in rows if r["group"] == group["id"] and r["tool"] == tool["key"]]
            vals[tool["key"]] = matches[-1]["scanned_bytes"] if matches else None
        item.update(vals)
        item["equal"] = vals.get("bleak") == vals.get("gitleaks-release")
        by_group[group["id"]] = item
    result = {"groups": by_group, "raw_path": str(raw_path)}
    write_json(cov_dir / "summary.json", result)
    return result


def binary_metadata(path):
    p = Path(path)
    data = p.read_bytes()
    version = run_plain([str(p), "version"], timeout=10)
    return {
        "path": str(p),
        "bytes": p.stat().st_size,
        "gzip9_bytes": len(gzip.compress(data, compresslevel=9, mtime=0)),
        "sha256": hashlib.sha256(data).hexdigest(),
        "version_output": (version.stdout + version.stderr).strip(),
    }


def detect_regex_engine(path):
    with tempfile.TemporaryDirectory() as td:
        r = run_plain([
            str(path), "dir", td, "--no-banner", "-l", "debug",
            "--exit-code", "0", "--max-decode-depth", "0",
        ], timeout=20)
    text = r.stdout + r.stderr
    if "github.com/wasilibs/go-re2 regex engine" in text:
        return "go-re2"
    if "stdlib regex engine" in text:
        return "stdlib"
    return "unknown"


def go_build_version(path):
    candidates = ["/usr/local/go/bin/go", shutil.which("go")]
    for go in candidates:
        if not go:
            continue
        r = run_plain([go, "version", "-m", str(path)], timeout=10)
        if r.returncode == 0 and r.stdout:
            m = re.match(r".*?:\s+(go\d+(?:\.\d+)+)", r.stdout.splitlines()[0])
            if m:
                return m.group(1)
    return None


def tool_metadata(tools):
    out = {tool["key"]: binary_metadata(tool["path"]) for tool in tools}
    for tool in tools:
        if tool["key"].startswith("gitleaks"):
            out[tool["key"]]["regex_engine"] = detect_regex_engine(tool["path"])
            out[tool["key"]]["go_build_version"] = go_build_version(tool["path"])
    return out


def machine_metadata():
    mem = run_plain(["sysctl", "-n", "hw.memsize"])
    cpu = run_plain(["sysctl", "-n", "machdep.cpu.brand_string"])
    model = run_plain(["sysctl", "-n", "hw.model"])
    perf = run_plain(["sysctl", "-n", "hw.perflevel0.physicalcpu"])
    eff = run_plain(["sysctl", "-n", "hw.perflevel1.physicalcpu"])
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": cpu.stdout.strip() if cpu.returncode == 0 else platform.processor(),
        "model": model.stdout.strip() if model.returncode == 0 else None,
        "performance_cores": int(perf.stdout.strip()) if perf.returncode == 0 and perf.stdout.strip().isdigit() else None,
        "efficiency_cores": int(eff.stdout.strip()) if eff.returncode == 0 and eff.stdout.strip().isdigit() else None,
        "memory_bytes": int(mem.stdout.strip()) if mem.returncode == 0 and mem.stdout.strip().isdigit() else None,
        "python": sys.version.split()[0],
        "initial_loadavg": loadavg(),
        "initial_uptime": uptime_text(),
    }


def fmt_s(x):
    return "—" if x is None else f"{x:.3f}"


def fmt_cpu(x):
    return "—" if x is None else f"{x:.2f}"


def fmt_mib(x):
    return "—" if x is None else f"{x / 1048576:.1f}"


def cell(s):
    if not s or s.get("median_s") is None:
        return "—"
    return f"{s['median_s']:.3f} ({s['p10_s']:.3f}–{s['p90_s']:.3f})"


def render_markdown(results, path):
    lines = []
    lines.append("# bleak vs gitleaks benchmark tables (generated)")
    lines.append("")
    lines.append("Generated by `tools/bench/run_all.py`. The committed analysis is in `BENCHMARKS.md`.")
    lines.append("")
    lines.append("## Tools")
    lines.append("")
    lines.append("| tool | version output | regex engine | Go build | bytes | gzip-9 bytes | sha256 |")
    lines.append("|---|---|---|---|---:|---:|---|")
    for key, t in sorted(results["metadata"]["tools"].items()):
        lines.append(f"| `{key}` | `{t['version_output']}` | {t.get('regex_engine', '—')} | {t.get('go_build_version') or '—'} | {t['bytes']} | {t['gzip9_bytes']} | `{t['sha256']}` |")
    lines.append("")
    lines.append("## Corpus inventory")
    lines.append("")
    lines.append("| corpus | files | logical MiB | MiB excluding `.git` | commit |")
    lines.append("|---|---:|---:|---:|---|")
    for name, c in sorted(results["corpora"].items()):
        mib = c["bytes"] / 1048576
        mibng = c["bytes_excluding_git"] / 1048576
        commit = c.get("commit", "")[:12]
        lines.append(f"| `{name}` | {c['files']} | {mib:.1f} | {mibng:.1f} | `{commit}` |")
    lines.append("")
    lines.append("## Scan performance")
    lines.append("")
    for depth in ["default", "0"]:
        lines.append(f"### decode depth: {'default (5)' if depth == 'default' else '0'}")
        lines.append("")
        lines.append("| corpus/mode | bleak s (p10–p90) | release s | source RE2 s | speed-up vs release | RSS MiB bleak/release | CPU s bleak/release |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        for row in results["scan"]:
            if row["decode_depth"] != depth:
                continue
            t = row["tools"]
            speed = "—"
            if t.get("bleak", {}).get("median_s") and t.get("gitleaks-release", {}).get("median_s"):
                speed = f"{t['gitleaks-release']['median_s'] / t['bleak']['median_s']:.1f}×"
            lines.append(
                f"| `{row['group']['corpus']}` / {row['group']['mode']} | {cell(t.get('bleak'))} | {cell(t.get('gitleaks-release'))} | "
                f"{cell(t.get('gitleaks-re2'))} | {speed} | "
                f"{fmt_mib(t.get('bleak', {}).get('median_rss_bytes'))}/{fmt_mib(t.get('gitleaks-release', {}).get('median_rss_bytes'))} | "
                f"{fmt_cpu(t.get('bleak', {}).get('median_cpu_s'))}/{fmt_cpu(t.get('gitleaks-release', {}).get('median_cpu_s'))} |"
            )
        lines.append("")
    lines.append("## Correctness vs the official gitleaks release")
    lines.append("")
    lines.append("| corpus/mode | decode | tool | candidate findings | release findings | only candidate | only release | field differences | exact records |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|---|")
    for row in results["scan"]:
        for key, c in sorted(row.get("correctness_vs_release", {}).items()):
            if "error" in c:
                lines.append(f"| `{row['group']['corpus']}` / {row['group']['mode']} | {row['decode_depth']} | {key} | — | — | — | — | — | error |")
                continue
            lines.append(
                f"| `{row['group']['corpus']}` / {row['group']['mode']} | {row['decode_depth']} | {key} | {c['candidate_count']} | {c['reference_count']} | "
                f"{c['only_candidate']} | {c['only_reference']} | {c['field_difference_total']} | {'yes' if c['exact_record_multiset_equal'] else 'no'} |"
            )
    lines.append("")
    lines.append("## Startup cost")
    lines.append("")
    lines.append("| command | tool | median s (p10–p90) | median RSS MiB | median CPU s |")
    lines.append("|---|---|---:|---:|---:|")
    for key, s in sorted(results["startup"]["tools"].items()):
        tool, kind = key.split(":", 1)
        lines.append(f"| {kind} | {tool} | {s['median_s']:.4f} ({s['p10_s']:.4f}–{s['p90_s']:.4f}) | {fmt_mib(s['median_rss_bytes'])} | {fmt_cpu(s['median_cpu_s'])} |")
    lines.append("")
    lines.append("## Thread scaling, decode depth 0")
    lines.append("")
    for corpus, data in sorted(results["scaling"].items()):
        one = data["configs"].get("bleak-threads-1", {}).get("median_s")
        lines.append(f"### {corpus}")
        lines.append("")
        lines.append("| configuration | median s (p10–p90) | speed-up vs 1 thread | median CPU s | median RSS MiB |")
        lines.append("|---|---:|---:|---:|---:|")
        for key, s in sorted(data["configs"].items()):
            speed = "—" if not one or not s.get("median_s") else f"{one / s['median_s']:.2f}×"
            lines.append(f"| {key} | {s['median_s']:.3f} ({s['p10_s']:.3f}–{s['p90_s']:.3f}) | {speed} | {fmt_cpu(s['median_cpu_s'])} | {fmt_mib(s['median_rss_bytes'])} |")
        lines.append("")
    lines.append("## Scanner-reported input coverage")
    lines.append("")
    lines.append("| corpus/mode | bleak bytes | gitleaks release bytes | equal |")
    lines.append("|---|---:|---:|---|")
    for key, c in sorted(results.get("coverage", {}).get("groups", {}).items()):
        lines.append(f"| `{key}` | {c.get('bleak') if c.get('bleak') is not None else '—'} | {c.get('gitleaks-release') if c.get('gitleaks-release') is not None else '—'} | {'yes' if c.get('equal') else 'no'} |")
    lines.append("")
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def parse_args():
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpora", default="/tmp/bleak-benchmark-corpora.noindex")
    parser.add_argument("--output", default="/tmp/bleak-benchmark-results.noindex")
    parser.add_argument("--tools", default="/tmp/bleak-benchmark-tools.noindex")
    parser.add_argument("--bleak", default="/tmp/pub-bleak")
    parser.add_argument("--gitleaks-release", default="/tmp/bleak-benchmark-tools.noindex/release/gitleaks")
    parser.add_argument("--gitleaks-re2", default="/tmp/bleak-benchmark-tools.noindex/gitleaks-v8.30.1-gore2regex")
    parser.add_argument("--homebrew", default="/opt/homebrew/bin/gitleaks")
    parser.add_argument("--bleak-repo", default=str(repo))
    parser.add_argument("--go", default="/usr/local/go/bin/go")
    parser.add_argument("--prepare", action="store_true", help="prepare corpora and tools, then exit")
    parser.add_argument("--skip-scans", action="store_true")
    parser.add_argument("--skip-startup", action="store_true")
    parser.add_argument("--skip-scaling", action="store_true")
    parser.add_argument("--skip-coverage", action="store_true")
    parser.add_argument("--skip-homebrew-crosscheck", action="store_true")
    parser.add_argument("--skip-large", action="store_true")
    parser.add_argument("--groups", default="")
    parser.add_argument("--reuse-existing", action="store_true", help="reuse completed per-group summaries already in the output directory")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--load-limit", type=float, default=3.0)
    parser.add_argument("--load-max-wait", type=int, default=1800)
    return parser.parse_args()


def main():
    args = parse_args()
    if args.prepare:
        prepare_corpora(args.corpora, args.bleak_repo)
        prepare_tools(args)
        return

    missing = []
    for name in INVENTORY_NAMES:
        if not (Path(args.corpora) / name).exists():
            missing.append(name)
    if missing:
        raise RuntimeError(f"corpora are not prepared ({', '.join(missing)} missing); run: python3 tools/bench/run_all.py --prepare")

    performance_tools = [
        {"key": "bleak", "path": args.bleak},
        {"key": "gitleaks-release", "path": args.gitleaks_release},
        {"key": "gitleaks-re2", "path": args.gitleaks_re2},
    ]
    homebrew = {"key": "gitleaks-homebrew", "path": args.homebrew}
    homebrew_enabled = False
    homebrew_note = "not present"
    if not args.skip_homebrew_crosscheck and Path(homebrew["path"]).exists():
        hv = run_plain([homebrew["path"], "version"], timeout=10)
        version_text = (hv.stdout + hv.stderr).strip()
        if version_text.splitlines() and version_text.splitlines()[0].strip() == GITLEAKS_VERSION:
            homebrew_enabled = True
            homebrew_note = "version matched; used for startup measurements and untimed correctness cross-checks (its regex engine is reported in tool metadata)"
        else:
            homebrew_note = f"present but version output did not match {GITLEAKS_VERSION}: {version_text!r}"
    startup_tools = performance_tools + ([homebrew] if homebrew_enabled else [])

    for tool in startup_tools:
        if not Path(tool["path"]).exists():
            raise FileNotFoundError(f"missing {tool['key']} binary: {tool['path']}")

    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    blood_version = run_plain(["blood", "--version"])
    go_version = run_plain([args.go, "version"]) if Path(args.go).exists() else run_plain(["go", "version"])
    prepared_tools = {}
    prepared_path = Path(args.tools) / "prepared-tools.json"
    if prepared_path.exists():
        try:
            prepared_tools = json.load(open(prepared_path, encoding="utf-8"))
        except json.JSONDecodeError:
            prepared_tools = {"error": "prepared-tools.json was not valid JSON"}
    results = {
        "metadata": {
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "machine": machine_metadata(),
            "tools": tool_metadata(startup_tools),
            "blood_version": (blood_version.stdout + blood_version.stderr).strip(),
            "go_version": (go_version.stdout + go_version.stderr).strip(),
            "homebrew_crosscheck": homebrew_note,
            "prepared_tools": prepared_tools,
            "pins": {
                "gitleaks": {"tag": GITLEAKS_TAG, "commit": GITLEAKS_COMMIT},
                "express": {"tag": EXPRESS_TAG, "commit": EXPRESS_COMMIT},
                "kubernetes": {"tag": KUBERNETES_TAG, "commit": KUBERNETES_COMMIT},
                "vscode": {"tag": VSCODE_TAG, "commit": VSCODE_COMMIT},
            },
            "method": "rotating interleaved runs; one warmup per configuration; 7 measured runs when every pilot was <=5 s, otherwise 3 measured runs; wall time measured in Python; peak RSS and CPU time parsed from /usr/bin/time; timed groups start only when the one-minute load average is below the configured limit",
            "load_limit": args.load_limit,
        },
        "corpora": corpus_stats(args.corpora),
        "scan": [],
    }

    if not args.skip_scans:
        groups = scan_groups(args.corpora)
        if args.skip_large:
            groups = [g for g in groups if g["corpus"] not in {"kubernetes", "vscode", "many-tiny"}]
        if args.groups:
            wanted = set(args.groups.split(","))
            groups = [g for g in groups if g["corpus"] in wanted or g["id"] in wanted]
        group_index = 0
        for group in groups:
            for depth in [5, 0]:
                depth_name = "default" if depth == 5 else str(depth)
                bench_id = f"{group['id']}.decode-{depth_name}"
                existing = Path(outdir) / "scan" / bench_id / "summary.json"
                if args.reuse_existing and existing.exists():
                    prior = json.loads(existing.read_text())
                    missing_tools = [t["key"] for t in performance_tools if t["key"] not in prior.get("tools", {})]
                    if missing_tools:
                        raise RuntimeError(f"cannot reuse {existing}: missing measured tools {missing_tools}")
                    print(f"reusing completed {bench_id}", flush=True)
                    results["scan"].append(prior)
                else:
                    results["scan"].append(measure_scan_group(group, depth, performance_tools, [], outdir, group_index, args.timeout, args.load_limit, args.load_max_wait))
                group_index += 1

    if not args.skip_startup:
        print("measuring startup", flush=True)
        results["startup"] = measure_startup(startup_tools, outdir, args.timeout, args.load_limit, args.load_max_wait)
    else:
        results["startup"] = {"tools": {}}

    if not args.skip_scaling:
        print("measuring thread scaling", flush=True)
        results["scaling"] = measure_scaling(args.corpora, performance_tools[0], outdir, args.timeout, args.load_limit, args.load_max_wait)
    else:
        results["scaling"] = {}

    if homebrew_enabled and not args.skip_scans:
        results["homebrew_crosscheck"] = measure_homebrew_crosscheck(results["scan"], homebrew, outdir, args.timeout)
    else:
        results["homebrew_crosscheck"] = {"skipped": True}

    if not args.skip_coverage:
        print("measuring scan coverage", flush=True)
        results["coverage"] = measure_coverage(args.corpora, performance_tools, outdir, args.timeout)
    else:
        results["coverage"] = {"groups": {}}

    results["metadata"]["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    results["metadata"]["final_loadavg"] = loadavg()
    results["metadata"]["final_uptime"] = uptime_text()
    write_json(outdir / "summary.json", results)
    render_markdown(results, outdir / "BENCHMARKS.generated.md")
    print(f"wrote {outdir / 'summary.json'}", flush=True)
    print(f"wrote {outdir / 'BENCHMARKS.generated.md'}", flush=True)


if __name__ == "__main__":
    main()
