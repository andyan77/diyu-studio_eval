#!/usr/bin/env python3
"""EVAL read-only checker (contract EVAL-IC-1.0-rc.1 §4, §16.1).

    python3 tools/eval_check.py --study-dir DIR --phase protocol|evidence [--source ID=ROOT ...]

Reads <study-dir>/protocol.json and <study-dir>/runs.json, the cases and evidence they
reference, and only explicitly authorized source roots. Never writes, never opens a network
connection, never constructs an e73 Store; Git objects are read with `git cat-file` with all
transports disabled. Prints one JSON report on stdout.
Exit 0 = machine PASS, 1 = FAIL, 2 = NOT_VERIFIED (FAIL wins; both are listed).

Evidence is derived from parseable sources, never from labels. Machine-readable formats in
this version (see docs/BUILD.md for the full support list):
  * study files protocol.json / runs.json / case.json (first fixed version, §16.1)
  * Git blobs addressed by full 40-hex commit + literal path in an authorized repository root
  * e73 Store workspace: records.json schema_version 1 tables runs, jobs, native_launches,
    threads, inputs, objects, in_run_images, artifacts; L2 objects native_run_record /
    native_run_final_record (pid, started_at, system_commit, requested_model, input_sha256)
    and native_run_summary (native_thread_id, usage, usage_requests, image_generation_calls,
    actual_model, actual_effort)
Anything else (native session transcripts, billing, builder intervention logs, presentation
completeness) is reported as missing evidence or a human check, never assumed.
"""

import argparse
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SOURCE_ID = re.compile(r"^[A-Za-z0-9_.-]+$")
PLACEHOLDER = re.compile(r"<[^<>\n]{1,200}>")
EVIDENCE_KINDS = ("launch", "input", "session", "outcome", "deliverable", "receipt", "cost", "intervention")
USES = ("development", "regression", "heldout")
TOKEN_FIELDS = ("input_tokens", "cached_input_tokens", "cache_write_input_tokens", "output_tokens",
                "reasoning_output_tokens")
BOOKKEEPING = {"native_run_record", "native_run_final_record", "native_run_summary"}
TERMINAL = {"completed", "failed", "cancelled", "canceled", "stopped"}    # e73 run states with a known outcome
LIMIT_UNITS = {**{f: "tokens" for f in TOKEN_FIELDS}, "image_generation_calls": "calls", "attempts": "runs"}
TOOL_REPO = Path(__file__).resolve().parents[1]
TOOL_PATH = "tools/eval_check.py"


class Bad(Exception):
    """Deterministic malformed input; reported as FAIL with a stable code."""

    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


class Report:
    def __init__(self, phase):
        self.phase = phase
        self.verified, self.mismatches, self.missing, self.human, self.sources = [], [], [], [], []

    def ok(self, msg):
        self.verified.append(msg)

    def fail(self, code, msg):
        self.mismatches.append(f"{code}: {msg}")

    def miss(self, code, msg):
        self.missing.append(f"{code}: {msg}")

    def ask(self, msg):
        if msg not in self.human:
            self.human.append(msg)

    def verdict(self):
        return "FAIL" if self.mismatches else "NOT_VERIFIED" if self.missing else "PASS"

    def emit(self):
        verdict = self.verdict()
        json.dump({"phase": self.phase, "scope": f"machine_{self.phase}_integrity", "verdict": verdict,
                   "verified": self.verified, "mismatches": self.mismatches, "missing": self.missing,
                   "human_required": self.human, "sources_read": self.sources},
                  sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return {"PASS": 0, "FAIL": 1, "NOT_VERIFIED": 2}[verdict]


# ---------------------------------------------------------------- strict JSON and shapes


def _no_dup(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Bad("JSON_INVALID", f"重复 JSON 键 {k!r}")
        out[k] = v
    return out


def _no_const(name):
    raise Bad("JSON_INVALID", f"不接受非有限数 {name}")


def parse_json(data, label):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_dup, parse_constant=_no_const)
    except Bad as exc:
        raise Bad(exc.code, f"{label}: {exc}")
    except (ValueError, UnicodeDecodeError) as exc:
        raise Bad("JSON_INVALID", f"{label} 不是有效 UTF-8 JSON：{exc.__class__.__name__}")


def obj(value, label, keys=()):
    if not isinstance(value, dict):
        raise Bad("SCHEMA", f"{label} 必须是对象")
    for k in keys:
        if k not in value or value[k] is None:
            raise Bad("SCHEMA", f"{label}.{k} 缺失或为 null")
    return value


def text(value, label, allow_empty=False):
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise Bad("SCHEMA", f"{label} 必须是非空字符串")
    return value


def lst(value, label, nonempty=False):
    if not isinstance(value, list) or (nonempty and not value):
        raise Bad("SCHEMA", f"{label} 必须是{'非空' if nonempty else ''}数组")
    return value


def strs(value, label, nonempty=False):
    for i, item in enumerate(lst(value, label, nonempty)):
        text(item, f"{label}[{i}]")
    if len(set(value)) != len(value):
        raise Bad("SCHEMA", f"{label} 含重复项")
    return value


def number(value, label):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise Bad("SCHEMA", f"{label} 必须是有限非负数")
    return value


def ref_shape(value, label, need_id=False):
    obj(value, label, ("path", "sha256"))
    text(value["path"], f"{label}.path")
    if not (isinstance(value["sha256"], str) and HEX64.match(value["sha256"])):
        raise Bad("REF_FORMAT", f"{label}.sha256 必须是 64 位小写十六进制")
    if need_id:
        text(value.get("id"), f"{label}.id")
    if "source_id" in value:
        text(value["source_id"], f"{label}.source_id")
    if "commit" in value:
        if not (isinstance(value["commit"], str) and HEX40.match(value["commit"])):
            raise Bad("FLOATING_REF", f"{label}.commit 必须是 40 位完整提交，不接受分支或缩写")
        if "source_id" not in value:
            raise Bad("REF_FORMAT", f"{label} Git 引用必须带 source_id")
    return value


def scan_placeholders(rep, value, label, pointer=""):
    if isinstance(value, str):
        if PLACEHOLDER.search(value):
            rep.miss("PLACEHOLDER", f"{label}{pointer or '/'} 仍是模板占位符，不能作为冻结值")
    elif isinstance(value, dict):
        for k, v in value.items():
            scan_placeholders(rep, v, label, f"{pointer}/{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            scan_placeholders(rep, v, label, f"{pointer}/{i}")


def parse_time(value):
    try:
        t = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- read-only access


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "SSH_ASKPASS"))}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="none", GIT_NO_LAZY_FETCH="1",
               GIT_LITERAL_PATHSPECS="1", GIT_ASKPASS="/bin/false", GIT_SSH_COMMAND="/bin/false")
    return env


def git(root, *args):
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-c", "credential.helper=",
           "-c", "core.askPass=/bin/false", "-c", "core.sshCommand=/bin/false", "-C", str(root), *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, env=git_env(), stdin=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


class Reader:
    """Resolves {path, sha256[, source_id[, commit]]} refs inside authorized roots only.

    Relative refs (no source_id) are confined to a base directory: the study root, or for a
    reused execution the origin study's directory inside its authorized source root.
    """

    def __init__(self, rep, study_root, sources):
        self.rep, self.sources = rep, sources
        self.study = ("study", study_root, ".")
        self.cache = {}

    def _rel(self, path, label, base="."):
        norm = os.path.normpath(os.path.join(base, path))
        if PurePosixPath(path).is_absolute() or norm == ".." or norm.startswith("../") or (
                base != "." and not (norm == base or norm.startswith(base + "/"))):
            self.rep.fail("OUT_OF_SCOPE", f"{label} 路径 {path} 越出授权根，拒读")
            return None
        return norm

    def _root(self, ref, label, base):
        sid = ref.get("source_id")
        if sid is None:
            return base[0], base[1], base[2]
        if sid not in self.sources:
            self.rep.miss("UNMAPPED_SOURCE", f"{label} 的来源 {sid} 未由调用者 --source 授权映射")
            return None
        return sid, self.sources[sid], "."

    def locate(self, ref, label, base=None, want_dir=False):
        """(sid, root, rel, realpath) of a filesystem ref, or None after reporting."""
        found = self._root(ref, label, base or self.study)
        if found is None:
            return None
        sid, root, sub = found
        rel = self._rel(ref["path"], label, sub)
        if rel is None:
            return None
        real = Path(os.path.realpath(root / rel))
        if real != root and root not in real.parents:
            self.rep.fail("OUT_OF_SCOPE", f"{label} {sid}:{rel} 经符号链接解析到授权根之外，拒读")
            return None
        try:
            mode = os.stat(real).st_mode
        except FileNotFoundError:
            self.rep.miss("SOURCE_MISSING", f"{label} {sid}:{rel} 不存在或未恢复")
            return None
        except OSError as exc:
            self.rep.miss("READ_ERROR", f"{label} {sid}:{rel} 无法访问：{exc.__class__.__name__}")
            return None
        if want_dir and not stat.S_ISDIR(mode) or not want_dir and not stat.S_ISREG(mode):
            self.rep.fail("NOT_REGULAR", f"{label} {sid}:{rel} 不是{'目录' if want_dir else '普通文件'}，拒读")
            return None
        return sid, root, rel, real

    def read(self, ref, label, base=None):
        """Bytes of a validated ref after sha256 check, with its location; (None, None) on failure."""
        if "commit" in ref:
            data, where = self._read_git(ref, label)
        else:
            where = self.locate(ref, label, base)
            data = None if where is None else self._read_file(where, label)
        if data is None:
            return None, None
        actual = sha256(data)
        if actual != ref["sha256"]:
            self.rep.fail("HASH_MISMATCH", f"{label} {describe(where)} 实际 sha256 {actual} ≠ 声明 {ref['sha256']}")
            return None, None
        return data, where

    def read_plain(self, rel, label):
        """Fixed study file without declared hash (protocol.json / runs.json)."""
        where = self.locate({"path": rel}, label)
        return (None, None) if where is None else (self._read_file(where, label), where)

    def _read_file(self, where, label):
        sid, _, rel, real = where
        if real not in self.cache:
            try:
                fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as fh:
                    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                        self.rep.fail("NOT_REGULAR", f"{label} {sid}:{rel} 不是普通文件，拒读")
                        return None
                    self.cache[real] = fh.read()
            except OSError as exc:
                self.rep.miss("READ_ERROR", f"{label} {sid}:{rel} 读取失败：{exc.__class__.__name__}")
                return None
            self.rep.sources.append(f"{sid}:{rel} sha256={sha256(self.cache[real])}")
        return self.cache[real]

    def _read_git(self, ref, label):
        found = self._root(ref, label, self.study)
        if found is None:
            return None, None
        sid, root, _ = found
        rel = self._rel(ref["path"], label)
        if rel is None:
            return None, None
        commit = ref["commit"]
        key = (sid, commit, rel)
        if key in self.cache:
            return self.cache[key], (sid, root, rel, None, commit)
        top = git(root, "rev-parse", "--show-toplevel")
        if top is None or Path(os.path.realpath(top.decode().strip())) != root:
            self.rep.miss("SOURCE_NOT_REPO", f"{label} 来源 {sid} 的授权根不是 Git 仓根")
            return None, None
        if (git(root, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}") or b"").strip().decode() != commit:
            self.rep.miss("SOURCE_MISSING", f"{label} 提交 {commit} 不在来源 {sid} 中")
            return None, None
        listing = git(root, "ls-tree", "-z", "--full-tree", commit, "--", rel)
        entries = [e for e in (listing or b"").split(b"\0") if e]
        exact = [e for e in entries if e.split(b"\t", 1)[-1].decode("utf-8", "replace") == rel]
        if len(exact) != 1:
            self.rep.miss("SOURCE_MISSING", f"{label} {sid}:{rel}@{commit} 无唯一字面树条目")
            return None, None
        mode, kind, oid = exact[0].split(b"\t", 1)[0].split(b" ")
        if mode == b"120000" or kind != b"blob":
            self.rep.fail("OUT_OF_SCOPE", f"{label} {sid}:{rel}@{commit} 是符号链接或非文件对象，拒读")
            return None, None
        data = git(root, "cat-file", "blob", oid.decode())
        if data is None:
            self.rep.miss("SOURCE_MISSING", f"{label} {sid}:{rel}@{commit} 对象不可读（不触发懒加载）")
            return None, None
        self.cache[key] = data
        self.rep.sources.append(f"{sid}:{rel}@{commit} sha256={sha256(data)}")
        return data, (sid, root, rel, None, commit)

    def commit_time(self, where):
        if where is None or len(where) < 5:
            return None
        out = git(where[1], "log", "-1", "--format=%ct", where[4])
        return datetime.fromtimestamp(int(out), timezone.utc) if out and out.strip().isdigit() else None


def describe(where):
    if where is None:
        return "?"
    return f"{where[0]}:{where[2]}" + (f"@{where[4]}" if len(where) > 4 else "")


# ---------------------------------------------------------------- e73 Store


class Store:
    """Read-only parse of an e73 records.json; objects read through the Reader with hash checks."""

    def __init__(self, rd, sid, rel_dir, records, label):
        self.rd, self.sid, self.dir, self.label = rd, sid, rel_dir, label
        t = records.get("tables") if isinstance(records, dict) else None
        self.ok = isinstance(t, dict) and records.get("schema_version") == 1 and isinstance(t.get("runs"), list)
        t = t if self.ok else {}

        def rows(name):
            return [r for r in t.get(name, []) if isinstance(r, dict)] if isinstance(t.get(name, []), list) else []

        self.runs = {}
        for r in rows("runs"):
            if isinstance(r.get("id"), str):
                if r["id"] in self.runs:
                    self.ok = False
                self.runs[r["id"]] = r
        self.roles = {j.get("id"): j.get("role") for j in rows("jobs")}
        self.launches = rows("native_launches")
        self.threads = {(x.get("job"), x.get("attempt")): x.get("native_thread_id") for x in rows("threads")}
        self.inputs = {x.get("sha") for x in rows("inputs")}
        self.artifacts = rows("artifacts")
        self.known = {x.get("sha") for x in rows("objects")} | {a.get("sha") for a in self.artifacts}
        art = {a.get("ref"): (a.get("sha"), a.get("kind")) for a in self.artifacts}
        self.outputs = {}
        for x in rows("in_run_images"):
            self.outputs.setdefault((x.get("job"), x.get("attempt")), set()).add(x.get("sha256"))
        refs = [((r.get("job"), r.get("attempt")), ref) for r in self.runs.values()
                for ref in (r.get("outputs") if isinstance(r.get("outputs"), list) else [])]
        refs += [((x.get("job"), x.get("attempt")), x.get("ref")) for x in rows("job_outputs")]
        for key, ref in refs:
            sha, kind = art.get(ref, (None, None))
            if sha and kind not in BOOKKEEPING:
                self.outputs.setdefault(key, set()).add(sha)
        self._records = self._summaries = None

    def _obj(self, sha):
        if not (isinstance(sha, str) and HEX64.match(sha)):
            return None
        ref = {"path": f"{self.dir}/objects/{sha}", "sha256": sha}
        if self.sid != "study":
            ref["source_id"] = self.sid
        data, _ = self.rd.read(ref, f"{self.label} 对象 {sha[:12]}")
        if data is None:
            return None
        try:
            value = parse_json(data, f"{self.label} 对象 {sha[:12]}")
        except Bad:
            return None
        return value if isinstance(value, dict) else None

    def _index(self):
        if self._records is not None:
            return
        self._records, self._summaries = {}, {}
        for a in self.artifacts:
            kind = a.get("kind")
            if kind in ("native_run_record", "native_run_final_record"):
                d = self._obj(a.get("sha"))
                if d is not None:
                    key = (d.get("pid"), d.get("started_at"))
                    if kind == "native_run_final_record" or key not in self._records:
                        self._records[key] = d
            elif kind == "native_run_summary":
                d = self._obj(a.get("sha"))
                if d is not None and isinstance(d.get("native_thread_id"), str):
                    self._summaries.setdefault(d["native_thread_id"], []).append(d)

    def native(self, run):
        """(launch, record, summary, thread) for one run; missing or ambiguous parts are None."""
        self._index()
        launch = None
        start = parse_time(run.get("started_at"))
        if isinstance(run.get("pid"), int) and start is not None:
            hits = [x for x in self.launches if x.get("pid") == run["pid"] and parse_time(x.get("started_at"))
                    and abs((parse_time(x["started_at"]) - start).total_seconds()) < 2]
            launch = hits[0] if len(hits) == 1 else None
        record = self._records.get((launch.get("pid"), launch.get("started_at"))) if launch else None
        thread = self.threads.get((run.get("job"), run.get("attempt")))
        sums = self._summaries.get(thread, []) if isinstance(thread, str) else []
        return launch, record, sums[0] if len(sums) == 1 else None, thread if isinstance(thread, str) else None


# ---------------------------------------------------------------- study loading


def validate_protocol(p):
    obj(p, "protocol.json", ("schema_version", "study_id", "question", "cases", "unit_endpoint", "eval_commit",
                             "contract_id", "common", "arms", "comparison", "resources", "judgement",
                             "source_scope", "required_evidence"))
    if p["schema_version"] != 1:
        raise Bad("SCHEMA", "protocol.json schema_version 必须为 1")
    for k in ("study_id", "question", "unit_endpoint"):
        text(p[k], k)
    if not (isinstance(p["eval_commit"], str) and HEX40.match(p["eval_commit"])):
        raise Bad("FLOATING_REF", "eval_commit 必须是 40 位完整提交")
    if not re.search(r"[0-9a-f]{64}", text(p["contract_id"], "contract_id")):
        raise Bad("REF_FORMAT", "contract_id 必须含完整实施契约的 sha256")
    if p.get("timing", "prospective") not in ("prospective", "retrospective"):
        raise Bad("SCHEMA", "timing 只能是 prospective 或 retrospective")
    for i, c in enumerate(lst(p["cases"], "cases")):
        ref_shape(c, f"cases[{i}]")
        if "use" in c:
            text(c["use"], f"cases[{i}].use")
    common = obj(p["common"], "common", ("core_refs",))
    for i, r in enumerate(lst(common["core_refs"], "common.core_refs")):
        ref_shape(r, f"common.core_refs[{i}]", need_id=True)
    if common.get("model") is not None:
        text(common["model"], "common.model")
    arms = lst(p["arms"], "arms", nonempty=True)
    ids = []
    for i, a in enumerate(arms):
        obj(a, f"arms[{i}]", ("id", "environment", "input_ids", "entry_ref"))
        ids.append(text(a["id"], f"arms[{i}].id"))
        text(a["environment"], f"arms[{i}].environment")
        strs(a["input_ids"], f"arms[{i}].input_ids", nonempty=True)
        ref_shape(a["entry_ref"], f"arms[{i}].entry_ref")
        for j, r in enumerate(lst(a.get("core_refs", []), f"arms[{i}].core_refs")):
            ref_shape(r, f"arms[{i}].core_refs[{j}]", need_id=True)
        sc = a.get("system_commit")
        if sc is not None and not (isinstance(sc, str) and HEX40.match(sc)):
            raise Bad("FLOATING_REF", f"arms[{i}].system_commit 必须为 null 或 40 位完整提交")
        if a.get("model") is not None:
            text(a["model"], f"arms[{i}].model")
    if len(set(ids)) != len(ids):
        raise Bad("SCHEMA", "arms id 重复")
    cmp_ = obj(p["comparison"], "comparison", ("arm_ids", "treatment", "byte_equal", "human_checks",
                                               "known_limitations"))
    strs(cmp_["arm_ids"], "comparison.arm_ids", nonempty=True)
    if set(cmp_["arm_ids"]) - set(ids):
        raise Bad("SCHEMA", f"comparison.arm_ids 含未定义臂 {sorted(set(cmp_['arm_ids']) - set(ids))}")
    text(cmp_["treatment"], "comparison.treatment")
    for k in ("byte_equal", "human_checks", "known_limitations"):
        strs(cmp_[k], f"comparison.{k}")
    res = obj(p["resources"], "resources", ("authority_ref", "limits", "stop_and_enforcement"))
    ref_shape(res["authority_ref"], "resources.authority_ref")
    text(res["stop_and_enforcement"], "resources.stop_and_enforcement")
    for i, lim in enumerate(lst(res["limits"], "resources.limits", nonempty=True)):
        obj(lim, f"resources.limits[{i}]", ("scope", "metric", "unit"))
        if lim["scope"] not in ("per_arm", "total"):
            raise Bad("SCHEMA", f"resources.limits[{i}].scope 必须是 per_arm 或 total")
        text(lim["metric"], f"resources.limits[{i}].metric")
        text(lim["unit"], f"resources.limits[{i}].unit")
        if lim.get("value") is None:
            text(lim.get("unknown_reason"), f"resources.limits[{i}].unknown_reason")
        else:
            number(lim["value"], f"resources.limits[{i}].value")
    jd = obj(p["judgement"], "judgement", ("minimum_usable", "worthwhile_gain", "unacceptable_loss",
                                           "unresolved_rule", "method_id", "method_ref", "required_judgements"))
    for k in ("minimum_usable", "worthwhile_gain", "unacceptable_loss", "unresolved_rule", "method_id"):
        text(jd[k], f"judgement.{k}")
    ref_shape(jd["method_ref"], "judgement.method_ref")
    strs(jd["required_judgements"], "judgement.required_judgements")
    for i, s in enumerate(lst(p["source_scope"], "source_scope")):
        obj(s, f"source_scope[{i}]", ("source_id", "path", "kind"))
        text(s["source_id"], f"source_scope[{i}].source_id")
        text(s["path"], f"source_scope[{i}].path")
        text(s["kind"], f"source_scope[{i}].kind")
        if "roles" in s:
            strs(s["roles"], f"source_scope[{i}].roles", nonempty=True)
    kinds = strs(p["required_evidence"], "required_evidence", nonempty=True)
    unknown = [k for k in kinds if k not in EVIDENCE_KINDS]
    if unknown:
        raise Bad("EVIDENCE_KIND", f"required_evidence 含非机器种类 {unknown}；允许 {list(EVIDENCE_KINDS)}")


def validate_runs(r, label):
    obj(r, label, ("schema_version", "study_id", "protocol_ref", "freeze_evidence", "executions",
                   "reused_executions"))
    if r["schema_version"] != 1:
        raise Bad("SCHEMA", f"{label} schema_version 必须为 1")
    text(r["study_id"], f"{label}.study_id")
    pref = ref_shape(r["protocol_ref"], f"{label}.protocol_ref")
    if pref["path"] != "protocol.json" or "source_id" in pref or "commit" in pref:
        raise Bad("IDENTITY_MISMATCH", f"{label}.protocol_ref 必须是同目录 protocol.json 的研究内引用")
    for i, f in enumerate(lst(r["freeze_evidence"], f"{label}.freeze_evidence")):
        ref_shape(f, f"{label}.freeze_evidence[{i}]")
    ids = []
    for i, ex in enumerate(lst(r["executions"], f"{label}.executions")):
        lab = f"{label}.executions[{i}]"
        obj(ex, lab, ("execution_id", "arm_ids", "source_refs", "provided_refs", "receipt_refs", "cost_scope",
                      "cost_unknown", "intervention_refs"))
        ids.append(text(ex["execution_id"], f"{lab}.execution_id"))
        strs(ex["arm_ids"], f"{lab}.arm_ids", nonempty=True)
        if "store_ref" in ex:
            ref_shape(ex["store_ref"], f"{lab}.store_ref")
            if not ex["store_ref"]["path"].endswith("records.json"):
                raise Bad("SCHEMA", f"{lab}.store_ref 必须指向 e73 records.json")
            strs(ex.get("runs"), f"{lab}.runs", nonempty=True)
        elif "runs" in ex:
            raise Bad("SCHEMA", f"{lab}.runs 需要 store_ref")
        for j, s in enumerate(lst(ex["source_refs"], f"{lab}.source_refs")):
            ref_shape(s, f"{lab}.source_refs[{j}]", need_id=True)
            if s["id"] not in ("launch", "session", "outcome", "deliverable"):
                raise Bad("EVIDENCE_KIND", f"{lab}.source_refs[{j}].id 必须是 launch/session/outcome/deliverable")
        if ex.get("outcome_ref") is not None:
            ref_shape(ex["outcome_ref"], f"{lab}.outcome_ref")
        for k in ("provided_refs", "receipt_refs"):
            for j, s in enumerate(lst(ex[k], f"{lab}.{k}")):
                ref_shape(s, f"{lab}.{k}[{j}]", need_id=True)
        for j, c in enumerate(lst(ex["cost_scope"], f"{lab}.cost_scope")):
            obj(c, f"{lab}.cost_scope[{j}]", ("metric", "unit", "aggregation", "source_id", "source_ref"))
            for k in ("metric", "unit", "source_id"):
                text(c[k], f"{lab}.cost_scope[{j}].{k}")
            if c["aggregation"] not in ("incremental", "cumulative"):
                raise Bad("COST_FORMAT", f"{lab}.cost_scope[{j}].aggregation 必须为 incremental 或 cumulative")
            ref_shape(c["source_ref"], f"{lab}.cost_scope[{j}].source_ref")
            if "value" in c:
                number(c["value"], f"{lab}.cost_scope[{j}].value")
        strs(ex["cost_unknown"], f"{lab}.cost_unknown")
        for j, s in enumerate(lst(ex["intervention_refs"], f"{lab}.intervention_refs")):
            ref_shape(s, f"{lab}.intervention_refs[{j}]")
        if "observed_fields" in ex:
            obj(ex["observed_fields"], f"{lab}.observed_fields")
    if len(set(ids)) != len(ids):
        raise Bad("SCHEMA", f"{label} execution_id 重复")
    for i, u in enumerate(lst(r["reused_executions"], f"{label}.reused_executions")):
        obj(u, f"{label}.reused_executions[{i}]", ("runs_ref", "execution_id", "arm_ids"))
        ref_shape(u["runs_ref"], f"{label}.reused_executions[{i}].runs_ref")
        text(u["execution_id"], f"{label}.reused_executions[{i}].execution_id")
        strs(u["arm_ids"], f"{label}.reused_executions[{i}].arm_ids", nonempty=True)


class Study:
    """A loaded study (main or reuse origin) with its frozen facts."""

    def __init__(self, base, protocol, runs, pbytes):
        self.base, self.protocol, self.runs, self.pbytes = base, protocol, runs, pbytes
        self.arms, self.scopes, self.cases = {}, {}, []
        self.freeze_time = None
        self.freeze_ok = False


def load_study(rep, rd, base, label, deep):
    """Parse and verify protocol/runs at base; raises Bad for malformed input."""
    pdata = _plain(rd, base, "protocol.json", label)
    rdata = _plain(rd, base, "runs.json", label)
    if pdata is None or rdata is None:
        return None
    protocol = parse_json(pdata, f"{label}protocol.json")
    runs = parse_json(rdata, f"{label}runs.json")
    validate_protocol(protocol)
    validate_runs(runs, f"{label}runs.json")
    st = Study(base, protocol, runs, pdata)
    if runs["study_id"] != protocol["study_id"]:
        rep.fail("IDENTITY_MISMATCH", f"{label}runs.json study_id 与协议不一致")
    if runs["protocol_ref"]["sha256"] != sha256(pdata):
        rep.fail("PROTOCOL_CHANGED", f"{label}protocol.json 当前 sha256 {sha256(pdata)} ≠ 冻结 protocol_ref "
                                     f"{runs['protocol_ref']['sha256']}")
    else:
        rep.ok(f"{label}协议字节身份 sha256={sha256(pdata)} 与 protocol_ref 一致")
    check_freeze(rep, rd, st, label)
    if not deep:
        return st
    scan_placeholders(rep, protocol, f"{label}protocol.json")
    check_eval_commit(rep, protocol["eval_commit"])
    check_materials(rep, rd, st)
    st.scopes = parse_scopes(rep, rd, protocol["source_scope"], base, "")
    if protocol.get("timing") == "retrospective":
        rep.ask("回溯协议：执行早于协议，结果不能支撑事前比较、未见迁移或因果结论")
    return st


def _plain(rd, base, name, label):
    sid, root, sub = base
    if sid == "study":
        return rd.read_plain(name, f"{label}{name}")[0]
    where = rd.locate({"path": os.path.join(sub, name), "source_id": sid}, f"{label}{name}")
    return None if where is None else rd._read_file(where, f"{label}{name}")


def check_freeze(rep, rd, st, label):
    if not st.runs["freeze_evidence"]:
        rep.miss("FREEZE_MISSING", f"{label}runs.json 未登记 freeze_evidence；协议哈希不能单独证明事前冻结")
        return
    for i, ref in enumerate(st.runs["freeze_evidence"]):
        lab = f"{label}freeze_evidence[{i}]"
        data, where = rd.read(ref, lab, st.base)
        if data is None:
            continue
        when = rd.commit_time(where)
        if when is None:
            rep.ask(f"{lab} {describe(where)} 不是 Git 提交凭据：不能机器证明冻结时点，需人工核交接/启动记录")
        elif data != st.pbytes:
            rep.fail("PROTOCOL_CHANGED", f"{lab} 提交 {where[4]} 中的协议字节与当前 protocol.json 不同")
        else:
            st.freeze_ok = True
            st.freeze_time = when if st.freeze_time is None else min(st.freeze_time, when)
            rep.ok(f"{lab} 当前协议字节存在于提交 {where[4]}（提交方自报时间 {when.isoformat()}）")
    if not st.freeze_ok:
        rep.miss("FREEZE_UNPROVEN", f"{label}没有包含当前协议字节的 Git 冻结提交；任意文本不能证明冻结")


def check_eval_commit(rep, commit):
    bound = git(TOOL_REPO, "cat-file", "blob", f"{commit}:{TOOL_PATH}")
    if bound is None:
        rep.miss("EVAL_COMMIT", f"eval_commit {commit} 不在本 EVAL 仓或不含 {TOOL_PATH}")
    elif bound != Path(__file__).read_bytes():
        rep.fail("EVAL_COMMIT_MISMATCH", f"运行中的检查器字节不同于 eval_commit {commit} 的 {TOOL_PATH}")
    else:
        rep.ok(f"运行中的检查器与 eval_commit {commit} 字节一致")


def check_materials(rep, rd, st):
    p = st.protocol
    case_mats, unread, blind = {}, set(), False
    for i, cref in enumerate(p["cases"]):
        label = f"cases[{i}]"
        data, _ = rd.read(cref, label, st.base)
        if data is None:
            blind = True       # unread case: its ID set is unknown, so absent IDs cannot be asserted
            continue
        case = parse_json(data, label)
        obj(case, label, ("schema_version", "case_id", "reveals", "use", "readiness", "supported_uses",
                          "task_ref", "input_refs", "exposure", "limitations", "access_note"))
        cid = text(case["case_id"], f"{label}.case_id")
        text(case["reveals"], f"{cid}.reveals")
        if case["use"] not in USES:
            raise Bad("SCHEMA", f"{cid}.use 必须是 {USES} 之一")
        if case["readiness"] not in ("READY", "SOURCE_ONLY"):
            raise Bad("SCHEMA", f"{cid}.readiness 必须是 READY 或 SOURCE_ONLY")
        uses = strs(case["supported_uses"], f"{cid}.supported_uses")
        obj(case["exposure"], f"{cid}.exposure", ("scope", "facts"))
        strs(case["limitations"], f"{cid}.limitations")
        refs = [ref_shape(case["task_ref"], f"{cid}.task_ref", need_id=True)]
        refs += [ref_shape(r, f"{cid}.input_refs[{j}]", need_id=True) for j, r in enumerate(lst(case["input_refs"], f"{cid}.input_refs"))]
        scan_placeholders(rep, case, label)
        st.cases.append((cid, case["readiness"]))
        if case["readiness"] == "SOURCE_ONLY":
            rep.miss("ASSET_NOT_READY", f"{cid} 是 SOURCE_ONLY，原件未恢复，依赖它的研究不能就绪")
        else:
            if not uses:
                raise Bad("SCHEMA", f"{cid} 为 READY 但 supported_uses 为空")
            want = cref.get("use")
            if want is None:
                rep.miss("ASSET_USE_UNBOUND", f"{cid} 协议未声明使用的就绪用途，无法核 READY 范围 {uses}")
            elif want not in uses:
                rep.fail("ASSET_SCOPE", f"{cid} 就绪范围 {uses} 不覆盖本研究用途 {want}")
            if not case["input_refs"]:
                rep.ask(f"{cid} input_refs 为空：需确认确无附加材料，而非缺件")
        good = 0
        for r in refs:
            if rd.read(r, f"{cid} 材料 {r['id']}", st.base)[0] is not None:
                case_mats.setdefault(r["id"], []).append(r["sha256"])
                good += 1
            else:
                unread.add(r["id"])    # reader already reported missing (NOT_VERIFIED) or conflict (FAIL)
        if case["readiness"] == "READY" and good == len(refs):
            rep.ok(f"{cid} 全部 {good} 件材料按声明哈希回读")
            rep.ask(f"{cid} 来源真实性、完整关系与允许用途须独立打开原件核对（E-2），机器只证字节身份")
    common = p["common"]
    for r in common["core_refs"]:
        rd.read(r, f"common.core_refs {r['id']}", st.base)
    for arm in p["arms"]:
        aid = arm["id"]
        for r in arm.get("core_refs", []):
            rd.read(r, f"{aid}.core_refs {r['id']}", st.base)
        visible = {}
        for r in common["core_refs"] + arm.get("core_refs", []):
            visible.setdefault(r["id"], []).append(r["sha256"])
        for mid, shas in case_mats.items():
            visible.setdefault(mid, []).extend(shas)
        chosen = {}
        for mid in arm["input_ids"]:
            shas = visible.get(mid, [])
            if not shas and (mid in unread or blind):
                rep.miss("INPUT_UNVERIFIED", f"臂 {aid} input_id {mid} 的声明或原件未能回读，该臂输入约束不可核")
            elif not shas:
                rep.fail("INPUT_UNRESOLVED", f"臂 {aid} input_id {mid} 无法解析到任何已回读引用")
            elif len(shas) > 1:
                rep.fail("INPUT_AMBIGUOUS", f"臂 {aid} input_id {mid} 在可见引用中出现 {len(shas)} 次，ID 必须唯一")
            else:
                chosen[mid] = shas[0]
        rd.read(arm["entry_ref"], f"{aid}.entry_ref", st.base)
        st.arms[aid] = {"inputs": chosen, "system_commit": arm.get("system_commit"),
                        "model": arm.get("model", common.get("model")), "environment": arm["environment"]}
    cmp_ = p["comparison"]
    for mid in cmp_["byte_equal"]:
        shas = {aid: st.arms[aid]["inputs"].get(mid) for aid in cmp_["arm_ids"]}
        if None in shas.values() and (mid in unread or blind):
            rep.miss("BYTE_EQUAL_UNVERIFIED", f"byte_equal {mid} 的声明或原件未能回读，字节相等不可核")
        elif None in shas.values():
            rep.fail("BYTE_EQUAL", f"byte_equal {mid} 未在全部比较臂的 input_ids 中解析")
        elif len(set(shas.values())) != 1:
            rep.fail("BYTE_EQUAL", f"byte_equal {mid} 在各臂解析到不同字节 {shas}")
        else:
            rep.ok(f"byte_equal {mid} 在 {cmp_['arm_ids']} 中解析到同一 sha256")
    if p.get("timing") == "retrospective" and len(cmp_["arm_ids"]) > 1:
        rep.fail("RETRO_COMPARISON", "回溯协议不能把既有单边运行事后拼成比较")
    for c in cmp_["human_checks"]:
        rep.ask(f"比较人工核验：{c}")
    for item in ("model", "reasoning_effort", "generator", "tool_opportunities"):
        if common.get(item) is not None:
            rep.ask(f"common.{item} 仅为协议文字；可解析来源由证据阶段对照，其余须人工核验")
    res = p["resources"]
    rd.read(res["authority_ref"], "resources.authority_ref", st.base)
    for lim in res["limits"]:
        if lim.get("value") is None:
            rep.ask(f"预算 {lim['scope']}/{lim['metric']} 不可观察，不能作为硬限额：{lim['unknown_reason']}")
        elif lim["metric"] in LIMIT_UNITS and lim["unit"] != LIMIT_UNITS[lim["metric"]]:
            rep.fail("LIMIT_UNIT", f"预算 {lim['metric']} 单位必须为 {LIMIT_UNITS[lim['metric']]}，不是 {lim['unit']}")
    rd.read(p["judgement"]["method_ref"], "judgement.method_ref", st.base)
    for j in p["judgement"]["required_judgements"]:
        rep.ask(f"必要专业/用户判断：{j}")


# ---------------------------------------------------------------- evidence phase


def arm_conflicts(arms, arm_ids):
    """Observable conditions that differ between arms one actual execution is claimed for."""
    cfg = [arms[a] for a in arm_ids if a in arms]
    diffs = []
    for key in ("environment", "system_commit", "model"):
        vals = {c.get(key) for c in cfg if c.get(key) is not None}
        if len(vals) > 1:
            diffs.append(f"{key}={sorted(vals)}")
    shared = set.intersection(*(set(c["inputs"]) for c in cfg)) if cfg else set()
    for mid in sorted(shared):
        if len({c["inputs"][mid] for c in cfg}) > 1:
            diffs.append(f"材料 {mid} 字节不同")
    return diffs


class Ledger:
    """Real execution identities claimed so far (own executions and legal reuse)."""

    def __init__(self):
        self.runs, self.threads, self.jobs, self.costs = {}, {}, {}, {}
        self.named = set()     # (source, workspace, run id) named by any index entry, qualified or not

    def claim(self, rep, owner, store, run, thread):
        rid, job = (store.phys, run["id"]), (store.phys, run.get("job"))  # identities are per physical Store
        for table, key, what in ((self.runs, rid, "实际运行"), (self.threads, thread, "原生会话"),
                                 (self.jobs, job, "job 的 attempt")):
            if key is None or key == (store.phys, None):
                continue
            if key in table and table[key] != owner:
                shown = key if what == "原生会话" else key[1]
                rep.fail("DUPLICATE_EXECUTION", f"{what} {shown} 同时登记于 "
                                                f"{table[key]} 与 {owner}，不能计为独立执行")
            table[key] = owner


def scope_store(rep, rd, st, key, stores, label):
    """Single entry to a frozen scope's authoritative Store: exact <scope>/records.json, no link, parsed once."""
    if key in stores:
        return stores[key]
    rel = os.path.normpath(os.path.join(key[1], "records.json"))
    # Scope keys are relative to the source root (or the study root), never to an origin study's subdirectory.
    ref = {"source_id": key[0], "path": rel} if key[0] in rd.sources else {"path": rel}
    where = rd.locate(ref, label)
    if where is None:
        return None
    if where[3] != where[1] / where[2]:
        rep.fail("STORE_NOT_AUTHORITATIVE", f"{label} {key[0]}:{rel} 经链接解析到其他文件，不能代表正式 Store")
        return None
    data = rd._read_file(where, label)
    store = None if data is None else load_store(rep, rd, key, data, stores)
    if store is not None:
        store.phys = where[3]    # alias-independent identity of the authoritative file
    return store


def bind_store(rep, rd, st, ex, label, stores):
    """The execution index may only name the authoritative Store of a frozen scope, by identical bytes."""
    ref = ex["store_ref"]
    if "commit" in ref:
        rep.fail("STORE_COMMIT_UNSUPPORTED", f"{label}.store_ref 声明了 commit；本版正式 Store 只认冻结工作区当前 records.json，不能按当前字节冒充提交版本")
        return None
    found = rd._root(ref, f"{label}.store_ref", st.base)
    rel = None if found is None else rd._rel(ref["path"], f"{label}.store_ref", found[2])
    if rel is None:
        return None
    key = (found[0], os.path.dirname(rel) or ".")
    if key not in st.scopes:
        rep.fail("SCOPE_ESCAPE", f"{label}.store_ref {key[0]}:{key[1]} 不在冻结协议 source_scope 内（错误工作区或臂）")
        return None
    if os.path.basename(rel) != "records.json":
        rep.fail("STORE_NOT_AUTHORITATIVE", f"{label}.store_ref {key[0]}:{rel} 不是冻结工作区的正式 records.json"
                 "（旧副本不能代表正式 Store）")
        return None
    store = scope_store(rep, rd, st, key, stores, f"{label}.store_ref")
    if store is not None and store.sha != ref["sha256"]:
        rep.fail("HASH_MISMATCH", f"{label}.store_ref 正式 Store 实际 sha256 {store.sha} ≠ 声明 {ref['sha256']}")
        return None
    return store


def load_store(rep, rd, key, data, stores):
    """Parse the authoritative <scope>/records.json bytes into stores[key]; None if unsupported."""
    name = f"{key[0]}:{key[1]}/records.json"
    try:
        records = parse_json(data, name)
    except Bad as exc:
        rep.miss("FORMAT_UNSUPPORTED", str(exc))
        return None
    store = Store(rd, key[0], key[1], records, f"{key[0]}:{key[1]}")
    if not store.ok:
        rep.miss("FORMAT_UNSUPPORTED", f"{name} 不是本版支持的 e73 schema_version 1（或 run id 重复）")
        return None
    store.sha = sha256(data)
    stores[key] = store
    return store


def eligible(store, scope, run):
    """Frozen role qualification shared by registration and omission scans: True, False or None (role unknown)."""
    roles = scope.get("roles")
    if roles is None:
        return True
    role = store.roles.get(run.get("job"))
    return None if role is None else role in roles


def parse_scopes(rep, rd, items, base, label):
    """Frozen e73 scopes keyed by (source, path); a repeated logical or physical Store is a conflict."""
    scopes, phys = {}, {}
    for i, s in enumerate(items):
        lab = f"{label}source_scope[{i}]"
        if s["kind"] != "e73_store":
            rep.miss("SCOPE_UNSUPPORTED", f"{lab} 类型 {s['kind']!r} 本版不能机器枚举；人工入口：按该来源原件反向对账全部执行")
            continue
        found = rd._root(s, lab, base)
        rel = rd._rel(s["path"], lab)
        if not (found and rel):
            continue
        key = (found[0], rel)
        where = scope_records(rd, key)
        if key in scopes or where in phys:
            rep.fail("SCOPE_DUPLICATE", f"{lab} 与 {phys.get(where, key)} 指向同一权威 Store，冻结范围及角色边界不唯一")
            continue
        scopes[key], phys[where] = s, key
    return scopes


def scope_records(rd, key):
    """Physical authoritative records.json of a scope key, independent of the source_id alias used."""
    root = rd.sources.get(key[0], rd.study[1])
    return Path(os.path.realpath(root / key[1] / "records.json"))


def current_scope_admits(rep, rd, st, rows, label):
    """A reused run must also qualify under every current frozen scope naming the same physical Store."""
    store = rows[0][0]
    phys = scope_records(rd, (store.sid, store.dir))
    for key, scope in st.scopes.items():
        if scope_records(rd, key) != phys:
            continue
        for _, run, _ in rows:
            ok = eligible(store, scope, run)
            if ok is False:
                rep.fail("ROLE_EXCLUDED", f"{label} 原运行 {run['id']} 角色 {store.roles.get(run.get('job'))} "
                         f"不在本研究冻结 scope {key[0]}:{key[1]} 的 roles {scope['roles']} 内，不能复用")
                return False
            if ok is None:
                rep.miss("ROLE_UNKNOWN", f"{label} 原运行 {run['id']} 无角色来源，本研究冻结 scope {key[0]}:{key[1]} 资格不可核")
                return False
    return True


def execution_runs(rep, rd, st, ex, label, stores, ledger, owner):
    """Resolve and claim the runs of one execution; returns [(store, run, native)]."""
    if "store_ref" not in ex:
        return []
    store = bind_store(rep, rd, st, ex, label, stores)
    if store is None:
        return []
    scope = st.scopes[(store.sid, store.dir)]
    out = []
    for run_id in ex["runs"]:
        run = store.runs.get(run_id)
        if run is None:
            rep.fail("IDENTITY_MISMATCH", f"{label} 登记的运行 {run_id} 不在 {store.label}")
            continue
        ledger.named.add((store.phys, run_id))
        ok = eligible(store, scope, run)
        if ok is False:
            role = store.roles.get(run.get("job"))
            rep.fail("ROLE_EXCLUDED", f"{label} 运行 {run_id} 角色 {role} 不在冻结 roles {scope['roles']} 内，不能作本研究证据")
            continue
        if ok is None:
            rep.miss("ROLE_UNKNOWN", f"{label} 运行 {run_id} 的 job 无角色来源，冻结 roles {scope['roles']} 资格不可核")
            continue
        native = store.native(run)
        ledger.claim(rep, owner, store, run, native[3])
        out.append((store, run, native))
    return out


def check_evidence(rep, rd, st):
    p, runs = st.protocol, st.runs
    kinds = set(p["required_evidence"])
    if not runs["executions"] and not runs["reused_executions"]:
        rep.miss("NO_EXECUTION", "runs.json 没有实际执行或合法复用；协议通过不代表运行已发生")
        check_completeness(rep, rd, st, {}, Ledger())     # real attempts in frozen scopes are omissions, not absence
        return
    for cid, readiness in st.cases:
        if readiness == "SOURCE_ONLY":
            rep.fail("ASSET_NOT_READY", f"已有运行使用了 SOURCE_ONLY 资产 {cid}")
    stores, ledger, covered, starts, spend = {}, Ledger(), set(), [], []
    for i, ex in enumerate(runs["executions"]):
        eid = ex["execution_id"]
        label = f"executions[{i}]({eid})"
        for aid in ex["arm_ids"]:
            if aid not in st.arms:
                rep.fail("SCHEMA", f"{label} 引用未定义臂 {aid}")
        diffs = arm_conflicts(st.arms, ex["arm_ids"])
        if diffs:
            rep.fail("ARM_CONFLICT", f"{label} 同一实际执行登记到条件互斥的臂 {ex['arm_ids']}：{diffs}")
        rows = execution_runs(rep, rd, st, ex, label, stores, ledger, eid)
        covered.update(ex["arm_ids"])
        check_runs(rep, st, eid, ex["arm_ids"], rows, kinds, starts)
        spend.append((ex["arm_ids"], check_execution(rep, rd, st, eid, ex, rows, kinds, ledger)))
    reused = {}
    for i, item in enumerate(runs["reused_executions"]):
        owner = check_reuse(rep, rd, st, item, f"reused_executions[{i}]", stores, ledger, set(reused))
        if owner:
            covered.update(item["arm_ids"])
            reused.setdefault(owner, []).extend(item["arm_ids"])
    for owner, arm_ids in reused.items():
        diffs = arm_conflicts(st.arms, sorted(set(arm_ids)))
        if diffs:
            rep.fail("ARM_CONFLICT", f"复用执行 {owner} 被映射到条件互斥的臂 {sorted(set(arm_ids))}：{diffs}")
    for aid in p["comparison"]["arm_ids"]:
        if aid not in covered:
            rep.miss("ARM_NOT_RUN", f"比较臂 {aid} 没有任何实际执行或合法复用")
    check_completeness(rep, rd, st, stores, ledger)
    check_budget(rep, st, spend)
    check_freeze_order(rep, st, starts)


def check_execution(rep, rd, st, eid, ex, rows, kinds, ledger, cost=True):
    """Evidence obligations shared by direct and reused executions (runs are checked by check_runs)."""
    check_inputs(rep, rd, st, eid, ex, rows, kinds)
    check_outputs(rep, rd, st, eid, ex, rows, kinds)
    actuals = check_cost(rep, rd, st, eid, ex, rows, kinds, ledger) if cost else {}
    for j, ref in enumerate(ex["intervention_refs"]):
        rd.read(ref, f"{eid}.intervention_refs[{j}]", st.base)
    if "intervention" in kinds:
        rep.ask(f"{eid} 介入记录本版不解析：须对照宿主/构建记录人工核验全部介入"
                + ("；当前为空，不能默认无介入" if not ex["intervention_refs"] else ""))
    for name, val in (ex.get("observed_fields") or {}).items():
        rep.ask(f"{eid} observed_fields.{name}={val!r}：非机器来源，不覆盖原始记录，须人工核对")
    return actuals


def check_runs(rep, st, eid, arm_ids, rows, kinds, starts):
    if not rows:
        for k in ("launch", "outcome", "receipt", "cost"):
            if k in kinds:
                rep.miss("EVIDENCE_UNSUPPORTED", f"{eid} 未绑定可解析运行来源（e73 store_ref + runs）：{k} 不能机器证明；"
                                                 "人工入口：按原生宿主原件核对")
        return
    states, unbound = [], {}
    for store, run, (launch, record, summary, thread) in rows:
        rid = run["id"]
        states.append(f"{rid}={run.get('state')}")
        if launch is None or record is None:
            if run.get("state") == "failed" and run.get("failure") and thread is None:
                rep.ok(f"{eid} 运行 {rid} 启动前失败（runs.failure 已记录，无原生 launch/会话）")
            else:
                rep.miss("LAUNCH_UNVERIFIED", f"{eid} 运行 {rid}（{run.get('state')}）无唯一 native launch 与原生启动记录")
                continue
        else:
            start = parse_time(launch.get("started_at"))
            if start:
                starts.append(start)
        for aid in arm_ids:
            arm = st.arms.get(aid, {})
            want = arm.get("system_commit")
            if want and record is None:
                rep.miss("LAUNCH_UNVERIFIED", f"{eid} 运行 {rid} 无原生启动记录，无法核臂 {aid} system_commit")
            elif want and record.get("system_commit") != want:
                rep.fail("CANDIDATE_MISMATCH", f"{eid} 运行 {rid} 实际 system_commit {record.get('system_commit')} ≠ 臂 {aid} 冻结的 {want}")
            elif want is None and record is not None:
                unbound.setdefault(aid, {}).setdefault(record.get("system_commit"), 0)
                unbound[aid][record.get("system_commit")] += 1
            model = arm.get("model")
            if record is not None and model and record.get("requested_model") is not None \
                    and record["requested_model"] != model:
                rep.fail("CONFIG_MISMATCH", f"{eid} 运行 {rid} 请求模型 {record['requested_model']} ≠ 协议 {model}")
        if record is not None and record.get("requested_model") is None:
            rep.ask(f"{eid} 运行 {rid} 原生记录未暴露请求模型：配置未知，不得视为相同或不同")
        if summary and record and summary.get("actual_model") not in (None, record.get("requested_model")):
            rep.ask(f"{eid} 运行 {rid} 实际模型 {summary.get('actual_model')} ≠ 请求 {record.get('requested_model')}：被测/服务事实，交人工归因")
        effort = st.protocol["common"].get("reasoning_effort")
        if summary and effort and summary.get("actual_effort") not in (None, effort):
            rep.ask(f"{eid} 运行 {rid} 实际推理档 {summary.get('actual_effort')} ≠ 协议 {effort}，需人工判定")
    for aid, commits in unbound.items():
        rep.ask(f"{eid} 臂 {aid} 未冻结 system_commit；实际 system_commit 分布 {commits}，候选身份需人工限定")
    open_runs = [run["id"] for _, run, _ in rows if run.get("state") not in TERMINAL]
    if open_runs and "outcome" in kinds:
        rep.miss("OUTCOME_UNVERIFIED", f"{eid} 运行 {open_runs} 在 Store 中无已知终态（{sorted(TERMINAL)}），结果不可核")
    rep.ok(f"{eid} 从 Store 回读 {len(rows)} 个 attempt 的实际状态与结果：{states}")
    if "session" in kinds:
        rep.miss("SESSION_UNSUPPORTED", f"{eid} 原生会话原件（如 Codex rollout JSONL）本版不解析；人工入口：按 native_thread_id 打开会话原件核对")


def check_inputs(rep, rd, st, eid, ex, rows, kinds):
    expected = {}
    for aid in ex["arm_ids"]:
        expected.update(st.arms.get(aid, {}).get("inputs", {}))
    store_sids = {s.sid for s, _, _ in rows}
    delivered, registered = set(), set()
    for store, _, (_, record, _, _) in rows:
        registered |= store.inputs
        if record and isinstance(record.get("input_sha256"), dict):
            delivered |= {v for v in record["input_sha256"].values() if isinstance(v, str)}
    provided = {}
    for j, ref in enumerate(ex["provided_refs"]):
        lab = f"{eid}.provided_refs[{j}]"
        data, where = rd.read(ref, lab, st.base)
        if data is None:
            continue
        mid = ref["id"]
        if mid not in expected:
            rep.fail("INPUT_UNDECLARED", f"{lab} 提供了本执行臂未声明的材料 {mid}")
        elif ref["sha256"] != expected[mid]:
            rep.fail("INPUT_MISMATCH", f"{lab} 实际提供 {mid} 的字节 ≠ 协议（研究方起始配置错误）")
        elif where[0] in store_sids:
            provided[mid] = where
        else:
            rep.ask(f"{lab} 来自 {where[0]}，不属本执行运行来源；同字节不能互证实际供给")
    for mid, sha in expected.items():
        if sha in delivered:
            rep.ok(f"{eid} 材料 {mid} 字节出现在本执行原生启动记录 input_sha256（目标端装载清单）")
        elif sha in registered or mid in provided:
            rep.ask(f"{eid} 材料 {mid} 有本执行来源的提供记录，但原生启动清单未见：核 Harness 漏传/截断/改写（被测失败）")
        elif "input" in kinds:
            rep.miss("INPUT_UNPROVEN", f"{eid} 材料 {mid} 既无本执行来源的提供记录也未见送达")
    if "receipt" in kinds and not delivered:
        rep.miss("RECEIPT_UNPROVEN", f"{eid} 无可解析的目标端装载清单（native_run_record.input_sha256）")
    provided_paths = {(w[0], w[2]) for w in provided.values()}
    for j, ref in enumerate(ex["receipt_refs"]):
        lab = f"{eid}.receipt_refs[{j}]"
        data, where = rd.read(ref, lab, st.base)
        if data is None:
            continue
        if (where[0], where[2]) in provided_paths:
            rep.fail("RECEIPT_COPIED", f"{lab} 指向研究方提供的同一文件，不能当作目标端实收")
        elif ref["id"] in expected and ref["sha256"] == expected[ref["id"]]:
            rep.ask(f"{lab} 与冻结材料同字节；其目标端位置需人工确认属于本执行")
        else:
            rep.ask(f"{lab} 与提供不一致：若提供正确，记为被测失败/损耗，交研究结论与 A，不判证据失效")


def check_outputs(rep, rd, st, eid, ex, rows, kinds):
    known = set().union(*(s.known for s, _, _ in rows)) if rows else set()
    produced = set()
    for store, run, _ in rows:
        produced |= store.outputs.get((run.get("job"), run.get("attempt")), set())
    refs = [r for r in ex["source_refs"] if r["id"] == "deliverable"]
    for r in ex["source_refs"]:
        if r["id"] != "deliverable":
            rd.read(r, f"{eid}.source_refs {r['id']}", st.base)
            rep.ask(f"{eid}.source_refs {r['id']} 仅证字节身份；该种类须由可解析运行来源证明")
    bound = 0
    for r in refs:
        data, _ = rd.read(r, f"{eid}.source_refs deliverable", st.base)
        if data is None:
            continue
        if r["sha256"] in produced:
            bound += 1
        elif r["sha256"] in known:
            rep.fail("DELIVERABLE_MISBOUND", f"{eid} 交付引用 {r['sha256'][:12]} 是 Store 中的对象，但不是本执行 run/attempt 的产出（如运行摘要或他处对象）")
        else:
            rep.miss("DELIVERABLE_UNBOUND", f"{eid} 交付原件 {r['sha256'][:12]} 与本执行运行无可解析的产出关系")
    if bound:
        rep.ok(f"{eid} {bound} 件交付原件对应本执行 run/attempt 的实际产出（in_run_images 或输出 artifact）")
    if ex.get("outcome_ref") is not None:
        rd.read(ex["outcome_ref"], f"{eid}.outcome_ref", st.base)
    if "deliverable" in kinds and not refs:
        if not rows:
            rep.miss("DELIVERABLE_MISSING", f"{eid} 无可机器核验的产出来源，且未引用交付原件")
        elif produced:
            rep.miss("DELIVERABLE_MISSING", f"{eid} 源记录显示 {len(produced)} 件产出，但未引用实际交付原件")
        elif all(run.get("state") in TERMINAL - {"completed"} for _, run, _ in rows):
            rep.ok(f"{eid} 源记录无产出且全部 attempt 未完成：零产出由 Store 运行状态证明，不要求补作品")
        else:
            rep.miss("DELIVERABLE_MISSING", f"{eid} 有完成的 attempt 但未引用交付原件，零产出不能确认")


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def run_usage(summary):
    """(per-run tokens or None, note) from an e73 summary; usage_turns snapshots are never summed."""
    usage = summary.get("usage") if summary else None
    if not isinstance(usage, dict) or not all(is_count(usage.get(f)) for f in TOKEN_FIELDS):
        return None, "缺少可解析 usage"
    reqs = summary.get("usage_requests")
    if reqs is None:
        return usage, "旧版摘要无 usage_requests，逐请求口径需人工核对"
    if not isinstance(reqs, list):
        return None, "usage_requests 格式不可解析"
    seen, total = {}, {f: 0 for f in TOKEN_FIELDS}
    for r in reqs:
        if not isinstance(r, dict) or not all(is_count(r.get(f, 0)) for f in TOKEN_FIELDS):
            return None, "usage_requests 含不可解析项"
        rid = r.get("response_id")
        if rid is not None:
            if rid in seen:
                if seen[rid] != r:
                    return None, "response_id 重复且数值冲突"
                continue
            seen[rid] = r
        for f in TOKEN_FIELDS:
            total[f] += r.get(f, 0)
    if total != {f: usage[f] for f in TOKEN_FIELDS}:
        return None, "摘要 usage 与逐请求合计不一致"
    return usage, None


def check_cost(rep, rd, st, eid, ex, rows, kinds, ledger):
    computed = {f: 0 for f in TOKEN_FIELDS}
    gaps, images, images_known, notes = [], 0, bool(rows), {}
    for _, run, (_, _, summary, _) in rows:
        usage, note = run_usage(summary)
        if note:
            notes.setdefault(note, []).append(run["id"])
        if usage is None:
            gaps.append(run["id"])
        else:
            for f in TOKEN_FIELDS:
                computed[f] += usage[f]
        calls = summary.get("image_generation_calls") if summary else None
        if isinstance(calls, dict) and all(isinstance(v, int) for v in calls.values()):
            images += sum(calls.values())
        else:
            images_known = False
    for note, ids in notes.items():
        rep.ask(f"{eid} {len(ids)} 个 attempt：{note}" + ("" if len(ids) > 5 else f" {ids}"))
    actuals = {**({f: None if gaps or not rows else computed[f] for f in TOKEN_FIELDS}),
               "image_generation_calls": images if images_known else None,
               "attempts": len(rows) if rows else None}
    if rows and gaps:
        rep.ask(f"{eid} {len(gaps)} 个 attempt usage 未知或不一致，合计保持未知（不计零）：{gaps}")
    elif rows:
        rep.ok(f"{eid} 逐运行 usage 合计 {computed}（usage_turns 累计快照不相加）")
    keys = set()
    for j, item in enumerate(ex["cost_scope"]):
        lab = f"{eid}.cost_scope[{j}]"
        key = (item["metric"], item["source_id"])
        if key in keys:
            rep.fail("COST_DOUBLE_COUNT", f"{lab} 同一执行重复登记 {key}")
        keys.add(key)
        if key in ledger.costs and ledger.costs[key] != eid:
            rep.fail("COST_DOUBLE_COUNT", f"{lab} 费用身份 {key} 已由 {ledger.costs[key]} 计入，共享费用只记一次")
        ledger.costs[key] = eid
        rd.read(item["source_ref"], f"{lab}.source_ref", st.base)
        metric = item["metric"]
        if metric in LIMIT_UNITS and rows:
            if item["unit"] != LIMIT_UNITS[metric]:
                rep.fail("COST_FORMAT", f"{lab} {metric} 单位必须为 {LIMIT_UNITS[metric]}")
            if item["aggregation"] == "cumulative":
                rep.fail("COST_AGGREGATION", f"{lab} e73 摘要 {metric} 是逐运行增量，不能按累计口径登记")
            actual = actuals[metric]
            if "value" in item and actual is None:
                rep.fail("UNKNOWN_AS_VALUE", f"{lab} 来源 {metric} 未知，却登记数值 {item['value']}")
            elif "value" in item and item["value"] != actual:
                rep.fail("COST_MISMATCH", f"{lab} 登记 {metric}={item['value']} ≠ 来源计算 {actual}")
            elif actual is not None:
                rep.ok(f"{lab} {metric}={actual} 由来源计算")
            elif item["metric"] not in " ".join(ex["cost_unknown"]):
                rep.miss("COST_UNKNOWN_UNDECLARED", f"{lab} {metric} 来源未知，cost_unknown 未登记")
        else:
            rep.ask(f"{lab} {metric} 不能由本版来源机器计算，需人工核对来源与口径")
    for item in ex["cost_unknown"]:
        rep.ask(f"{eid} 已登记未知费用：{item}")
    if "cost" in kinds:
        if not ex["cost_scope"] and not ex["cost_unknown"]:
            rep.miss("COST_MISSING", f"{eid} 未登记费用来源，也未登记未知项")
        if gaps and not ex["cost_unknown"]:
            rep.miss("COST_UNKNOWN_UNDECLARED", f"{eid} 有 {len(gaps)} 个 attempt usage 未知，但 cost_unknown 未登记")
    return actuals


def check_reuse(rep, rd, st, item, label, stores, ledger, seen):
    """Re-read the origin study, freeze, runs and actual conditions; return the origin identity if usable."""
    ref = item["runs_ref"]
    if "source_id" not in ref or "commit" in ref or os.path.basename(ref["path"]) != "runs.json":
        rep.fail("REUSE_FORMAT", f"{label}.runs_ref 必须是授权来源中原研究目录的 runs.json")
        return False
    where = rd.locate(ref, f"{label}.runs_ref")
    if where is None or rd.read(ref, f"{label}.runs_ref")[0] is None:
        return False
    base = (where[0], where[1], os.path.dirname(where[2]) or ".")
    try:
        origin = load_study(rep, rd, base, f"{label} 原研究 ", deep=False)
    except Bad as exc:
        rep.fail(exc.code, f"{label} 原研究：{exc}")
        return False
    if origin is None:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原研究协议或运行索引无法回读")
        return False
    if origin.protocol["study_id"] == st.protocol["study_id"]:
        rep.fail("REUSE_FORMAT", f"{label} 不能复用本研究自身")
        return False
    if origin.runs["reused_executions"]:
        rep.ask(f"{label} 原研究自身含复用；本版只回读一层")
    origin.scopes = parse_scopes(rep, rd, origin.protocol["source_scope"], base, f"{label} 原研究 ")
    src = [x for x in origin.runs["executions"] if x["execution_id"] == item["execution_id"]]
    if len(src) != 1:
        rep.fail("REUSE_NOT_FOUND", f"{label} 原运行索引中无唯一 execution {item['execution_id']}")
        return False
    ex = src[0]
    if "store_ref" not in ex:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原执行没有可解析运行来源，实际身份不能核对")
        return False
    owner = f"{origin.protocol['study_id']}/{ex['execution_id']}"
    for aid in item["arm_ids"]:
        if aid not in st.arms:
            rep.fail("SCHEMA", f"{label} 映射到未定义臂 {aid}")
            return False
    rows = execution_runs(rep, rd, origin, ex, label, stores, ledger, owner)
    if not rows:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原执行运行无法从 Store 回读")
        return False
    if not current_scope_admits(rep, rd, st, rows, label):
        return False
    if not origin.freeze_ok:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原研究没有可核的 Git 冻结凭据")
        return False
    # Obligations of both the current and the origin protocol apply to the reused execution.
    kinds = set(st.protocol["required_evidence"]) | set(origin.protocol["required_evidence"])
    first = []
    check_runs(rep, st, owner, item["arm_ids"], rows, kinds, first)
    if first and origin.protocol.get("timing") != "retrospective":
        order = freeze_order(origin.freeze_time, min(first))
        if order == "after":
            rep.fail("POST_HOC_FREEZE", f"{label} 原研究冻结晚于原执行启动")
        elif order == "same_second":
            rep.miss("REUSE_UNVERIFIED", f"{label} 原研究冻结与原执行启动同秒，先后不能判定")
    elif origin.protocol.get("timing") == "retrospective":
        rep.miss("REUSE_UNVERIFIED", f"{label} 原研究为回溯协议，其执行不能作为事前合格复用")
    if first and st.freeze_ok and st.protocol.get("timing") != "retrospective":
        # §7.2: the reuse must be part of this study's protocol before the run; origin's freeze proves only origin.
        if freeze_order(st.freeze_time, min(first)) == "before":
            rep.ask(f"{label} 本研究冻结早于原执行启动（提交时间自报）：运行前已纳入本研究须以独立时间证据人工确认")
        else:
            rep.miss("REUSE_UNVERIFIED", f"{label} 本研究冻结 {st.freeze_time.isoformat()} 不早于原执行启动 "
                     f"{min(first).isoformat()}：无运行前已纳入本研究的可核证据（§7.2），不能覆盖正式比较，仅可作事后诊断")
    if not reuse_compatible(rep, rd, st, origin, ex, item, label):
        return False
    shim = Study(origin.base, st.protocol, origin.runs, b"")
    shim.arms = st.arms
    # Origin cost is verified once per real execution and never added to this study's incremental spend.
    check_execution(rep, rd, shim, owner, dict(ex, arm_ids=item["arm_ids"]), rows, kinds, ledger, cost=owner not in seen)
    if owner not in seen:
        totals, gaps = {f: 0 for f in TOKEN_FIELDS}, []
        for _, run, (_, _, summary, _) in rows:
            usage, _ = run_usage(summary)
            if usage is None:
                gaps.append(run["id"])
            else:
                for f in TOKEN_FIELDS:
                    totals[f] += usage[f]
        if gaps:
            rep.ask(f"{label} 原执行 {owner} 有 {len(gaps)} 个 attempt usage 未知：原始用量保持未知，不以本研究无新增代替")
        else:
            rep.ok(f"{label} 原执行 {owner} 原始 usage {totals}（共享，只记一次，不计本研究增量）")
    rep.ok(f"{label} 回读原研究 {origin.protocol['study_id']} 冻结、执行 {ex['execution_id']} 的 {len(rows)} 个实际运行，并按本研究臂核环境、候选、模型与材料")
    rep.ask(f"{label} 原执行条件对本研究的适用性需独立审查")
    return owner


def reuse_compatible(rep, rd, st, origin, ex, item, label):
    """Compare origin arms' frozen conditions with the reusing arms; FAIL on conflict, NOT_VERIFIED if unobservable."""
    sub = Report(rep.phase)
    try:
        check_materials(sub, Reader(sub, rd.study[1], rd.sources), origin)
    except Bad as exc:
        sub.fail(exc.code, str(exc))
    rep.sources.extend(s for s in sub.sources if s not in rep.sources)
    for m in sub.mismatches:
        rep.fail("REUSE_ORIGIN", f"{label} 原研究：{m}")
    for m in sub.missing:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原研究：{m}")
    if sub.mismatches:
        return False
    ok = True
    if origin.protocol["unit_endpoint"] != st.protocol["unit_endpoint"]:
        rep.miss("REUSE_UNVERIFIED", f"{label} 原研究工作单位/终点文字与本研究不同，等效性不能机器证明")
    for aid in item["arm_ids"]:
        cur = st.arms[aid]
        for oid in ex["arm_ids"]:
            org = origin.arms.get(oid)
            if org is None:
                rep.miss("REUSE_UNVERIFIED", f"{label} 原执行臂 {oid} 条件不可回读")
                ok = False
                continue
            for key in ("environment", "system_commit", "model"):
                if cur.get(key) is not None and org.get(key) is not None and cur[key] != org[key]:
                    rep.fail("REUSE_INCOMPATIBLE", f"{label} 本研究臂 {aid} {key}={cur[key]} ≠ 原臂 {oid} {org[key]}")
                    ok = False
            for mid, sha in cur["inputs"].items():
                if mid not in org["inputs"]:
                    rep.miss("REUSE_UNVERIFIED", f"{label} 原臂 {oid} 未冻结本研究材料 {mid}")
                elif org["inputs"][mid] != sha:
                    rep.fail("REUSE_INCOMPATIBLE", f"{label} 材料 {mid}：原臂 {oid} 冻结字节 ≠ 本研究臂 {aid}")
                    ok = False
    return ok


def check_completeness(rep, rd, st, stores, ledger):
    for key, scope in st.scopes.items():
        unbound = key not in stores
        store = scope_store(rep, rd, st, key, stores, f"source_scope {key[0]}:{key[1]}")
        if store is None:
            rep.miss("SCOPE_UNREAD", f"source_scope {key[0]}:{key[1]} 正式 records.json 不可用，实际遗漏不可核")
            continue
        # Attempts of unknown role stay in scope for omission: an unregistered one may be real work.
        in_scope = [r for r in store.runs.values() if eligible(store, scope, r) is not False]
        missing = [f"{r['id']}({r.get('state')})" for r in in_scope
                   if (store.phys, r["id"]) not in ledger.named]
        if missing and unbound:
            rep.fail("UNREGISTERED_SOURCE", f"source_scope {key[0]}:{key[1]} 未被任何执行绑定，"
                     f"正式 Store 冻结范围内 {len(missing)} 个实际 attempt 未登记：{missing}")
        elif missing:
            rep.fail("UNREGISTERED_ATTEMPT", f"{key[0]}:{key[1]} 冻结范围内 {len(missing)} 个实际 attempt 未登记：{missing}")
        else:
            rep.ok(f"{key[0]}:{key[1]} 从来源独立枚举冻结范围内 {len(in_scope)} 个 attempt（共 {len(store.runs)} 个），全部登记且身份唯一")


def check_budget(rep, st, spend):
    for lim in st.protocol["resources"]["limits"]:
        if lim.get("value") is None:
            continue
        metric = lim["metric"]
        if metric not in LIMIT_UNITS:
            rep.ask(f"预算 {lim['scope']}/{metric} 本版无可解析来源，需人工核对实际用量")
            continue
        groups = {}
        for arm_ids, actuals in spend:
            for key in (arm_ids if lim["scope"] == "per_arm" else ["total"]):
                vals = groups.setdefault(key, [])
                vals.append(actuals[metric])
        if not groups:
            rep.ok(f"预算 {lim['scope']}/{metric}：本研究无新增执行，增量为 0；复用运行的原始用量另列，不计入")
        for key, vals in groups.items():
            if None in vals:
                rep.miss("BUDGET_UNVERIFIED", f"预算 {lim['scope']}/{metric}（{key}）实际用量未知，不能证明未超限")
            elif sum(vals) > lim["value"]:
                rep.fail("BUDGET_EXCEEDED", f"预算 {lim['scope']}/{metric}（{key}）实际 {sum(vals)} > 上限 {lim['value']}")
            else:
                rep.ok(f"预算 {lim['scope']}/{metric}（{key}）实际 {sum(vals)} ≤ 上限 {lim['value']}")


def freeze_order(freeze, first):
    """Git commit time has one-second precision: equal-second order cannot be decided."""
    if freeze > first:
        return "after"
    return "same_second" if (first - freeze).total_seconds() < 1 else "before"


def check_freeze_order(rep, st, starts):
    retro = st.protocol.get("timing") == "retrospective"
    if not starts:
        if st.runs["executions"]:
            rep.ask("无可机器读取的启动时间：事前冻结顺序需人工核对")
        return
    first = min(starts)
    if not st.freeze_ok:
        return
    order = freeze_order(st.freeze_time, first)
    if retro:
        rep.ok(f"回溯协议冻结于 {st.freeze_time.isoformat()}，执行始于 {first.isoformat()}（结论按回溯限定）")
    elif order == "after":
        rep.fail("POST_HOC_FREEZE", f"冻结提交时间 {st.freeze_time.isoformat()} 晚于首个启动 {first.isoformat()}：事后冻结不能冒充事前")
    elif order == "same_second":
        rep.miss("FREEZE_ORDER_UNRESOLVED", f"冻结提交与首个启动 {first.isoformat()} 在同一秒，提交时间精度不能判定先后；需独立交接或可信顺序证据")
    else:
        rep.ok(f"冻结提交时间早于首个启动 {first.isoformat()}")
        rep.ask("事前冻结：Git 提交时间为提交方自报，须以推送记录、交审回执等独立时间证据人工确认（§15.2 人工事项）")


# ---------------------------------------------------------------- CLI


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Bad("USAGE", message)


def main(argv=None):
    rep = Report("unknown")
    try:
        parser = Parser(description="EVAL read-only checker")
        parser.add_argument("--study-dir", required=True)
        parser.add_argument("--phase", required=True, choices=("protocol", "evidence"))
        parser.add_argument("--source", action="append", default=[], metavar="ID=ROOT")
        args = parser.parse_args(argv)
        rep.phase = args.phase
        study = Path(os.path.realpath(args.study_dir))
        if not study.is_dir():
            raise Bad("USAGE", f"--study-dir {args.study_dir} 不是目录")
        sources = {}
        for item in args.source:
            sid, sep, root = item.partition("=")
            if not sep or not SOURCE_ID.match(sid) or sid == "study" or sid in sources:
                raise Bad("USAGE", f"--source {item!r} 必须为唯一的 ID=ROOT")
            real = Path(os.path.realpath(root))
            if not real.is_dir():
                raise Bad("USAGE", f"--source {sid} 根 {root} 不是目录")
            sources[sid] = real
    except Bad as exc:
        rep.miss("USAGE", str(exc))
        return rep.emit()
    rd = Reader(rep, study, sources)
    try:
        st = load_study(rep, rd, rd.study, "", deep=True)
        if st is not None and args.phase == "evidence":
            check_evidence(rep, rd, st)
        elif st is not None and (st.runs["executions"] or st.runs["reused_executions"]):
            rep.ask("协议阶段不核实际运行；运行事实以 --phase evidence 为准")
    except Bad as exc:
        rep.fail(exc.code, str(exc))
    except Exception as exc:  # never exit without a report; an internal error is never a PASS
        rep.fail("INTERNAL_ERROR", f"{exc.__class__.__name__}: 检查器内部错误，结论无效")
    return rep.emit()


if __name__ == "__main__":
    sys.exit(main())
