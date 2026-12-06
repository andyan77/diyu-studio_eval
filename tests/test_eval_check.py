"""Risk counterexamples for tools/eval_check.py (contract EVAL-IC-1.0-rc.1 §15.2).

Fixtures are constructed in a temporary directory: a Git "system" repository, an e73-format
Store workspace (records.json + content-addressed objects; table and field names follow the
real e73 schema), a study directory whose protocol is frozen by a Git commit, and a throwaway
Git copy of the checker so that eval_commit binds the exact bytes under test. They prove the
checker's deterministic semantics only; real-source evidence is recorded separately.

    python3 -m unittest discover -s tests -v
"""

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GIT_ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
FUTURE = "2030-01-01T00:00:{:02d}+00:00"
PAST = "2020-01-01T00:00:{:02d}+00:00"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True,
                          capture_output=True, text=True).stdout.strip()


def usage(n):
    return {"input_tokens": 100 * n, "cached_input_tokens": 40 * n, "cache_write_input_tokens": 0,
            "output_tokens": 10 * n, "reasoning_output_tokens": n}


def init_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")


def commit_all(path, msg, date=None):
    git(path, "add", "-A")
    env = dict(GIT_ENV, GIT_COMMITTER_DATE=date, GIT_AUTHOR_DATE=date) if date else GIT_ENV
    subprocess.run(["git", "commit", "-qm", msg, "--allow-empty"], cwd=path, env=env, check=True, capture_output=True)
    return git(path, "rev-parse", "HEAD")


class Fixture:
    """System repo, Store, study and checker copy; tests mutate the JSON and call run()."""

    def __init__(self, base):
        self.base = Path(base)
        self.evalrepo = self.base / "eval"
        (self.evalrepo / "tools").mkdir(parents=True)
        shutil.copy(REPO / "tools" / "eval_check.py", self.evalrepo / "tools" / "eval_check.py")
        init_repo(self.evalrepo)
        self.eval_commit = commit_all(self.evalrepo, "eval")
        self.tool = self.evalrepo / "tools" / "eval_check.py"
        self.sysrepo = self.base / "system"
        init_repo(self.sysrepo)
        (self.sysrepo / "core.md").write_bytes(b"core v1\n")
        (self.sysrepo / "entry.md").write_bytes(b"entry\n")
        self.commit_a = commit_all(self.sysrepo, "A")
        (self.sysrepo / "other.txt").write_bytes(b"other\n")
        self.commit_b = commit_all(self.sysrepo, "B")       # core.md byte-identical to A
        self.runs_root = self.base / "runs"
        (self.runs_root / "inputs").mkdir(parents=True)
        (self.runs_root / "node" / "resources").mkdir(parents=True)
        self.task = b"task brief\n"
        self.image = b"\x89PNG fixture image"
        (self.runs_root / "inputs" / "task.md").write_bytes(self.task)
        (self.runs_root / "node" / "resources" / "x.txt").write_bytes(self.task)
        self.study = self.base / "study"
        (self.study / "cases" / "c1").mkdir(parents=True)
        (self.study / "authority.md").write_bytes(b"authority\n")
        (self.study / "method.md").write_bytes(b"method\n")
        init_repo(self.study)
        self.store = self.default_store()
        self.case = self.default_case()
        self.protocol = self.default_protocol()
        self.runs = None

    # -- builders ----------------------------------------------------------
    def ref(self, sid, path, data=None, commit=None, rid=None):
        root = {"runs": self.runs_root, "study": self.study}.get(sid)
        if data is None:
            data = (root / path).read_bytes() if root else (self.sysrepo / path).read_bytes()
        out = {"path": path, "sha256": sha(data)}
        if rid:
            out = {"id": rid, **out}
        if sid != "study":
            out["source_id"] = sid
        if commit:
            out["commit"] = commit
        return out

    def default_store(self, starts=FUTURE, jobs=(("j-a", "V2", (("failed", 1), ("completed", 2))),)):
        st = {"runs": [], "jobs": [], "native_launches": [], "threads": [], "records": [], "summaries": [],
              "in_run_images": [], "inputs": [{"kind": "task", "path": "inputs/task.md", "sha": sha(self.task)}]}
        pid = 100
        for job, role, attempts in jobs:
            st["jobs"].append({"id": job, "role": role, "state": attempts[-1][0], "attempt": len(attempts)})
            for i, (state, n) in enumerate(attempts, start=1):
                pid += 1
                run_id, start = f"{job}:{i}", starts.format(pid - 100)
                st["runs"].append({"id": run_id, "job": job, "attempt": i, "state": state, "pid": pid,
                                   "started_at": start, "failure": "boom" if state == "failed" else None,
                                   "returncode": 1 if state == "failed" else 0, "outputs": []})
                st["native_launches"].append({"id": f".local/runs/l2-node-{pid}", "pid": pid, "started_at": start,
                                              "role": role, "state": "returned"})
                st["threads"].append({"id": run_id, "job": job, "attempt": i, "native_thread_id": f"th-{pid}"})
                st["records"].append({"pid": pid, "started_at": start, "system_commit": self.commit_a,
                                      "requested_model": "m1",
                                      "input_sha256": {"resources/x.txt": sha(self.task), "core.md": sha(b"core v1\n")}})
                st["summaries"].append({"native_thread_id": f"th-{pid}", "actual_model": "m1", "usage": usage(n),
                                        "usage_requests": [usage(n)], "usage_turns": [usage(n)],
                                        "image_generation_calls": {"completed": n - 1}, "failure": None})
                if state == "completed":
                    st["in_run_images"].append({"job": job, "attempt": i, "sha256": sha(self.image)})
        return st

    def write_store(self, name="ws1", store=None):
        store = store or self.store
        ws = self.runs_root / name
        (ws / "objects").mkdir(parents=True, exist_ok=True)
        artifacts, objects = [], []
        blobs = [("image", self.image)]
        for kind, items in (("native_run_final_record", store["records"]), ("native_run_summary", store["summaries"])):
            blobs += [(kind, json.dumps(item, sort_keys=True).encode()) for item in items]
        for kind, blob in blobs:
            (ws / "objects" / sha(blob)).write_bytes(blob)
            artifacts.append({"kind": kind, "sha": sha(blob), "ref": f"a-{sha(blob)[:8]}@1"})
            objects.append({"sha": sha(blob), "size": len(blob)})
        tables = {k: store[k] for k in ("runs", "jobs", "native_launches", "threads", "in_run_images", "inputs")}
        tables.update(artifacts=artifacts, objects=objects, retries=[{"node": "j-a", "slot": 0}])
        (ws / "records.json").write_text(json.dumps({"schema_version": 1, "tables": tables}))
        return f"{name}/records.json"

    def default_case(self):
        return {"schema_version": 1, "case_id": "c1", "reveals": "delivery fidelity", "use": "regression",
                "readiness": "READY", "supported_uses": ["regression"], "source": "fixture",
                "task_ref": self.ref("runs", "inputs/task.md", rid="task"),
                "input_refs": [self.ref("runs", "node/resources/x.txt", rid="extra")],
                "exposure": {"scope": "fixture", "facts": "none"}, "limitations": [], "access_note": "fixture"}

    def default_protocol(self):
        return {
            "schema_version": 1, "study_id": "s1", "question": "q", "unit_endpoint": "one V2 unit",
            "cases": [], "eval_commit": self.eval_commit,
            "contract_id": "EVAL-IC-1.0-rc.1 sha256:" + "0" * 64,
            "common": {"core_refs": [self.ref("sys", "core.md", commit=self.commit_a, rid="core")], "model": "m1"},
            "arms": [{"id": "H-H", "environment": "diyu-v4", "input_ids": ["core", "task"],
                      "entry_ref": self.ref("sys", "entry.md", commit=self.commit_a),
                      "system_commit": self.commit_a}],
            "comparison": {"arm_ids": ["H-H"], "treatment": "env", "byte_equal": ["core", "task"],
                           "human_checks": [], "known_limitations": []},
            "resources": {"authority_ref": self.ref("study", "authority.md"),
                          "limits": [{"scope": "total", "metric": "attempts", "unit": "runs", "value": 10}],
                          "stop_and_enforcement": "stop at limit"},
            "judgement": {"minimum_usable": "u", "worthwhile_gain": "g", "unacceptable_loss": "l",
                          "unresolved_rule": "r", "method_id": "m", "method_ref": self.ref("study", "method.md"),
                          "required_judgements": []},
            "source_scope": [{"source_id": "runs", "path": "ws1", "kind": "e73_store"}],
            "required_evidence": ["launch", "input", "outcome", "deliverable", "cost", "receipt"],
        }

    def execution(self, eid="e1", runs=("j-a:1", "j-a:2"), records="ws1/records.json", arms=("H-H",)):
        return {
            "execution_id": eid, "arm_ids": list(arms),
            "store_ref": self.ref("runs", records), "runs": list(runs),
            "source_refs": [self.ref("runs", f"{os.path.dirname(records)}/objects/{sha(self.image)}",
                                     rid="deliverable")],
            "outcome_ref": None,
            "provided_refs": [self.ref("runs", "inputs/task.md", rid="task")],
            "receipt_refs": [],
            "cost_scope": [{"metric": "input_tokens", "unit": "tokens", "aggregation": "incremental",
                            "source_id": f"{records}:{eid}", "source_ref": self.ref("runs", records)}],
            "cost_unknown": ["money: no billing source"], "intervention_refs": [],
        }

    def freeze(self, date=None):
        case_bytes = json.dumps(self.case).encode()
        (self.study / "cases" / "c1" / "case.json").write_bytes(case_bytes)
        if not self.protocol["cases"]:
            self.protocol["cases"] = [{"path": "cases/c1/case.json", "sha256": sha(case_bytes), "use": "regression"}]
        else:
            self.protocol["cases"][0]["sha256"] = sha(case_bytes)
        pbytes = json.dumps(self.protocol, ensure_ascii=False).encode()
        (self.study / "protocol.json").write_bytes(pbytes)
        git(self.study, "add", "protocol.json")
        self.freeze_commit = commit_all(self.study, "freeze", date)
        self.runs = {"schema_version": 1, "study_id": self.protocol["study_id"],
                     "protocol_ref": {"path": "protocol.json", "sha256": sha(pbytes)},
                     "freeze_evidence": [{"source_id": "studygit", "commit": self.freeze_commit,
                                          "path": "protocol.json", "sha256": sha(pbytes)}],
                     "executions": [], "reused_executions": []}
        self.save_runs()

    def save_runs(self):
        (self.study / "runs.json").write_text(json.dumps(self.runs, ensure_ascii=False))

    def run(self, phase, sources=None, extra=()):
        srcs = sources if sources is not None else [
            f"sys={self.sysrepo}", f"runs={self.runs_root}", f"studygit={self.study}", *extra]
        cmd = [sys.executable, "-I", str(self.tool), "--study-dir", str(self.study), "--phase", phase]
        for s in srcs:
            cmd += ["--source", s]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        out = json.loads(proc.stdout)
        out["exit"] = proc.returncode
        out["text"] = json.dumps(out, ensure_ascii=False)
        return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.f = Fixture(self.tmp.name)
        self.f.write_store()

    def tearDown(self):
        self.tmp.cleanup()

    def ready(self, executions=None):
        self.f.freeze()
        self.f.runs["executions"] = executions if executions is not None else [self.f.execution()]
        self.f.save_runs()

    def write_raw(self, name, text):
        (self.f.study / name).write_text(text)

    def assertCode(self, out, code, verdict):
        self.assertIn(code, out["text"], out["text"])
        self.assertEqual(out["verdict"], verdict, out["text"])
        self.assertEqual(out["exit"], {"PASS": 0, "FAIL": 1, "NOT_VERIFIED": 2}[verdict])


class PhaseSemantics(Base):
    def test_protocol_pass_without_runs_and_evidence_not_verified(self):
        self.f.store = self.f.default_store(jobs=())                # frozen Store exists but holds no attempt
        self.f.write_store()
        self.f.freeze()
        out = self.f.run("protocol")
        self.assertEqual((out["verdict"], out["exit"]), ("PASS", 0), out["text"])
        self.assertCode(self.f.run("evidence"), "NO_EXECUTION", "NOT_VERIFIED")

    def test_empty_index_with_real_attempts_is_omission(self):
        self.f.freeze()
        out = self.f.run("evidence")
        self.assertCode(out, "UNREGISTERED_SOURCE", "FAIL")
        self.assertIn("NO_EXECUTION", out["text"])

    def test_complete_evidence_passes_with_human_items(self):
        self.ready()
        out = self.f.run("evidence")
        self.assertEqual((out["verdict"], out["exit"]), ("PASS", 0), out["text"])
        self.assertIn("自报", out["text"])                       # pre-freeze stays a human item
        self.assertIn("usage_turns 累计快照不相加", out["text"])

    def test_template_placeholder_cannot_freeze(self):
        self.f.protocol["unit_endpoint"] = "<同一单专家工作单位>"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "PLACEHOLDER", "NOT_VERIFIED")

    def test_unknown_evidence_kind_is_not_a_machine_rule(self):
        self.f.protocol["required_evidence"].append("looks good")
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "EVIDENCE_KIND", "FAIL")

    def test_retrospective_cannot_splice_comparison(self):
        arm = copy.deepcopy(self.f.protocol["arms"][0])
        arm["id"] = "H-N"
        self.f.protocol["arms"].append(arm)
        self.f.protocol["comparison"]["arm_ids"] = ["H-H", "H-N"]
        self.f.protocol["timing"] = "retrospective"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "RETRO_COMPARISON", "FAIL")

    def test_legal_retrospective_audit_of_past_run(self):
        self.f.store = self.f.default_store(starts=PAST)
        self.f.write_store()
        self.f.protocol["timing"] = "retrospective"
        self.ready()
        out = self.f.run("evidence")
        self.assertEqual(out["verdict"], "PASS", out["text"])
        self.assertIn("回溯", out["text"])


class Finding1Structure(Base):
    """Shell inputs, bad JSON and label-only evidence never PASS and always yield JSON."""

    def test_null_required_fields_fail(self):
        self.f.freeze()
        p = {k: None for k in self.f.protocol}
        p.update(schema_version=1, eval_commit=self.f.eval_commit)
        self.write_raw("protocol.json", json.dumps(p))
        self.f.runs["protocol_ref"]["sha256"] = sha((self.f.study / "protocol.json").read_bytes())
        self.f.save_runs()
        for phase in ("protocol", "evidence"):
            self.assertCode(self.f.run(phase), "SCHEMA", "FAIL")

    def test_protocol_ref_to_other_file_fails(self):
        self.f.freeze()
        self.f.runs["protocol_ref"] = {"path": "method.md", "sha256": self.f.runs["protocol_ref"]["sha256"]}
        self.f.save_runs()
        self.assertCode(self.f.run("protocol"), "IDENTITY_MISMATCH", "FAIL")

    def test_null_scope_entry_is_stable_json_fail(self):
        self.f.protocol["source_scope"] = [None]
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "SCHEMA", "FAIL")

    def test_nan_and_duplicate_keys_rejected(self):
        self.f.freeze()
        raw = (self.f.study / "protocol.json").read_text()
        self.write_raw("protocol.json", raw[:-1] + ', "x": NaN}')
        self.assertCode(self.f.run("protocol"), "JSON_INVALID", "FAIL")
        self.write_raw("protocol.json", raw[:-1] + ', "study_id": "s2"}')
        self.assertCode(self.f.run("protocol"), "JSON_INVALID", "FAIL")

    def test_execution_with_only_id_fails(self):
        self.ready([{"execution_id": "e1"}])
        self.assertCode(self.f.run("evidence"), "SCHEMA", "FAIL")

    def test_labels_on_arbitrary_files_do_not_prove_launch(self):
        ex = self.f.execution()
        del ex["store_ref"], ex["runs"]
        ex["source_refs"] = [{"id": k, **self.f.ref("study", "method.md")} for k in ("launch", "session", "outcome")]
        self.f.protocol["source_scope"] = []
        self.ready([ex])
        out = self.f.run("evidence")
        self.assertNotEqual(out["verdict"], "PASS", out["text"])
        self.assertCode(out, "EVIDENCE_UNSUPPORTED", "NOT_VERIFIED")

    def test_internal_shape_surprise_still_reports(self):
        self.ready()
        rec = json.loads((self.f.runs_root / "ws1" / "records.json").read_text())
        rec["tables"]["runs"] = "not-a-list"
        (self.f.runs_root / "ws1" / "records.json").write_text(json.dumps(rec))
        self.f.runs["executions"] = [self.f.execution()]
        self.f.save_runs()
        out = self.f.run("evidence")
        self.assertNotEqual(out["verdict"], "PASS")


class Finding2Freeze(Base):
    def test_arbitrary_text_freeze_not_accepted(self):
        self.ready()
        (self.f.study / "freeze.txt").write_text("frozen yesterday, trust me")
        self.f.runs["freeze_evidence"] = [self.f.ref("study", "freeze.txt")]
        self.f.save_runs()
        self.assertCode(self.f.run("evidence"), "FREEZE_UNPROVEN", "NOT_VERIFIED")

    def test_eval_commit_bytes_must_match_running_checker(self):
        with open(self.f.tool, "a") as fh:
            fh.write("\n# drift\n")
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "EVAL_COMMIT_MISMATCH", "FAIL")

    def test_post_hoc_freeze(self):
        self.f.store = self.f.default_store(starts=PAST)
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "POST_HOC_FREEZE", "FAIL")

    def test_protocol_edited_after_freeze(self):
        self.ready()
        self.f.protocol["question"] = "changed after first arm"
        self.write_raw("protocol.json", json.dumps(self.f.protocol, ensure_ascii=False))
        self.assertCode(self.f.run("evidence"), "PROTOCOL_CHANGED", "FAIL")


class Finding3Reading(Base):
    def test_directory_ref_rejected(self):
        self.f.protocol["resources"]["authority_ref"] = {"path": "cases", "sha256": "0" * 64}
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "NOT_REGULAR", "FAIL")

    def test_fifo_ref_rejected_without_blocking(self):
        os.mkfifo(self.f.study / "pipe")
        self.f.protocol["resources"]["authority_ref"] = {"path": "pipe", "sha256": "0" * 64}
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "NOT_REGULAR", "FAIL")

    def test_device_via_symlink_rejected(self):
        (self.f.study / "dev").symlink_to("/dev/zero")
        self.f.protocol["resources"]["authority_ref"] = {"path": "dev", "sha256": "0" * 64}
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "OUT_OF_SCOPE", "FAIL")

    def test_git_pathspec_is_literal(self):
        self.f.protocol["common"]["core_refs"][0]["path"] = "core*"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "SOURCE_MISSING", "NOT_VERIFIED")

    def test_git_directory_entry_rejected(self):
        self.f.protocol["arms"][0]["entry_ref"]["path"] = "."
        self.f.freeze()
        out = self.f.run("protocol")
        self.assertNotEqual(out["verdict"], "PASS", out["text"])

    def test_floating_ref_rejected(self):
        self.f.protocol["common"]["core_refs"][0]["commit"] = "main"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "FLOATING_REF", "FAIL")

    def test_commit_absent_from_mapped_repo(self):
        self.f.protocol["common"]["core_refs"][0]["commit"] = "e" * 40
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "SOURCE_MISSING", "NOT_VERIFIED")

    def test_wrong_repository_mapping(self):
        self.f.freeze()
        out = self.f.run("protocol", sources=[f"sys={self.f.runs_root}", f"runs={self.f.runs_root}",
                                              f"studygit={self.f.study}"])
        self.assertCode(out, "SOURCE_NOT_REPO", "NOT_VERIFIED")

    def test_unmapped_source_is_not_verified(self):
        self.f.freeze()
        out = self.f.run("protocol", sources=[f"runs={self.f.runs_root}", f"studygit={self.f.study}"])
        self.assertCode(out, "UNMAPPED_SOURCE", "NOT_VERIFIED")

    def test_path_escape_and_absolute_rejected(self):
        self.f.case["input_refs"][0]["path"] = "../system/core.md"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "OUT_OF_SCOPE", "FAIL")

    def test_absolute_path_rejected(self):
        self.f.protocol["resources"]["authority_ref"]["path"] = str(self.f.study / "authority.md")
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "OUT_OF_SCOPE", "FAIL")

    def test_symlink_escape_rejected(self):
        (self.f.runs_root / "node" / "link.txt").symlink_to(self.f.sysrepo / "core.md")
        self.f.case["input_refs"][0] = self.f.ref("runs", "node/link.txt", data=b"core v1\n", rid="extra")
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "OUT_OF_SCOPE", "FAIL")

    def test_git_tree_symlink_rejected(self):
        os.symlink("/etc/hostname", self.f.sysrepo / "lnk")
        c = commit_all(self.f.sysrepo, "C")
        self.f.protocol["arms"][0]["entry_ref"] = {"source_id": "sys", "commit": c, "path": "lnk", "sha256": "0" * 64}
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "OUT_OF_SCOPE", "FAIL")

    def test_wrong_hash_and_missing_original(self):
        self.f.case["task_ref"]["sha256"] = "1" * 64
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "HASH_MISMATCH", "FAIL")

    def test_missing_original_is_not_verified(self):
        self.f.case["input_refs"][0]["path"] = "node/resources/gone.txt"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "SOURCE_MISSING", "NOT_VERIFIED")

    def test_missing_original_bound_by_arm_is_not_verified(self):
        self.f.case["task_ref"]["path"] = "inputs/gone.md"         # task is in the arm's input_ids
        self.f.freeze()
        out = self.f.run("protocol")
        self.assertCode(out, "INPUT_UNVERIFIED", "NOT_VERIFIED")
        self.assertNotIn("INPUT_UNRESOLVED", out["text"])

    def test_whole_case_missing_is_not_verified(self):
        self.f.freeze()
        (self.f.study / "cases" / "c1" / "case.json").unlink()
        out = self.f.run("protocol")
        self.assertCode(out, "SOURCE_MISSING", "NOT_VERIFIED")
        self.assertNotIn("INPUT_UNRESOLVED", out["text"])
        self.assertNotIn("BYTE_EQUAL:", out["text"])

    def test_undeclared_input_id_still_fails(self):
        self.f.protocol["arms"][0]["input_ids"].append("nowhere")
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "INPUT_UNRESOLVED", "FAIL")

    def test_read_only_no_network_no_writes(self):
        self.ready()
        before = tree_hashes(self.f.base)
        hook = textwrap.dedent(f"""
            import json, os, runpy, sys
            events = []
            W = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
            def hook(name, args):
                if name == "open" and isinstance(args[0], (str, bytes)) and isinstance(args[2], int) \\
                        and args[2] & W and os.fsdecode(args[0]) != os.devnull:
                    events.append(["write", os.fsdecode(args[0])])
                elif name == "open" and isinstance(args[1], str) and any(c in args[1] for c in "wax+"):
                    events.append(["write", str(args[0])])
                elif name.startswith("socket."):
                    events.append([name])
                elif name == "subprocess.Popen" and os.path.basename(os.fsdecode(args[0])) != "git":
                    events.append(["exec", os.fsdecode(args[0])])
                elif name in ("os.remove", "os.rename", "os.mkdir", "shutil.rmtree", "os.symlink", "os.truncate"):
                    events.append([name])
            sys.addaudithook(hook)
            sys.argv = [{str(self.f.tool)!r}, "--study-dir", {str(self.f.study)!r}, "--phase", "evidence",
                        "--source", "sys={self.f.sysrepo}", "--source", "runs={self.f.runs_root}",
                        "--source", "studygit={self.f.study}"]
            try:
                runpy.run_path(sys.argv[0], run_name="__main__")
            except SystemExit:
                pass
            sys.stderr.write("AUDIT" + json.dumps(events))
        """)
        proc = subprocess.run([sys.executable, "-I", "-c", hook], capture_output=True, text=True, timeout=120)
        self.assertIn('"verdict": "PASS"', proc.stdout)
        events = json.loads(proc.stderr.rsplit("AUDIT", 1)[1])
        self.assertEqual(events, [], proc.stderr[-2000:])
        self.assertEqual(tree_hashes(self.f.base), before, "源原件与 Store 读取前后必须字节不变")

    def test_tool_does_not_import_network_or_store_code(self):
        src = (REPO / "tools" / "eval_check.py").read_text()
        for banned in ("import socket", "urllib", "http.client", "import requests", "brand_studio"):
            self.assertNotIn(banned, src)


class Finding4Enumeration(Base):
    def test_unregistered_failed_job_in_scope(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("completed", 2))),
                                                  ("j-b", "V2", (("failed", 1),))))
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "UNREGISTERED_ATTEMPT", "FAIL")

    def test_omitted_retry_of_registered_job(self):
        self.ready([self.f.execution(runs=["j-a:2"])])
        self.assertCode(self.f.run("evidence"), "UNREGISTERED_ATTEMPT", "FAIL")

    def test_frozen_role_boundary_excludes_other_work(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("completed", 2))),
                                                  ("j-m", "Main", (("failed", 1),))))
        self.f.write_store()
        self.f.protocol["source_scope"][0]["roles"] = ["V2"]
        self.ready()
        self.assertEqual(self.f.run("evidence")["verdict"], "PASS")

    def test_unregistered_store_in_scope(self):
        self.f.write_store("ws2")
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "ws2", "kind": "e73_store"})
        self.ready()
        self.assertCode(self.f.run("evidence"), "UNREGISTERED_SOURCE", "FAIL")

    def test_unbound_scope_link_to_other_file_rejected(self):
        ws2 = self.f.runs_root / "ws2"
        ws2.mkdir()
        os.symlink("../ws1/records.json", ws2 / "records.json")
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "ws2", "kind": "e73_store"})
        self.ready()
        out = self.f.run("evidence")
        self.assertEqual(out["verdict"], "FAIL", out["text"])
        self.assertTrue("STORE_NOT_AUTHORITATIVE" in out["text"] or "SCOPE_DUPLICATE" in out["text"], out["text"])
        self.assertNotIn("runs:ws2 从来源独立枚举", out["text"])

    def test_registered_run_of_excluded_role_rejected(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("completed", 2))),
                                                  ("j-m", "Main", (("completed", 1),))))
        self.f.write_store()
        self.f.protocol["source_scope"][0]["roles"] = ["V2"]
        self.ready([self.f.execution(runs=["j-a:1", "j-a:2", "j-m:1"])])
        self.assertCode(self.f.run("evidence"), "ROLE_EXCLUDED", "FAIL")

    def test_registered_run_without_role_source_not_verified(self):
        self.f.store = self.f.default_store(jobs=(("j-a", None, (("failed", 1), ("completed", 2))),))
        self.f.write_store()
        self.f.protocol["source_scope"][0]["roles"] = ["V2"]
        self.ready()
        self.assertCode(self.f.run("evidence"), "ROLE_UNKNOWN", "NOT_VERIFIED")

    def test_duplicate_scope_cannot_override_roles(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("completed", 2))),
                                                  ("j-m", "Main", (("failed", 1),))))
        self.f.write_store()
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "ws1", "kind": "e73_store", "roles": ["V2"]})
        self.ready()
        out = self.f.run("evidence")
        self.assertCode(out, "SCOPE_DUPLICATE", "FAIL")

    def test_alias_scope_of_same_physical_store_is_duplicate(self):
        self.f.protocol["source_scope"].append({"source_id": "alias", "path": "ws1", "kind": "e73_store", "roles": ["V2"]})
        self.ready()
        self.assertCode(self.f.run("evidence", extra=[f"alias={self.f.runs_root}"]), "SCOPE_DUPLICATE", "FAIL")

    def test_store_ref_with_commit_rejected(self):
        ex = self.f.execution()
        ex["store_ref"]["commit"] = "a" * 40
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "STORE_COMMIT_UNSUPPORTED", "FAIL")

    def test_running_attempt_has_no_verified_outcome(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("running", 2))),))
        self.f.write_store()
        ex = self.f.execution()
        ex["source_refs"] = []
        self.ready([ex])
        out = self.f.run("evidence")
        self.assertCode(out, "OUTCOME_UNVERIFIED", "NOT_VERIFIED")

    def test_running_attempt_is_not_zero_output(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("running", 1),)),))
        self.f.store["in_run_images"] = []
        self.f.write_store()
        ex = self.f.execution(runs=["j-a:1"])
        ex["source_refs"] = []
        self.ready([ex])
        out = self.f.run("evidence")
        self.assertCode(out, "OUTCOME_UNVERIFIED", "NOT_VERIFIED")
        self.assertNotIn("零产出由 Store 运行状态证明", out["text"])

    def test_cancelled_attempt_is_known_zero_output(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("cancelled", 1),)),))
        self.f.store["in_run_images"] = []
        self.f.write_store()
        ex = self.f.execution(runs=["j-a:1"])
        ex["source_refs"] = []
        self.ready([ex])
        out = self.f.run("evidence")
        self.assertNotIn("OUTCOME_UNVERIFIED", out["text"])
        self.assertIn("零产出由 Store 运行状态证明", out["text"])

    def test_unbound_store_outside_frozen_roles_is_not_omission(self):
        self.f.write_store("ws2", store=self.f.default_store(jobs=(("j-m", "Main", (("failed", 1),)),)))
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "ws2", "kind": "e73_store", "roles": ["V2"]})
        self.ready()
        out = self.f.run("evidence")
        self.assertNotIn("UNREGISTERED", out["text"])
        self.assertEqual(out["verdict"], "PASS", out["text"])

    def test_store_outside_frozen_scope_rejected(self):
        self.f.write_store("ws-other-arm")
        self.ready([self.f.execution(records="ws-other-arm/records.json")])
        self.assertCode(self.f.run("evidence"), "SCOPE_ESCAPE", "FAIL")

    def stale_copy(self, name):
        """Write a successes-only copy of ws1/records.json under ws1/<name>; the authoritative file keeps the failure."""
        ws = self.f.runs_root / "ws1"
        full = (ws / "records.json").read_bytes()
        self.f.write_store(store=self.f.default_store(jobs=(("j-a", "V2", (("completed", 1),)),)))
        (ws / "records.json").rename(ws / name)
        (ws / "records.json").write_bytes(full)

    def test_index_cannot_select_stale_store_copy(self):
        self.stale_copy("old-records.json")
        self.ready([self.f.execution(runs=["j-a:1"], records="ws1/old-records.json")])
        out = self.f.run("evidence")
        self.assertCode(out, "STORE_NOT_AUTHORITATIVE", "FAIL")
        self.assertIn("正式 Store 冻结范围内 2 个实际 attempt 未登记", out["text"])   # authoritative Store still read

    def test_records_json_link_to_stale_copy_rejected(self):
        self.stale_copy("old.json")
        ws2 = self.f.runs_root / "ws2"
        shutil.copytree(self.f.runs_root / "ws1" / "objects", ws2 / "objects")
        os.symlink("../ws1/old.json", ws2 / "records.json")
        self.f.protocol["source_scope"] = [{"source_id": "runs", "path": "ws2", "kind": "e73_store"}]
        self.ready([self.f.execution(runs=["j-a:1"], records="ws2/records.json")])
        out = self.f.run("evidence")
        self.assertCode(out, "STORE_NOT_AUTHORITATIVE", "FAIL")
        self.assertNotIn("全部登记且身份唯一", out["text"])

    def test_unbound_scope_without_readable_store_not_verified(self):
        (self.f.runs_root / "ws-empty").mkdir()
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "ws-empty", "kind": "e73_store"})
        self.ready()
        self.assertCode(self.f.run("evidence"), "SCOPE_UNREAD", "NOT_VERIFIED")

    def test_unsupported_scope_kind_not_verified(self):
        self.f.protocol["source_scope"].append({"source_id": "runs", "path": "node", "kind": "codex_rollout"})
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "SCOPE_UNSUPPORTED", "NOT_VERIFIED")

    def test_same_run_under_two_execution_ids(self):
        self.ready([self.f.execution("e1"), self.f.execution("e2")])
        self.assertCode(self.f.run("evidence"), "DUPLICATE_EXECUTION", "FAIL")

    def test_resume_counted_as_independent_sample(self):
        self.ready([self.f.execution("e1", runs=["j-a:1"]), self.f.execution("e2", runs=["j-a:2"])])
        self.assertCode(self.f.run("evidence"), "DUPLICATE_EXECUTION", "FAIL")

    def test_zero_output_failure_is_checkable(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1),)),))
        self.f.write_store()
        ex = self.f.execution(runs=["j-a:1"])
        ex["source_refs"] = []
        self.ready([ex])
        out = self.f.run("evidence")
        self.assertEqual(out["verdict"], "PASS", out["text"])
        self.assertIn("零产出由 Store 运行状态证明", out["text"])

    def test_output_exists_but_deliverable_not_referenced(self):
        ex = self.f.execution()
        ex["source_refs"] = []
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "DELIVERABLE_MISSING", "NOT_VERIFIED")

    def test_deliverable_not_in_store(self):
        ex = self.f.execution()
        ex["source_refs"] = [self.f.ref("study", "method.md", rid="deliverable")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "DELIVERABLE_UNBOUND", "NOT_VERIFIED")


class Finding5Reuse(Base):
    def make_origin(self, freeze=True, system_commit=None, date=None, mutate_current=None, current_date=None,
                    origin_roles=None, current_scope=()):
        """Origin study s0 under runs root owning the execution; current study reuses it."""
        origin = self.f.runs_root / "s0"
        origin.mkdir()
        for name in ("authority.md", "method.md"):
            shutil.copy(self.f.study / name, origin / name)
        init_repo(origin)
        p = copy.deepcopy(self.f.protocol)
        p["study_id"] = "s0"
        p["cases"] = []
        p["common"]["core_refs"].append(self.f.ref("runs", "inputs/task.md", rid="task"))
        p["source_scope"] = [{"source_id": "runs", "path": "ws1", "kind": "e73_store"}]
        if origin_roles:
            p["source_scope"][0]["roles"] = origin_roles
        pbytes = json.dumps(p).encode()
        (origin / "protocol.json").write_bytes(pbytes)
        c = commit_all(origin, "freeze s0", date)
        if system_commit:
            for rec in self.f.store["records"]:
                rec["system_commit"] = system_commit
            self.f.write_store()
        ex = self.f.execution("e0")
        runs = {"schema_version": 1, "study_id": "s0", "protocol_ref": {"path": "protocol.json", "sha256": sha(pbytes)},
                "freeze_evidence": [{"source_id": "origin", "commit": c, "path": "protocol.json", "sha256": sha(pbytes)}]
                if freeze else [], "executions": [ex], "reused_executions": []}
        (origin / "runs.json").write_text(json.dumps(runs))
        if mutate_current:
            mutate_current(self.f.protocol)
        self.f.protocol["source_scope"] = list(current_scope)
        self.f.freeze(current_date)
        self.f.runs["reused_executions"] = [{"runs_ref": self.f.ref("runs", "s0/runs.json"),
                                             "execution_id": "e0", "arm_ids": ["H-H"]}]
        self.f.save_runs()
        return [f"origin={origin}"]

    def test_legal_reuse_reads_origin(self):
        extra = self.make_origin()
        out = self.f.run("evidence", extra=extra)
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])
        self.assertIn("回读原研究 s0", out["text"])

    def test_reuse_without_origin_freeze_not_verified(self):
        extra = self.make_origin(freeze=False)
        out = self.f.run("evidence", extra=extra)
        self.assertCode(out, "REUSE_UNVERIFIED", "NOT_VERIFIED")
        self.assertNotIn("回读原研究 s0", out["text"])

    def test_reuse_bound_to_other_candidate_fails(self):
        extra = self.make_origin(system_commit="f" * 40)
        self.assertCode(self.f.run("evidence", extra=extra), "CANDIDATE_MISMATCH", "FAIL")

    def test_reused_run_registered_again_as_new(self):
        extra = self.make_origin()
        self.f.protocol["source_scope"] = [{"source_id": "runs", "path": "ws1", "kind": "e73_store"}]
        reused = self.f.runs["reused_executions"]
        self.ready()
        self.f.runs["reused_executions"] = reused
        self.f.save_runs()
        self.assertCode(self.f.run("evidence", extra=extra), "DUPLICATE_EXECUTION", "FAIL")

    def test_reuse_pointer_to_non_runs_file_fails(self):
        self.f.freeze()
        self.f.runs["reused_executions"] = [{"runs_ref": self.f.ref("runs", "inputs/task.md"),
                                             "execution_id": "e0", "arm_ids": ["H-H"]}]
        self.f.save_runs()
        self.assertCode(self.f.run("evidence"), "REUSE_FORMAT", "FAIL")


class Finding6Binding(Base):
    def test_completed_run_without_native_launch(self):
        self.f.store["native_launches"] = [l for l in self.f.store["native_launches"] if l["pid"] != 102]
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "LAUNCH_UNVERIFIED", "NOT_VERIFIED")

    def test_one_run_labelled_three_ways_with_unregistered_failure(self):
        # Scope holds J1 completed (R1) and independent J2 failed (R2); execution names only R1.
        self.f.store = self.f.default_store(jobs=(("j-1", "V2", (("completed", 1),)),
                                                  ("j-2", "V2", (("failed", 1),))))
        self.f.write_store()
        ex = self.f.execution(runs=["j-1:1"])
        ex["source_refs"] += [{"id": k, **self.f.ref("runs", "ws1/records.json")} for k in ("launch", "session", "outcome")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "UNREGISTERED_ATTEMPT", "FAIL")

    def test_every_comparison_arm_needs_execution(self):
        arm = copy.deepcopy(self.f.protocol["arms"][0])
        arm["id"] = "H-N"
        self.f.protocol["arms"].append(arm)
        self.f.protocol["comparison"]["arm_ids"] = ["H-H", "H-N"]
        self.ready()
        self.assertCode(self.f.run("evidence"), "ARM_NOT_RUN", "NOT_VERIFIED")

    def test_launch_points_to_other_candidate(self):
        for rec in self.f.store["records"]:
            rec["system_commit"] = "f" * 40
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "CANDIDATE_MISMATCH", "FAIL")

    def test_wrong_commit_with_identical_bytes_still_fails(self):
        for rec in self.f.store["records"]:
            rec["system_commit"] = self.f.commit_b
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "CANDIDATE_MISMATCH", "FAIL")

    def test_requested_model_differs_from_protocol(self):
        for rec in self.f.store["records"]:
            rec["requested_model"] = "m2"
        self.f.write_store()
        self.ready()
        self.assertCode(self.f.run("evidence"), "CONFIG_MISMATCH", "FAIL")

    def test_native_config_unknown_is_not_assumed(self):
        for rec in self.f.store["records"]:
            del rec["requested_model"]
        self.f.write_store()
        self.ready()
        out = self.f.run("evidence")
        self.assertNotIn("CONFIG_MISMATCH", out["text"])
        self.assertIn("配置未知，不得视为相同或不同", out["text"])

    def test_harness_dropped_input_is_tested_failure(self):
        for rec in self.f.store["records"]:
            rec["input_sha256"] = {"core.md": sha(b"core v1\n")}      # task never reached target
        self.f.write_store()
        self.ready()
        out = self.f.run("evidence")
        self.assertEqual(out["verdict"], "PASS", out["text"])
        self.assertIn("被测失败", out["text"])

    def test_input_bytes_from_other_source_do_not_prove_supply(self):
        st = self.f.store
        st["inputs"] = []
        for rec in st["records"]:
            rec["input_sha256"] = {"core.md": sha(b"core v1\n")}
        self.f.write_store()
        (self.f.study / "copy.md").write_bytes(self.f.task)
        ex = self.f.execution()
        ex["provided_refs"] = [self.f.ref("study", "copy.md", rid="task")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "INPUT_UNPROVEN", "NOT_VERIFIED")

    def test_researcher_provided_wrong_bytes(self):
        (self.f.runs_root / "inputs" / "other.md").write_bytes(b"other brief\n")
        ex = self.f.execution()
        ex["provided_refs"] = [self.f.ref("runs", "inputs/other.md", rid="task")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "INPUT_MISMATCH", "FAIL")

    def test_receipt_copied_from_expected_file(self):
        ex = self.f.execution()
        ex["receipt_refs"] = [self.f.ref("runs", "inputs/task.md", rid="task")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "RECEIPT_COPIED", "FAIL")

    def test_source_only_asset_blocks_protocol_and_fails_run(self):
        self.f.case["readiness"] = "SOURCE_ONLY"
        self.f.case["supported_uses"] = []
        self.ready()
        self.assertCode(self.f.run("protocol"), "ASSET_NOT_READY", "NOT_VERIFIED")
        self.assertCode(self.f.run("evidence"), "ASSET_NOT_READY", "FAIL")

    def test_ready_scope_must_cover_study_use(self):
        self.f.freeze()
        self.f.protocol["cases"][0]["use"] = "heldout"
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "ASSET_SCOPE", "FAIL")

    def test_same_id_cannot_impersonate_other_bytes(self):
        self.f.case["input_refs"].append(self.f.ref("sys", "core.md", commit=self.f.commit_a, rid="core"))
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "INPUT_AMBIGUOUS", "FAIL")


class Cost(Base):
    def test_missing_usage_claimed_as_zero(self):
        for s in self.f.store["summaries"]:
            del s["usage"]
        self.f.write_store()
        ex = self.f.execution()
        ex["cost_scope"][0]["value"] = 0
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "UNKNOWN_AS_VALUE", "FAIL")

    def test_missing_usage_must_be_declared_unknown(self):
        for s in self.f.store["summaries"]:
            del s["usage"]
        self.f.write_store()
        ex = self.f.execution()
        ex["cost_unknown"] = []
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "COST_UNKNOWN_UNDECLARED", "NOT_VERIFIED")

    def test_cumulative_snapshots_summed_twice(self):
        for s in self.f.store["summaries"]:
            s["usage_turns"] = [s["usage"], s["usage"]]
        self.f.write_store()
        ex = self.f.execution()
        ex["cost_scope"][0]["value"] = sum(2 * s["usage"]["input_tokens"] for s in self.f.store["summaries"])
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "COST_MISMATCH", "FAIL")

    def test_correct_incremental_value_accepted(self):
        ex = self.f.execution()
        ex["cost_scope"][0]["value"] = sum(s["usage"]["input_tokens"] for s in self.f.store["summaries"])
        self.ready([ex])
        self.assertEqual(self.f.run("evidence")["verdict"], "PASS")

    def test_e73_usage_declared_cumulative(self):
        ex = self.f.execution()
        ex["cost_scope"][0]["aggregation"] = "cumulative"
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "COST_AGGREGATION", "FAIL")

    def test_request_usage_deduplicated_by_response_id(self):
        for s in self.f.store["summaries"]:
            r = dict(s["usage"], response_id="resp-1")
            s["usage_requests"] = [r, dict(r)]                       # same response reported twice
        self.f.write_store()
        ex = self.f.execution()
        ex["cost_scope"][0]["value"] = sum(s["usage"]["input_tokens"] for s in self.f.store["summaries"])
        self.ready([ex])
        self.assertEqual(self.f.run("evidence")["verdict"], "PASS")

    def test_request_usage_conflicting_with_summary_stays_unknown(self):
        for s in self.f.store["summaries"]:
            s["usage_requests"] = [usage(99)]
        self.f.write_store()
        ex = self.f.execution()
        ex["cost_scope"][0]["value"] = sum(s["usage"]["input_tokens"] for s in self.f.store["summaries"])
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "UNKNOWN_AS_VALUE", "FAIL")

    def test_cost_identity_repeated_in_one_execution(self):
        ex = self.f.execution()
        ex["cost_scope"].append(copy.deepcopy(ex["cost_scope"][0]))
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "COST_DOUBLE_COUNT", "FAIL")

    def test_budget_exceeded(self):
        self.f.protocol["resources"]["limits"] = [{"scope": "per_arm", "metric": "attempts", "unit": "runs", "value": 1}]
        self.ready()
        self.assertCode(self.f.run("evidence"), "BUDGET_EXCEEDED", "FAIL")

    def test_budget_unit_mismatch(self):
        self.f.protocol["resources"]["limits"] = [{"scope": "total", "metric": "input_tokens", "unit": "USD", "value": 1}]
        self.f.freeze()
        self.assertCode(self.f.run("protocol"), "LIMIT_UNIT", "FAIL")

    def test_budget_with_unknown_usage_not_verified(self):
        for s in self.f.store["summaries"]:
            del s["usage"]
        self.f.write_store()
        self.f.protocol["resources"]["limits"] = [{"scope": "total", "metric": "input_tokens", "unit": "tokens", "value": 10**9}]
        self.ready()
        self.assertCode(self.f.run("evidence"), "BUDGET_UNVERIFIED", "NOT_VERIFIED")


class Findings7to10(Finding5Reuse):
    """Recheck findings: reuse/arm actual conditions, equal-second freeze, deliverable relation."""

    def add_native_arm(self):
        arm = copy.deepcopy(self.f.protocol["arms"][0])
        arm.update(id="H-N", environment="native", system_commit=None)
        self.f.protocol["arms"].append(arm)
        self.f.protocol["comparison"]["arm_ids"] = ["H-H", "H-N"]

    def test_reuse_with_changed_core_fails(self):
        (self.f.sysrepo / "core2.md").write_bytes(b"core v2\n")
        c = commit_all(self.f.sysrepo, "core v2")
        new_core = self.f.ref("sys", "core2.md", commit=c, rid="core")

        def change_core(p):
            p["common"]["core_refs"] = [new_core]
            p["resources"]["limits"] = [{"scope": "total", "metric": "attempts", "unit": "runs",
                                         "value": None, "unknown_reason": "reuse only"}]
        extra = self.make_origin(mutate_current=change_core)
        out = self.f.run("evidence", extra=extra)
        self.assertCode(out, "REUSE_INCOMPATIBLE", "FAIL")

    def test_reused_run_of_role_excluded_by_origin_scope_rejected(self):
        extra = self.make_origin(origin_roles=["Main"])            # fixture runs are V2
        self.assertCode(self.f.run("evidence", extra=extra), "ROLE_EXCLUDED", "FAIL")

    def test_reuse_blocked_by_current_scope_roles_on_same_store(self):
        scope = {"source_id": "runs", "path": "ws1", "kind": "e73_store", "roles": ["Main"]}   # runs are V2
        extra = self.make_origin(current_scope=[scope])
        self.assertCode(self.f.run("evidence", extra=extra), "ROLE_EXCLUDED", "FAIL")

    def test_reuse_blocked_by_current_scope_alias_of_same_store(self):
        scope = {"source_id": "alias", "path": "ws1", "kind": "e73_store", "roles": ["Main"]}
        extra = self.make_origin(current_scope=[scope]) + [f"alias={self.f.runs_root}"]
        self.assertCode(self.f.run("evidence", extra=extra), "ROLE_EXCLUDED", "FAIL")

    def test_reuse_admitted_by_current_scope_roles_on_same_store(self):
        scope = {"source_id": "alias", "path": "ws1", "kind": "e73_store", "roles": ["V2"]}
        extra = self.make_origin(current_scope=[scope]) + [f"alias={self.f.runs_root}"]
        out = self.f.run("evidence", extra=extra)
        self.assertNotIn("ROLE_EXCLUDED", out["text"])
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])

    def test_origin_duplicate_scope_rejected(self):
        extra = self.make_origin(origin_roles=["V2"])
        origin = self.f.runs_root / "s0"
        p = json.loads((origin / "protocol.json").read_text())
        p["source_scope"].append({"source_id": "runs", "path": "ws1", "kind": "e73_store", "roles": ["Main"]})
        pbytes = json.dumps(p).encode()
        (origin / "protocol.json").write_bytes(pbytes)
        c = commit_all(origin, "dup scope")
        runs = json.loads((origin / "runs.json").read_text())
        runs["protocol_ref"]["sha256"] = sha(pbytes)
        runs["freeze_evidence"] = [{"source_id": "origin", "commit": c, "path": "protocol.json", "sha256": sha(pbytes)}]
        (origin / "runs.json").write_text(json.dumps(runs))
        self.f.runs["reused_executions"][0]["runs_ref"] = self.f.ref("runs", "s0/runs.json")
        self.f.save_runs()
        self.assertCode(self.f.run("evidence", extra=extra), "SCOPE_DUPLICATE", "FAIL")

    def edit_origin_execution(self, edit):
        origin = self.f.runs_root / "s0"
        runs = json.loads((origin / "runs.json").read_text())
        edit(runs["executions"][0])
        (origin / "runs.json").write_text(json.dumps(runs))
        self.f.runs["reused_executions"][0]["runs_ref"] = self.f.ref("runs", "s0/runs.json")
        self.f.save_runs()

    def test_reused_execution_without_deliverable_ref_not_verified(self):
        extra = self.make_origin()
        self.edit_origin_execution(lambda ex: ex.update(source_refs=[]))
        self.assertCode(self.f.run("evidence", extra=extra), "DELIVERABLE_MISSING", "NOT_VERIFIED")

    def test_reused_execution_with_misbound_deliverable_fails(self):
        extra = self.make_origin()
        summary = json.dumps(self.f.store["summaries"][1], sort_keys=True).encode()
        self.edit_origin_execution(lambda ex: ex.update(
            source_refs=[self.f.ref("runs", f"ws1/objects/{sha(summary)}", rid="deliverable")]))
        self.assertCode(self.f.run("evidence", extra=extra), "DELIVERABLE_MISBOUND", "FAIL")

    def test_reused_execution_deliverable_bound(self):
        extra = self.make_origin()
        out = self.f.run("evidence", extra=extra)
        self.assertIn("s0/e0 1 件交付原件对应本执行 run/attempt 的实际产出", out["text"])
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])

    def test_reuse_with_current_session_requirement_not_verified(self):
        extra = self.make_origin(mutate_current=lambda p: p["required_evidence"].append("session"))
        self.assertCode(self.f.run("evidence", extra=extra), "SESSION_UNSUPPORTED", "NOT_VERIFIED")

    def test_reuse_with_origin_session_requirement_not_verified(self):
        def origin_needs_session(p):
            p["required_evidence"].append("session")
        origin = self.f.runs_root / "s0"
        extra = self.make_origin()
        p = json.loads((origin / "protocol.json").read_text())
        origin_needs_session(p)
        pbytes = json.dumps(p).encode()
        (origin / "protocol.json").write_bytes(pbytes)
        c = commit_all(origin, "origin needs session")
        runs = json.loads((origin / "runs.json").read_text())
        runs["protocol_ref"]["sha256"] = sha(pbytes)
        runs["freeze_evidence"] = [{"source_id": "origin", "commit": c, "path": "protocol.json", "sha256": sha(pbytes)}]
        (origin / "runs.json").write_text(json.dumps(runs))
        self.f.runs["reused_executions"][0]["runs_ref"] = self.f.ref("runs", "s0/runs.json")
        self.f.save_runs()
        self.assertCode(self.f.run("evidence", extra=extra), "SESSION_UNSUPPORTED", "NOT_VERIFIED")

    def test_reuse_with_conflicting_origin_cost_fails(self):
        extra = self.make_origin()
        self.edit_origin_execution(lambda ex: ex["cost_scope"][0].update(value=999))
        self.assertCode(self.f.run("evidence", extra=extra), "COST_MISMATCH", "FAIL")

    def test_reuse_origin_cost_verified_once_not_counted_as_spend(self):
        extra = self.make_origin()
        self.edit_origin_execution(lambda ex: ex["cost_scope"][0].update(value=300))
        self.f.runs["reused_executions"].append(copy.deepcopy(self.f.runs["reused_executions"][0]))
        self.f.save_runs()
        out = self.f.run("evidence", extra=extra)
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])
        self.assertEqual(out["text"].count("input_tokens=300 由来源计算"), 1, out["text"])
        self.assertIn("本研究无新增执行，增量为 0", out["text"])

    def test_reused_running_attempt_has_no_verified_outcome(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("failed", 1), ("running", 2))),))
        self.f.write_store()
        extra = self.make_origin()
        self.edit_origin_execution(lambda ex: ex.update(source_refs=[]))
        self.assertCode(self.f.run("evidence", extra=extra), "OUTCOME_UNVERIFIED", "NOT_VERIFIED")

    def test_one_origin_mapped_to_exclusive_environments(self):
        self.add_native_arm()
        extra = self.make_origin()
        self.f.runs["reused_executions"].append({"runs_ref": self.f.ref("runs", "s0/runs.json"),
                                                 "execution_id": "e0", "arm_ids": ["H-N"]})
        self.f.save_runs()
        out = self.f.run("evidence", extra=extra)
        self.assertEqual(out["verdict"], "FAIL", out["text"])
        self.assertTrue("ARM_CONFLICT" in out["text"] or "REUSE_INCOMPATIBLE" in out["text"], out["text"])
        self.assertIn("ARM_NOT_RUN", out["text"])          # H-N is not covered by the diyu-v4 run

    def test_direct_execution_for_exclusive_environments(self):
        self.add_native_arm()
        self.ready([self.f.execution(arms=("H-H", "H-N"))])
        self.assertCode(self.f.run("evidence"), "ARM_CONFLICT", "FAIL")

    def test_reused_twice_for_same_arm_counted_once(self):
        extra = self.make_origin()
        self.f.runs["reused_executions"].append(copy.deepcopy(self.f.runs["reused_executions"][0]))
        self.f.save_runs()
        out = self.f.run("evidence", extra=extra)
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])
        self.assertEqual(out["text"].count("原始 usage"), 1, out["text"])

    def test_reuse_of_older_run_included_before_it_ran(self):
        self.f.store = self.f.default_store(starts=PAST)
        self.f.write_store()
        extra = self.make_origin(date="2019-06-01T00:00:00+00:00", current_date="2019-07-01T00:00:00+00:00")
        out = self.f.run("evidence", extra=extra)
        self.assertNotIn("POST_HOC_FREEZE", out["text"])
        self.assertNotIn("REUSE_UNVERIFIED", out["text"])
        self.assertNotEqual(out["verdict"], "FAIL", out["text"])

    def test_reuse_named_only_after_the_run_is_not_qualified(self):
        self.f.store = self.f.default_store(starts=PAST)
        self.f.write_store()
        extra = self.make_origin(date="2019-06-01T00:00:00+00:00")       # current study frozen now, after 2020 runs
        out = self.f.run("evidence", extra=extra)
        self.assertCode(out, "REUSE_UNVERIFIED", "NOT_VERIFIED")
        self.assertIn("运行前已纳入本研究", out["text"])
        self.assertNotIn("POST_HOC_FREEZE", out["text"])

    def test_freeze_and_first_launch_in_same_second(self):
        self.f.freeze()
        when = git(self.f.study, "log", "-1", "--format=%cI")
        stamp = when.replace("Z", "+00:00")
        self.f.store = self.f.default_store(starts=stamp[:19] + ".{:06d}" + stamp[19:])
        for r in self.f.store["runs"] + self.f.store["native_launches"] + self.f.store["records"]:
            r["started_at"] = r["started_at"].replace(".00000", ".50000")
        self.f.write_store()
        self.f.runs["executions"] = [self.f.execution()]
        self.f.save_runs()
        out = self.f.run("evidence")
        self.assertCode(out, "FREEZE_ORDER_UNRESOLVED", "NOT_VERIFIED")
        self.assertNotIn("早于首个启动", out["text"])

    def test_summary_json_cannot_stand_in_for_deliverable(self):
        summary = json.dumps(self.f.store["summaries"][1], sort_keys=True).encode()
        ex = self.f.execution()
        ex["source_refs"] = [self.f.ref("runs", f"ws1/objects/{sha(summary)}", rid="deliverable")]
        self.ready([ex])
        self.assertCode(self.f.run("evidence"), "DELIVERABLE_MISBOUND", "FAIL")

    def test_output_of_other_attempt_is_not_this_executions_deliverable(self):
        self.f.store = self.f.default_store(jobs=(("j-a", "V2", (("completed", 1),)), ("j-b", "V2", (("completed", 1),))))
        self.f.store["in_run_images"] = [{"job": "j-b", "attempt": 1, "sha256": sha(self.f.image)}]
        self.f.write_store()
        e1 = self.f.execution("e1", runs=["j-a:1"])
        e2 = self.f.execution("e2", runs=["j-b:1"])
        e2["source_refs"] = []
        e2["cost_scope"][0]["source_id"] = "other"
        self.f.protocol["arms"][0]["system_commit"] = self.f.commit_a
        self.ready([e1, e2])
        self.assertCode(self.f.run("evidence"), "DELIVERABLE_MISBOUND", "FAIL")


def tree_hashes(root):
    return {str(p.relative_to(root)): sha(p.read_bytes()) for p in sorted(Path(root).rglob("*"))
            if p.is_file() and not p.is_symlink() and ".git" not in p.parts}


if __name__ == "__main__":
    unittest.main()
