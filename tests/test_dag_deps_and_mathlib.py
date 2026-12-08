"""DAG admission, isolated proof contracts and end-to-end Lean compilation."""

import json
import os
import runpy
import shutil
import subprocess
from contextlib import closing
from pathlib import Path

from concurrent.futures import ThreadPoolExecutor

import pytest

from proofmesh import import_gap
from proofmesh.db import ProofMeshDB
from proofmesh.merger import theorem_signature
from proofmesh.service import ProofMeshService
from proofmesh.verifier import Verifier


MODULE = "Conjectures.Demo.SharedDag"
SHARED = "def Witness : Prop := True\n@[simp] theorem witness : Witness := True.intro"
WITNESS = "ProofMesh.Shared.Witness"


def child(name, *deps, statement=WITNESS, imports=()):
    return dict(node_id=name, statement=statement, depends_on=list(deps), imports=list(imports))


@pytest.fixture
def lean436(monkeypatch):
    pinned = Path.home() / ".elan/toolchains/leanprover--lean4---v4.36.0/bin"
    if (pinned / "lake").is_file():
        monkeypatch.setenv("PATH", str(pinned) + os.pathsep + os.environ["PATH"])
    if not shutil.which("lake"):
        pytest.skip("Lean 4.36.0 Lake unavailable")
    version = subprocess.check_output(["lake", "env", "lean", "--version"], text=True)
    if "version 4.36.0," not in version:
        pytest.skip("requires Lean 4.36.0")
    monkeypatch.delenv("PROOFMESH_L2_IMAGE", raising=False)


def make_dag(svc):
    return svc.create_task(MODULE, WITNESS, task_id="dag", root_node_id="root", shared_prelude=SHARED,
                           child_specs=[child("sub_1"), child("sub_2", "sub_1", "sub_1"),
                                        child("sub_3", "sub_2")], glue_proof="by exact sub_3")


def prove(svc, name, body, **kwargs):
    svc.claim_node(name, "prover", model_id="gpt-5.4")
    result = svc.submit_proof(name, "prover", body, **kwargs)
    assert result["ok"], result["diagnostic"]
    assert result["compiler_checked"] == (svc.verifier.backend == "lean")


def exercise_dag(svc):
    task = make_dag(svc)
    prelude = SHARED.replace("@[simp]", "@[local simp]")
    assert task["shared_prelude"] == prelude
    assert [(n["node_id"], n["depends_on"]) for n in svc.list_open_nodes("dag")] == [
        ("sub_1", []), ("sub_2", ["sub_1"]), ("sub_3", ["sub_2"])]
    claim = svc.claim_node("sub_2", "prover", model_id="gpt-6-sol")
    assert claim["depends_on"] == ["sub_1"] and claim["shared_prelude"] == prelude
    assert claim["signature"] == f"theorem goal (sub_1 : ({WITNESS})) : {WITNESS}"
    assert prelude in claim["template"] and f"example : Prop := ({WITNESS})" in claim["template"]
    keep = "private theorem keep (a b : ProofMesh.Shared.Witness) : ProofMesh.Shared.Witness := a"
    result = svc.submit_refinement("sub_2", "prover", [child("left"), child("right", "left")],
                                   "by exact keep sub_1 right", helpers=keep)
    assert result["ok"], result["diagnostic"]
    # Work can finish in reverse dependency order. Compilation supplies closed hypotheses.
    with ThreadPoolExecutor(max_workers=2) as pool:
        later = pool.submit(prove, svc, "sub_3", "by exact keep sub_2 ProofMesh.Shared.witness", helpers=keep)
        prove(svc, "right", "by exact keep left ProofMesh.Shared.witness", helpers=keep)
        later.result()
        earlier = pool.submit(prove, svc, "sub_1", "ProofMesh.Shared.witness")
        prove(svc, "left", "ProofMesh.Shared.witness")
        earlier.result()
    merged = svc.get_merged_proof("dag")
    assert merged["status"] == "MERGED", merged["merge_error"]
    source = merged["merged_source"]
    assert source.count("namespace ProofMesh.Shared\n") == 1
    positions = {key: source.index("namespace ProofMesh.Node_" + key + "\n")
                 for key in ("sub_1", "sub_2", "sub_3", "left", "right")}
    assert positions["left"] < positions["right"] < positions["sub_2"]
    assert positions["sub_1"] < positions["sub_2"] < positions["sub_3"] < source.index("theorem " + MODULE)
    middle = source[positions["sub_2"]:positions["sub_3"]]
    assert middle.index("have sub_1 :") < middle.index("have left :") < middle.index("have right :")
    assert f"theorem goal : {WITNESS}" in middle
    return source


def test_mock_dag():
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        for invalid in ("/- unclosed", "theorem bad : True := by sorry", "theorem bad : True := by\n  fail"):
            with pytest.raises(ValueError):
                svc.create_task(MODULE, "True", shared_prelude=invalid)
        assert not svc.list_tasks()
        exercise_dag(svc)


def test_core_lean_dag(lean436, tmp_path):
    v = Verifier("lean", project_dir=tmp_path)
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, v)
        with pytest.raises(ValueError, match="Unknown identifier|Unknown constant"):
            svc.create_task(MODULE, "True", shared_prelude="def invalid : Nat := missingSharedTerm")
        assert not svc.list_tasks()
        source = exercise_dag(svc)
        result = v.check_axioms(source, MODULE)
        assert result.ok and result.compiler_checked, result.diagnostic


def test_dep_validation_and_pruning():
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        for dep in ("root", "a", "b", "missing"):
            with pytest.raises(ValueError, match="cycle|depends_on"):
                svc.create_task(MODULE, "True", task_id="invalid", root_node_id="root",
                                child_specs=[child("a", dep), child("b")], glue_proof="by trivial")
        assert not svc.list_tasks()
        make_dag(svc)
        svc.claim_node("sub_1", "p", model_id="gpt-6-sol")
        for dep in ("sub_2", "root"):
            with pytest.raises(ValueError, match="cycle"):
                svc.submit_refinement("sub_1", "p", [child("a", dep), child("b")], "by exact a")
        svc.force_release_node("sub_1")
        svc.replan_node("sub_1", child_specs=[child("inner", imports=["Lib.A"])], glue_proof="by exact inner")
        svc.replan_node("sub_2", child_specs=[child("other", "inner"), child("next", "other")],
                        glue_proof="by exact sub_1")
        assert "import Lib.A\n" in svc.claim_node("next", "p", model_id="gpt-5.4")["template"]
        with pytest.raises(ValueError, match=r"cannot prune node\(s\) referenced by active depends_on: inner"):
            svc.replan_node("sub_1", proof_body="by trivial")
        assert "inner" in {n["node_id"] for n in svc.list_open_nodes("dag")}
        svc.force_release_node("next")
        svc.replan_node("sub_2")
        svc.replan_node("sub_1")
        svc.create_task(MODULE, "True", root_node_id="foreign")
        for dep in ("inner", "foreign"):
            with pytest.raises(ValueError, match="depends_on"):
                svc.replan_node("sub_1", child_specs=[child("fresh", dep)], glue_proof="by trivial")


def test_refinement_rechecks_edges_after_compilation(monkeypatch):
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        make_dag(svc)
        svc.replan_node("sub_1", child_specs=[child("inner")], glue_proof="by exact inner")
        svc.claim_node("sub_2", "p", model_id="gpt-6-sol")
        verify = svc.verifier.verify

        def prune_during_compile(*args, **kwargs):
            svc.replan_node("sub_1")
            return verify(*args, **kwargs)

        monkeypatch.setattr(svc.verifier, "verify", prune_during_compile)
        with pytest.raises(ValueError, match="inactive depends_on: inner"):
            svc.submit_refinement("sub_2", "p", [child("a", "inner"), child("b")], "by exact a")
        nodes = {n["node_id"]: n for n in svc.get_task_overview("dag")["nodes"]}
        assert nodes["sub_2"]["status"] == "LEASED" and nodes["inner"]["status"] == "PRUNED"
        assert "a" not in nodes and "b" not in nodes


def test_skeleton_and_legacy_defaults(tmp_path):
    lease = tmp_path / "demo.json"
    skeleton = tmp_path / "skeleton.json"
    store = tmp_path / "dag.sqlite"
    lease.write_text(json.dumps(dict(gap=dict(id="demo", module=MODULE, statement=WITNESS, imports=[]))))
    skeleton.write_text(json.dumps(dict(shared_prelude=SHARED, child_specs=[child("a"), child("b", "a")],
                                        glue_proof="by exact b")))
    import_gap.main([str(lease), "--db", str(store), "--skeleton", str(skeleton), "--verifier-backend", "mock"])
    with closing(ProofMeshDB(store)) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        claim = svc.claim_node("b", "p", model_id="gpt-5.4")
        assert WITNESS in claim["signature"] and claim["depends_on"] == ["a"]
        assert "def Witness" in claim["shared_prelude"]
        # Reopen a populated pre-v0.4 schema twice to exercise both migration paths.
        db.conn.execute("ALTER TABLE tasks DROP COLUMN shared_prelude")
        db.conn.execute("ALTER TABLE nodes DROP COLUMN depends_on")
    for _ in range(2):
        with closing(ProofMeshDB(store)) as db:
            task = ProofMeshService(db, Verifier("mock")).get_task_overview("demo")
            assert task["shared_prelude"] == "" and all(n["depends_on"] == [] for n in task["nodes"])


def test_timeouts(monkeypatch):
    monkeypatch.setenv("PROOFMESH_L1_TIMEOUT", "215")
    monkeypatch.setenv("PROOFMESH_L2_TIMEOUT", "1090")
    v = Verifier("mock")
    assert (v.l1_timeout, v.l2_timeout) == (215, 1090)
    assert Verifier("mock", l1_timeout=3).l1_timeout == 3
    for key in ("l1_timeout", "l2_timeout"):
        for bad in (0, -1, 0.5, True, "2"):
            with pytest.raises(ValueError):
                Verifier("mock", **{key: bad})
    monkeypatch.setenv("PROOFMESH_L2_TIMEOUT", "bad")
    with pytest.raises(ValueError):
        Verifier("mock")


def test_real_mathlib_prime_parity_sum(lean436, capsys):
    project_env = os.getenv("PROOFMESH_LEAN_PROJECT")
    if not project_env:
        pytest.skip("PROOFMESH_LEAN_PROJECT unset")
    project = Path(project_env)
    if not any((base / ".lake/build/lib/lean/Mathlib.olean").is_file()
               for base in (project, project / ".lake/packages/mathlib")):
        pytest.skip("Mathlib.olean unavailable in configured Lake project")
    module = "Conjectures.Demo.PrimeParitySum"
    prelude = ("def isEvenGeFour (n : ℕ) : Prop := 4 ≤ n ∧ Even n\n"
               "lemma primeLower (p : ℕ) (hp : Nat.Prime p) : 2 ≤ p := hp.two_le")
    statement = "∀ p : ℕ, Nat.Prime p →\n  ProofMesh.Shared.isEvenGeFour (p + p)"
    v = Verifier("lean", project_dir=project)
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, v)
        svc.create_task(module, statement, task_id="prime", root_node_id="root", imports=["Mathlib"],
                        shared_prelude=prelude, glue_proof="by exact sub_2", child_specs=[
                            child("sub_1", statement="∀ p : ℕ, Nat.Prime p → 4 ≤ p + p"),
                            child("sub_2", "sub_1", statement=statement)])
        prove(svc, "sub_1", "by\n  intro p hp\n  have h := ProofMesh.Shared.primeLower p hp\n  omega")
        prove(svc, "sub_2", "by\n  intro p hp\n  exact ⟨sub_1 p hp, by simp⟩",
              helpers="@[simp] private lemma evenDouble (p : ℕ) : Even (p + p) := ⟨p, rfl⟩")
        merged = svc.get_merged_proof("prime")
        assert merged["status"] == "MERGED", merged["merge_error"]
        source = merged["merged_source"]
        assert source.startswith("import Mathlib\n") and "@[local simp] private lemma evenDouble" in source
        result = v.verify(source, theorem_signature(module, statement), target_module=module, allowed_imports={"Mathlib"})
        assert result.ok and result.compiler_checked, result.diagnostic
        audit = v.check_axioms(source, module, allowed_imports={"Mathlib"})
        assert audit.ok and audit.compiler_checked, audit.diagnostic
        repo = os.getenv("PROOFMESH_GOLDBACH_REPO")
        if repo:
            check = runpy.run_path(str(Path(repo, "tools/goldbach.py")))["local_check_proof"]
            check(source.encode(), {"module": module, "imports": ["Mathlib"]}, Path(repo))
        with capsys.disabled():
            if repo:
                print("\nGoldbach local_check_proof passed.")
            print(f"\nMathlib merged compile: {result.duration_ms} ms, peak RSS {result.peak_rss_mb} MiB. "
                  f"Axiom audit: {audit.duration_ms} ms, peak RSS {audit.peak_rss_mb} MiB.")


def test_assembly_readiness_tracks_active_subtrees_and_conditional_proofs():
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        make_dag(svc)
        svc.replan_node("sub_1", child_specs=[child("old")], glue_proof="by exact old")
        svc.replan_node("sub_1", child_specs=[child("left"), child("right")], glue_proof="by exact left")

        def queue():
            return {n["node_id"]: n for n in svc.get_dispatch_queue(model_id="gpt-5.4")["queue"]}

        def overview():
            return {n["node_id"]: n for n in svc.get_task_overview("dag")["nodes"]}

        assert queue()["sub_2"]["deps_ready"]
        assert not queue()["sub_2"]["deps_assemblable"]
        # sub_2 can be verified under the hypothesis sub_1 while its two children are still open.
        prove(svc, "sub_2", "by exact sub_1")
        assert queue()["sub_3"]["deps_ready"] and not queue()["sub_3"]["deps_assemblable"]
        nodes = overview()
        assert nodes["sub_3"]["deps_ready"] and not nodes["sub_3"]["deps_assemblable"]
        assert not nodes["sub_2"]["assemblable"]
        prove(svc, "left", "by trivial")
        assert not overview()["sub_1"]["assemblable"]
        prove(svc, "right", "by trivial")
        nodes = overview()
        assert nodes["old"]["status"] == "PRUNED" and not nodes["old"]["assemblable"]
        assert nodes["sub_1"]["assemblable"] and nodes["sub_2"]["assemblable"]
        assert not nodes["sub_3"]["assemblable"] and nodes["sub_3"]["deps_assemblable"]
        assert queue()["sub_3"]["deps_assemblable"]
        claim = svc.claim_next_node("next", model_id="gpt-5.4")
        assert claim["node_id"] == "sub_3" and claim["dispatch_reason"]["deps_assemblable"]


def exercise_shared_diamond(svc):
    svc.create_task(MODULE, "True", task_id="diamond", root_node_id="root",
                    child_specs=[child("left", statement="True"), child("right", statement="True")],
                    glue_proof="by exact left")
    for parent, new, shared in [
        ("left", ["lemma", "left_leaf"], []),
        ("right", ["right_leaf"], ["lemma"]),
    ]:
        svc.claim_node(parent, "prover", model_id="gpt-6-sol")
        assert svc.submit_refinement(parent, "prover", [child(key, statement="True") for key in new],
                                     "by exact lemma", shared_child_ids=shared)["ok"]
    for name in ("lemma", "left_leaf", "right_leaf"):
        prove(svc, name, "by trivial")
    overview = svc.get_task_overview("diamond")
    assert all(node["assemblable"] for node in overview["nodes"])
    source = svc.get_merged_proof("diamond")["merged_source"]
    assert source.count("namespace ProofMesh.Node_lemma\n") == 1
    assert source.count("have lemma : (True) := ProofMesh.Node_lemma.goal") == 2
    with svc.db.transaction(write=False) as conn:
        assert conn.execute("SELECT COUNT(*) FROM verifications WHERE node_id='lemma'").fetchone()[0] == 1
    return source


def test_diamond_shared_lemma_mock():
    with closing(ProofMeshDB(":memory:")) as db:
        exercise_shared_diamond(ProofMeshService(db, Verifier("mock")))


def test_diamond_shared_lemma_lean(lean436, tmp_path):
    with closing(ProofMeshDB(":memory:")) as db:
        source = exercise_shared_diamond(ProofMeshService(db, Verifier("lean", project_dir=Path.cwd())))
    lean_file = tmp_path / "Diamond.lean"
    lean_file.write_text(source)
    subprocess.run(["lake", "env", "lean", str(lean_file)], check=True, capture_output=True, text=True)


def test_shared_edge_validation_and_replan():
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        svc.create_task(MODULE, "True", task_id="diamond", root_node_id="root",
                        child_specs=[child("left", statement="True"), child("right", statement="True")],
                        glue_proof="by exact left")
        svc.create_task("Conjectures.Demo.OtherDag", "True", task_id="other", root_node_id="foreign")
        svc.claim_node("left", "prover", model_id="gpt-6-sol")
        new = [child("lemma", statement="True"), child("extra", statement="True")]
        for references, error in [
            (["right", "right"], "duplicate"),
            (["foreign"], "same task"),
            (["root"], "cycle"),
            ([{"node_id": "right", "version": 2}], "stale shared child version"),
        ]:
            with pytest.raises(ValueError, match=error):
                svc.submit_refinement("left", "prover", new, "by exact lemma", shared_child_ids=references)
        svc.submit_refinement("left", "prover", new, "by exact lemma")
        with pytest.raises(ValueError, match="cycle"):
            svc.replan_node("right", glue_proof="by exact root", shared_child_ids=["root"])
        with pytest.raises(ValueError, match="duplicate"):
            svc.replan_node("root", keep_children=["left"], glue_proof="by exact left", shared_child_ids=["left"])
        svc.replan_node("right", glue_proof="by exact lemma", shared_child_ids=["lemma"])
        with pytest.raises(ValueError, match="referenced by active node_edges"):
            svc.replan_node("left")
        with db.transaction(write=False) as conn:
            assert list(map(tuple, conn.execute("SELECT parent_id,child_id FROM node_edges"))) == [("right", "lemma")]


def test_shared_version_change_during_glue_check_rolls_back(monkeypatch):
    with closing(ProofMeshDB(":memory:")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        svc.create_task(MODULE, "True", task_id="diamond", root_node_id="root",
                        child_specs=[child("left", statement="True"), child("right", statement="True")],
                        glue_proof="by exact left")
        svc.claim_node("left", "prover", model_id="gpt-6-sol")
        verify = svc.verifier.verify

        def revise_shared_child(*args, **kwargs):
            svc.replan_node("right")
            return verify(*args, **kwargs)

        monkeypatch.setattr(svc.verifier, "verify", revise_shared_child)
        with pytest.raises(ValueError, match="shared child changed"):
            svc.submit_refinement("left", "prover", [child("new_leaf", statement="True")],
                                  "by exact right", shared_child_ids=["right"])
        with db.transaction(write=False) as conn:
            assert not conn.execute("SELECT 1 FROM nodes WHERE node_id='new_leaf'").fetchone()
            assert not conn.execute("SELECT 1 FROM node_edges").fetchone()
            assert tuple(conn.execute("SELECT status,glue_proof FROM nodes WHERE node_id='left'").fetchone()) == (
                "LEASED", None)
