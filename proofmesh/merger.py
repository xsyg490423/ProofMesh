"""Construct standalone obligations and assemble the same proof terms in dependency order."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from textwrap import indent

from .guard import check_lean_source, check_scoped_fragment, normalize_sublemma_hygiene, signature_present, visible_source


def import_header(imports):
    return "".join(f"import {name}\n" for name in sorted(set(imports)))


def proposition_term(statement):
    if "\n" in statement or ":=" in statement:
        return "(\n" + indent(statement, "  ") + "\n)"
    return f"({statement})"


# Match named levels in sort annotations, so a bare Type passed as a
# function argument is not mistaken for a level application.
_STAR_SORT = re.compile(r"(?<![\w'!?.])(?:Type|Sort)\*")
_SORT_ANNOTATION = re.compile(r"(?:^|[:(→]|->)\s*(?P<sort>(?:Type|Sort)\s+)")
_LEVEL_TOKEN = re.compile(r"\s*([\w']+|[()+])")


def _named_sort_level(statement):
    for annotation in _SORT_ANNOTATION.finditer(statement):
        # Parentheses delimit a compound level such as (max 1 (u + 1)).
        # Without them a plain identifier is already a complete level.
        start = annotation.start("sort")
        end = annotation.end()
        parenthesized = statement.startswith("(", end)
        depth = 0
        named = compound = False
        while token := _LEVEL_TOKEN.match(statement, end):
            word = token[1]
            if word == ")" and not depth:
                break
            end = token.end()
            if word == "(":
                depth += 1
            elif word == ")":
                depth -= 1
            elif word in ("max", "imax"):
                compound = True
            elif word not in ("+", "_") and not word.isdecimal():
                named = True
            if not depth and (parenthesized or not compound):
                break
        if named:
            return start, end
    return None


def check_split_universes(parent_id, statement, children):
    signatures = [(f"parent {parent_id}", statement)]
    for child in children:
        label = f"hole {child['hole_name']}" if "hole_name" in child else f"child {child['node_id']}"
        signatures.append((label, child["statement"]))
    for label, signature in signatures:
        code = visible_source(signature, mask_literals=True)
        if code is None:
            raise ValueError(f"unbalanced comment in {label} statement")
        match = _STAR_SORT.search(code)
        if match:
            start, token = match.start(), match[0]
            reason = "the starred sort creates fresh levels in separately elaborated signatures"
        elif level := _named_sort_level(code):
            start, end = level
            token = signature[start:end]
            reason = "closed signatures cannot introduce named universe levels with autoImplicit=false"
        else:
            continue
        line = signature.count("\n", 0, start) + 1
        column = start - signature.rfind("\n", 0, start)
        raise ValueError(
            f"unsupported universe-polymorphic split in {label} statement, line {line}, column {column}: "
            f"`{token}`: {reason}. Use a fixed level such as `Type` or `Type 1` if the contract permits, "
            "or prove the frozen parent as a single node when its signature is already well-scoped."
        )


def frozen_contract(name, expression):
    # Lean generalizes universe levels in declaration types. A hole appearing
    # only in an abbrev's body can instead cause an unresolved-universe error.
    code = visible_source(expression, mask_literals=True) or ""
    if _STAR_SORT.search(code) or re.search(r"\b(?:Type|Sort)\s+_\b", code):
        return (f"private abbrev {name} (witness : (\n" + indent(expression, "  ")
                + "\n) → True := fun _ => True.intro) : Prop :=\n"
                  "  (fun {p : Prop} (_ : p → True) => p) witness\n")
    return f"private abbrev {name} : Prop :=\n" + indent(expression, "  ") + "\n"


def theorem_signature(name, statement, children=()):
    binders = "".join(f" ({c['node_id']} : {proposition_term(c['statement'])})" for c in children)
    # Preserve the contract returned to callers for existing single-line tasks.
    target = proposition_term(statement) if "\n" in statement or ":=" in statement else statement
    return f"theorem {name}{binders} : {target}"


def shared_header(imports, shared_prelude):
    source = import_header(imports)
    if shared_prelude:
        source += f"section\nnamespace ProofMesh.Shared\n{shared_prelude}\nend ProofMesh.Shared\nend\n"
    return source


def obligation(name, statement, imports, body, children=(), helpers="", *, node_id=None, deps=(), shared_prelude="", source_map=None):
    """Check each closed proposition before introducing any local hypotheses."""
    hypotheses = [*deps, *children]
    if len({h["node_id"] for h in hypotheses}) != len(hypotheses):
        raise ValueError("duplicate dependency or child hypothesis name")
    source = shared_header(imports, shared_prelude)
    if source_map is not None:
        source_map.clear()
        if shared_prelude:
            start = import_header(imports).count("\n") + 3
            source_map["shared_prelude"] = dict(start_line=start, end_line=start + shared_prelude.count("\n"))
    source += "section\n"
    namespace = f"ProofMesh.Node_{node_id}" if node_id is not None else None
    if namespace:
        source += f"namespace {namespace}\n"
    for child in hypotheses:
        source += f"example : Prop := {proposition_term(child['statement'])}\n"
    signature = theorem_signature(name, statement, hypotheses)
    if helpers.strip():
        if visible_source(helpers) is None:
            raise ValueError("unbalanced comment in helpers")
        # Elaborate the type before helper names or local instances enter scope.
        domains = [proposition_term(c["statement"]) for c in hypotheses]
        contract = " → ".join([*domains, proposition_term(statement)])
        source += frozen_contract("proofMeshFrozenType", contract)
        source += "section ProofMeshHelpers\n"
        if source_map is not None:
            start = source.count("\n") + 1
            source_map["helpers"] = dict(start_line=start, end_line=start + helpers.count("\n"))
        source += normalize_sublemma_hygiene(helpers) + "\n"
    source += signature + " :=\n"
    if source_map is not None:
        start = source.count("\n") + 1
        source_map["proof_body"] = dict(start_line=start, end_line=start + body.count("\n"), column_indent=2)
    source += indent(normalize_sublemma_hygiene(body), "  ") + "\n"
    if helpers.strip():
        # Check the exported theorem in the original scope, after helper-local
        # options, variables and open namespaces have gone out of scope.
        source += f"end ProofMeshHelpers\nexample : proofMeshFrozenType := @{name}\n"
    if namespace:
        source += f"end {namespace}\n"
    source += "end\n"
    return source, signature


@dataclass
class MergeResult:
    ok: bool
    source: str
    errors: list[str]


def proof_order(nodes):
    """A proof needs the goals of its children and its explicit dependencies."""
    prerequisites = {n["node_id"]: list(n.get("depends_on", ())) for n in nodes}
    if len(prerequisites) != len(nodes):
        raise ValueError("duplicate node identifier")
    for node in nodes:
        prerequisites[node["node_id"]].extend(node.get("shared_child_ids", ()))
        parent = node["parent_node_id"]
        if parent is not None:
            if parent not in prerequisites:
                raise ValueError(f"missing parent {parent}")
            prerequisites[parent].append(node["node_id"])
    for key, required in prerequisites.items():
        for dep in required:
            if dep not in prerequisites:
                raise ValueError(f"{key}: unknown dependency {dep}")
        if len(required) != len(set(required)):
            raise ValueError(f"{key}: duplicate dependency or child hypothesis name")
    try:
        return tuple(TopologicalSorter(prerequisites).static_order())
    except CycleError as exc:
        raise ValueError("dependency cycle: " + " -> ".join(exc.args[1])) from exc


def assemblable_nodes(nodes):
    """Return nodes whose active proof terms and all prerequisites are available."""
    active = {n["node_id"]: n for n in nodes if n["status"] != "PRUNED"}
    children = defaultdict(list)
    for node in active.values():
        children[node["parent_node_id"]].append(node["node_id"])
    for node in active.values():
        children[node["node_id"]].extend(node.get("shared_child_ids", ()))
    try:
        order = proof_order(list(active.values()))
    except ValueError:
        # An invalid legacy graph cannot be assembled. Keep its overview readable.
        return set()
    assembled = set()
    for key in order:
        node = active[key]
        expected = "DECOMPOSED" if children[key] else "VERIFIED"
        if (node["status"] == expected and node["has_assembly_body"]
                and assembled.issuperset(children[key]) and assembled.issuperset(node["depends_on"])):
            assembled.add(key)
    return assembled


def merge_task(task, nodes, *, allowed_imports=None):
    nodes = [node for node in nodes if node["status"] != "PRUNED"]
    children = defaultdict(list)
    for node in nodes:
        children[node["parent_node_id"]].append(node)
    roots = children[None]
    if len(roots) != 1:
        return MergeResult(False, "", ["expected a single root"])
    if roots[0]["statement"] != task["frozen_statement"]:
        return MergeResult(False, "", ["root proposition differs from the frozen task statement"])
    prelude = task.get("shared_prelude", "")
    errors = check_scoped_fragment(prelude)
    if errors:
        return MergeResult(False, "", errors)
    output = [shared_header((m for n in nodes for m in n["imports"]), prelude)]
    output.append("section\n" + frozen_contract("proofMeshRootFrozenContract",
                                                proposition_term(task["frozen_statement"])) + "end\n")
    by_id = {node["node_id"]: node for node in nodes}
    try:
        order = proof_order(nodes)
    except ValueError as exc:
        return MergeResult(False, "", [str(exc)])
    for node in nodes:
        children[node["node_id"]].extend(by_id[key] for key in node.get("shared_child_ids", ()))
    for key in order:
        node = by_id[key]
        if children[key] and node["status"] == "DECOMPOSED" and node["glue_proof"]:
            body = node["glue_proof"]
            helpers = node.get("glue_helpers", "")
        elif not children[key] and node["status"] == "VERIFIED" and node["verified_body"]:
            body = node["verified_body"]
            helpers = node.get("verified_helpers", "")
        else:
            return MergeResult(False, "", [f"{key} is incomplete"])
        errors = check_scoped_fragment(body) + check_scoped_fragment(helpers)
        if errors:
            return MergeResult(False, "", errors)
        hypotheses = [by_id[dep] for dep in node.get("depends_on", ())] + children[key]
        if hypotheses:
            lines = ["by"]
            for hypothesis in hypotheses:
                alias = hypothesis["node_id"]
                decl = f"have {alias} : {proposition_term(hypothesis['statement'])} := ProofMesh.Node_{alias}.goal"
                lines.append(indent(decl, "  "))
            lines.append("  exact\n" + indent(body, "    "))
            body = "\n".join(lines)
        root = node["parent_node_id"] is None
        name = task["module_name"] if root else "goal"
        try:
            theorem, signature = obligation(name, node["statement"], [], body, helpers=helpers,
                                            node_id=None if root else key)
        except ValueError as exc:
            return MergeResult(False, "", [str(exc)])
        if not signature_present(theorem, signature):
            return MergeResult(False, "", [f"{key}: expected exactly one frozen theorem signature"])
        output.append(theorem)
    output.append(f"example : proofMeshRootFrozenContract := @{task['module_name']}\n")
    source = "\n".join(part for part in output if part)
    if allowed_imports is None:
        permitted = task.get("allowed_imports", task.get("imports", ()))
        allowed_imports = set(json.loads(permitted) if isinstance(permitted, str) else permitted)
    result = check_lean_source(source, require_theorem=True, allow_sorry=False, forbid_global_simp=True,
                               allowed_imports=allowed_imports,
                               target_module=task["module_name"])
    return MergeResult(result.ok, source, result.errors)


def _original_column(original, generated, column):
    # The only in-line rewrites are local simp attributes and skeleton placeholders.
    previous = cursor = 0
    for token in re.finditer(r"@\[simp\]|\bsorry\b", original):
        cursor += token.start() - previous
        if column < cursor:
            break
        if token[0] == "sorry":
            replacement = re.match(r"(?:exact )?micro_[0-9a-f]{32}_\d+", generated[cursor:])
            length = len(replacement[0]) if replacement else len(token[0])
        else:
            # The six inserted characters begin immediately after "@[".
            if cursor <= column < cursor + len("@[local simp]"):
                return token.start() + min(column - cursor, 2) + max(0, column - cursor - 8)
            length = len("@[local simp]")
        if column < cursor + length:
            return token.start() + min(column - cursor, len(token[0]) - 1)
        cursor += length
        previous = token.end()
    else:
        return previous + column - cursor
    return token.start() + column - cursor


def diagnostic_locations(diagnostic, source_map, *, source_files=("Main.lean",), originals=None, generated_source=""):
    """Map primary compilation-unit diagnostics back to the submitted fragments."""
    locations = []
    fragments = {key: value.split("\n") for key, value in (originals or {}).items()}
    generated = generated_source.split("\n")
    if not source_files:
        return []
    filenames = "|".join(re.escape(path) for path in source_files)
    header = re.compile(rf"^(?:{filenames}):(\d+):(\d+):", re.MULTILINE)
    for match in header.finditer(diagnostic):
        line, column = map(int, match.groups())
        for section, span in source_map.items():
            if span["start_line"] <= line <= span["end_line"]:
                offset = line - span["start_line"]
                indentation = span.get("column_indent", 0)
                submitted_column = max(0, column - indentation)
                if section in fragments:
                    submitted_column = _original_column(fragments[section][offset],
                                                        generated[line - 1][indentation:], submitted_column)
                entry = dict(section=section, line=offset + 1, column=submitted_column,
                             generated_line=line, generated_column=column)
                if entry not in locations:
                    locations.append(entry)
                break
    return locations
