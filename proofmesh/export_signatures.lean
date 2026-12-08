import Lean

open Lean Meta

/-- String literals can embed build paths; private names can occur even in a public type. -/
private def nonPublicType (type : Expr) : Bool :=
  (type.find? fun e => match e with
    | .lit (.strVal _) => true
    | .const n _ => isPrivateName n || n.isInternal
    | _ => false).isSome

/-- A quoted Lean identifier may itself contain a filesystem path. Ordinary quoted
identifiers (reserved words, spaces, etc.) are valid parts of public signatures. -/
private def containsQuotedPath (rendered : String) : Bool :=
  (rendered.splitOn "«").drop 1 |>.any fun suffix =>
    let part := (suffix.splitOn "»").head!
    part.contains '/' || part.contains '\\'

/-- Omit the entire optional field when the full dependency list cannot be published. -/
private def publicAxioms (decl : Name) : MetaM (List (String × Json)) := do
  let axioms ← collectAxioms decl
  if axioms.size > 64 then return []
  let mut names := #[]
  for ax in axioms do
    let name := ax.toString
    if isPrivateName ax || ax.isInternal || name.utf8ByteSize > 1024 ||
        name.contains '/' || name.contains '\\' then return []
    names := names.push name
  return [("axioms", toJson names)]

private def signatures (modules : List String) : MetaM Json := do
  let env ← getEnv
  let mut result := #[]
  for mod in modules do
    let some idx := env.getModuleIdx? mod.toName | throwError "module absent from environment"
    let mut rows := #[]
    for name in env.header.moduleData[idx]!.constNames do
      if isPrivateName name || (← isAutoDeclOrPrivate_Internal name) then continue
      unless wasOriginallyDefn env name || wasOriginallyTheorem env name do continue
      let some info := (env.setExporting true).find? name | continue
      if nonPublicType info.type then continue
      let signature := (← ppExpr info.type).pretty
      if name.toString.contains '/' || name.toString.contains '\\' || containsQuotedPath signature then continue
      if name.toString.utf8ByteSize > 1024 then
        throwError "signature index declaration name exceeds 1024 UTF-8 bytes: {name}"
      let fields := [("name", toJson name.toString), ("type", toJson signature)]
      rows := rows.push <| Json.mkObj (fields ++ (← publicAxioms name))
    result := result.push (mod, Json.arr rows)
  return Json.mkObj result.toList

/-- Audit every declaration owned by a module, including private/generated names. -/
private def auditDeclarations (module : String) : MetaM Json := do
  let env ← getEnv
  let some idx := env.getModuleIdx? module.toName | throwError "module absent from environment"
  let mut rows := #[]
  for name in env.header.moduleData[idx]!.constNames do
    let axioms ← collectAxioms name
    rows := rows.push <| Json.mkObj [("name", toJson name.toString),
      ("axioms", toJson (axioms.map Name.toString))]
  return Json.mkObj [("module", toJson module), ("declarations", Json.arr rows)]

/-- Run offline in the trusted, already-built dependency project. -/
unsafe def main (args : List String) : IO Unit := do
  let auditing := args.head? == some "--audit"
  let args := if auditing then args.drop 1 else args
  let revision :: first :: rest := args | throw <| IO.userError "expected REVISION MODULE [MODULE ...]"
  let mods := first :: rest
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let opts := Options.empty.setBool `pp.fullNames true |>.setBool `pp.proofs false
    |>.setBool `pp.universes true |>.setBool `pp.notation false
  let env ← importModules (mods.toArray.map fun m => { module := m.toName }) opts
    (loadExts := true)
  if auditing then
    let (data, _, _) ← (auditDeclarations first).toIO { fileName := "", fileMap := default, options := opts } { env }
    IO.println data.compress
    return
  let (data, _, _) ← (signatures mods).toIO { fileName := "", fileMap := default, options := opts } { env }
  IO.println <| (Json.mkObj [("revision", toJson revision), ("modules", data)]).compress
