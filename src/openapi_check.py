"""Offline OpenAPI 3.x & Swagger 2.0 breaking-change detector (stdlib only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")


def is_openapi_document(doc: Any) -> bool:
    """Return True if parsed object resembles an OpenAPI 3.x or Swagger 2.0 spec."""
    if not isinstance(doc, dict):
        return False
    return ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), dict)


def load_openapi_file(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Load an OpenAPI JSON spec (or YAML if PyYAML is installed in runner)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"Failed to read {path}: {exc}"

    try:
        parsed = json.loads(raw)
        if not is_openapi_document(parsed):
            return None, f"{path} is valid JSON but missing 'openapi'/'swagger' and 'paths' object."
        return parsed, None
    except json.JSONDecodeError:
        pass

    try:
        import yaml  # type: ignore

        parsed = yaml.safe_load(raw)
        if not is_openapi_document(parsed):
            return None, f"{path} parsed as YAML but missing 'openapi'/'swagger' and 'paths' object."
        return parsed, None
    except ImportError:
        return None, f"{path} is not JSON and PyYAML is not installed (zero-dependency mode requires JSON OpenAPI specs)."
    except Exception as exc:  # pragma: no cover
        return None, f"Failed to parse YAML in {path}: {exc}"


def resolve_ref(
    obj: Any,
    root: Dict[str, Any],
    _seen: Optional[frozenset] = None,
) -> Any:
    """Resolve local JSON Pointer $ref ('#/...') with cycle guard."""
    seen = _seen or frozenset()
    if not isinstance(obj, dict):
        return obj
    ref = obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj
    if ref in seen:
        return {}
    cur: Any = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return {}
    resolved = resolve_ref(cur, root, seen | {ref})
    if isinstance(resolved, dict):
        merged = dict(resolved)
        for key, val in obj.items():
            if key != "$ref" and key not in merged:
                merged[key] = val
        return merged
    return resolved


def _merge_all_of(schema: Dict[str, Any], root: Dict[str, Any], seen: Optional[Set[str]] = None) -> Dict[str, Any]:
    """Merge allOf branches into a composite schema dictionary."""
    resolved = resolve_ref(schema, root)
    if not isinstance(resolved, dict):
        return {}
    if "allOf" not in resolved or not isinstance(resolved["allOf"], list):
        return resolved

    seen_branches = set(seen or set())
    merged: Dict[str, Any] = {k: v for k, v in resolved.items() if k != "allOf"}
    merged_props: Dict[str, Any] = dict(merged.get("properties") or {})
    merged_req: List[str] = list(merged.get("required") or [])
    for branch in resolved["allOf"]:
        if not isinstance(branch, dict):
            continue
        branch_ref = branch.get("$ref")
        if isinstance(branch_ref, str):
            if branch_ref in seen_branches:
                continue
            seen_branches.add(branch_ref)
        sub = _merge_all_of(branch, root, seen_branches)
        if isinstance(sub.get("properties"), dict):
            merged_props.update(sub["properties"])
        if isinstance(sub.get("required"), list):
            for req_item in sub["required"]:
                if isinstance(req_item, str) and req_item not in merged_req:
                    merged_req.append(req_item)
        for key in ("type", "format", "enum"):
            if key not in merged and key in sub:
                merged[key] = sub[key]
    if merged_props:
        merged["properties"] = merged_props
    if merged_req:
        merged["required"] = merged_req
    return merged


def _flatten_schema(
    schema: Any,
    root: Dict[str, Any],
    prefix: str = "",
    depth: int = 0,
    max_depth: int = 4,
    seen: Optional[Set[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Flatten object schema properties into dotted field descriptors."""
    out: Dict[str, Dict[str, Any]] = {}
    if depth > max_depth or not isinstance(schema, dict):
        return out

    seen_refs = set(seen or set())
    raw_ref = schema.get("$ref")
    if isinstance(raw_ref, str):
        if raw_ref in seen_refs:
            return out
        seen_refs.add(raw_ref)

    resolved = _merge_all_of(schema, root, set(seen or set()))
    if not isinstance(resolved, dict):
        return out

    if prefix:
        schema_type = _schema_type_label(resolved)
        enum_vals = resolved.get("enum") if isinstance(resolved.get("enum"), list) else None
        out[prefix] = {
            "type": schema_type,
            "enum": [str(x) for x in enum_vals] if enum_vals is not None else None,
            "required": False,
        }

    props = resolved.get("properties")
    req_set = {x for x in (resolved.get("required") or []) if isinstance(x, str)}
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            dotted = f"{prefix}.{prop_name}" if prefix else str(prop_name)
            prop_resolved = _merge_all_of(prop_schema, root, seen_refs) if isinstance(prop_schema, dict) else {}
            enum_vals = prop_resolved.get("enum") if isinstance(prop_resolved.get("enum"), list) else None
            out.update(_flatten_schema(prop_schema, root, dotted, depth + 1, max_depth, seen_refs))
            out[dotted] = {
                "type": _schema_type_label(prop_resolved),
                "enum": [str(x) for x in enum_vals] if enum_vals is not None else None,
                "required": prop_name in req_set,
            }

    items = resolved.get("items")
    if isinstance(items, dict):
        arr_prefix = f"{prefix}[]" if prefix else "[]"
        out.update(_flatten_schema(items, root, arr_prefix, depth + 1, max_depth, seen_refs))

    return out


def _schema_type_label(schema: Dict[str, Any]) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        return "|".join(sorted(str(x) for x in t))
    if isinstance(t, str):
        fmt = schema.get("format")
        return f"{t}({fmt})" if fmt else t
    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return "any"


def _extract_operations(doc: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    ops: Dict[Tuple[str, str], Dict[str, Any]] = {}
    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        return ops
    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            ops[(str(path_key), method.upper())] = {
                "operation": op,
                "path_parameters": path_params,
            }
    return ops


def _collect_params(op_entry: Dict[str, Any], root: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    combined: Dict[Tuple[str, str], Dict[str, Any]] = {}
    raw_list = list(op_entry.get("path_parameters") or []) + list(op_entry["operation"].get("parameters") or [])
    for raw_param in raw_list:
        param = resolve_ref(raw_param, root)
        if not isinstance(param, dict):
            continue
        name = str(param.get("name") or "")
        loc = str(param.get("in") or "")
        if not name:
            continue
        schema = _merge_all_of(param.get("schema") or {}, root, set()) if isinstance(param.get("schema"), dict) else {}
        enum_vals = schema.get("enum") if isinstance(schema.get("enum"), list) else (
            param.get("enum") if isinstance(param.get("enum"), list) else None
        )
        combined[(loc, name)] = {
            "required": bool(param.get("required", False)) or loc == "path",
            "type": _schema_type_label(schema) if schema else str(param.get("type") or "any"),
            "enum": [str(x) for x in enum_vals] if enum_vals is not None else None,
        }
    return combined


def _collect_request_body(op_entry: Dict[str, Any], root: Dict[str, Any]) -> Tuple[bool, Dict[str, Dict[str, Any]]]:
    op = op_entry["operation"]
    req_body = op.get("requestBody")
    if isinstance(req_body, dict):
        resolved_body = resolve_ref(req_body, root)
        required = bool(resolved_body.get("required", False))
        content = resolved_body.get("content") or {}
        if isinstance(content, dict):
            for media in ("application/json", "application/merge-patch+json", "*/*"):
                if media in content and isinstance(content[media], dict):
                    schema = content[media].get("schema")
                    if isinstance(schema, dict):
                        return required, _flatten_schema(schema, root)
            for media_obj in content.values():
                if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                    return required, _flatten_schema(media_obj["schema"], root)
        return required, {}

    # Swagger 2.0 body parameter fallback
    for raw_param in list(op_entry.get("path_parameters") or []) + list(op.get("parameters") or []):
        param = resolve_ref(raw_param, root)
        if isinstance(param, dict) and param.get("in") == "body" and isinstance(param.get("schema"), dict):
            return bool(param.get("required", False)), _flatten_schema(param["schema"], root)
    return False, {}


def _collect_success_responses(op_entry: Dict[str, Any], root: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    op = op_entry["operation"]
    responses = op.get("responses") or {}
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    if not isinstance(responses, dict):
        return out
    for code, resp_raw in responses.items():
        code_str = str(code)
        if not code_str.startswith("2"):
            continue
        resp = resolve_ref(resp_raw, root)
        if not isinstance(resp, dict):
            continue
        fields: Dict[str, Dict[str, Any]] = {}
        content = resp.get("content")
        if isinstance(content, dict):
            media_obj = content.get("application/json") or next(iter(content.values()), None)
            if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                fields = _flatten_schema(media_obj["schema"], root)
        elif isinstance(resp.get("schema"), dict):
            fields = _flatten_schema(resp["schema"], root)
        out[code_str] = fields
    return out


def diff_openapi_specs(
    baseline: Dict[str, Any],
    current: Dict[str, Any],
    baseline_label: str = "baseline",
    current_label: str = "current",
) -> Dict[str, Any]:
    """Compare baseline vs current OpenAPI specs and return structured breaking & non-breaking findings."""
    base_ops = _extract_operations(baseline)
    curr_ops = _extract_operations(current)

    breaking_changes: List[Dict[str, Any]] = []
    non_breaking_changes: List[Dict[str, Any]] = []

    def add_breaking(rule: str, endpoint: str, detail: str, remediation: str) -> None:
        breaking_changes.append(
            {
                "rule_id": rule,
                "severity": "BREAKING",
                "endpoint": endpoint,
                "detail": detail,
                "remediation": remediation,
            }
        )

    def add_info(rule: str, endpoint: str, detail: str) -> None:
        non_breaking_changes.append(
            {
                "rule_id": rule,
                "severity": "NON_BREAKING",
                "endpoint": endpoint,
                "detail": detail,
            }
        )

    # 1. Removed endpoints/methods
    for key in sorted(base_ops):
        path, method = key
        endpoint = f"{method} {path}"
        if key not in curr_ops:
            add_breaking(
                "OPENAPI-ENDPOINT-REMOVED",
                endpoint,
                f"Endpoint {endpoint} was removed from {current_label}.",
                "Restore the endpoint or mark it deprecated with a sunset header before removal.",
            )
            continue

        base_entry = base_ops[key]
        curr_entry = curr_ops[key]

        # 2. Parameter checks (newly required, removed, enum narrowed, type changed)
        base_params = _collect_params(base_entry, baseline)
        curr_params = _collect_params(curr_entry, current)
        for pkey, cparam in sorted(curr_params.items()):
            loc, name = pkey
            if pkey not in base_params:
                if cparam["required"]:
                    add_breaking(
                        "OPENAPI-REQUIRED-PARAM-ADDED",
                        endpoint,
                        f"New required {loc} parameter '{name}' added.",
                        f"Make parameter '{name}' optional with a server-side default or bump API version.",
                    )
                else:
                    add_info("OPENAPI-OPTIONAL-PARAM-ADDED", endpoint, f"Optional {loc} parameter '{name}' added.")
            else:
                bparam = base_params[pkey]
                if not bparam["required"] and cparam["required"]:
                    add_breaking(
                        "OPENAPI-PARAM-BECAME-REQUIRED",
                        endpoint,
                        f"Parameter '{name}' ({loc}) changed from optional to required.",
                        f"Keep '{name}' optional for backward compatibility.",
                    )
                if bparam["type"] != cparam["type"] and "any" not in (bparam["type"], cparam["type"]):
                    add_breaking(
                        "OPENAPI-PARAM-TYPE-CHANGED",
                        endpoint,
                        f"Parameter '{name}' ({loc}) type changed from {bparam['type']} to {cparam['type']}.",
                        "Preserve existing parameter type or introduce a new parameter/version.",
                    )
                _check_enum_narrowing(
                    bparam["enum"],
                    cparam["enum"],
                    f"parameter '{name}' ({loc})",
                    endpoint,
                    add_breaking,
                )

        # 3. Request body checks (became required, new required fields, enum narrowed, type changed)
        base_req_body, base_fields = _collect_request_body(base_entry, baseline)
        curr_req_body, curr_fields = _collect_request_body(curr_entry, current)
        if not base_req_body and curr_req_body:
            add_breaking(
                "OPENAPI-REQUEST-BODY-BECAME-REQUIRED",
                endpoint,
                "Request body changed from optional to required.",
                "Allow empty/default request body or release under a new major version.",
            )

        for field_name, cfield in sorted(curr_fields.items()):
            if field_name not in base_fields:
                if cfield["required"]:
                    add_breaking(
                        "OPENAPI-REQUIRED-FIELD-ADDED",
                        endpoint,
                        f"New required request body field '{field_name}' added.",
                        f"Make '{field_name}' optional with a default value instead of required.",
                    )
                else:
                    add_info("OPENAPI-OPTIONAL-FIELD-ADDED", endpoint, f"Optional request field '{field_name}' added.")
            else:
                bfield = base_fields[field_name]
                if not bfield["required"] and cfield["required"]:
                    add_breaking(
                        "OPENAPI-FIELD-BECAME-REQUIRED",
                        endpoint,
                        f"Request body field '{field_name}' changed from optional to required.",
                        f"Restore '{field_name}' as optional or provide a default.",
                    )
                if bfield["type"] != cfield["type"] and "any" not in (bfield["type"], cfield["type"]):
                    add_breaking(
                        "OPENAPI-REQUEST-FIELD-TYPE-CHANGED",
                        endpoint,
                        f"Request body field '{field_name}' type changed from {bfield['type']} to {cfield['type']}.",
                        "Maintain existing field type or introduce a new field name.",
                    )
                _check_enum_narrowing(
                    bfield["enum"],
                    cfield["enum"],
                    f"request field '{field_name}'",
                    endpoint,
                    add_breaking,
                )

        # 4. Response 2xx checks (removed 2xx status, removed response field, narrowed response enum)
        base_resps = _collect_success_responses(base_entry, baseline)
        curr_resps = _collect_success_responses(curr_entry, current)
        for code, b_rfields in sorted(base_resps.items()):
            if code not in curr_resps:
                add_breaking(
                    "OPENAPI-SUCCESS-RESPONSE-REMOVED",
                    endpoint,
                    f"Success response status {code} was removed.",
                    f"Keep returning {code} for existing consumers.",
                )
                continue
            c_rfields = curr_resps[code]
            for rfield_name, brfield in sorted(b_rfields.items()):
                if rfield_name not in c_rfields:
                    add_breaking(
                        "OPENAPI-RESPONSE-FIELD-REMOVED",
                        endpoint,
                        f"Response {code} field '{rfield_name}' was removed.",
                        f"Keep '{rfield_name}' populated (or deprecate before removal).",
                    )
                else:
                    crfield = c_rfields[rfield_name]
                    _check_enum_narrowing(
                        brfield["enum"],
                        crfield["enum"],
                        f"response {code} field '{rfield_name}'",
                        endpoint,
                        add_breaking,
                    )

    for key in sorted(curr_ops):
        if key not in base_ops:
            path, method = key
            add_info("OPENAPI-ENDPOINT-ADDED", f"{method} {path}", f"New endpoint {method} {path} added.")

    status = "FAIL" if breaking_changes else "PASS"
    return {
        "check": "openapi_breaking_diff",
        "status": status,
        "mode": "diff",
        "baseline": baseline_label,
        "current": current_label,
        "baseline_operations": len(base_ops),
        "current_operations": len(curr_ops),
        "breaking_count": len(breaking_changes),
        "non_breaking_count": len(non_breaking_changes),
        "breaking_changes": breaking_changes,
        "non_breaking_changes": non_breaking_changes,
    }


def _check_enum_narrowing(
    base_enum: Optional[List[str]],
    curr_enum: Optional[List[str]],
    target_label: str,
    endpoint: str,
    add_breaking: Any,
) -> None:
    if base_enum is None and curr_enum is not None:
        add_breaking(
            "OPENAPI-ENUM-CONSTRAINED",
            endpoint,
            f"Unconstrained {target_label} was narrowed to enum {curr_enum}.",
            "Avoid retroactively restricting previously free-form values.",
        )
    elif base_enum is not None and curr_enum is not None:
        removed = [val for val in base_enum if val not in set(curr_enum)]
        if removed:
            add_breaking(
                "OPENAPI-ENUM-NARROWED",
                endpoint,
                f"Enum values {removed} removed from {target_label} (now {curr_enum}).",
                f"Retain deprecated enum values {removed} or bump API version.",
            )


def run_openapi_check(
    target_dir: Path,
    baseline_path: Optional[Path] = None,
    current_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run OpenAPI check in diff mode (if both specs given) or structural validation mode."""
    if baseline_path and current_path:
        base_doc, base_err = load_openapi_file(baseline_path)
        curr_doc, curr_err = load_openapi_file(current_path)
        errors = [e for e in (base_err, curr_err) if e]
        if errors or base_doc is None or curr_doc is None:
            return {
                "check": "openapi_breaking_diff",
                "status": "FAIL",
                "mode": "diff",
                "baseline": str(baseline_path),
                "current": str(current_path),
                "breaking_count": len(errors),
                "non_breaking_count": 0,
                "breaking_changes": [
                    {
                        "rule_id": "OPENAPI-LOAD-ERROR",
                        "severity": "BREAKING",
                        "endpoint": "spec",
                        "detail": err,
                        "remediation": "Ensure valid JSON OpenAPI 3.x / Swagger 2.0 files are provided.",
                    }
                    for err in errors
                ],
                "non_breaking_changes": [],
            }
        return diff_openapi_specs(base_doc, curr_doc, str(baseline_path), str(current_path))

    # Auto-discover single spec if only current or default openapi*.json exists
    discovered = current_path
    if discovered is None:
        for rel in (
            "openapi.json",
            "openapi_v2.json",
            "api/openapi.json",
            "docs/openapi.json",
            "examples/openapi_v1.json",
        ):
            candidate = target_dir / rel
            if candidate.is_file():
                discovered = candidate
                break

    if discovered is None:
        return {
            "check": "openapi_breaking_diff",
            "status": "SKIPPED",
            "mode": "not_found",
            "detail": "No OpenAPI baseline/current pair provided or discovered in target directory.",
            "breaking_count": 0,
            "non_breaking_count": 0,
            "breaking_changes": [],
            "non_breaking_changes": [],
        }

    doc, err = load_openapi_file(discovered)
    if err or doc is None:
        return {
            "check": "openapi_breaking_diff",
            "status": "FAIL",
            "mode": "single_spec",
            "current": str(discovered),
            "breaking_count": 1,
            "non_breaking_count": 0,
            "breaking_changes": [
                {
                    "rule_id": "OPENAPI-LOAD-ERROR",
                    "severity": "BREAKING",
                    "endpoint": "spec",
                    "detail": err or "Invalid OpenAPI file",
                    "remediation": "Fix malformed OpenAPI specification.",
                }
            ],
            "non_breaking_changes": [],
        }

    ops = _extract_operations(doc)
    return {
        "check": "openapi_breaking_diff",
        "status": "PASS",
        "mode": "single_spec",
        "current": str(discovered),
        "current_operations": len(ops),
        "breaking_count": 0,
        "non_breaking_count": 0,
        "breaking_changes": [],
        "non_breaking_changes": [],
        "detail": f"Validated OpenAPI spec ({len(ops)} operations); provide --openapi-baseline to run breaking-change diff.",
    }
