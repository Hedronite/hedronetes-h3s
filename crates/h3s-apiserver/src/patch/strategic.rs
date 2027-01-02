#![expect(
    clippy::expect_used,
    reason = "API object lookups are validated by the request path before this module unwraps them"
)]
//! Native strategic merge using pinned Kubernetes field strategies, not JSON
//! merge's array replacement. All edits are private until API admission/CAS.
use super::super::{resources::Resource, Failure, Result};
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

fn invalid(message: &str) -> Failure {
    Failure::new(422, "Invalid", message)
}
/// # Panics
/// Panics when a precondition or fixture check fails.
fn schemas() -> &'static Value {
    static SCHEMAS: OnceLock<Value> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        serde_json::from_str(include_str!("../../proto/strategic-schema.json"))
            .expect("generated strategic schema")
    })
}
fn resolve(schema: &Value) -> &Value {
    schema["$ref"]
        .as_str()
        .and_then(|r| r.strip_prefix("#/definitions/"))
        .map_or(schema, |name| &schemas()["definitions"][name])
}
fn field<'a>(schema: &'a Value, key: &str) -> &'a Value {
    let schema = resolve(schema);
    schema["properties"]
        .get(key)
        .unwrap_or(&schema["additionalProperties"])
}
fn strategy(schema: &Value, expected: &str) -> bool {
    schema["x-kubernetes-patch-strategy"]
        .as_str()
        .is_some_and(|s| s.split(',').any(|s| s == expected))
}
fn merge_key(schema: &Value) -> Option<&str> {
    schema["x-kubernetes-patch-merge-key"].as_str()
}
/// # Errors
/// Returns an error when the operation or validation fails.
fn identity<'a>(value: &'a Value, key: Option<&str>) -> Result<&'a Value> {
    let id = if let Some(key) = key {
        value
            .get(key)
            .ok_or_else(|| invalid("strategic list item is missing its merge key"))?
    } else {
        value
    };
    if !id.is_string() && !id.is_number() && !id.is_boolean() {
        return Err(invalid("strategic list keys/items must be scalars"));
    }
    Ok(id)
}

struct Budget(usize);
impl Budget {
    /// # Errors
    /// Returns an error when the operation or validation fails.
    fn spend(&mut self, amount: usize) -> Result<()> {
        self.0 = self.0.checked_sub(amount).ok_or_else(|| {
            Failure::new(
                413,
                "RequestEntityTooLarge",
                "strategic patch work limit exceeded",
            )
        })?;
        Ok(())
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
pub(super) fn apply(resource: Resource, original: Value, patch: Value) -> Result<Value> {
    if !patch.is_object() {
        return Err(invalid("strategic patch must be an object"));
    }
    // The pinned upstream schema covers the kinds the strategic path was
    // generated for. A claim kind reaches this path only if a client asks for
    // strategic merge explicitly; answer that instead of merging blindly.
    let roots = &schemas()["roots"];
    let key = format!("{}/{}", resource.group, resource.kind);
    let root = roots
        .get(key.as_str())
        .or_else(|| roots.get(resource.kind))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            invalid("strategic merge is not implemented for this resource; use a JSON merge or a full update")
        })?;
    merge(
        original,
        &patch,
        &schemas()["definitions"][root],
        0,
        &mut Budget(1_000_000),
    )
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn merge(
    original: Value,
    patch: &Value,
    schema: &Value,
    depth: usize,
    budget: &mut Budget,
) -> Result<Value> {
    budget.spend(1)?;
    if depth > 64 {
        return Err(invalid("strategic patch nesting exceeds 64 levels"));
    }
    match patch {
        Value::Object(patch) => map(original, patch, schema, depth, budget),
        Value::Array(patch) if strategy(schema, "merge") => list(
            original.as_array().map_or(&[], Vec::as_slice),
            patch,
            schema,
            depth,
            budget,
        ),
        _ => Ok(patch.clone()),
    }
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Errors
/// Returns 422 when the map `$patch` directive is invalid.
fn apply_map_patch_directive(directive: &Value, patch: &Map<String, Value>) -> Result<Value> {
    match directive.as_str() {
        Some("replace") => {
            let mut replacement = patch.clone();
            replacement.remove("$patch");
            Ok(Value::Object(replacement))
        }
        Some("delete") => Ok(json!({})),
        _ => Err(invalid("invalid strategic map $patch directive")),
    }
}

fn retain_contains(retain: &[Value], key: &str) -> bool {
    retain.iter().any(|v| v.as_str() == Some(key))
}

/// # Errors
/// Returns 422 when `$retainKeys` is malformed or omits a non-null patch field.
fn apply_retain_keys(
    result: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    retain: &Value,
    budget: &mut Budget,
) -> Result<()> {
    let retain = retain
        .as_array()
        .ok_or_else(|| invalid("$retainKeys must be a string list"))?;
    budget.spend(retain.len().saturating_mul(result.len() + patch.len()))?;
    let bad_entry = retain.iter().any(|v| !v.is_string());
    let missing_key = patch
        .iter()
        .any(|(k, v)| !k.starts_with('$') && !v.is_null() && !retain_contains(retain, k));
    if bad_entry || missing_key {
        return Err(invalid(
            "$retainKeys must contain every non-null patch field",
        ));
    }
    result.retain(|k, _| retain_contains(retain, k));
    Ok(())
}

struct MergeCtx<'a> {
    schema: &'a Value,
    depth: usize,
}

/// # Errors
/// Returns 422/413 when merging or copying a new field fails.
fn insert_merged_or_fresh(
    result: &mut Map<String, Value>,
    key: &str,
    old: Value,
    value: &Value,
    ctx: &MergeCtx<'_>,
    budget: &mut Budget,
) -> Result<()> {
    if old.is_null() {
        if let Some(value) = fresh(value, ctx.depth + 1, budget)? {
            result.insert(key.to_owned(), value);
        }
        return Ok(());
    }
    let child = field(ctx.schema, key);
    result.insert(
        key.to_owned(),
        merge(old, value, child, ctx.depth + 1, budget)?,
    );
    Ok(())
}

/// # Errors
/// Returns 422/413 when merging or replacing a single map entry fails.
fn merge_map_field(
    result: &mut Map<String, Value>,
    key: &str,
    value: &Value,
    ctx: &MergeCtx<'_>,
    budget: &mut Budget,
) -> Result<()> {
    if value.is_null() {
        result.remove(key);
        return Ok(());
    }
    let child = field(ctx.schema, key);
    if strategy(child, "replace") {
        let replaced = merge(
            Value::Null,
            value,
            child,
            ctx.depth.saturating_add(1),
            budget,
        )?;
        result.insert(key.to_owned(), replaced);
        return Ok(());
    }
    let old = result.remove(key).unwrap_or(Value::Null);
    insert_merged_or_fresh(result, key, old, value, ctx, budget)
}

/// # Errors
/// Returns 422 when the field is not a primitive merge list.
fn ensure_primitive_merge_list(child: &Value) -> Result<()> {
    if !strategy(child, "merge") || merge_key(child).is_some() {
        return Err(invalid(
            "primitive deletion requires a primitive merge list",
        ));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when primitive deletion directive or its elements are invalid.
fn validate_primitive_removals<'a>(value: &'a Value, child: &Value) -> Result<&'a [Value]> {
    ensure_primitive_merge_list(child)?;
    let removals = value
        .as_array()
        .ok_or_else(|| invalid("primitive deletion must be a list"))?;
    for v in removals {
        identity(v, None)?;
    }
    Ok(removals)
}

/// # Errors
/// Returns 422/413 when deleting from a primitive merge list fails.
fn delete_from_primitive_list(
    result: &mut Map<String, Value>,
    name: &str,
    value: &Value,
    schema: &Value,
    budget: &mut Budget,
) -> Result<()> {
    let removals = validate_primitive_removals(value, field(schema, name))?;
    if let Some(old) = result.get_mut(name) {
        let old = old
            .as_array_mut()
            .ok_or_else(|| invalid("primitive deletion target is not a list"))?;
        budget.spend(old.len().saturating_mul(removals.len()))?;
        old.retain(|v| !removals.contains(v));
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when a `$`-prefixed map directive is unknown or fails.
fn apply_one_map_directive(
    result: &mut Map<String, Value>,
    key: &str,
    value: &Value,
    schema: &Value,
    budget: &mut Budget,
) -> Result<()> {
    if let Some(name) = key.strip_prefix("$deleteFromPrimitiveList/") {
        return delete_from_primitive_list(result, name, value, schema, budget);
    }
    if key == "$retainKeys" || key.starts_with("$setElementOrder/") {
        return Ok(());
    }
    Err(invalid("unknown strategic patch directive"))
}

/// # Errors
/// Returns 422/413 when any `$`-prefixed map directive fails.
fn apply_map_directives(
    result: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    schema: &Value,
    budget: &mut Budget,
) -> Result<()> {
    for (key, value) in patch.iter().filter(|(k, _)| k.starts_with('$')) {
        apply_one_map_directive(result, key, value, schema, budget)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when a patch list conflicts with `$setElementOrder`.
fn verify_patch_order(
    values: &[Value],
    order: &[Value],
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<()> {
    budget.spend(values.len().saturating_mul(order.len()))?;
    let mut position = 0;
    for v in values.iter().filter(|v| v.get("$patch").is_none()) {
        let id = identity(v, key)?;
        let offset = order
            .get(position..)
            .unwrap_or(&[])
            .iter()
            .position(|other| identity(other, key).ok() == Some(id))
            .ok_or_else(|| invalid("patch list conflicts with $setElementOrder"))?;
        position += offset + 1;
    }
    Ok(())
}

/// # Errors
/// Returns 422 when `$setElementOrder` target is not a merge list or list value is malformed.
fn parse_element_order<'a>(
    order_value: &'a Value,
    child: &'a Value,
) -> Result<(&'a [Value], Option<&'a str>)> {
    if !strategy(child, "merge") {
        return Err(invalid("element ordering requires a merge list"));
    }
    let order = order_value
        .as_array()
        .ok_or_else(|| invalid("element order must be a list"))?;
    let key = merge_key(child);
    for v in order {
        identity(v, key)?;
    }
    Ok((order, key))
}

struct OrderCtx<'a> {
    result: &'a mut Map<String, Value>,
    original: &'a Value,
    patch: &'a Map<String, Value>,
}

/// # Errors
/// Returns 422/413 when checking the patch list order against `$setElementOrder` fails.
fn check_ordered_patch(
    patch: &Map<String, Value>,
    name: &str,
    order: &[Value],
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<()> {
    if let Some(values) = patch.get(name) {
        let values = values
            .as_array()
            .ok_or_else(|| invalid("ordered patch must be a list"))?;
        verify_patch_order(values, order, key, budget)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when reordering the merged list fails.
fn reorder_result_field(
    ctx: &mut OrderCtx<'_>,
    name: &str,
    order: &[Value],
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<()> {
    let Some(values) = ctx.result.remove(name) else {
        return Ok(());
    };
    let values = values
        .as_array()
        .ok_or_else(|| invalid("ordered value must be a list"))?;
    let old: &[Value] = ctx
        .original
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);
    ctx.result.insert(
        name.into(),
        Value::Array(reorder(values, order, old, key, budget)?),
    );
    Ok(())
}

/// # Errors
/// Returns 422/413 when applying one `$setElementOrder` directive fails.
fn apply_one_element_order(
    ctx: &mut OrderCtx<'_>,
    name: &str,
    order_value: &Value,
    child: &Value,
    budget: &mut Budget,
) -> Result<()> {
    let (order, key) = parse_element_order(order_value, child)?;
    check_ordered_patch(ctx.patch, name, order, key, budget)?;
    reorder_result_field(ctx, name, order, key, budget)
}

/// # Errors
/// Returns 422/413 when applying `$setElementOrder` directives fails.
fn apply_element_orders(ctx: &mut OrderCtx<'_>, schema: &Value, budget: &mut Budget) -> Result<()> {
    for (directive, order) in ctx
        .patch
        .iter()
        .filter(|(k, _)| k.starts_with("$setElementOrder/"))
    {
        let name = directive.strip_prefix("$setElementOrder/").unwrap_or("");
        apply_one_element_order(ctx, name, order, field(schema, name), budget)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when merging ordinary map fields fails.
fn merge_map_fields(
    result: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    ctx: &MergeCtx<'_>,
    budget: &mut Budget,
) -> Result<()> {
    for (key, value) in patch.iter().filter(|(k, _)| !k.starts_with('$')) {
        merge_map_field(result, key, value, ctx, budget)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when applying retained keys, fields, and map directives fails.
fn merge_map_body(
    result: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    ctx: &MergeCtx<'_>,
    budget: &mut Budget,
) -> Result<()> {
    if let Some(retain) = patch.get("$retainKeys") {
        apply_retain_keys(result, patch, retain, budget)?;
    }
    merge_map_fields(result, patch, ctx, budget)?;
    apply_map_directives(result, patch, ctx.schema, budget)
}

/// # Errors
/// Returns 422/413 when strategic map merge fails.
fn map(
    original: Value,
    patch: &Map<String, Value>,
    schema: &Value,
    depth: usize,
    budget: &mut Budget,
) -> Result<Value> {
    if let Some(directive) = patch.get("$patch") {
        return apply_map_patch_directive(directive, patch);
    }
    let mut result = original.as_object().cloned().unwrap_or_default();
    let mctx = MergeCtx { schema, depth };
    merge_map_body(&mut result, patch, &mctx, budget)?;
    let mut octx = OrderCtx {
        result: &mut result,
        original: &original,
        patch,
    };
    apply_element_orders(&mut octx, schema, budget)?;
    Ok(Value::Object(result))
}

/// # Errors
/// Returns 422/413 when copying and pruning a fresh map fails.
fn fresh_object(
    map: &Map<String, Value>,
    depth: usize,
    budget: &mut Budget,
) -> Result<Option<Value>> {
    if map.contains_key("$patch") {
        return Ok(None);
    }
    let mut result = Map::new();
    for (k, v) in map.iter().filter(|(_, v)| !v.is_null()) {
        if let Some(v) = fresh(v, depth + 1, budget)? {
            result.insert(k.clone(), v);
        }
    }
    Ok(Some(Value::Object(result)))
}

/// # Errors
/// Returns 422/413 when copying and pruning a fresh list fails.
fn fresh_array(items: &[Value], depth: usize, budget: &mut Budget) -> Result<Option<Value>> {
    let mut result = Vec::new();
    for item in items {
        if let Some(v) = fresh(item, depth + 1, budget)? {
            result.push(v);
        }
    }
    Ok(Some(Value::Array(result)))
}

/// # Errors
/// Returns 413 when work budget runs out or 422 when nesting exceeds 64 levels.
fn check_fresh_bounds(depth: usize, budget: &mut Budget) -> Result<()> {
    budget.spend(1)?;
    if depth > 64 {
        return Err(invalid("strategic patch nesting exceeds 64 levels"));
    }
    Ok(())
}

// When a field is newly added, Kubernetes copies it, pruning null map fields
// and whole map/list items containing $patch. Parallel directives are not
// interpreted inside that new subtree; ordinary typed normalization follows.
/// # Errors
/// Returns an error when the operation or validation fails.
fn fresh(value: &Value, depth: usize, budget: &mut Budget) -> Result<Option<Value>> {
    check_fresh_bounds(depth, budget)?;
    match value {
        Value::Object(map) => fresh_object(map, depth, budget),
        Value::Array(items) => fresh_array(items, depth, budget),
        _ => Ok(Some(value.clone())),
    }
}

/// # Errors
/// Returns 422 when deleting a list item lacks a valid merge key.
fn delete_list_item(item: &Value, key: Option<&str>, result: &mut Vec<Value>) -> Result<()> {
    let id = identity(item, key)?;
    result.retain(|v| identity(v, key).ok() != Some(id));
    Ok(())
}

/// # Errors
/// Returns 422 when a list `$patch` directive targets an unkeyed list.
fn ensure_keyed_list(key: Option<&str>) -> Result<()> {
    if key.is_none() {
        return Err(invalid("$patch list directives require a keyed list"));
    }
    Ok(())
}

/// # Errors
/// Returns 422 when a list `$patch` directive is invalid or unkeyed.
fn apply_list_directive(
    item: &Value,
    directive: &Value,
    key: Option<&str>,
    result: &mut Vec<Value>,
) -> Result<bool> {
    ensure_keyed_list(key)?;
    match directive.as_str() {
        Some("replace") => Ok(true),
        Some("delete") => {
            delete_list_item(item, key, result)?;
            Ok(false)
        }
        _ => Err(invalid("invalid strategic list $patch directive")),
    }
}

/// # Errors
/// Returns 422 when any patch list item or directive is invalid.
fn partition_list_patch(
    patch: &[Value],
    key: Option<&str>,
    result: &mut Vec<Value>,
) -> Result<(bool, Vec<Value>)> {
    let mut ordinary = Vec::new();
    let mut replace = false;
    for item in patch {
        if let Some(directive) = item.get("$patch") {
            if apply_list_directive(item, directive, key, result)? {
                replace = true;
            }
        } else {
            identity(item, key)?;
            ordinary.push(item.clone());
        }
    }
    Ok((replace, ordinary))
}

/// # Errors
/// Returns 422/413 when merging a list item fails.
fn merge_list_item(
    result: &mut Vec<Value>,
    item: &Value,
    ctx: &MergeCtx<'_>,
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<()> {
    let id = identity(item, key)?;
    let Some(index) = result
        .iter()
        .position(|v| identity(v, key).ok() == Some(id))
    else {
        result.push(item.clone());
        return Ok(());
    };
    if key.is_some() {
        if let Some(slot) = result.get_mut(index) {
            *slot = merge(
                slot.clone(),
                item,
                &resolve(ctx.schema)["items"],
                ctx.depth + 1,
                budget,
            )?;
        }
    }
    Ok(())
}

/// # Errors
/// Returns 413 when deduplicating a primitive list exceeds the work budget.
fn dedup_primitive_list(result: Vec<Value>, budget: &mut Budget) -> Result<Vec<Value>> {
    budget.spend(result.len().saturating_mul(result.len()))?;
    let mut unique = Vec::new();
    for v in result {
        if !unique.contains(&v) {
            unique.push(v);
        }
    }
    Ok(unique)
}

/// # Errors
/// Returns 422 when any existing list item lacks a valid merge identity.
fn validate_list_items(items: &[Value], key: Option<&str>) -> Result<()> {
    for item in items {
        identity(item, key)?;
    }
    Ok(())
}

/// # Errors
/// Returns 422/413 when merging ordinary list items or deduplicating fails.
fn finalize_list_merge(
    mut result: Vec<Value>,
    ordinary: &[Value],
    ctx: &MergeCtx<'_>,
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<Vec<Value>> {
    for item in ordinary {
        merge_list_item(&mut result, item, ctx, key, budget)?;
    }
    if key.is_none() {
        result = dedup_primitive_list(result, budget)?;
    }
    Ok(result)
}

/// # Errors
/// Returns 422/413 when merging and reordering ordinary list items fails.
fn merge_and_reorder_list(
    result: Vec<Value>,
    ordinary: &[Value],
    old: &[Value],
    ctx: &MergeCtx<'_>,
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<Value> {
    let merged = finalize_list_merge(result, ordinary, ctx, key, budget)?;
    Ok(Value::Array(reorder(&merged, ordinary, old, key, budget)?))
}

/// # Errors
/// Returns an error when the operation or validation fails.
fn list(
    old: &[Value],
    patch: &[Value],
    schema: &Value,
    depth: usize,
    budget: &mut Budget,
) -> Result<Value> {
    budget.spend((old.len() + patch.len()).saturating_mul(patch.len() + 1))?;
    let key = merge_key(schema);
    validate_list_items(old, key)?;
    let mut result = old.to_vec();
    let (replace, ordinary) = partition_list_patch(patch, key, &mut result)?;
    if replace {
        return Ok(Value::Array(ordinary));
    }
    let ctx = MergeCtx { schema, depth };
    merge_and_reorder_list(result, &ordinary, old, &ctx, key, budget)
}

/// # Errors
/// Returns an error when the operation or validation fails.
/// # Panics
/// Panics when a precondition or fixture check fails.
/// Preserve requested relative order and untouched server order, interleaving
/// untouched entries according to their previous positions where possible.
fn reorder(
    values: &[Value],
    order: &[Value],
    old: &[Value],
    key: Option<&str>,
    budget: &mut Budget,
) -> Result<Vec<Value>> {
    budget.spend((values.len() + order.len()).saturating_mul(old.len() + order.len() + 1))?;
    for v in values.iter().chain(order).chain(old) {
        identity(v, key)?;
    }
    let position = |v: &Value, list: &[Value]| {
        list.iter()
            .position(|other| identity(v, key).ok() == identity(other, key).ok())
    };
    let (mut requested, mut untouched): (Vec<_>, Vec<_>) = values
        .iter()
        .cloned()
        .partition(|v| position(v, order).is_some());
    requested.sort_by_key(|v| position(v, order));
    untouched.sort_by_key(|v| position(v, old));
    let mut result = Vec::with_capacity(values.len());
    let (mut a, mut b) = (
        untouched.into_iter().peekable(),
        requested.into_iter().peekable(),
    );
    while let (Some(left), Some(right)) = (a.peek(), b.peek()) {
        let before =
            matches!((position(left, old), position(right, old)), (Some(l), Some(r)) if l < r);
        result.push(if before {
            a.next().unwrap()
        } else {
            b.next().unwrap()
        });
    }
    result.extend(a);
    result.extend(b);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::RESOURCES;

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn matches_pinned_kubernetes_oracle() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/strategic-v1.34.11.json"))
                .unwrap();
        assert_eq!(cases.len(), 110);
        for case in cases {
            let resource = *RESOURCES.iter().find(|r| case["kind"] == r.kind).unwrap();
            let actual = apply(resource, case["original"].clone(), case["patch"].clone());
            if case["error"] == true {
                assert!(actual.is_err(), "{}", case["name"]);
            } else {
                assert_eq!(
                    actual.unwrap_or_else(|_| panic!("unexpected error: {}", case["name"])),
                    case["expected"],
                    "{}",
                    case["name"]
                );
            }
        }
        for resource in RESOURCES {
            // Virtual auth-review resources have no stored schema; every
            // persisted resource kind carries a pinned upstream root.
            if matches!(resource.kind, "TokenReview" | "SubjectAccessReview") {
                assert!(schemas()
                    .get("roots")
                    .and_then(|roots| roots.get(resource.kind))
                    .is_none_or(Value::is_null));
            } else {
                assert!(
                    schemas()
                        .get("roots")
                        .and_then(|roots| roots.get(resource.kind))
                        .and_then(Value::as_str)
                        .is_some(),
                    "{} root missing",
                    resource.kind
                );
            }
        }
    }

    /// # Panics
    /// Panics when a precondition or fixture check fails.
    #[test]
    fn bounds_work_and_rejects_malformed_directives() {
        let node = *RESOURCES.iter().find(|r| r.kind == "Node").unwrap();
        let conditions: Vec<_> = (0..1100)
            .map(|n| json!({"type":n.to_string(),"status":"True"}))
            .collect();
        let value = json!({"status":{"conditions":conditions}});
        assert!(apply(node, value.clone(), value).is_err());
        for patch in [
            json!([]),
            json!({"status":{"$setElementOrder/conditions":"bad"}}),
            json!({"status":{"$unknown":[]}}),
        ] {
            assert!(apply(node, json!({"status":{}}), patch).is_err());
        }
    }

    /// # Panics
    /// Panics if strategic retain or fresh depth/budget bounds regress.
    #[test]
    fn strategic_retain_and_fresh_bounds_are_enforced() {
        let mut res = Map::new();
        let patch: Map<String, Value> =
            serde_json::from_value(json!({"a": 1, "$retainKeys": ["a"]})).unwrap();
        assert!(
            apply_retain_keys(&mut res, &patch, &json!(["a"]), &mut Budget(1)).is_err(),
            "retain budget"
        );
        assert!(
            check_fresh_bounds(64, &mut Budget(1)).is_ok(),
            "depth 64 ok"
        );
        assert!(
            check_fresh_bounds(65, &mut Budget(1)).is_err(),
            "depth 65 err"
        );
        assert!(
            check_fresh_bounds(0, &mut Budget(0)).is_err(),
            "zero budget err"
        );
    }

    /// # Panics
    /// Panics if fresh/merge depth propagation regresses.
    #[test]
    fn strategic_nested_depth_propagation_is_enforced() {
        let nested_obj = json!({"a": {}});
        assert!(
            fresh_object(nested_obj.as_object().unwrap(), 64, &mut Budget(10)).is_err(),
            "obj depth+1"
        );
        assert!(
            fresh_object(nested_obj.as_object().unwrap(), 63, &mut Budget(10)).is_ok(),
            "obj depth 64 ok"
        );
        assert!(
            fresh_array(&[json!(1)], 64, &mut Budget(10)).is_err(),
            "arr depth+1"
        );
        assert!(
            fresh_array(&[json!(1)], 63, &mut Budget(10)).is_ok(),
            "arr depth 64 ok"
        );
        let mctx = MergeCtx {
            schema: &json!({}),
            depth: 64,
        };
        let mut m = Map::new();
        assert!(
            insert_merged_or_fresh(&mut m, "k", Value::Null, &json!(1), &mctx, &mut Budget(10))
                .is_err(),
            "fresh depth+1"
        );
        assert!(
            insert_merged_or_fresh(&mut m, "k", json!(0), &json!(1), &mctx, &mut Budget(10))
                .is_err(),
            "merge depth+1"
        );
    }

    /// # Panics
    /// Panics if primitive merge list or element-order guards regress.
    #[test]
    fn strategic_primitive_and_order_guards_reject_invalid_inputs() {
        let keyed_merge =
            json!({"x-kubernetes-patch-strategy": "merge", "x-kubernetes-patch-merge-key": "name"});
        let prim_merge = json!({"x-kubernetes-patch-strategy": "merge"});
        assert!(
            ensure_primitive_merge_list(&json!({})).is_err(),
            "non-merge rejected"
        );
        assert!(
            ensure_primitive_merge_list(&keyed_merge).is_err(),
            "keyed rejected"
        );
        assert!(
            ensure_primitive_merge_list(&prim_merge).is_ok(),
            "primitive ok"
        );
        assert!(ensure_keyed_list(None).is_err(), "unkeyed rejected");
        assert!(
            verify_patch_order(
                &[json!("a"), json!("a")],
                &[json!("a"), json!("b")],
                None,
                &mut Budget(10)
            )
            .is_err(),
            "offset+1"
        );
    }

    /// # Panics
    /// Panics if list item depth, identity, or budget guards regress.
    #[test]
    fn strategic_list_depth_identity_and_budget_guards() {
        let keyed_merge =
            json!({"x-kubernetes-patch-strategy": "merge", "x-kubernetes-patch-merge-key": "name"});
        let item = json!({"name": "c", "v": 1});
        let lctx = MergeCtx {
            schema: &keyed_merge,
            depth: 64,
        };
        let mut lst = vec![item.clone()];
        assert!(
            merge_list_item(&mut lst, &item, &lctx, Some("name"), &mut Budget(10)).is_err(),
            "list depth+1"
        );
        assert!(
            validate_list_items(&[json!({"x": 1})], Some("name")).is_err(),
            "missing key rejected"
        );
        let rep = [json!({"$patch": "replace"})];
        assert!(
            list(&[], &rep, &keyed_merge, 0, &mut Budget(1)).is_err(),
            "old+patch budget"
        );
        assert!(
            list(
                &[json!({"name": "a"})],
                &rep,
                &keyed_merge,
                0,
                &mut Budget(2)
            )
            .is_err(),
            "patch+1 budget"
        );
    }

    /// # Panics
    /// Panics when events.k8s.io Event does not use its group-qualified schema.
    #[test]
    fn events_v1_event_uses_group_qualified_strategic_root() {
        let root = schemas()
            .get("roots")
            .and_then(|roots| roots.get("events.k8s.io/Event"))
            .and_then(Value::as_str);
        assert_eq!(
            root,
            Some("io.k8s.api.events.v1.Event"),
            "events.k8s.io/Event root"
        );
        let resource = *RESOURCES
            .iter()
            .find(|r| r.group == "events.k8s.io" && r.kind == "Event")
            .expect("events.k8s.io Event resource");
        let original =
            json!({"metadata":{"name":"ev"},"regarding":{"kind":"Pod","name":"web"},"note":"old"});
        let merged = apply(resource, original, json!({"note":"new"})).expect("strategic merge");
        assert_eq!(merged.pointer("/note"), Some(&json!("new")), "note updated");
        assert_eq!(
            merged.pointer("/regarding/name"),
            Some(&json!("web")),
            "regarding preserved"
        );
    }
}
