//! CDP `[ui]` section collector: `Accessibility.getFullAXTree` with DOM fallback
//! and `TargetMeta` extraction (`url`, `title`, `viewport`, `focus_ref`).

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use appsnap_core::{CollectorError, MAX_UI_NODES, Snapshot, UiNode};
use serde_json::{Value, json};

use crate::client::CdpClient;
use crate::sections::{rpc_deadline, runtime_eval_value};

const MAX_TREE_RECURSION: usize = 128;

const PAGE_META_JS: &str = r#"(() => JSON.stringify({
  url: typeof location !== "undefined" ? String(location.href || "") : "",
  title: typeof document !== "undefined" ? String(document.title || "") : "",
  width: typeof window !== "undefined" ? Number(window.innerWidth || 0) : 0,
  height: typeof window !== "undefined" ? Number(window.innerHeight || 0) : 0
}))()"#;

const DOM_FALLBACK_JS: &str = r#"(() => {
  if (typeof document === "undefined" || !document.body) return "[]";
  const out = [];
  const active = document.activeElement;
  const maxNodes = 2000;
  function tagRole(el) {
    const explicit = el.getAttribute("role");
    if (explicit) return explicit.toLowerCase();
    const t = el.tagName.toLowerCase();
    if (t === "a") return "link";
    if (t === "button") return "button";
    if (t === "input" || t === "textarea" || t === "select") {
      if (t === "input" && (el.type || "").toLowerCase() === "password") return "password";
      if (t === "input" && (el.type || "").toLowerCase() === "checkbox") return "checkbox";
      if (t === "input" && (el.type || "").toLowerCase() === "radio") return "radio";
      return "input";
    }
    if (/^h[1-6]$/.test(t)) return "heading";
    if (t === "nav") return "nav";
    if (t === "main" || t === "form" || t === "dialog" || t === "table" || t === "img") return t;
    return null;
  }
  function walk(el, depth) {
    if (out.length >= maxNodes || !el || el.nodeType !== 1) return;
    const role = tagRole(el);
    let nextDepth = depth;
    if (role) {
      const states = [];
      if (el === active) states.push("focused");
      if (el.disabled) states.push("disabled");
      if (el.checked) states.push("checked");
      if (el.readOnly) states.push("readonly");
      if (el.required) states.push("required");
      if (el.getAttribute("aria-current") && el.getAttribute("aria-current") !== "false") states.push("current");
      if (el.getAttribute("aria-invalid") && el.getAttribute("aria-invalid") !== "false") states.push("invalid");
      if (role === "password") states.push("protected");
      const name = (el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.textContent || "").trim().slice(0, 256);
      const value = ("value" in el && typeof el.value === "string" && el.value.length > 0 && (role === "input" || role === "password" || role === "combobox" || role === "searchbox"))
        ? el.value.slice(0, 256)
        : null;
      out.push({ role, name, value, states, depth: Math.min(depth, 16) });
      nextDepth = depth + 1;
    }
    for (const child of el.children) {
      walk(child, nextDepth);
    }
  }
  walk(document.body, 0);
  return JSON.stringify(out);
})()"#;

/// Collects `TargetMeta` (`url`, `title`, `viewport`, and fallback `label`) from
/// the active page via `Runtime.evaluate` / `Page.getLayoutMetrics`.
pub(crate) fn collect_page_meta(
    client: &mut CdpClient,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
) -> Result<(), CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Some(val) = runtime_eval_value(client, PAGE_META_JS, false, deadline, timeout_ms)? {
        if val.is_object() {
            if let Some(url) = val
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.target.url = Some(url.to_string());
            }
            if let Some(title) = val
                .get("title")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.target.title = Some(title.to_string());
            }
            let width = val.get("width").and_then(Value::as_u64).unwrap_or(0);
            let height = val.get("height").and_then(Value::as_u64).unwrap_or(0);
            if width > 0 && height > 0 {
                out.target.viewport = Some((
                    u32::try_from(width).unwrap_or(u32::MAX),
                    u32::try_from(height).unwrap_or(u32::MAX),
                ));
            }
        }
    }

    if out.target.viewport.is_none() {
        let deadline = rpc_deadline(overall_deadline, timeout_ms);
        if let Ok(metrics) =
            client.call_raw("Page.getLayoutMetrics", json!({}), deadline, timeout_ms)?
        {
            let vp = metrics
                .get("cssLayoutViewport")
                .or_else(|| metrics.get("layoutViewport"))
                .or_else(|| metrics.get("visualViewport"));
            if let Some(vp) = vp {
                let w = vp
                    .get("clientWidth")
                    .or_else(|| vp.get("width"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let h = vp
                    .get("clientHeight")
                    .or_else(|| vp.get("height"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                if w > 0.0 && h > 0.0 {
                    out.target.viewport = Some((w.round() as u32, h.round() as u32));
                }
            }
        }
    }

    if out.target.label.trim().is_empty() {
        if let Some(title) = out.target.title.as_deref().filter(|s| !s.trim().is_empty()) {
            out.target.label = title.to_string();
        } else if let Some(url) = out.target.url.as_deref().filter(|s| !s.trim().is_empty()) {
            out.target.label = url.to_string();
        }
    }

    Ok(())
}

/// Collects the `[ui]` section via `Accessibility.getFullAXTree`, falling back
/// to `DOM.getDocument` and then a JS DOM walker if the AX tree is unavailable.
pub(crate) fn collect_ui(
    client: &mut CdpClient,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
) -> Result<(), CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Ok(val) = client.call_raw(
        "Accessibility.getFullAXTree",
        json!({}),
        deadline,
        timeout_ms,
    )? {
        if let Some(nodes) = val.get("nodes").and_then(Value::as_array) {
            let parsed = parse_ax_tree(nodes);
            if !parsed.nodes.is_empty() {
                apply_ui_result(parsed, out);
                return Ok(());
            }
        }
    }

    // Fallback 1: DOM.getDocument
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Ok(val) = client.call_raw(
        "DOM.getDocument",
        json!({ "depth": -1, "pierce": false }),
        deadline,
        timeout_ms,
    )? {
        if let Some(root) = val.get("root") {
            let parsed = parse_dom_tree(root);
            if !parsed.nodes.is_empty() {
                apply_ui_result(parsed, out);
                return Ok(());
            }
        }
    }

    // Fallback 2: JS DOM walker via Runtime.evaluate
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Some(Value::Array(items)) =
        runtime_eval_value(client, DOM_FALLBACK_JS, false, deadline, timeout_ms)?
    {
        let parsed = parse_js_dom_list(&items);
        if !parsed.nodes.is_empty() {
            apply_ui_result(parsed, out);
        }
    }

    Ok(())
}

pub(crate) struct ParsedUi {
    nodes: Vec<UiNode>,
    total_count: usize,
    truncated: bool,
    focus_ref: Option<String>,
}

fn apply_ui_result(parsed: ParsedUi, out: &mut Snapshot) {
    out.ui.nodes = parsed.nodes;
    out.ui.total_count = Some(parsed.total_count);
    out.ui.truncated = parsed.truncated;
    if parsed.focus_ref.is_some() {
        out.target.focus_ref = parsed.focus_ref;
    }
}

/// Parses a CDP `Accessibility.getFullAXTree` `nodes` array into `UiNode` entries.
pub(crate) fn parse_ax_tree(raw_nodes: &[Value]) -> ParsedUi {
    if raw_nodes.is_empty() {
        return ParsedUi {
            nodes: Vec::new(),
            total_count: 0,
            truncated: false,
            focus_ref: None,
        };
    }

    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(raw_nodes.len());
    for (idx, node) in raw_nodes.iter().enumerate() {
        if let Some(id) = node.get("nodeId").and_then(Value::as_str) {
            id_to_idx.insert(id, idx);
        }
    }

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); raw_nodes.len()];
    let mut has_parent = vec![false; raw_nodes.len()];

    for (idx, node) in raw_nodes.iter().enumerate() {
        if let Some(child_ids) = node.get("childIds").and_then(Value::as_array) {
            for cid in child_ids.iter().filter_map(Value::as_str) {
                if let Some(&cidx) = id_to_idx.get(cid) {
                    if cidx != idx {
                        children[idx].push(cidx);
                        has_parent[cidx] = true;
                    }
                }
            }
        }
    }

    // Also link parentId references when childIds were omitted.
    for (idx, node) in raw_nodes.iter().enumerate() {
        if !has_parent[idx] {
            if let Some(pid) = node.get("parentId").and_then(Value::as_str) {
                if let Some(&pidx) = id_to_idx.get(pid) {
                    if pidx != idx && !children[pidx].contains(&idx) {
                        children[pidx].push(idx);
                        has_parent[idx] = true;
                    }
                }
            }
        }
    }

    let roots: Vec<usize> = (0..raw_nodes.len()).filter(|&i| !has_parent[i]).collect();
    let roots = if roots.is_empty() { vec![0] } else { roots };

    let mut out_nodes = Vec::new();
    let mut total_count = 0usize;
    let mut truncated = false;
    let mut focus_ref: Option<String> = None;
    let mut visited = HashSet::with_capacity(raw_nodes.len());

    #[allow(clippy::too_many_arguments)]
    fn walk_ax(
        idx: usize,
        depth: u16,
        parent_name: Option<&str>,
        raw_nodes: &[Value],
        children: &[Vec<usize>],
        visited: &mut HashSet<usize>,
        out_nodes: &mut Vec<UiNode>,
        total_count: &mut usize,
        truncated: &mut bool,
        focus_ref: &mut Option<String>,
    ) {
        if !visited.insert(idx) {
            return;
        }
        let node = &raw_nodes[idx];
        let ignored = node
            .get("ignored")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_role = ax_str_field(node, "role").unwrap_or_default();
        let name = ax_str_field(node, "name").unwrap_or_default();
        let value = ax_str_field(node, "value").filter(|v| !v.is_empty());
        let (states, is_focused, is_password) = extract_ax_states(node);

        let role_lower = raw_role.to_ascii_lowercase();
        let skip_wrapper = ignored
            || matches!(
                role_lower.as_str(),
                "" | "none" | "ignored" | "rootwebarea" | "webarea" | "inlinetextbox"
            )
            || (matches!(
                role_lower.as_str(),
                "generic"
                    | "genericcontainer"
                    | "layouttable"
                    | "layouttablerow"
                    | "layouttablecell"
            ) && name.is_empty()
                && value.is_none()
                && states.is_empty());

        let is_redundant_static_text = role_lower == "statictext"
            && (name.trim().is_empty()
                || parent_name.is_some_and(|pn| !pn.is_empty() && pn.trim() == name.trim()));

        let mut next_depth = depth;
        let mut owned_emitted_name: Option<String> = None;

        if !skip_wrapper && !is_redundant_static_text {
            let role = if is_password {
                "password".to_string()
            } else {
                normalize_ax_role(&role_lower)
            };

            *total_count += 1;
            if out_nodes.len() < MAX_UI_NODES {
                let id = format!("e{}", out_nodes.len() + 1);
                if is_focused && focus_ref.is_none() {
                    *focus_ref = Some(id.clone());
                }
                let mut final_states = states;
                if is_password && !final_states.iter().any(|s| s == "protected") {
                    final_states.push("protected".to_string());
                }
                let trimmed_name = name.trim().to_string();
                owned_emitted_name = Some(trimmed_name.clone());
                out_nodes.push(UiNode {
                    id,
                    role,
                    name: trimmed_name,
                    value,
                    states: final_states,
                    depth: depth.min(16),
                    bounds: None,
                });
                next_depth = depth.saturating_add(1);
            } else {
                *truncated = true;
            }
        }

        let child_parent_name = owned_emitted_name.as_deref().or(parent_name);
        for &child in &children[idx] {
            walk_ax(
                child,
                next_depth,
                child_parent_name,
                raw_nodes,
                children,
                visited,
                out_nodes,
                total_count,
                truncated,
                focus_ref,
            );
        }
    }

    for root in roots {
        walk_ax(
            root,
            0,
            None,
            raw_nodes,
            &children,
            &mut visited,
            &mut out_nodes,
            &mut total_count,
            &mut truncated,
            &mut focus_ref,
        );
    }

    ParsedUi {
        nodes: out_nodes,
        total_count,
        truncated,
        focus_ref,
    }
}

fn ax_str_field(node: &Value, key: &str) -> Option<String> {
    let field = node.get(key)?;
    if let Some(s) = field.as_str() {
        return Some(s.to_string());
    }
    let val = field.get("value")?;
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_ax_states(node: &Value) -> (Vec<String>, bool, bool) {
    let mut states = Vec::new();
    let mut is_focused = false;
    let mut is_password = false;

    let Some(props) = node.get("properties").and_then(Value::as_array) else {
        return (states, is_focused, is_password);
    };

    for prop in props {
        let Some(name) = prop.get("name").and_then(Value::as_str) else {
            continue;
        };
        let val = prop.get("value").and_then(|v| v.get("value"));
        let bool_true = val.and_then(Value::as_bool).unwrap_or(false)
            || val
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        let str_val = val.and_then(Value::as_str);

        match name {
            "focused" if bool_true => {
                is_focused = true;
                states.push("focused".to_string());
            }
            "disabled" if bool_true => states.push("disabled".to_string()),
            "selected" if bool_true => states.push("selected".to_string()),
            "expanded" if bool_true => states.push("expanded".to_string()),
            "required" if bool_true => states.push("required".to_string()),
            "readonly" if bool_true => states.push("readonly".to_string()),
            "busy" if bool_true => states.push("busy".to_string()),
            "checked" => {
                if str_val.is_some_and(|s| s.eq_ignore_ascii_case("mixed")) {
                    states.push("mixed".to_string());
                } else if bool_true {
                    states.push("checked".to_string());
                }
            }
            "pressed" => {
                if str_val.is_some_and(|s| s.eq_ignore_ascii_case("mixed")) {
                    states.push("mixed".to_string());
                } else if bool_true {
                    states.push("pressed".to_string());
                }
            }
            "invalid" => {
                if bool_true
                    || str_val.is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
                {
                    states.push("invalid".to_string());
                }
            }
            "current" => {
                if bool_true
                    || str_val.is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
                {
                    states.push("current".to_string());
                }
            }
            "protected" if bool_true => {
                is_password = true;
                states.push("protected".to_string());
            }
            "roleDescription" | "inputType"
                if str_val.is_some_and(|s| s.eq_ignore_ascii_case("password")) =>
            {
                is_password = true;
            }
            _ => {}
        }
    }

    (states, is_focused, is_password)
}

fn normalize_ax_role(role_lower: &str) -> String {
    match role_lower {
        "navigation" => "nav",
        "textbox" | "textfield" | "textarea" => "input",
        "pushbutton" | "button" => "button",
        "link" => "link",
        "heading" => "heading",
        "alert" => "alert",
        "alertdialog" => "alertdialog",
        "dialog" => "dialog",
        "checkbox" => "checkbox",
        "radio" | "radiobutton" => "radio",
        "combobox" | "comboboxgrouping" | "comboboxmenubutton" => "combobox",
        "searchbox" => "searchbox",
        "statictext" => "text",
        "image" | "img" => "img",
        "gridcell" | "cell" => "cell",
        other => other,
    }
    .to_string()
}

/// Parses a CDP `DOM.getDocument` `root` node tree as a fallback when AX tree is unavailable.
pub(crate) fn parse_dom_tree(root: &Value) -> ParsedUi {
    let mut nodes = Vec::new();
    let mut total_count = 0usize;
    let mut truncated = false;
    let mut focus_ref: Option<String> = None;

    fn walk_dom(
        node: &Value,
        depth: u16,
        recursion: usize,
        nodes: &mut Vec<UiNode>,
        total_count: &mut usize,
        truncated: &mut bool,
        focus_ref: &mut Option<String>,
    ) {
        if recursion >= MAX_TREE_RECURSION {
            return;
        }
        let node_type = node.get("nodeType").and_then(Value::as_u64).unwrap_or(0);
        let mut next_depth = depth;

        if node_type == 1 {
            let tag = node
                .get("localName")
                .or_else(|| node.get("nodeName"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();

            if matches!(
                tag.as_str(),
                "script" | "style" | "noscript" | "head" | "meta" | "link"
            ) {
                return;
            }

            let attrs = dom_attributes(node);
            let role = dom_role(&tag, &attrs);
            if let Some(role) = role {
                let is_password = role == "password";
                let mut states = Vec::new();
                if attrs.contains_key("disabled") {
                    states.push("disabled".to_string());
                }
                if attrs.contains_key("readonly") {
                    states.push("readonly".to_string());
                }
                if attrs.contains_key("required") {
                    states.push("required".to_string());
                }
                if attrs.contains_key("checked") {
                    states.push("checked".to_string());
                }
                if attrs
                    .get("aria-current")
                    .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("false"))
                {
                    states.push("current".to_string());
                }
                if attrs
                    .get("aria-invalid")
                    .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("false"))
                {
                    states.push("invalid".to_string());
                }
                if attrs
                    .get("aria-expanded")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                {
                    states.push("expanded".to_string());
                }
                if attrs.contains_key("autofocus") {
                    states.push("focused".to_string());
                }
                if is_password {
                    states.push("protected".to_string());
                }

                let name = attrs
                    .get("aria-label")
                    .or_else(|| attrs.get("placeholder"))
                    .or_else(|| attrs.get("title"))
                    .or_else(|| attrs.get("alt"))
                    .cloned()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| collect_dom_text(node));

                let value = attrs
                    .get("value")
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .filter(|_| {
                        matches!(
                            role.as_str(),
                            "input" | "password" | "searchbox" | "combobox"
                        )
                    });

                *total_count += 1;
                if nodes.len() < MAX_UI_NODES {
                    let id = format!("e{}", nodes.len() + 1);
                    if states.iter().any(|s| s == "focused") && focus_ref.is_none() {
                        *focus_ref = Some(id.clone());
                    }
                    nodes.push(UiNode {
                        id,
                        role,
                        name: name.trim().to_string(),
                        value,
                        states,
                        depth: depth.min(16),
                        bounds: None,
                    });
                    next_depth = depth.saturating_add(1);
                } else {
                    *truncated = true;
                }
            }
        }

        if let Some(children) = node.get("children").and_then(Value::as_array) {
            for child in children {
                walk_dom(
                    child,
                    next_depth,
                    recursion + 1,
                    nodes,
                    total_count,
                    truncated,
                    focus_ref,
                );
            }
        }
        if let Some(content_doc) = node.get("contentDocument") {
            walk_dom(
                content_doc,
                next_depth,
                recursion + 1,
                nodes,
                total_count,
                truncated,
                focus_ref,
            );
        }
    }

    walk_dom(
        root,
        0,
        0,
        &mut nodes,
        &mut total_count,
        &mut truncated,
        &mut focus_ref,
    );

    ParsedUi {
        nodes,
        total_count,
        truncated,
        focus_ref,
    }
}

fn dom_attributes(node: &Value) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(arr) = node.get("attributes").and_then(Value::as_array) else {
        return map;
    };
    let mut iter = arr.iter();
    while let (Some(k), Some(v)) = (iter.next(), iter.next()) {
        if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
            map.insert(ks.to_ascii_lowercase(), vs.to_string());
        }
    }
    map
}

fn dom_role(tag: &str, attrs: &HashMap<String, String>) -> Option<String> {
    if let Some(explicit) = attrs.get("role").filter(|r| !r.trim().is_empty()) {
        return Some(normalize_ax_role(&explicit.trim().to_ascii_lowercase()));
    }
    match tag {
        "nav" => Some("nav".to_string()),
        "a" => Some("link".to_string()),
        "button" => Some("button".to_string()),
        "input" => {
            let input_type = attrs
                .get("type")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            match input_type.as_str() {
                "hidden" => None,
                "password" => Some("password".to_string()),
                "checkbox" => Some("checkbox".to_string()),
                "radio" => Some("radio".to_string()),
                "search" => Some("searchbox".to_string()),
                "submit" | "button" | "reset" => Some("button".to_string()),
                _ => Some("input".to_string()),
            }
        }
        "textarea" => Some("input".to_string()),
        "select" => Some("combobox".to_string()),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => Some("heading".to_string()),
        "form" => Some("form".to_string()),
        "dialog" => Some("dialog".to_string()),
        "main" => Some("main".to_string()),
        "img" => Some("img".to_string()),
        "table" => Some("table".to_string()),
        _ => None,
    }
}

fn collect_dom_text(node: &Value) -> String {
    let mut parts = Vec::new();
    fn gather(n: &Value, parts: &mut Vec<String>) {
        if parts.len() >= 16 {
            return;
        }
        if n.get("nodeType").and_then(Value::as_u64) == Some(3) {
            if let Some(t) = n.get("nodeValue").and_then(Value::as_str) {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_string());
                }
            }
            return;
        }
        if let Some(children) = n.get("children").and_then(Value::as_array) {
            for c in children {
                gather(c, parts);
            }
        }
    }
    gather(node, &mut parts);
    parts.join(" ")
}

fn parse_js_dom_list(items: &[Value]) -> ParsedUi {
    let mut nodes = Vec::new();
    let mut total_count = 0usize;
    let mut truncated = false;
    let mut focus_ref: Option<String> = None;

    for item in items {
        let Some(role) = item.get("role").and_then(Value::as_str) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let value = item
            .get("value")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        let states: Vec<String> = item
            .get("states")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let depth = item
            .get("depth")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(16) as u16;

        total_count += 1;
        if nodes.len() < MAX_UI_NODES {
            let id = format!("e{}", nodes.len() + 1);
            if states.iter().any(|s| s == "focused") && focus_ref.is_none() {
                focus_ref = Some(id.clone());
            }
            nodes.push(UiNode {
                id,
                role: normalize_ax_role(&role.to_ascii_lowercase()),
                name,
                value,
                states,
                depth,
                bounds: None,
            });
        } else {
            truncated = true;
        }
    }

    ParsedUi {
        nodes,
        total_count,
        truncated,
        focus_ref,
    }
}
