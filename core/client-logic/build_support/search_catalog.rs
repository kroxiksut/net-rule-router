use std::collections::BTreeSet;
use std::path::Path;

/// Discover owner fragments in filename order; preserve the order inside each.
pub fn collect(dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    for item in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let item = item.map_err(|e| e.to_string())?;
        let path = item.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if !item.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err(format!(
                "catalog fragment is not a regular file: {}",
                path.display()
            ));
        }
        files.push(path);
    }
    files.sort();
    let mut ids = BTreeSet::new();
    let mut rows = Vec::new();
    for path in files {
        let owner = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid owner filename")?;
        if owner.is_empty()
            || !owner
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!("invalid owner: {owner}"));
        }
        let input =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let entries: Vec<serde_json::Value> =
            serde_json::from_str(&input).map_err(|e| format!("{}: {e}", path.display()))?;
        for entry in entries {
            let field = |name: &str| entry.get(name).and_then(serde_json::Value::as_str);
            let id = field("id")
                .filter(|id| !id.is_empty())
                .ok_or("missing search ID")?;
            if field("owner") != Some(owner) {
                return Err(format!("{id}: owner must equal {owner}"));
            }
            if !ids.insert(id.to_owned()) {
                return Err(format!("duplicate search ID: {id}"));
            }
            if !matches!(field("kind"), Some("section" | "setting" | "action")) {
                return Err(format!("{id}: invalid kind"));
            }
            for name in [
                "title_key",
                "title_fallback",
                "path_key",
                "path_fallback",
                "description_key",
                "description_fallback",
                "aliases_key",
                "aliases_fallback",
            ] {
                if field(name).is_none() {
                    return Err(format!("{id}: missing {name}"));
                }
            }
            let requires = entry
                .get("requires")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| format!("{id}: missing requires"))?;
            if !requires.iter().all(|v| v.as_str() == Some("killSwitch")) {
                return Err(format!("{id}: unknown capability"));
            }
            let surfaces = entry
                .get("surfaces")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| format!("{id}: missing surfaces"))?;
            if surfaces.is_empty()
                || !surfaces
                    .iter()
                    .all(|v| matches!(v.as_str(), Some("gui" | "tui")))
            {
                return Err(format!("{id}: invalid surfaces"));
            }
            if let Some(reason) = entry.get("tui_unavailable_reason") {
                if reason.as_str() != Some("in-development") {
                    return Err(format!("{id}: unknown TUI unavailability reason"));
                }
            }
            rows.push(entry);
        }
    }
    if rows.is_empty() {
        return Err("search catalog must not be empty".into());
    }
    serde_json::to_string(&rows).map_err(|e| e.to_string())
}
