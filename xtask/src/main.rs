//! Repository automation for NeoID.
//!
//! Commands are intentionally small and dependency-light so they can run in
//! CI without extra tooling.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let command = std::env::args().nth(1);
    match command.as_deref() {
        Some("check-arch") => match check_arch() {
            Ok(()) => {
                println!("architecture: ok");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("architecture: {message}");
                ExitCode::FAILURE
            }
        },
        Some(other) => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: cargo xtask check-arch");
            ExitCode::FAILURE
        }
        None => {
            eprintln!("usage: cargo xtask check-arch");
            ExitCode::FAILURE
        }
    }
}

type Modules = BTreeMap<String, BTreeSet<String>>;

fn check_arch() -> Result<(), String> {
    let root = repository_root()?;
    let declared = read_modules(&root)?;
    let actual = read_dependencies(&root)?;
    let problems = validate(&declared, &actual);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("\n  - {}", problems.join("\n  - ")))
    }
}

fn validate(declared: &Modules, actual: &Modules) -> Vec<String> {
    let mut problems = Vec::new();

    for (module, dependencies) in actual {
        let Some(allowed) = declared.get(module) else {
            problems.push(format!("{module} is not declared in modules.toml"));
            continue;
        };
        for dependency in dependencies {
            if !allowed.contains(dependency) {
                problems.push(format!(
                    "forbidden edge {module} -> {dependency}; add it to modules.toml or remove it"
                ));
            }
        }
    }

    for module in declared.keys() {
        if !actual.contains_key(module) {
            problems.push(format!(
                "{module} is declared in modules.toml but missing in the workspace"
            ));
        }
    }

    if let Some(cycle) = find_cycle(actual) {
        problems.push(format!("dependency cycle: {}", cycle.join(" -> ")));
    }

    problems
}

fn repository_root() -> Result<PathBuf, String> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(PathBuf::from)
        .ok_or_else(|| "xtask has no parent directory".to_owned())
}

fn read_modules(root: &Path) -> Result<Modules, String> {
    let path = root.join("docs/architecture/modules.toml");
    let content = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let document: toml::Table = content
        .parse()
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?;
    let table = document
        .get("modules")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| "modules.toml has no [modules] table".to_owned())?;

    let mut modules = Modules::new();
    for (name, value) in table {
        let list = value
            .as_array()
            .ok_or_else(|| format!("{name} must be an array of crate names"))?;
        let mut dependencies = BTreeSet::new();
        for item in list {
            let dependency = item
                .as_str()
                .ok_or_else(|| format!("{name} contains a non-string entry"))?;
            dependencies.insert(dependency.to_owned());
        }
        modules.insert(name.clone(), dependencies);
    }
    Ok(modules)
}

fn read_dependencies(root: &Path) -> Result<Modules, String> {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("invalid cargo metadata: {error}"))?;
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "cargo metadata has no packages".to_owned())?;

    let mut modules = Modules::new();
    for package in packages {
        let name = package
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "package without a name".to_owned())?;
        if !name.starts_with("neoid-") {
            continue;
        }
        let mut dependencies = BTreeSet::new();
        let list = package
            .get("dependencies")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for dependency in list {
            let dependency_name = dependency
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if dependency_name.starts_with("neoid-") {
                dependencies.insert(dependency_name.to_owned());
            }
        }
        modules.insert(name.to_owned(), dependencies);
    }
    Ok(modules)
}

fn find_cycle(modules: &Modules) -> Option<Vec<String>> {
    fn visit(
        module: &str,
        modules: &Modules,
        visiting: &mut Vec<String>,
        done: &mut BTreeSet<String>,
    ) -> Option<Vec<String>> {
        if let Some(position) = visiting.iter().position(|item| item == module) {
            let mut cycle = visiting[position..].to_vec();
            cycle.push(module.to_owned());
            return Some(cycle);
        }
        if done.contains(module) {
            return None;
        }
        visiting.push(module.to_owned());
        if let Some(dependencies) = modules.get(module) {
            for dependency in dependencies {
                if let Some(cycle) = visit(dependency, modules, visiting, done) {
                    return Some(cycle);
                }
            }
        }
        visiting.pop();
        done.insert(module.to_owned());
        None
    }

    let mut done = BTreeSet::new();
    for module in modules.keys() {
        let mut visiting = Vec::new();
        if let Some(cycle) = visit(module, modules, &mut visiting, &mut done) {
            return Some(cycle);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Modules, find_cycle, validate};

    fn modules(entries: &[(&str, &[&str])]) -> Modules {
        entries
            .iter()
            .map(|(name, dependencies)| {
                (
                    (*name).to_owned(),
                    dependencies.iter().map(|item| (*item).to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn accepts_a_declared_graph() {
        let declared = modules(&[("neoid-core", &[]), ("neoid-api", &["neoid-core"])]);
        let actual = modules(&[("neoid-core", &[]), ("neoid-api", &["neoid-core"])]);
        assert!(validate(&declared, &actual).is_empty());
    }

    #[test]
    fn rejects_an_undeclared_edge() {
        let declared = modules(&[("neoid-core", &[]), ("neoid-api", &["neoid-core"])]);
        let actual = modules(&[
            ("neoid-core", &[]),
            ("neoid-api", &["neoid-core", "neoid-oidc"]),
            ("neoid-oidc", &["neoid-core"]),
        ]);
        let problems = validate(&declared, &actual);
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("neoid-api -> neoid-oidc")),
            "{problems:?}"
        );
    }

    #[test]
    fn rejects_a_missing_crate() {
        let declared = modules(&[("neoid-core", &[]), ("neoid-api", &["neoid-core"])]);
        let actual = modules(&[("neoid-core", &[])]);
        let problems = validate(&declared, &actual);
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("neoid-api") && problem.contains("missing")),
            "{problems:?}"
        );
    }

    #[test]
    fn detects_cycles() {
        let graph = modules(&[
            ("neoid-core", &["neoid-api"]),
            ("neoid-api", &["neoid-core"]),
        ]);
        let cycle = find_cycle(&graph).expect("cycle");
        assert_eq!(cycle.first(), cycle.last());
    }
}
