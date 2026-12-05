use clap::ValueEnum;
use governor_daemon::expand_tilde;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const BUNDLED_SKILL: &str = include_str!("../../../skills/governor/SKILL.md");

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SkillTarget {
    All,
    Agents,
    Claude,
    Codex,
    Antigravity,
}

pub fn print_skill(json: bool) -> ExitCode {
    if json {
        let payload = serde_json::json!({
            "name": "governor",
            "content": BUNDLED_SKILL,
        });
        println!("{payload}");
    } else {
        print!("{BUNDLED_SKILL}");
    }
    ExitCode::SUCCESS
}

pub fn install_skill(target: SkillTarget, custom_dir: Option<&Path>, json: bool) -> ExitCode {
    match install_skill_inner(target, custom_dir) {
        Ok(installed) => {
            if json {
                let paths: Vec<String> =
                    installed.iter().map(|p| p.display().to_string()).collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "installed",
                        "name": "governor",
                        "paths": paths,
                    })
                );
            } else {
                for p in &installed {
                    println!("installed governor skill -> {}", p.display());
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "message": err,
                    })
                );
            } else {
                eprintln!("governor: skill install failed: {err}");
            }
            ExitCode::from(1)
        }
    }
}

fn install_skill_inner(
    target: SkillTarget,
    custom_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    if let Some(dir) = custom_dir {
        let skill_dir = dir.join("governor");
        fs::create_dir_all(&skill_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", skill_dir.display()))?;
        let dest = skill_dir.join("SKILL.md");
        fs::write(&dest, BUNDLED_SKILL)
            .map_err(|e| format!("failed to write `{}`: {e}", dest.display()))?;
        return Ok(vec![dest]);
    }

    let canonical_dir = expand_tilde("~/.agents/skills/governor");
    fs::create_dir_all(&canonical_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", canonical_dir.display()))?;
    let canonical_file = canonical_dir.join("SKILL.md");
    fs::write(&canonical_file, BUNDLED_SKILL)
        .map_err(|e| format!("failed to write `{}`: {e}", canonical_file.display()))?;

    let mut installed = vec![canonical_file];

    let link_targets: Vec<PathBuf> = match target {
        SkillTarget::All => vec![
            expand_tilde("~/.claude/skills/governor"),
            expand_tilde("~/.codex/skills/governor"),
            expand_tilde("~/.gemini/config/skills/governor"),
        ],
        SkillTarget::Agents => Vec::new(),
        SkillTarget::Claude => vec![expand_tilde("~/.claude/skills/governor")],
        SkillTarget::Codex => vec![expand_tilde("~/.codex/skills/governor")],
        SkillTarget::Antigravity => vec![expand_tilde("~/.gemini/config/skills/governor")],
    };

    for link_path in link_targets {
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
        }
        install_link_or_copy(&canonical_dir, &link_path)?;
        installed.push(link_path);
    }

    Ok(installed)
}

fn install_link_or_copy(source_dir: &Path, dest: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if dest.symlink_metadata().is_ok() {
            let meta = dest
                .symlink_metadata()
                .map_err(|e| format!("failed to stat `{}`: {e}", dest.display()))?;
            if meta.file_type().is_symlink() || meta.is_file() {
                fs::remove_file(dest)
                    .map_err(|e| format!("failed to replace `{}`: {e}", dest.display()))?;
            } else if meta.is_dir() {
                let file = dest.join("SKILL.md");
                fs::write(&file, BUNDLED_SKILL)
                    .map_err(|e| format!("failed to write `{}`: {e}", file.display()))?;
                return Ok(());
            }
        }
        std::os::unix::fs::symlink(source_dir, dest).map_err(|e| {
            format!(
                "failed to symlink `{}` -> `{}`: {e}",
                dest.display(),
                source_dir.display()
            )
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = source_dir;
        fs::create_dir_all(dest)
            .map_err(|e| format!("failed to create `{}`: {e}", dest.display()))?;
        let file = dest.join("SKILL.md");
        fs::write(&file, BUNDLED_SKILL)
            .map_err(|e| format!("failed to write `{}`: {e}", file.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_skill_writes_to_custom_directory() {
        let dir = tempfile::tempdir().unwrap();
        let installed = install_skill_inner(SkillTarget::All, Some(dir.path())).unwrap();
        assert_eq!(installed.len(), 1);
        let content = fs::read_to_string(&installed[0]).unwrap();
        assert!(content.starts_with("---\nname: governor\n"));
    }
}
