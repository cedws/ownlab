//! `ownlab policy`: a project's communication policy.

use std::io::{IsTerminal, Read};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use ownlab_api::api::{PolicyParse, PolicySource, PolicyView};
use ownlab_api::policy::Policy;

use crate::Ctx;

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Print the project's policy.
    Show,
    /// Edit the policy in `$EDITOR`; it is checked before it is saved.
    Edit,
    /// Replace the policy with a file's contents (`-` or nothing: stdin).
    Set { file: Option<PathBuf> },
    /// Check a policy file against the project without saving it.
    Check { file: Option<PathBuf> },
    /// Add rules, e.g. `ownlab policy allow 'api -> db:5432'`.
    Allow {
        #[arg(required = true)]
        rules: Vec<String>,
    },
    /// Remove rules, written as `show` prints them or by line number.
    Deny {
        #[arg(required = true)]
        rules: Vec<String>,
    },
}

pub async fn run(ctx: &Ctx, cmd: PolicyCommand) -> Result<()> {
    match cmd {
        PolicyCommand::Show => {
            let v: PolicyView = ctx.client.get(&ctx.p("/policy")).await?;
            if !ctx.json(&v)? {
                if v.source.trim().is_empty() {
                    eprintln!(
                        "the policy of `{}` is empty: nothing may talk to anything \
                         (`ownlab policy allow 'api -> db:5432'`)",
                        v.project
                    );
                }
                print!("{}", v.source);
            }
        }
        PolicyCommand::Set { file } => {
            let source = read(file.as_ref())?;
            save(ctx, source).await?;
            println!("policy saved");
        }
        PolicyCommand::Check { file } => {
            let source = read(file.as_ref())?;
            let parse: PolicyParse = ctx
                .client
                .post(&ctx.p("/policy/parse"), &PolicySource { source })
                .await?;
            if !ctx.json(&parse)? {
                if parse.errors.is_empty() {
                    println!("{} rule(s), no problems", parse.policy.rules.len());
                }
                for e in &parse.errors {
                    println!("line {}: {}", e.line, e.message);
                }
            }
            if !parse.errors.is_empty() {
                bail!("the policy has problems");
            }
        }
        PolicyCommand::Edit => edit(ctx).await?,
        PolicyCommand::Allow { rules } => {
            add(ctx, &rules).await?;
            for r in rules {
                println!("allowed: {r}");
            }
        }
        PolicyCommand::Deny { rules } => {
            let v: PolicyView = ctx.client.get(&ctx.p("/policy")).await?;
            let (source, removed) = remove(&v.source, &rules)?;
            save(ctx, source).await?;
            for r in removed {
                println!("removed: {r}");
            }
        }
    }
    Ok(())
}

fn read(file: Option<&PathBuf>) -> Result<String> {
    match file {
        Some(p) if p.as_os_str() != "-" => {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
        }
        _ => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            Ok(s)
        }
    }
}

async fn save(ctx: &Ctx, source: String) -> Result<PolicyView> {
    ctx.client
        .put(&ctx.p("/policy"), &PolicySource { source })
        .await
}

/// Append rules to the policy (used by `run --egress/--tailnet` too).
pub async fn add(ctx: &Ctx, rules: &[String]) -> Result<()> {
    for r in rules {
        if let Err(e) = Policy::parse_strict(r) {
            bail!("`{r}`: {}", e[0].message);
        }
    }
    let v: PolicyView = ctx.client.get(&ctx.p("/policy")).await?;
    let mut source = v.source;
    if !source.is_empty() && !source.ends_with('\n') {
        source.push('\n');
    }
    for r in rules {
        source.push_str(r.trim());
        source.push('\n');
    }
    save(ctx, source).await?;
    Ok(())
}

/// The policy without the lines of `rules` (rules or line numbers), and
/// what was removed.
fn remove(source: &str, rules: &[String]) -> Result<(String, Vec<String>)> {
    let (policy, _) = Policy::parse(source);
    let mut drop = std::collections::BTreeSet::new();
    for r in rules {
        let line = if let Ok(n) = r.parse::<usize>() {
            policy.rules.iter().find(|x| x.line == n).map(|x| x.line)
        } else {
            let want =
                Policy::parse_strict(r).map_err(|e| anyhow::anyhow!("`{r}`: {}", e[0].message))?;
            let want = want.rules.first().map(ToString::to_string);
            policy
                .rules
                .iter()
                .find(|x| Some(x.to_string()) == want)
                .map(|x| x.line)
        };
        match line {
            Some(l) => {
                drop.insert(l);
            }
            None => bail!("the policy has no rule `{r}` (see `ownlab policy show`)"),
        }
    }
    let mut removed = Vec::new();
    let kept: Vec<&str> = source
        .lines()
        .enumerate()
        .filter(|(i, l)| {
            let gone = drop.contains(&(i + 1));
            if gone {
                removed.push(l.trim().to_owned());
            }
            !gone
        })
        .map(|(_, l)| l)
        .collect();
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((out, removed))
}

async fn edit(ctx: &Ctx) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("`ownlab policy edit` needs a terminal; use `ownlab policy set` instead");
    }
    let v: PolicyView = ctx.client.get(&ctx.p("/policy")).await?;
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".into());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(format!("{}.policy", v.project));
    let mut text = if v.source.is_empty() {
        TEMPLATE.to_owned()
    } else {
        v.source.clone()
    };
    loop {
        std::fs::write(&path, &text)?;
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{editor} \"$1\""))
            .arg("sh")
            .arg(&path)
            .status()
            .with_context(|| format!("running {editor}"))?;
        if !status.success() {
            bail!("{editor} failed; nothing saved");
        }
        text = std::fs::read_to_string(&path)?;
        if text == v.source || (v.source.is_empty() && text == TEMPLATE) {
            println!("no changes");
            return Ok(());
        }
        match save(ctx, text.clone()).await {
            Ok(_) => {
                println!("policy saved");
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e:#}");
                eprint!("edit again? [Y/n] ");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim().eq_ignore_ascii_case("n") {
                    bail!("nothing saved");
                }
            }
        }
    }
}

const TEMPLATE: &str = "\
# Who may talk to whom in this project; nothing else may. One rule per line:
#
#   api -> db:5432                      TCP unless written 53/udp
#   {web, api} <-> {web, api}           both ways, any port
#   api -> internet: api.stripe.com:443, *.docker.io:443, *:53/udp
#   api -> bucket:uploads (read-write)  read (default), write, read-write
#   tailnet -> api:443
#   * -> metrics:9100                   every workload and database
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_rules_by_text_or_line() {
        let src = "# keep me\napi -> db:5432\nweb  ->  api:80/tcp\n\napi -> bucket:b\n";
        let (out, removed) = remove(src, &["web -> api:80".into(), "5".into()]).unwrap();
        assert_eq!(out, "# keep me\napi -> db:5432\n\n");
        assert_eq!(removed, ["web  ->  api:80/tcp", "api -> bucket:b"]);
        assert!(remove(src, &["api -> db:5433".into()]).is_err());
        assert!(remove(src, &["1".into()]).is_err());
    }
}
