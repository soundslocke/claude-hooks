//! Deny ad-hoc database queries that are not bounded to two minutes.
//!
//! The user's rule: no query may run longer than two minutes without their
//! explicit approval. A subagent's `php artisan tinker <file> | tail` ran its
//! counts, then left the shell waiting on a pipe for half an hour, because
//! tinker given a file drops into its REPL afterwards. Killing a client does
//! not stop MariaDB either: a scan runs on until it next writes to the socket.
//! So every ad-hoc path needs both a client bound and a server bound.
//!
//! Denied shapes:
//!   - `artisan tinker` without `--execute`: a REPL, or a file followed by one.
//!   - `artisan tinker --execute` or the `mysql`/`mariadb` client, unless the
//!     command runs under `timeout` of at most 120 seconds and sets
//!     `max_statement_time` (seconds) or a `MAX_EXECUTION_TIME` hint
//!     (milliseconds) no higher than two minutes.
//!   - A Boost `database-query` that executes a SELECT without a
//!     `MAX_EXECUTION_TIME` hint of at most 120000. SHOW, DESCRIBE and a plain
//!     EXPLAIN do not execute the query and pass.
//!
//! A client counts wherever a command runs it: past wrappers such as `sudo`,
//! inside `bash -c`, or in a container through `docker exec`. The server's
//! limit is looked for anywhere in the line. A line the parser cannot follow
//! passes.

use std::sync::LazyLock;

use regex::Regex;

use crate::payload::Payload;
use crate::script::{launch, plain, scripts, skip_options, tighter, Launch};
use crate::shell::{basename, is_assignment};

pub const MAX_SECONDS: f64 = 120.0;

/// Programs that run a command in a container with `exec` or `run`.
const CONTAINERS: &[&str] = &["docker", "docker-compose", "podman"];
/// Their options, past `exec` or `run`, that take the next word as their value.
const CONTAINER_VALUES: &[&str] = &[
    "-e",
    "-u",
    "-w",
    "-v",
    "-p",
    "--env",
    "--env-file",
    "--entrypoint",
    "--index",
    "--name",
    "--network",
    "--publish",
    "--user",
    "--volume",
    "--workdir",
];
/// Options with which `mysql` prints something and exits.
const TRIVIAL_OPTIONS: &[&str] = &["-V", "-?", "--version", "--help"];

static STATEMENT_TIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)max_statement_time\s*=\s*(\d+(?:\.\d+)?)").unwrap());
static EXECUTION_HINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)MAX_EXECUTION_TIME\s*\(\s*(\d+)\s*\)").unwrap());
/// Comments, space and parentheses before a query's first word.
static LEADING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[\s(]+|--[^\n]*\n|#[^\n]*\n|/\*[^!+][\s\S]*?\*/)*").unwrap());
static FIRST_WORDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(\w+)(?:\s+(\w+))?").unwrap());

const REPL: &str = "DENIED: `artisan tinker` without `--execute`.

Without `--execute` tinker opens its REPL, and given a file it runs the file and
then waits in the REPL on stdin. Piped into `tail` or `head`, that shell never
exits. Pass the code inline instead:
    timeout 120 php artisan tinker --execute 'DB::statement(\"SET SESSION max_statement_time=120\"); ...'";

const UNBOUNDED: &str = "DENIED: unbounded ad-hoc query.

No query may run longer than two minutes without the user's explicit approval.
Bound both ends:
  - the client: run it under `timeout 120` (or less), so the shell cannot hang;
  - the server: killing the client does not stop MariaDB, so also set
    `SET SESSION max_statement_time=120` first (tinker: a
    `DB::statement(...)` before the queries; mysql: `--init-command=...`),
    or put `/*+ MAX_EXECUTION_TIME(120000) */` right after each SELECT.";

const UNBOUNDED_MCP: &str = "DENIED: database-query without an execution time limit.

No query may run longer than two minutes without the user's explicit approval.
Put the MariaDB hint right after SELECT, for example:
    SELECT /*+ MAX_EXECUTION_TIME(120000) */ COUNT(*) FROM orders WHERE ...
SHOW, DESCRIBE and a plain EXPLAIN need no hint.";

const APPROVAL: &str = "If the query may genuinely need longer, estimate its cost (EXPLAIN, row
counts) and ask the user first. Once they approve, ask them to run it with the
`!` prefix rather than raising the bound here.";

pub fn check(payload: &Payload) -> Option<String> {
    let command = &payload.command;
    // Cheap substring test first; nearly every command skips the parse.
    if !["tinker", "mysql", "mariadb"]
        .iter()
        .any(|p| command.contains(p))
    {
        return None;
    }

    let mut client_bounded = true;
    let mut queries = false;
    for script in scripts(command, &payload.cwd).ok()? {
        for command in &script.commands {
            let words = plain(command);
            // A client kept in a variable, as in `M="mysql -u x"; $M -e ...`.
            let held = words
                .iter()
                .filter(|w| is_assignment(w))
                .filter_map(|w| w.split_once('='))
                .map(|(_, value)| value.split_whitespace().collect::<Vec<_>>())
                .filter(|value| value.len() > 1);
            for words in held.chain([words.clone()]) {
                let Some(run) = launch(&words).and_then(in_container) else {
                    continue;
                };
                match client(&run) {
                    Some(Client::Repl) => return Some(format!("{REPL}\n\n{APPROVAL}")),
                    Some(Client::Query) => {
                        queries = true;
                        client_bounded &= tighter(script.timeout, run.timeout)
                            .is_some_and(|s| s > 0.0 && s <= MAX_SECONDS);
                    }
                    None => {}
                }
            }
        }
    }
    if !queries || (client_bounded && server_bounded(command)) {
        return None;
    }
    Some(format!("{UNBOUNDED}\n\n{APPROVAL}"))
}

/// The program `run` starts in a container, past the container's or service's
/// name, or `run` itself when it is not a container tool. None when it starts
/// none it names.
fn in_container(run: Launch) -> Option<Launch> {
    if !CONTAINERS.contains(&run.name) {
        return Some(run);
    }
    let verb = run.args.iter().position(|a| matches!(*a, "exec" | "run"))?;
    let container = skip_options(run.args, verb + 1, CONTAINER_VALUES);
    let inner = launch(run.args.get(container + 1..)?)?;
    Some(Launch {
        timeout: tighter(run.timeout, inner.timeout),
        ..inner
    })
}

/// A run of a database client.
enum Client {
    /// Tinker with no `--execute`.
    Repl,
    Query,
}

fn client(run: &Launch) -> Option<Client> {
    if matches!(run.name, "mysql" | "mariadb") {
        let trivial = run.args.iter().any(|a| TRIVIAL_OPTIONS.contains(a));
        return (!trivial).then_some(Client::Query);
    }
    if !run.name.starts_with("php") {
        return None;
    }
    let script = skip_options(run.args, 0, &["-c", "-d"]);
    let (artisan, args) = run.args.get(script..)?.split_first()?;
    if basename(artisan) != "artisan" || args.first() != Some(&"tinker") {
        return None;
    }
    let executes = args
        .iter()
        .any(|a| *a == "--execute" || a.starts_with("--execute="));
    Some(if executes {
        Client::Query
    } else {
        Client::Repl
    })
}

/// The Boost `database-query` MCP tool, which takes raw SQL. A query whose
/// first word cannot be read is taken to execute.
pub fn check_mcp_query(payload: &Payload) -> Option<String> {
    let sql = LEADING.replace(&payload.query, "");
    if sql.is_empty() {
        return None;
    }
    let words = FIRST_WORDS.captures(&sql);
    let word = |i: usize| {
        let found = words.as_ref().and_then(|w| w.get(i));
        found.map_or_else(String::new, |w| w.as_str().to_ascii_uppercase())
    };
    let executes = match word(1).as_str() {
        "SHOW" | "DESCRIBE" | "DESC" => false,
        "EXPLAIN" => word(2) == "ANALYZE",
        _ => true,
    };
    if !executes || hint_bounded(&sql) {
        return None;
    }
    Some(format!("{UNBOUNDED_MCP}\n\n{APPROVAL}"))
}

/// Every server-side limit in the command is within budget, and there is one.
fn server_bounded(command: &str) -> bool {
    let statement: Vec<f64> = STATEMENT_TIME
        .captures_iter(command)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    let within = |s: &f64| *s > 0.0 && *s <= MAX_SECONDS;
    if !statement.iter().all(within) {
        return false;
    }
    let hinted = EXECUTION_HINT.is_match(command);
    if hinted && !hint_bounded(command) {
        return false;
    }
    !statement.is_empty() || hinted
}

/// Every `MAX_EXECUTION_TIME` hint is within budget, and there is one.
fn hint_bounded(sql: &str) -> bool {
    let hints: Vec<f64> = EXECUTION_HINT
        .captures_iter(sql)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    !hints.is_empty()
        && hints
            .iter()
            .all(|ms| *ms > 0.0 && *ms <= MAX_SECONDS * 1_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bash(command: &str) -> Option<String> {
        check(&Payload {
            tool_name: "Bash".to_string(),
            command: command.to_string(),
            ..Payload::default()
        })
    }

    fn mcp(query: &str) -> Option<String> {
        check_mcp_query(&Payload {
            tool_name: "mcp__laravel-boost__database-query".to_string(),
            query: query.to_string(),
            ..Payload::default()
        })
    }

    const BOUNDED_TINKER: &str = r#"cd /app/laravel && timeout 120 php artisan tinker --execute 'DB::statement("SET SESSION max_statement_time=120"); echo 1;'"#;

    #[test]
    fn denies_tinker_without_execute() {
        let reason = bash("php artisan tinker /tmp/measure.php 2>&1 | tail -20").unwrap();
        assert!(reason.starts_with("DENIED: `artisan tinker` without"));
        assert!(bash("timeout 60 php artisan tinker").is_some());
    }

    #[test]
    fn allows_bounded_tinker() {
        assert!(bash(BOUNDED_TINKER).is_none());
        assert!(bash(r#"DB_DATABASE=x timeout 2m php artisan tinker --execute 'DB::select("SELECT /*+ MAX_EXECUTION_TIME(60000) */ 1");'"#).is_none());
        assert!(bash(r#"timeout -k 5 90 php artisan tinker --execute 'DB::statement("SET SESSION max_statement_time=90");'"#).is_none());
    }

    #[test]
    fn finds_tinker_past_php_options_and_containers() {
        let run = "artisan tinker --execute 'DB::select(\"SELECT 1\");'";
        assert!(bash(&format!("php -d memory_limit=-1 {run}")).is_some());
        assert!(bash(&format!("docker compose exec app php {run}")).is_some());
        let joined = BOUNDED_TINKER.replace(" --execute", " \\\n  --execute");
        assert!(bash(&joined).is_none());
    }

    #[test]
    fn denies_tinker_missing_either_bound() {
        assert!(bash(
            r#"php artisan tinker --execute 'DB::statement("SET SESSION max_statement_time=120");'"#
        )
        .is_some());
        assert!(
            bash(r#"timeout 120 php artisan tinker --execute 'DB::select("SELECT 1");'"#).is_some()
        );
    }

    #[test]
    fn denies_bounds_over_two_minutes() {
        assert!(bash(&BOUNDED_TINKER.replace("timeout 120", "timeout 600")).is_some());
        assert!(bash(&BOUNDED_TINKER.replace("timeout 120", "timeout 3m")).is_some());
        assert!(
            bash(&BOUNDED_TINKER.replace("max_statement_time=120", "max_statement_time=0"))
                .is_some()
        );
        assert!(
            bash(&BOUNDED_TINKER.replace("max_statement_time=120", "max_statement_time=900"))
                .is_some()
        );
        assert!(bash(r#"timeout 120 php artisan tinker --execute 'DB::select("SELECT /*+ MAX_EXECUTION_TIME(600000) */ 1");'"#).is_some());
    }

    #[test]
    fn covers_the_mysql_client() {
        for command in [
            "mysql -e 'SELECT COUNT(*) FROM orders' app",
            "sudo mysql -e 'SELECT 1'",
            "env X=1 mysql -e 'SELECT 1'",
            "if mysql -e 'SELECT 1'; then echo up; fi",
            "bash -c \"mysql -e 'SELECT 1'\"",
            "M='mysql -u x'; $M -e 'SELECT 1'",
            "docker exec -i db mysql -e 'SELECT 1'",
            "docker compose -f a.yml exec -T -u root db mysql -e 'SELECT 1'",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        assert!(bash(
            "timeout 120 mariadb --init-command='SET SESSION max_statement_time=120' -e 'SELECT 1'"
        )
        .is_none());
    }

    #[test]
    fn ignores_everything_else() {
        assert!(bash("php artisan test --compact --parallel").is_none());
        assert!(bash("mysqldump --no-data app > schema.sql").is_none());
        assert!(bash("php artisan config:show database.connections.mysql").is_none());
        assert!(bash("grep -rn tinker docs/").is_none());
        assert!(bash("rg -n \"php artisan tinker\" docs").is_none());
        assert!(bash("git commit -m \"mysql client: bound queries\"").is_none());
        assert!(bash("cat > README.md <<'EOF'\nmysql -u root\nEOF").is_none());
        assert!(bash("mysql --version").is_none());
        assert!(bash("docker run --name mysql -d mysql:8").is_none());
    }

    #[test]
    fn requires_a_hint_on_executing_mcp_queries() {
        assert!(mcp("SELECT COUNT(*) FROM orders").is_some());
        assert!(mcp("WITH x AS (SELECT 1) SELECT * FROM x").is_some());
        assert!(mcp("EXPLAIN ANALYZE SELECT * FROM orders").is_some());
        assert!(mcp("(SELECT 1) UNION (SELECT 2)").is_some());
        assert!(mcp("/*+ x */ SELECT 1").is_some());
        assert!(mcp("SELECT /*+ MAX_EXECUTION_TIME(300000) */ 1").is_some());
        assert!(mcp("SELECT /*+ MAX_EXECUTION_TIME(120000) */ COUNT(*) FROM orders").is_none());
        assert!(mcp("-- note\nSELECT /*+ MAX_EXECUTION_TIME(5000) */ 1").is_none());
    }

    #[test]
    fn lets_metadata_mcp_queries_through() {
        assert!(mcp("SHOW INDEX FROM orders").is_none());
        assert!(mcp("DESCRIBE orders").is_none());
        assert!(mcp("EXPLAIN SELECT * FROM orders WHERE id = 1").is_none());
    }
}
