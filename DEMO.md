# Dec 2 live demo: run sheet (Person A part)

Setup once: `pip install pydantic pyyaml`, then `cd sdrc` (the project folder).
Make the terminal font large before class.

| # | Rubric item | Command | What to say |
|---|---|---|---|
| 1 | Live parse #1 | `python -m sdrc parse programs/01_brute_force_ssh.rule --tree` | Count threshold, window and grouping become separate AST nodes. |
| 2 | Live parse #2 | `python -m sdrc parse programs/04_dns_tunnel.rule --tree` | Parentheses put OR under AND: precedence comes from the grammar. |
| 3 | Live parse #3 | `python -m sdrc parse programs/05_admin_offsite.rule --tree` | NOT, IN with a CIDR range, and a boolean value. |
| 4 | Syntax error | `python -m sdrc parse programs/07_missing_brace.rule` | `7:1: E_SYNTAX expected '}'`: exact line and column. |
| 5 | Valid rule compiles | `python -m sdrc compile programs/01_brute_force_ssh.rule` | Passes every check, then becomes a Sigma correlation rule plus ufw block commands. |
| 6 | Unsafe rule rejected | `python -m sdrc compile programs/10_block_slash8.rule` | Three limit violations, all reported. "Nothing was compiled or run." |
| 7 | (optional) Permission | `python -m sdrc check programs/09_disable_no_scope.rule --scope detect` | A detect-only caller can't disable accounts. |
| 8 | (optional) Gemini path | `python -m sdrc check gemini_output.json --ast --json` | Gemini's JSON goes through the same checks; the JSON errors are what the repair loop sends back. |

Backup: if the laptop fails, the slides show the same outputs.
