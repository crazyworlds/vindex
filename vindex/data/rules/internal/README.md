# Post-exploitation packs

Curated detection rules for **database contents**, meant for incident response
and post-exploitation checks. They complement the official rule sets: SigmaHQ
and YARA-Rules describe host, EDR and file events, while these rules look at
what an intruder leaves inside a database — rogue CMS profiles, injected
content, stored web shells, credentials and attack artifacts.

Every rule is stored in the project and versioned with it; no conversion step is
required. Rules use only the Sigma subset supported by Vindex (see
`docs/rules.md`) or the Python rule API.

## Packs

| Pack | File | Engine | Level | Detects |
|---|---|---|---|---|
| generic | `webshell_in_database.yml` | Sigma | critical | PHP web shell markers (`eval($_POST`, `base64_decode($_`, WSO, b374k, r57, c99, …) in any column |
| generic | `obfuscated_javascript.yml` | Sigma | high | JavaScript packers and encoded payloads (`eval(function(p,a,c,k,e,d)`, `unescape`, hex `eval`, `atob`) |
| generic | `sqli_artifacts.yml` | Sigma | medium | SQL injection fragments (`UNION SELECT`, `information_schema`, `SLEEP(`, `xp_cmdshell`, `INTO OUTFILE`, …) |
| generic | `reverse_shell.yml` | Sigma | high | Reverse shell one-liners (`/dev/tcp/`, `nc -e`, `socat exec:`, encoded PowerShell) |
| generic | `secrets_in_values.py` | Python | critical | AWS/GitHub/Slack/Stripe/Shopify/Google keys, private keys and DB URIs with passwords; values are redacted in the output |
| generic | `foreign_script_in_values.py` | Python | high/medium/low | Cyrillic/Greek/CJK and other non-Latin scripts in Latin values: homoglyphs inside words (`pаssword`, high), foreign blocks injected into Latin text (medium), foreign-dominant cells still carrying Latin (low); HTML tags and isolated Greek symbols (`α`, `Ω`) are ignored |
| joomla | `jce_vulnerable_version.py` | Python | critical | JCE < 2.9.99.5 (CVE-2026-48907) |
| joomla | `jce_profile_php_upload.py` | Python | critical | JCE profiles that allow executable uploads (parsed from `params` JSON) |
| joomla | `jce_imported_profile.yml` | Sigma | high | Exploit-generated JCE profile names (`jce_<epoch>`, `default_<random>`) |
| joomla | `joomla_injected_content.yml` | Sigma | high | Scripts, hidden iframes, PHP tags and obfuscated JS in `introtext`/`fulltext` |
| wordpress | `wp_dangerous_options.py` | Python | critical | `siteurl`/`home` hijack, `default_role=administrator`, web shells in `active_plugins`, droppers in option values |
| wordpress | `wp_injected_content.yml` | Sigma | high | Scripts, iframes, PHP and obfuscated JS in `post_content`/`post_excerpt` |
| drupal | `drupal_injected_content.yml` | Sigma | high | Scripts, iframes, PHP and obfuscated JS in `body_value`/`body_summary` |
| drupal | `drupal_php_filter.yml` | Sigma | high | PHP input filter enabled (`filter_format.format = php_code`) |
| magento | `magento_config_hijack.yml` | Sigma | high | `core_config_data` base URL hijack and script injection in head/footer |
| prestashop | `prestashop_config_hijack.yml` | Sigma | high | Script injection in `PS_SHOP_DOMAIN*` and configuration values |
| moodle | `moodle_siteurl_hijack.yml` | Sigma | high | `siteurl`/`wwwroot` pointing outside http(s) |
| phpmyadmin | `phpmyadmin_dangerous_sql.yml` | Sigma | high | `pma__history` SQL using `INTO OUTFILE`, `LOAD_FILE`, `general_log`, `sys_exec` |
| web-logs | `web_exploit_attempts.yml` | Sigma | high | Log4Shell, traversal, webshell and `.env`/`.git` probes in log tables; sensitive-file probes returning HTTP 200 are routed to verify-content |
| web-logs | `web_sensitive_probe_verify_content.yml` | Sigma | medium | sensitive file/config probe (including `?s=` queries) returning HTTP 200; verify response content instead of assuming exposure |
| web-logs | `web_sql_injection.yml` | Sigma | high | SQLi syntax (including comment/case/encoding-tampered payloads) in decoded request targets or User-Agent; HTTP 404 excluded; successful GET with >=100 KB response escalates to critical |
| web-logs | `web_scanner_user_agents.yml` | Sigma | low | sqlmap, nikto, nuclei, wpscan and other scanners |

## SQL scenarios

`rules/internal/scenarios/` contains read-only SQL joins for cross-table questions that
per-row rules cannot answer:

| Scenario | Detects |
|---|---|
| `wordpress_recent_admin.yml` | every WordPress administrator account (creation date reported) |
| `joomla_recent_superuser.yml` | every Joomla Super Users (group 8) account |
| `magento_recent_admin.yml` | every Magento 2 admin account with a role |
| `prestashop_superadmin.yml` | active employee with profile 1 (SuperAdmin) |
| `moodle_recent_admin.yml` | every Moodle site administrator |
| `drupal7_recent_admin.yml` | every Drupal 7 administrator (rid 3) |
| `drupal8_recent_admin.yml` | every Drupal 8+ administrator |
| `db_persistence_mysql.yml` | MySQL/MariaDB triggers touching user, option or configuration tables |

They run automatically when `scenarios.enabled` is true and `scenarios.dirs`
includes `rules/internal/scenarios` (the default). Use `vindex scenarios --check` to
validate edits and `scenarios.inline` for site-specific hunts.

`rules/internal/web-logs` is also the default rule set for the `logs` module: log lines
are parsed and evaluated in memory, while `rules/internal/generic` and the product packs
remain SQL-only.

## Usage

Point the scanner at the whole pack (or a subset):

```yaml
scan:
  tables: ["*"]

rules:
  sigma_dirs:
    - rules/internal/generic
    - rules/internal/joomla
    - rules/internal/wordpress
    - rules/internal/drupal
    - rules/internal/magento
    - rules/internal/prestashop
    - rules/internal/moodle
    - rules/internal/phpmyadmin
    - rules/internal/web-logs
  sigma_mode: memory
  python_dirs:
    - rules/internal/generic
    - rules/internal/joomla
    - rules/internal/wordpress
  cache_dir: ~/.cache/vindex/rules

iocs:
  dirs: ["rules/external/iocs"]
  csv_files: []
```

```bash
vindex update --only feeds
vindex scan --config config.yaml
```

Rules whose columns are absent from a table simply do not match, so a whole
database can be scanned in one pass. Keep `sigma_mode: memory` when generic
rules are enabled: the push-down optimiser only engages when every active Sigma
rule is translatable, and these rules are not.

## Interpreting matches

- **`sqli_artifacts` is context-dependent.** WAF, proxy and audit tables
  legitimately store attack payloads. A match there is evidence of attacks, not
  necessarily of a compromise; correlate with the target table and date.
- **Content rules are heuristic.** Editors do embed analytics, maps and video
  players. Treat a match as a lead and open the row; the rules report file/row
  identifiers so the evidence can be reviewed.
- **`secrets_in_values` never prints the secret.** It reports the column, the
  kind of credential and a four-character preview. Rotate anything it finds.
- **Configuration evidence is not file evidence.** A profile or option proving
  that script uploads were configured still needs the corresponding file check
  (for example `images/`, `tmp/` or `media/`) to confirm presence.

## Additional sources

`vindex update` installs a standard public set by default: signature-base YARA
and C2 IOCs, Trellix YARA, ESET YARA, Citizen Lab YARA (CC BY 4.0) and
Blocklist Project ransomware domains.
Extra Sigma/YARA repositories and IOC lists can be added under `update.sources`:

```yaml
update:
  extra_rules_dir: rules/external/extra
  ioc_dir: rules/external/iocs
  sources:
    - name: signature-base
      kind: yara
      url: https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip
      include: ["yara/*.yar", "yara/**/*.yar"]
    - name: signature-base-c2
      kind: ioc
      url: https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt
      parser: mixed
```

Add the installed directories to the scan configuration:

```yaml
rules:
  sigma_dirs: ["rules/external/sigma", "rules/external/extra/sigma"]
  yara_dirs: ["rules/external/yara", "rules/external/extra/yara"]
iocs:
  dirs: ["iocs", "rules/external/iocs"]
```

IOC parsers: `auto`, `urls`, `domains`, `plain_ip`, `cidr`, `mixed`,
`hosts`, `user_agents`, `regex_list`, `csv`, `csv_first_column`, `misp`, `stix`, plus the feed-specific parsers. `mixed`
classifies each line (domain, IP, CIDR, URL, hash), which fits lists such as
signature-base. Check the license of every source before redistributing it.

## Feeds

`vindex update --only feeds` normalises public feeds to the CSV schema used by the IOC
loader:

| Feed | Key | Content |
|---|---|---|
| `urlhaus` | `ABUSECH_AUTH_KEY` | recent malware distribution URLs |
| `threatfox` | `ABUSECH_AUTH_KEY` | C2 and malware IOCs |
| `tweetfeed` | — | daily OSINT IOCs from security researchers |
| `c2intel-domains`, `c2intel-ips` | — | C2 infrastructure observed in the wild |
| `et-compromised` | — | IPs observed attacking or hosting malicious activity |
| `spamhaus-drop` | — | hijacked or leased netblocks |
| `openphish` | — | active phishing URLs |
| `feodo` | — | legacy botnet C2 list (Feodo Tracker) |

Since 21 October 2026 the abuse.ch URLhaus and ThreatFox file exports require a
free Auth-Key. Set `ABUSECH_AUTH_KEY` in the environment; `--feed all` skips the
keyed feeds with a warning when the key is absent.

## `db/` — generic database pack

Applies to every table and text column, independent of the CMS or CVE.

| File | Covers |
|---|---|
| `code_patterns.py` | obfuscation, execution primitives for PHP/ASP/JSP/Python/Node/Perl/Ruby, web shells, miners, binaries as text (ELF/PE/Java), base64 with nested/gzip layers and single-byte XOR, base64 image exclusion, PHP serialized objects and gadgets |
| `account_anomalies.py` | disposable/personal mailboxes, known malicious or generated logins, generic display names, zero-width and confusable (mixed-script) admin names |
| `upload_and_references.py` | upload profiles allowing script extensions (PHP, ASP, JSP, CGI, Python, Ruby), scripts referenced in upload or media directories, excluding front controllers |
| `seo_spam.yml` | black-SEO phrases and hidden-text techniques (Sigma keywords over all values) |

`code_patterns.py` also stores what is normally a second-stage artifact:
stored SQL injection and XSS payloads, redirects to suspicious TLDs,
`<script src>`/`<iframe>` from unknown hosts, dead-drop services and URL
shorteners, DNS-exfiltration labels, and web-server configuration in rows
(`AddType application/x-httpd-php`, `auto_prepend_file`, PHP/IIS handlers).

### Schema objects

`vindex/db/objects.py` scans the catalog rather than rows: `TRIGGERS`,
`EVENTS`, `ROUTINES`, `VIEWS`, `mysql.func`/`mysql.plugin` on MySQL/MariaDB,
`pg_trigger`/`pg_event_trigger`/`pg_proc`/`pg_views` on PostgreSQL and
`sqlite_master` on SQLite. A trigger or event that calls `sys_exec`, writes
files or changes privileges is reported, and so is a view with an injected
`UNION SELECT`. Objects are reported after the table pass, in the same run.

### File correlation

When the `sql` and `files` modules run together, `vindex/core/correlation.py`
joins database script references with file-scan evidence:

* CRITICAL — referenced script scanned and matched YARA
* HIGH — referenced script scanned, no YARA hit
* MEDIUM — referenced script exists under a scanned path
* LOW — referenced script not found (orphan reference)

Cross-table checks live in `rules/internal/scenarios/` (no time window):
Super Users with personal or disposable mailboxes, administrator lists per
CMS, administrator accounts created in the same minute, and Super Users that
never logged in. Custom scenarios can be added under `scenarios.dirs` and
`scenarios.inline`.
