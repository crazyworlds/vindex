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
| web-logs | `web_exploit_attempts.yml` | Sigma | high | Log4Shell, traversal, SQLi, webshell and `.env`/`.git` probes in log tables |
| web-logs | `web_scanner_user_agents.yml` | Sigma | low | sqlmap, nikto, nuclei, wpscan and other scanners |

## SQL scenarios

`rules/internal/scenarios/` contains read-only SQL joins for cross-table questions that
per-row rules cannot answer:

| Scenario | Detects |
|---|---|
| `wordpress_recent_admin.yml` | administrator account registered in the last 30 days |
| `joomla_recent_superuser.yml` | account added to Super Users (group 8) in the last 30 days |
| `magento_recent_admin.yml` | Magento 2 admin account created in the last 30 days |
| `prestashop_superadmin.yml` | active employee with profile 1 (SuperAdmin) |
| `moodle_recent_admin.yml` | site administrator created in the last 30 days |
| `drupal7_recent_admin.yml` | Drupal 7 administrator (rid 3) created in the last 30 days |
| `drupal8_recent_admin.yml` | Drupal 8+ administrator created in the last 30 days |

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
vindex update-iocs --feed all --dest rules/external/iocs
vindex scan --config config.yaml
```

Rules whose columns are absent from a table simply do not match, so a whole
database can be scanned in one pass. As a reference point, a 25k-row / 22 MB
Joomla database with 3.3k feed indicators scans in about 9 seconds with three
workers on a laptop. Keep `sigma_mode: memory` when generic or
injected-content rules are enabled: the push-down optimiser only engages when
every active Sigma rule is translatable, and these rules are not.

## Interpreting matches

- **`sqli_artifacts` is context-dependent.** WAF, proxy and audit tables
  legitimately store attack payloads. A match there is evidence of attacks, not
  necessarily of a compromise; correlate with the target table and date.
- **Injected-content rules are heuristic.** Editors do embed analytics, maps and
  video players. Treat a match as a lead and open the row; the rules report
  file/row identifiers so the evidence can be reviewed.
- **`secrets_in_values` never prints the secret.** It reports the column, the
  kind of credential and a four-character preview. Rotate anything it finds.
- **Configuration evidence is not file evidence.** JCE profiles prove the upload
  path existed; check `images/`, `tmp/` and `media/` for `.php` files separately.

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
`hosts`, `user_agents`, `regex_list`, `csv`, `misp`, `stix`, plus the feed-specific parsers. `mixed`
classifies each line (domain, IP, CIDR, URL, hash), which fits lists such as
signature-base. Check the license of every source before redistributing it.

## Feeds

`vindex update-iocs` normalises public feeds to the CSV schema used by the IOC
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
