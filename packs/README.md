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

## Usage

Point the scanner at the whole pack (or a subset):

```yaml
scan:
  tables: ["*"]

rules:
  sigma_dirs:
    - packs/generic
    - packs/joomla
    - packs/wordpress
    - packs/drupal
  sigma_mode: memory
  python_dirs:
    - packs/generic
    - packs/joomla
    - packs/wordpress
  cache_dir: ~/.cache/vindex/rules

iocs:
  dirs: ["iocs/feeds"]
  csv_files: []
```

```bash
vindex update-iocs --feed all --dest iocs/feeds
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
