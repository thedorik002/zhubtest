use crate::error::{ZhubError, ZhubResult};
use crate::types::{ZapretConfig, ZapretRule};
use base64::Engine as _;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

const MAX_IMPORT_STRATEGY_BYTES: usize = 256 * 1024;

const VALID_FWTYPE: &[&str] = &["nftables", "iptables"];
const VALID_MODE_FILTER: &[&str] = &["none", "ipset", "hostlist", "autohostlist"];
const VALID_DESYNC_METHODS: &[&str] = &[
    "fake",
    "split",
    "split2",
    "multisplit",
    "disorder",
    "disorder2",
    "multidisorder",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
    "syndata",
    "tamper",
];
const VALID_FOOLING_MODES: &[&str] = &[
    "md5sig",
    "badsum",
    "badseq",
    "datanoack",
    "hopbyhop",
    "hopbyhop2",
    "ts",
];
const VALID_HOSTLIST_MODES: &[&str] = &[
    "none",
    "user_hostlist",
    "auto_hostlist",
    "custom_domains",
    "ipset",
    "hostlist_placeholder",
    "hostlist_noauto_placeholder",
];
const VALID_IP_ID: &[&str] = &["", "seq", "seqgroup", "rnd", "zero"];
const VALID_PROTOCOLS: &[&str] = &["tcp", "udp", "l7"];

const FORBIDDEN_OPT_CHARS: &[char] = &[
    '\'', '"', '\\', '$', '`', '*', '?', '[', ']', '\0', '\r', '\n',
];

static SAFE_BASENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$").expect("valid basename regex")
});
static FAKE_HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^0x[0-9A-Fa-f]{2,64}$").expect("valid fake hex regex"));
static SAFE_ROOT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9._/-]+$").expect("valid safe root regex"));
static HOSTNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
        .expect("valid hostname regex")
});
static L7_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9_]{1,24}$").expect("valid l7 token regex"));
static SPLIT_POS_TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\d{1,5}|(?:midsld|sniext|host|endhost|method|sld|extlen)(?:[+-]\d{1,5})?)$")
        .expect("valid split pos regex")
});
static AUTOTTL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:auto|-?\d{1,2}(?:[:,]\d{1,3}-\d{1,3})?)$").expect("valid autottl regex")
});
static CUTOFF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[nds]\d{1,4}$").expect("valid cutoff regex"));
static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").expect("valid slug regex"));
static PORT_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,5})(?:-(\d{1,5}))?$").expect("valid port item regex"));
static TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""[^"]*"|'[^']*'|\S+"#).expect("valid token regex"));
static SCALAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Z0-9_]+)=(.*)$").expect("valid scalar regex"));
static ARITH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$\(\(\s*(\d+)\s*\+\s*\$AUTOHOSTLIST_RETRANS_THRESHOLD\s*\)\)$")
        .expect("valid arith regex")
});
static ENV_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^%(?:~[A-Za-z0-9]+|[A-Za-z0-9_]+)%").expect("valid env prefix regex"));
static WS_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid whitespace regex"));
static DASH_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-{2,}").expect("valid dash run regex"));
static RENDERED_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:--new|<HOSTLIST>|<HOSTLIST_NOAUTO>|--[a-z0-9-]+(?:=[A-Za-z0-9._/:,+!-]+)?)$")
        .expect("valid rendered token regex")
});

fn rule_field(field: &str, rule_index: Option<usize>) -> String {
    match rule_index {
        Some(idx) => format!("rules[{idx}].{field}"),
        None => field.to_string(),
    }
}

fn validate_range(
    value: u32,
    lo: u32,
    hi: u32,
    field: &str,
    rule_index: Option<usize>,
) -> ZhubResult<()> {
    if value < lo || value > hi {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("must be between {lo} and {hi}"),
        ));
    }
    Ok(())
}

fn validate_ports(
    value: &str,
    field: &str,
    rule_index: Option<usize>,
    allow_empty: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            "cannot be empty",
        ));
    }
    for part in value.split(',') {
        let Some(caps) = PORT_ITEM_RE.captures(part) else {
            return Err(ZhubError::validation(
                rule_field(field, rule_index),
                format!("invalid port or range: {part:?}"),
            ));
        };
        let start: u32 = caps[1].parse().map_err(|_| {
            ZhubError::validation(rule_field(field, rule_index), format!("invalid port: {part:?}"))
        })?;
        let end: u32 = match caps.get(2) {
            Some(m) => m.as_str().parse().map_err(|_| {
                ZhubError::validation(
                    rule_field(field, rule_index),
                    format!("invalid port range end: {part:?}"),
                )
            })?,
            None => start,
        };
        if !(1..=65535).contains(&start) || !(1..=65535).contains(&end) || start > end {
            return Err(ZhubError::validation(
                rule_field(field, rule_index),
                format!("port out of range 1..=65535: {part:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_safe_basename(
    value: &str,
    field: &str,
    rule_index: Option<usize>,
    require_bin: bool,
    allow_fake_special: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        return Ok(());
    }
    if allow_fake_special && (value == "!" || FAKE_HEX_RE.is_match(value)) {
        return Ok(());
    }
    if value.contains('/')
        || value.contains('\\')
        || value.contains("..")
        || !SAFE_BASENAME_RE.is_match(value)
    {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("unsafe filename: {value:?}"),
        ));
    }
    if require_bin && !value.to_ascii_lowercase().ends_with(".bin") {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("file must have .bin extension: {value:?}"),
        ));
    }
    Ok(())
}

fn validate_csv_enum(
    value: &str,
    allowed: &[&str],
    field: &str,
    rule_index: usize,
    allow_empty: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(ZhubError::validation(
            rule_field(field, Some(rule_index)),
            "cannot be empty",
        ));
    }
    for item in value.split(',') {
        if !allowed.contains(&item) {
            return Err(ZhubError::validation(
                rule_field(field, Some(rule_index)),
                format!("disallowed value: {item:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_domains(value: &str, field: &str, rule_index: usize) -> ZhubResult<()> {
    if value.is_empty() {
        return Ok(());
    }
    for item in value.split(',') {
        let clean = item.to_ascii_lowercase();
        if clean.len() > 253 || !HOSTNAME_RE.is_match(&clean) {
            return Err(ZhubError::validation(
                rule_field(field, Some(rule_index)),
                format!("invalid domain: {item:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_rendered_token(token: &str) -> ZhubResult<()> {
    if token.chars().any(|ch| FORBIDDEN_OPT_CHARS.contains(&ch)) {
        return Err(ZhubError::validation(
            "rules",
            format!("rendered token contains forbidden character: {token:?}"),
        ));
    }
    if !RENDERED_TOKEN_RE.is_match(token) {
        return Err(ZhubError::validation(
            "rules",
            format!("rendered token rejected by allowlist: {token:?}"),
        ));
    }
    Ok(())
}

pub fn validate_strategy_slug(name: &str) -> ZhubResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("name", "strategy name cannot be empty"));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(ZhubError::validation(
            "name",
            "strategy name contains disallowed characters",
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let hyphenated = WS_RUN_RE.replace_all(&lowered, "-");
    let collapsed = DASH_RUN_RE.replace_all(&hyphenated, "-");
    let slug = collapsed.trim_matches('-').to_string();
    if !SLUG_RE.is_match(&slug) {
        return Err(ZhubError::validation(
            "name",
            "use lowercase ASCII letters, digits, '-' or '_' (max 64 chars)",
        ));
    }
    Ok(slug)
}

fn transliterate_char(ch: char) -> &'static str {
    match ch {
        'а' | 'А' => "a",
        'б' | 'Б' => "b",
        'в' | 'В' => "v",
        'г' | 'Г' | 'ґ' | 'Ґ' => "g",
        'д' | 'Д' => "d",
        'е' | 'Е' | 'є' | 'Є' => "e",
        'ё' | 'Ё' => "yo",
        'ж' | 'Ж' => "zh",
        'з' | 'З' => "z",
        'и' | 'И' | 'і' | 'І' | 'ї' | 'Ї' => "i",
        'й' | 'Й' => "y",
        'к' | 'К' => "k",
        'л' | 'Л' => "l",
        'м' | 'М' => "m",
        'н' | 'Н' => "n",
        'о' | 'О' => "o",
        'п' | 'П' => "p",
        'р' | 'Р' => "r",
        'с' | 'С' => "s",
        'т' | 'Т' => "t",
        'у' | 'У' => "u",
        'ф' | 'Ф' => "f",
        'х' | 'Х' => "kh",
        'ц' | 'Ц' => "ts",
        'ч' | 'Ч' => "ch",
        'ш' | 'Ш' => "sh",
        'щ' | 'Щ' => "shch",
        'ъ' | 'Ъ' | 'ь' | 'Ь' => "",
        'ы' | 'Ы' => "y",
        'э' | 'Э' => "e",
        'ю' | 'Ю' => "yu",
        'я' | 'Я' => "ya",
        _ => "",
    }
}

fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in input.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Converts an arbitrary user-facing strategy name (including Cyrillic/Unicode)
/// into a safe lowercase ASCII strategy slug suitable for filenames and IDs.
pub fn slugify_strategy_name(name: &str) -> ZhubResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("name", "strategy name cannot be empty"));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(ZhubError::validation(
            "name",
            "strategy name contains disallowed characters",
        ));
    }
    if let Ok(slug) = validate_strategy_slug(trimmed) {
        return Ok(slug);
    }

    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('_');
        } else if ch.is_whitespace() || ch == '-' || ch == '.' || ch == '+' {
            out.push('-');
        } else {
            let tr = transliterate_char(ch);
            if !tr.is_empty() {
                out.push_str(tr);
            } else {
                out.push('-');
            }
        }
    }

    let collapsed = DASH_RUN_RE.replace_all(&out, "-");
    let mut slug = collapsed
        .trim_matches(|c| c == '-' || c == '_')
        .to_string();
    if slug.len() > 64 {
        slug.truncate(64);
        slug = slug.trim_end_matches(|c| c == '-' || c == '_').to_string();
    }
    if !SLUG_RE.is_match(&slug) {
        slug = format!("my-strategy-{:08x}", fnv1a_32(trimmed));
    }
    validate_strategy_slug(&slug)
}

pub fn validate_config(cfg: &ZapretConfig) -> ZhubResult<()> {
    if !VALID_FWTYPE.contains(&cfg.fwtype.as_str()) {
        return Err(ZhubError::validation(
            "fwtype",
            format!("invalid FWTYPE: {:?}", cfg.fwtype),
        ));
    }
    if !VALID_MODE_FILTER.contains(&cfg.mode_filter.as_str()) {
        return Err(ZhubError::validation(
            "mode_filter",
            format!("invalid MODE_FILTER: {:?}", cfg.mode_filter),
        ));
    }

    validate_ports(&cfg.nfqws_ports_tcp, "nfqws_ports_tcp", None, true)?;
    validate_ports(&cfg.nfqws_ports_udp, "nfqws_ports_udp", None, true)?;
    validate_range(cfg.nfqws_tcp_pkt_out, 0, 1000, "nfqws_tcp_pkt_out", None)?;
    validate_range(cfg.nfqws_tcp_pkt_in, 0, 1000, "nfqws_tcp_pkt_in", None)?;
    validate_range(cfg.nfqws_udp_pkt_out, 0, 1000, "nfqws_udp_pkt_out", None)?;
    validate_range(cfg.nfqws_udp_pkt_in, 0, 1000, "nfqws_udp_pkt_in", None)?;
    validate_range(
        cfg.autohostlist_retrans_threshold,
        1,
        100,
        "autohostlist_retrans_threshold",
        None,
    )?;
    validate_range(
        cfg.autohostlist_fail_threshold,
        1,
        100,
        "autohostlist_fail_threshold",
        None,
    )?;
    validate_range(
        cfg.autohostlist_fail_time,
        1,
        86400,
        "autohostlist_fail_time",
        None,
    )?;

    if cfg.rules.len() > 100 {
        return Err(ZhubError::validation("rules", "at most 100 rules allowed"));
    }

    for (idx, rule) in cfg.rules.iter().enumerate() {
        if !VALID_PROTOCOLS.contains(&rule.protocol.as_str()) {
            return Err(ZhubError::validation(
                rule_field("protocol", Some(idx)),
                format!("invalid protocol: {:?}", rule.protocol),
            ));
        }
        validate_ports(&rule.ports, "ports", Some(idx), rule.protocol == "l7")?;
        if !rule.filter_l7.is_empty() {
            for item in rule.filter_l7.split(',') {
                if !L7_TOKEN_RE.is_match(item) {
                    return Err(ZhubError::validation(
                        rule_field("filter_l7", Some(idx)),
                        format!("invalid L7 filter: {item:?}"),
                    ));
                }
            }
        }
        if !VALID_HOSTLIST_MODES.contains(&rule.hostlist_mode.as_str()) {
            return Err(ZhubError::validation(
                rule_field("hostlist_mode", Some(idx)),
                format!("invalid hostlist_mode: {:?}", rule.hostlist_mode),
            ));
        }
        validate_domains(&rule.hostlist_domains, "hostlist_domains", idx)?;
        validate_safe_basename(&rule.hostlist_file, "hostlist_file", Some(idx), false, false)?;
        validate_safe_basename(
            &rule.hostlist_exclude,
            "hostlist_exclude",
            Some(idx),
            false,
            false,
        )?;
        validate_safe_basename(&rule.ipset_file, "ipset_file", Some(idx), false, false)?;

        if rule.enabled && rule.hostlist_mode == "custom_domains" && rule.hostlist_domains.is_empty()
        {
            return Err(ZhubError::validation(
                rule_field("hostlist_domains", Some(idx)),
                "domains required for custom_domains mode",
            ));
        }
        if rule.enabled && rule.hostlist_mode == "ipset" && rule.ipset_file.is_empty() {
            return Err(ZhubError::validation(
                rule_field("ipset_file", Some(idx)),
                "ipset file required for ipset mode",
            ));
        }

        validate_csv_enum(
            &rule.dpi_desync,
            VALID_DESYNC_METHODS,
            "dpi_desync",
            idx,
            !rule.enabled,
        )?;
        if !rule.split_pos.is_empty() {
            for term in rule.split_pos.split(',') {
                if !SPLIT_POS_TERM_RE.is_match(term) {
                    return Err(ZhubError::validation(
                        rule_field("split_pos", Some(idx)),
                        format!("invalid split_pos: {term:?}"),
                    ));
                }
            }
        }
        if let Some(seqovl) = rule.split_seqovl {
            validate_range(seqovl, 1, 65535, "split_seqovl", Some(idx))?;
        }
        validate_safe_basename(
            &rule.split_seqovl_pattern,
            "split_seqovl_pattern",
            Some(idx),
            true,
            false,
        )?;
        validate_csv_enum(&rule.fooling, VALID_FOOLING_MODES, "fooling", idx, true)?;
        if let Some(repeats) = rule.repeats {
            validate_range(repeats, 1, 20, "repeats", Some(idx))?;
        }
        if let Some(ttl) = rule.ttl {
            validate_range(ttl, 1, 255, "ttl", Some(idx))?;
        }
        if !rule.autottl.is_empty() && !AUTOTTL_RE.is_match(&rule.autottl) {
            return Err(ZhubError::validation(
                rule_field("autottl", Some(idx)),
                format!("invalid autottl: {:?}", rule.autottl),
            ));
        }

        for (bin_field, val) in [
            ("fake_tls", &rule.fake_tls),
            ("fake_quic", &rule.fake_quic),
            ("fake_unknown_udp", &rule.fake_unknown_udp),
            ("fake_discord", &rule.fake_discord),
            ("fake_stun", &rule.fake_stun),
        ] {
            validate_safe_basename(val, bin_field, Some(idx), true, true)?;
        }

        if !VALID_IP_ID.contains(&rule.ip_id.as_str()) {
            return Err(ZhubError::validation(
                rule_field("ip_id", Some(idx)),
                format!("invalid ip_id: {:?}", rule.ip_id),
            ));
        }
        if !rule.cutoff.is_empty() && !CUTOFF_RE.is_match(&rule.cutoff) {
            return Err(ZhubError::validation(
                rule_field("cutoff", Some(idx)),
                format!("invalid cutoff: {:?}", rule.cutoff),
            ));
        }
    }
    Ok(())
}

fn strip_quotes(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' || first == b'\'') && first == last {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

fn basename(value: &str) -> String {
    let clean = strip_quotes(value);
    let clean = ENV_PREFIX_RE.replace(clean, "");
    let normalized = clean.replace('\\', "/");
    normalized
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn parse_int_scalar(raw: &str, default: u32, retrans: u32) -> u32 {
    let clean = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
        return clean.parse::<u32>().unwrap_or(default);
    }
    if let Some(caps) = ARITH_RE.captures(clean) {
        if let Ok(offset) = caps[1].parse::<u32>() {
            return offset.saturating_add(retrans);
        }
    }
    default
}

fn extract_nfqws_opt(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("NFQWS_OPT=\"") {
            if rest.trim() == "\"" {
                return String::new();
            }
            if !rest.is_empty() && rest.ends_with('"') && rest.matches('"').count() % 2 == 1 {
                return rest[..rest.len() - 1].to_string();
            }
            let mut collected = Vec::new();
            if !rest.trim().is_empty() {
                collected.push(rest);
            }
            for (j, cur) in lines.iter().enumerate().skip(i + 1) {
                let stripped = cur.trim();
                if stripped == "\"" {
                    break;
                }
                if stripped.starts_with('#') {
                    continue;
                }
                let tail = cur.trim_end();
                if tail.ends_with('"') {
                    if tail.matches('"').count() % 2 == 1 {
                        collected.push(&tail[..tail.len() - 1]);
                        break;
                    }
                    let nxt = lines.get(j + 1).map(|s| s.trim()).unwrap_or("");
                    if nxt.is_empty() || nxt.starts_with('#') || SCALAR_RE.is_match(nxt) {
                        collected.push(&tail[..tail.len() - 1]);
                        break;
                    }
                }
                collected.push(*cur);
            }
            return collected.join("\n");
        }
        if let Some(rest) = line.strip_prefix("NFQWS_OPT='") {
            if let Some(pos) = rest.find('\'') {
                return rest[..pos].to_string();
            }
            let mut collected = Vec::new();
            if !rest.is_empty() {
                collected.push(rest);
            }
            for cur in lines.iter().skip(i + 1) {
                if let Some(pos) = cur.find('\'') {
                    if pos > 0 {
                        collected.push(&cur[..pos]);
                    }
                    break;
                }
                collected.push(*cur);
            }
            return collected.join("\n");
        }
    }
    String::new()
}

fn strip_trailing_caret(line: &str) -> &str {
    let trimmed = line.trim_end_matches(|c| c == ' ' || c == '\t');
    if let Some(before) = trimmed.strip_suffix('^') {
        if before.ends_with(' ') || before.ends_with('\t') {
            return before.trim_end_matches(|c| c == ' ' || c == '\t');
        }
    }
    line
}

fn tokenize_opt_body(body: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw_line in body.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = strip_trailing_caret(line).trim();
        if line == "^" || line.is_empty() {
            continue;
        }
        for m in TOKEN_RE.find_iter(line) {
            let tok = m.as_str();
            if tok == "^" {
                continue;
            }
            tokens.push(tok.to_string());
        }
    }
    tokens
}

fn split_flag(token: &str) -> (&str, Option<&str>) {
    match token.split_once('=') {
        Some((k, v)) => (k, Some(strip_quotes(v))),
        None => (token, None),
    }
}

fn parse_rule_tokens(tokens: &[String], unknown: &mut Vec<String>, seen_unknown: &mut HashSet<String>) -> ZapretRule {
    let mut rule = ZapretRule {
        enabled: true,
        protocol: "l7".to_string(),
        ports: String::new(),
        filter_l7: String::new(),
        hostlist_mode: "none".to_string(),
        hostlist_domains: String::new(),
        hostlist_file: String::new(),
        hostlist_exclude: String::new(),
        ipset_file: String::new(),
        dpi_desync: String::new(),
        split_pos: String::new(),
        split_seqovl: None,
        split_seqovl_pattern: String::new(),
        fooling: String::new(),
        repeats: None,
        ttl: None,
        autottl: String::new(),
        fake_tls: String::new(),
        fake_quic: String::new(),
        fake_unknown_udp: String::new(),
        fake_discord: String::new(),
        fake_stun: String::new(),
        ip_id: String::new(),
        any_protocol: false,
        cutoff: String::new(),
    };
    let mut has_proto = false;

    for tok in tokens {
        if tok == "<HOSTLIST>" {
            rule.hostlist_mode = "hostlist_placeholder".to_string();
            continue;
        }
        if tok == "<HOSTLIST_NOAUTO>" {
            rule.hostlist_mode = "hostlist_noauto_placeholder".to_string();
            continue;
        }
        let (key, val) = split_flag(tok);
        match (key, val) {
            ("--filter-tcp", Some(v)) => {
                rule.protocol = "tcp".to_string();
                rule.ports = v.to_string();
                has_proto = true;
            }
            ("--filter-udp", Some(v)) => {
                rule.protocol = "udp".to_string();
                rule.ports = v.to_string();
                has_proto = true;
            }
            ("--filter-l7", Some(v)) => {
                rule.filter_l7 = v.to_string();
                if !has_proto {
                    rule.protocol = "l7".to_string();
                }
            }
            ("--hostlist-domains", Some(v)) => {
                rule.hostlist_mode = "custom_domains".to_string();
                rule.hostlist_domains = v.to_string();
            }
            ("--hostlist-auto", Some(v)) => {
                rule.hostlist_mode = "auto_hostlist".to_string();
                rule.hostlist_file = basename(v);
            }
            ("--hostlist", Some(v)) => {
                rule.hostlist_mode = "user_hostlist".to_string();
                rule.hostlist_file = basename(v);
            }
            ("--hostlist-exclude", Some(v)) => {
                rule.hostlist_exclude = basename(v);
            }
            ("--ipset", Some(v)) => {
                rule.hostlist_mode = "ipset".to_string();
                rule.ipset_file = basename(v);
            }
            ("--dpi-desync", Some(v)) => {
                rule.dpi_desync = v.to_string();
            }
            ("--dpi-desync-split-pos", Some(v)) => {
                rule.split_pos = v.to_string();
            }
            ("--dpi-desync-split-seqovl", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.split_seqovl = v.parse::<u32>().ok();
            }
            ("--dpi-desync-split-seqovl-pattern", Some(v)) => {
                rule.split_seqovl_pattern = basename(v);
            }
            ("--dpi-desync-fooling", Some(v)) => {
                rule.fooling = v.to_string();
            }
            ("--dpi-desync-repeats", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.repeats = v.parse::<u32>().ok();
            }
            ("--dpi-desync-ttl", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.ttl = v.parse::<u32>().ok();
            }
            ("--dpi-desync-autottl", v_opt) => {
                rule.autottl = match v_opt {
                    Some(v) if !v.is_empty() => v.to_string(),
                    _ => "auto".to_string(),
                };
            }
            ("--dpi-desync-fake-tls", Some(v)) => {
                rule.fake_tls = basename(v);
            }
            ("--dpi-desync-fake-quic", Some(v)) => {
                rule.fake_quic = basename(v);
            }
            ("--dpi-desync-fake-unknown-udp", Some(v)) => {
                rule.fake_unknown_udp = basename(v);
            }
            ("--dpi-desync-fake-discord", Some(v)) => {
                rule.fake_discord = basename(v);
            }
            ("--dpi-desync-fake-stun", Some(v)) => {
                rule.fake_stun = basename(v);
            }
            ("--ip-id", Some(v)) => {
                rule.ip_id = v.to_string();
            }
            ("--dpi-desync-any-protocol", v_opt) => {
                rule.any_protocol = match v_opt {
                    Some(v) => v != "0",
                    None => true,
                };
            }
            ("--dpi-desync-cutoff", Some(v)) => {
                rule.cutoff = v.to_string();
            }
            _ => {
                let label = key.to_string();
                if seen_unknown.insert(label.clone()) {
                    unknown.push(label);
                }
            }
        }
    }
    rule
}

pub fn parse_config(text: &str) -> ZhubResult<(ZapretConfig, String)> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut cfg = ZapretConfig::default();
    let mut scalars = std::collections::HashMap::new();

    for line in normalized.split('\n') {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let Some(caps) = SCALAR_RE.captures(stripped) else {
            continue;
        };
        let key = &caps[1];
        if matches!(key, "NFQWS_OPT" | "TPWS_OPT" | "TPWS_SOCKS_OPT") {
            continue;
        }
        scalars.insert(key.to_string(), strip_quotes(&caps[2]).to_string());
    }

    let retrans = scalars
        .get("AUTOHOSTLIST_RETRANS_THRESHOLD")
        .map(|v| parse_int_scalar(v, 3, 3))
        .unwrap_or(3);
    cfg.autohostlist_retrans_threshold = retrans;
    cfg.autohostlist_fail_threshold = scalars
        .get("AUTOHOSTLIST_FAIL_THRESHOLD")
        .map(|v| parse_int_scalar(v, 3, retrans))
        .unwrap_or(3);
    cfg.autohostlist_fail_time = scalars
        .get("AUTOHOSTLIST_FAIL_TIME")
        .map(|v| parse_int_scalar(v, 60, retrans))
        .unwrap_or(60);

    if let Some(fw) = scalars.get("FWTYPE") {
        if VALID_FWTYPE.contains(&fw.as_str()) {
            cfg.fwtype = fw.clone();
        }
    }
    if let Some(mf) = scalars.get("MODE_FILTER") {
        if VALID_MODE_FILTER.contains(&mf.as_str()) {
            cfg.mode_filter = mf.clone();
        }
    }
    if let Some(v) = scalars.get("DISABLE_IPV6") {
        cfg.disable_ipv6 = v != "0";
    }
    if let Some(v) = scalars.get("NFQWS_ENABLE") {
        cfg.nfqws_enable = v != "0";
    }
    if let Some(v) = scalars.get("NFQWS_PORTS_TCP") {
        cfg.nfqws_ports_tcp = v.clone();
    }
    if let Some(v) = scalars.get("NFQWS_PORTS_UDP") {
        cfg.nfqws_ports_udp = v.clone();
    }

    cfg.nfqws_tcp_pkt_out = scalars
        .get("NFQWS_TCP_PKT_OUT")
        .map(|v| parse_int_scalar(v, 9, retrans))
        .unwrap_or(9);
    cfg.nfqws_tcp_pkt_in = scalars
        .get("NFQWS_TCP_PKT_IN")
        .map(|v| parse_int_scalar(v, 3, retrans))
        .unwrap_or(3);
    cfg.nfqws_udp_pkt_out = scalars
        .get("NFQWS_UDP_PKT_OUT")
        .map(|v| parse_int_scalar(v, 9, retrans))
        .unwrap_or(9);
    cfg.nfqws_udp_pkt_in = scalars
        .get("NFQWS_UDP_PKT_IN")
        .map(|v| parse_int_scalar(v, 0, retrans))
        .unwrap_or(0);

    let opt_body = extract_nfqws_opt(&normalized);
    let tokens = tokenize_opt_body(&opt_body);
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for tok in tokens {
        if tok == "--new" {
            if !current.is_empty() {
                groups.push(std::mem::take(&mut current));
            }
        } else {
            current.push(tok);
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut unknown = Vec::new();
    let mut seen_unknown = HashSet::new();
    let mut parsed_rules: Vec<ZapretRule> = Vec::new();

    for group in groups {
        let rule = parse_rule_tokens(&group, &mut unknown, &mut seen_unknown);
        // Some upstream presets (e.g. fix_v2) place a stray --hostlist-exclude after the final --new.
        if !parsed_rules.is_empty()
            && rule.dpi_desync.is_empty()
            && rule.ports.is_empty()
            && rule.filter_l7.is_empty()
        {
            if !rule.hostlist_exclude.is_empty() {
                if let Some(last) = parsed_rules.last_mut() {
                    if last.hostlist_exclude.is_empty() {
                        last.hostlist_exclude = rule.hostlist_exclude;
                    }
                }
            }
            continue;
        }
        parsed_rules.push(rule);
    }

    cfg.rules = parsed_rules;
    let warning = if unknown.is_empty() {
        String::new()
    } else {
        format!("unsupported options ignored: {}", unknown.join(", "))
    };
    Ok((cfg, warning))
}

fn format_fake_value<F>(value: &str, fake_path: &F) -> String
where
    F: Fn(&str) -> String,
{
    if value == "!" || FAKE_HEX_RE.is_match(value) {
        value.to_string()
    } else {
        fake_path(value)
    }
}

fn build_rule_tokens<FF, FL>(
    rule: &ZapretRule,
    cfg: &ZapretConfig,
    fake_path: &FF,
    list_path: &FL,
    expand_placeholders: bool,
) -> Vec<String>
where
    FF: Fn(&str) -> String,
    FL: Fn(&str) -> String,
{
    let mut tokens = Vec::new();
    match rule.protocol.as_str() {
        "tcp" => tokens.push(format!("--filter-tcp={}", rule.ports)),
        "udp" => tokens.push(format!("--filter-udp={}", rule.ports)),
        _ => {}
    }
    if !rule.filter_l7.is_empty() {
        tokens.push(format!("--filter-l7={}", rule.filter_l7));
    }

    match rule.hostlist_mode.as_str() {
        "hostlist_placeholder" => {
            if expand_placeholders {
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
                tokens.push(format!(
                    "--hostlist-exclude={}",
                    list_path("zapret-hosts-user-exclude.txt")
                ));
                if cfg.mode_filter == "autohostlist" {
                    tokens.push(format!(
                        "--hostlist-auto={}",
                        list_path("zapret-hosts-auto.txt")
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-fail-threshold={}",
                        cfg.autohostlist_fail_threshold
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-fail-time={}",
                        cfg.autohostlist_fail_time
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-retrans-threshold={}",
                        cfg.autohostlist_retrans_threshold
                    ));
                }
            } else {
                tokens.push("<HOSTLIST>".to_string());
            }
        }
        "hostlist_noauto_placeholder" => {
            if expand_placeholders {
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
                tokens.push(format!(
                    "--hostlist-exclude={}",
                    list_path("zapret-hosts-user-exclude.txt")
                ));
                if cfg.mode_filter == "autohostlist" {
                    tokens.push(format!("--hostlist={}", list_path("zapret-hosts-auto.txt")));
                }
            } else {
                tokens.push("<HOSTLIST_NOAUTO>".to_string());
            }
        }
        "user_hostlist" => {
            let name = if rule.hostlist_file.is_empty() {
                "zapret-hosts-user.txt"
            } else {
                rule.hostlist_file.as_str()
            };
            if expand_placeholders && name == ALT_GENERAL {
                tokens.push(format!("--hostlist={}", list_path("list-general.txt")));
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
            } else {
                tokens.push(format!("--hostlist={}", list_path(name)));
            }
        }
        "auto_hostlist" => {
            let name = if rule.hostlist_file.is_empty() {
                "zapret-hosts-auto.txt"
            } else {
                rule.hostlist_file.as_str()
            };
            tokens.push(format!("--hostlist-auto={}", list_path(name)));
        }
        "custom_domains" => {
            tokens.push(format!("--hostlist-domains={}", rule.hostlist_domains));
        }
        "ipset" => {
            tokens.push(format!("--ipset={}", list_path(&rule.ipset_file)));
        }
        _ => {}
    }

    if !rule.ip_id.is_empty() {
        tokens.push(format!("--ip-id={}", rule.ip_id));
    }
    if !rule.dpi_desync.is_empty() {
        tokens.push(format!("--dpi-desync={}", rule.dpi_desync));
    }
    if !rule.split_pos.is_empty() {
        tokens.push(format!("--dpi-desync-split-pos={}", rule.split_pos));
    }
    if let Some(seqovl) = rule.split_seqovl {
        tokens.push(format!("--dpi-desync-split-seqovl={seqovl}"));
    }
    if !rule.split_seqovl_pattern.is_empty() {
        tokens.push(format!(
            "--dpi-desync-split-seqovl-pattern={}",
            fake_path(&rule.split_seqovl_pattern)
        ));
    }
    if !rule.fooling.is_empty() {
        tokens.push(format!("--dpi-desync-fooling={}", rule.fooling));
    }
    if rule.autottl == "auto" {
        tokens.push("--dpi-desync-autottl".to_string());
    } else if !rule.autottl.is_empty() {
        tokens.push(format!("--dpi-desync-autottl={}", rule.autottl));
    }
    if let Some(ttl) = rule.ttl {
        tokens.push(format!("--dpi-desync-ttl={ttl}"));
    }
    if let Some(repeats) = rule.repeats {
        tokens.push(format!("--dpi-desync-repeats={repeats}"));
    }
    if rule.any_protocol {
        tokens.push("--dpi-desync-any-protocol=1".to_string());
    }
    if !rule.fake_tls.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-tls={}",
            format_fake_value(&rule.fake_tls, fake_path)
        ));
    }
    if !rule.fake_quic.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-quic={}",
            format_fake_value(&rule.fake_quic, fake_path)
        ));
    }
    if !rule.fake_unknown_udp.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-unknown-udp={}",
            format_fake_value(&rule.fake_unknown_udp, fake_path)
        ));
    }
    if !rule.fake_discord.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-discord={}",
            format_fake_value(&rule.fake_discord, fake_path)
        ));
    }
    if !rule.fake_stun.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-stun={}",
            format_fake_value(&rule.fake_stun, fake_path)
        ));
    }
    if !rule.cutoff.is_empty() {
        tokens.push(format!("--dpi-desync-cutoff={}", rule.cutoff));
    }
    if !rule.hostlist_exclude.is_empty()
        && !(expand_placeholders
            && matches!(
                rule.hostlist_mode.as_str(),
                "hostlist_placeholder" | "hostlist_noauto_placeholder"
            ))
    {
        tokens.push(format!(
            "--hostlist-exclude={}",
            list_path(&rule.hostlist_exclude)
        ));
    }
    tokens
}

pub fn render_linux_config(cfg: &ZapretConfig, zapret_root: &str) -> ZhubResult<String> {
    validate_config(cfg)?;
    let trimmed = zapret_root.trim_end_matches('/');
    let root = if trimmed.is_empty() {
        "/opt/zapret"
    } else {
        trimmed
    };
    if root.contains("..") || !SAFE_ROOT_RE.is_match(root) {
        return Err(ZhubError::validation(
            "zapret_root",
            format!("unsafe zapret_root path: {zapret_root:?}"),
        ));
    }

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    let fake_path = |name: &str| format!("{root}/files/fake/{name}");
    let list_path = |name: &str| format!("{root}/ipset/{name}");

    let mut rule_lines = Vec::with_capacity(enabled_rules.len());
    for (index, rule) in enabled_rules.iter().enumerate() {
        let mut tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, false);
        if index + 1 < enabled_rules.len() {
            tokens.push("--new".to_string());
        }
        for token in &tokens {
            validate_rendered_token(token)?;
        }
        rule_lines.push(tokens.join(" "));
    }

    let body = rule_lines.join("\n");
    let opt_block = if body.is_empty() {
        "NFQWS_OPT=''".to_string()
    } else {
        format!("NFQWS_OPT='\n{body}\n'")
    };

    let lines = [
        "# Generated by zhub".to_string(),
        format!("FWTYPE={}", cfg.fwtype),
        format!("MODE_FILTER={}", cfg.mode_filter),
        format!("DISABLE_IPV6={}", if cfg.disable_ipv6 { 1 } else { 0 }),
        format!("NFQWS_ENABLE={}", if cfg.nfqws_enable { 1 } else { 0 }),
        format!("NFQWS_PORTS_TCP={}", cfg.nfqws_ports_tcp),
        format!("NFQWS_PORTS_UDP={}", cfg.nfqws_ports_udp),
        format!("NFQWS_TCP_PKT_OUT={}", cfg.nfqws_tcp_pkt_out),
        format!("NFQWS_TCP_PKT_IN={}", cfg.nfqws_tcp_pkt_in),
        format!("NFQWS_UDP_PKT_OUT={}", cfg.nfqws_udp_pkt_out),
        format!("NFQWS_UDP_PKT_IN={}", cfg.nfqws_udp_pkt_in),
        format!(
            "AUTOHOSTLIST_RETRANS_THRESHOLD={}",
            cfg.autohostlist_retrans_threshold
        ),
        format!(
            "AUTOHOSTLIST_FAIL_THRESHOLD={}",
            cfg.autohostlist_fail_threshold
        ),
        format!("AUTOHOSTLIST_FAIL_TIME={}", cfg.autohostlist_fail_time),
        "INIT_APPLY_FW=1".to_string(),
        opt_block,
        String::new(),
    ];
    Ok(lines.join("\n"))
}

// V1 persists a single filename per rule. Expand this internal marker only
// when building runtime arguments, so saving cannot discard either list.
pub(crate) const ALT_GENERAL: &str = "zhub-alt-general.txt";

pub fn compile_winws_args(
    cfg: &ZapretConfig,
    _zapret_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<Vec<String>> {
    validate_config(cfg)?;
    let tcp_ports = if cfg.nfqws_ports_tcp.is_empty() {
        "80,443"
    } else {
        &cfg.nfqws_ports_tcp
    };
    let udp_ports = if cfg.nfqws_ports_udp.is_empty() {
        "443"
    } else {
        &cfg.nfqws_ports_udp
    };
    let mut args = vec![
        format!("--wf-tcp={tcp_ports}"),
        format!("--wf-udp={udp_ports}"),
    ];

    let fake_path = |name: &str| fake_dir.join(name).to_string_lossy().into_owned();
    let list_path = |name: &str| lists_dir.join(name).to_string_lossy().into_owned();

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    for (index, rule) in enabled_rules.iter().enumerate() {
        let tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, true);
        args.extend(tokens);
        if index + 1 < enabled_rules.len() {
            args.push("--new".to_string());
        }
    }
    Ok(args)
}

pub fn compile_nfqws_args(
    cfg: &ZapretConfig,
    lists_dir: &Path,
    fake_dir: &Path,
    qnum: u16,
    fwmark: u32,
) -> ZhubResult<Vec<String>> {
    validate_config(cfg)?;
    if fwmark == 0 {
        return Err(ZhubError::validation(
            "fwmark",
            "desync fwmark must be non-zero",
        ));
    }

    let mut args = vec![
        format!("--qnum={qnum}"),
        format!("--dpi-desync-fwmark=0x{fwmark:x}"),
    ];

    let fake_path = |name: &str| fake_dir.join(name).to_string_lossy().replace('\\', "/");
    let list_path = |name: &str| lists_dir.join(name).to_string_lossy().replace('\\', "/");

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    for (index, rule) in enabled_rules.iter().enumerate() {
        let tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, true);
        args.extend(tokens);
        if index + 1 < enabled_rules.len() {
            args.push("--new".to_string());
        }
    }
    Ok(args)
}

pub fn shell_quote_opt_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | ',' | '+' | '@' | '!')
        })
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn quote_win_arg(arg: &str) -> String {
    let needquote = arg.is_empty() || arg.contains([' ', '\t']);
    let mut out = String::with_capacity(arg.len() + 2);
    if needquote {
        out.push('"');
    }
    let mut bs_buf = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => bs_buf += 1,
            '"' => {
                for _ in 0..(bs_buf * 2 + 1) {
                    out.push('\\');
                }
                bs_buf = 0;
                out.push('"');
            }
            _ => {
                for _ in 0..bs_buf {
                    out.push('\\');
                }
                bs_buf = 0;
                out.push(ch);
            }
        }
    }
    if needquote {
        for _ in 0..(bs_buf * 2) {
            out.push('\\');
        }
        out.push('"');
    } else {
        for _ in 0..bs_buf {
            out.push('\\');
        }
    }
    out
}

pub fn preview_winws_command(
    cfg: &ZapretConfig,
    zapret_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<String> {
    let args = compile_winws_args(cfg, zapret_dir, lists_dir, fake_dir)?;
    Ok(format_winws_command(&args))
}

pub(crate) fn format_winws_command(args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_win_arg("winws.exe"));
    for arg in args {
        parts.push(quote_win_arg(arg));
    }
    parts.join(" ")
}

pub fn encode_strategy_link(name: &str, cfg: &ZapretConfig) -> ZhubResult<String> {
    validate_config(cfg)?;
    let payload = serde_json::json!({
        "v": 1,
        "name": name.trim(),
        "config": cfg,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(format!("zhub://strategy/{encoded}"))
}

fn pick_strategy_name(fallback_name: &str, embedded_name: Option<&str>) -> String {
    let fb = fallback_name.trim();
    if !fb.is_empty() {
        return fb.to_string();
    }
    if let Some(emb) = embedded_name.map(str::trim).filter(|s| !s.is_empty()) {
        return emb.to_string();
    }
    "imported".to_string()
}

fn check_no_injection_or_traversal(raw: &str, context: &str) -> ZhubResult<()> {
    if raw.contains("..")
        || raw.contains("$(")
        || raw.contains('`')
        || raw.contains(';')
        || raw.contains('|')
        || raw.contains('&')
        || raw.contains('\0')
    {
        return Err(ZhubError::validation(
            "content",
            format!("rejected unsafe characters or path traversal in {context}"),
        ));
    }
    Ok(())
}

fn strip_batch_env_prefixes(value: &str) -> String {
    let mut cur = value.trim().to_string();
    loop {
        let next = ENV_PREFIX_RE.replace(&cur, "").into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn is_path_flag(key: &str) -> bool {
    matches!(
        key,
        "--hostlist"
            | "--hostlist-auto"
            | "--hostlist-exclude"
            | "--ipset"
            | "--ipset-exclude"
            | "--dpi-desync-split-seqovl-pattern"
            | "--dpi-desync-fake-tls"
            | "--dpi-desync-fake-quic"
            | "--dpi-desync-fake-unknown-udp"
            | "--dpi-desync-fake-discord"
            | "--dpi-desync-fake-stun"
    )
}

fn tokenize_winws_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn join_bat_continuations(text: &str) -> Vec<String> {
    let mut logical_lines = Vec::new();
    let mut acc = String::new();

    for raw_line in text.split('\n') {
        let trimmed_end = raw_line.trim_end_matches(|c| c == ' ' || c == '\t');
        let is_continued = trimmed_end.ends_with('^');
        let piece = if is_continued {
            trimmed_end[..trimmed_end.len() - 1].trim()
        } else {
            trimmed_end.trim()
        };

        if !piece.is_empty() {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(piece);
        }

        if !is_continued && !acc.is_empty() {
            logical_lines.push(std::mem::take(&mut acc));
        }
    }
    if !acc.is_empty() {
        logical_lines.push(acc);
    }
    logical_lines
}

fn is_bat_boilerplate_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("::")
        || trimmed.starts_with('#')
        || trimmed.starts_with(':')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let first_word = lower
        .trim_start_matches('@')
        .split_whitespace()
        .next()
        .unwrap_or("");
    matches!(
        first_word,
        "echo"
            | "rem"
            | "chcp"
            | "set"
            | "cd"
            | "pushd"
            | "popd"
            | "title"
            | "call"
            | "if"
            | "goto"
            | "pause"
            | "exit"
            | "cls"
            | "setlocal"
            | "endlocal"
            | "net"
            | "sc"
            | "taskkill"
    )
}

fn parse_winws_bat_strategy(normalized: &str) -> ZhubResult<ZapretConfig> {
    let logical_lines = join_bat_continuations(normalized);
    let mut arg_chunks = Vec::new();

    for line in logical_lines {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("winws.exe") {
            let mut rest = &line[pos + "winws.exe".len()..];
            if let Some(after_quote) = rest.strip_prefix('"') {
                rest = after_quote;
            }
            let rest = rest.trim();
            if !rest.is_empty() {
                arg_chunks.push(rest.to_string());
            }
        } else if !is_bat_boilerplate_line(&line)
            && (lower.contains("--filter-tcp")
                || lower.contains("--filter-udp")
                || lower.contains("--dpi-desync")
                || lower.contains("--wf-tcp")
                || lower.contains("--wf-udp")
                || lower.contains("--new"))
        {
            arg_chunks.push(line);
        }
    }

    if arg_chunks.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "no winws.exe command or Zapret flags found",
        ));
    }

    let combined = arg_chunks.join(" ");
    let raw_tokens = tokenize_winws_args(&combined);

    let mut wf_tcp: Option<String> = None;
    let mut wf_udp: Option<String> = None;
    let mut opt_tokens: Vec<String> = Vec::new();

    for tok in raw_tokens {
        if tok == "^" || tok.is_empty() {
            continue;
        }
        check_no_injection_or_traversal(&tok, "winws argument")?;

        if tok == "<HOSTLIST>" || tok == "<HOSTLIST_NOAUTO>" || tok == "--new" {
            opt_tokens.push(tok);
            continue;
        }

        if !tok.starts_with("--") {
            return Err(ZhubError::validation(
                "content",
                format!("unexpected non-flag token in winws command: {tok:?}"),
            ));
        }

        let (key, val_opt) = split_flag(&tok);
        match (key, val_opt) {
            ("--wf-tcp", Some(v)) => {
                wf_tcp = Some(v.to_string());
            }
            ("--wf-udp", Some(v)) => {
                wf_udp = Some(v.to_string());
            }
            (k, Some(v)) if is_path_flag(k) => {
                if v == "!" || FAKE_HEX_RE.is_match(v) {
                    opt_tokens.push(format!("{k}={v}"));
                } else {
                    let stripped = strip_batch_env_prefixes(v);
                    let base = stripped
                        .replace('\\', "/")
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if base.is_empty() {
                        return Err(ZhubError::validation(
                            "content",
                            format!("empty filename for flag {k}"),
                        ));
                    }
                    opt_tokens.push(format!("{k}={base}"));
                }
            }
            (k, Some(v)) => {
                if v.contains('$') || v.contains('\\') {
                    return Err(ZhubError::validation(
                        "content",
                        format!("disallowed characters in flag {k}"),
                    ));
                }
                opt_tokens.push(format!("{k}={v}"));
            }
            (k, None) => {
                opt_tokens.push(k.to_string());
            }
        }
    }

    if opt_tokens.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "no Zapret rules extracted from winws command",
        ));
    }

    let mut synth = String::new();
    if let Some(tcp) = wf_tcp {
        synth.push_str(&format!("NFQWS_PORTS_TCP={tcp}\n"));
    }
    if let Some(udp) = wf_udp {
        synth.push_str(&format!("NFQWS_PORTS_UDP={udp}\n"));
    }
    synth.push_str("NFQWS_OPT='\n");
    synth.push_str(&opt_tokens.join(" "));
    synth.push_str("\n'\n");

    let (cfg, _warn) = parse_config(&synth)?;
    if cfg.rules.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "imported winws command produced no valid rules",
        ));
    }
    validate_config(&cfg)?;
    Ok(cfg)
}

pub fn parse_import_strategy(
    content: &str,
    fallback_name: &str,
) -> ZhubResult<(String, ZapretConfig)> {
    if content.len() > MAX_IMPORT_STRATEGY_BYTES {
        return Err(ZhubError::validation(
            "content",
            "strategy import exceeds 256 KiB size limit",
        ));
    }

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "strategy import content cannot be empty",
        ));
    }

    // Format A: zhub://strategy/<base64url>
    const LINK_PREFIX: &str = "zhub://strategy/";
    if trimmed.len() >= LINK_PREFIX.len()
        && trimmed[..LINK_PREFIX.len()].eq_ignore_ascii_case(LINK_PREFIX)
    {
        let encoded = trimmed[LINK_PREFIX.len()..].trim();
        if encoded.is_empty() {
            return Err(ZhubError::validation(
                "content",
                "zhub://strategy/ link payload is empty",
            ));
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
            .map_err(|e| {
                ZhubError::validation(
                    "content",
                    format!("invalid base64url in zhub://strategy/ link: {e}"),
                )
            })?;
        let val: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
            ZhubError::validation(
                "content",
                format!("invalid JSON in zhub://strategy/ link: {e}"),
            )
        })?;
        let obj = val.as_object().ok_or_else(|| {
            ZhubError::validation("content", "strategy link payload must be a JSON object")
        })?;
        let version = obj.get("v").and_then(|v| v.as_u64()).unwrap_or(0);
        if version != 1 {
            return Err(ZhubError::validation(
                "content",
                format!("unsupported strategy link version: {version}"),
            ));
        }
        let embedded_name = obj.get("name").and_then(|v| v.as_str());
        let cfg_val = obj.get("config").cloned().ok_or_else(|| {
            ZhubError::validation("content", "strategy link missing 'config' field")
        })?;
        let cfg: ZapretConfig = serde_json::from_value(cfg_val).map_err(|e| {
            ZhubError::validation(
                "content",
                format!("invalid ZapretConfig in strategy link: {e}"),
            )
        })?;
        validate_config(&cfg)?;
        return Ok((pick_strategy_name(fallback_name, embedded_name), cfg));
    }

    let normalized = trimmed.replace("\r\n", "\n").replace('\r', "\n");
    let lower = normalized.to_ascii_lowercase();
    let has_nfqws_opt = normalized.contains("NFQWS_OPT=");

    // Format B: Windows .bat / winws.exe command line
    if !has_nfqws_opt
        && (lower.contains("winws.exe")
            || lower.contains("--filter-tcp")
            || lower.contains("--filter-udp")
            || lower.contains("--dpi-desync"))
    {
        let cfg = parse_winws_bat_strategy(&normalized)?;
        return Ok((pick_strategy_name(fallback_name, None), cfg));
    }

    // Format C: Standard Linux Zapret config
    let opt_body = extract_nfqws_opt(&normalized);
    if opt_body.trim().is_empty() {
        return Err(ZhubError::validation(
            "content",
            "unrecognized strategy format (expected zhub://strategy/ link, winws .bat, or Zapret config with NFQWS_OPT)",
        ));
    }
    check_no_injection_or_traversal(&opt_body, "NFQWS_OPT")?;

    let (cfg, _warn) = parse_config(&normalized)?;
    if cfg.rules.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "Zapret config contains no valid rules",
        ));
    }
    validate_config(&cfg)?;
    Ok((pick_strategy_name(fallback_name, None), cfg))
}

const ZAPRET2_FORBIDDEN_CHARS: &[char] = &['`', '$', ';', '|', '&', '<', '>', '\0', '\r', '\n'];

const ZAPRET2_ALLOWED_FLAGS: &[&str] = &[
    "--wf-tcp-out",
    "--wf-udp-out",
    "--wf-tcp-in",
    "--wf-udp-in",
    "--wf-tcp",
    "--wf-udp",
    "--wf-tcp-empty",
    "--wf-raw-part",
    "--wf-raw-filter",
    "--qnum",
    "--fwmark",
    "--lua-init",
    "--lua-desync",
    "--blob",
    "--template",
    "--import",
    "--name",
    "--filter-tcp",
    "--filter-udp",
    "--filter-l7",
    "--filter-l3",
    "--filter-ssid",
    "--hostlist",
    "--hostlist-domains",
    "--hostlist-exclude",
    "--hostlist-exclude-domains",
    "--hostlist-auto",
    "--hostlist-auto-fail-threshold",
    "--hostlist-auto-fail-time",
    "--hostlist-auto-retrans-threshold",
    "--ipset",
    "--ipset-ip",
    "--ipset-exclude",
    "--ipset-exclude-ip",
    "--ipcache-hostname",
    "--ipcache-lifetime",
    "--payload",
    "--out-range",
    "--in-range",
    "--dpi-desync",
    "--new",
    "--debug",
    "--wssize",
    "--wssize-forced-cutoff",
    "--orig-ttl",
    "--orig-autottl",
    "--dup",
    "--dup-ttl",
    "--dup-autottl",
    "--dup-fooling",
    "--dup-repeats",
    "--dup-cutoff",
];

pub fn is_zapret2_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("--lua-desync")
        || lower.contains("--lua-init")
        || lower.contains("winws2.exe")
        || lower.contains("nfqws2")
}

fn dir_with_trailing_sep(dir: &Path, for_windows: bool) -> String {
    let mut s = dir.to_string_lossy().into_owned();
    // A Windows preview on Unix still reads assets from local absolute paths.
    // Keep Windows separators for Windows paths, including cross-platform previews.
    let sep = if for_windows && !(cfg!(unix) && dir.is_absolute()) {
        '\\'
    } else {
        '/'
    };
    if !s.ends_with('/') && !s.ends_with('\\') {
        s.push(sep);
    }
    s
}

fn replace_case_insensitive_var(input: &str, needle: &str, replacement: &str) -> String {
    let lower_in = input.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if !lower_in.contains(&lower_needle) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut start = 0usize;
    while let Some(rel) = lower_in[start..].find(&lower_needle) {
        let pos = start + rel;
        out.push_str(&input[start..pos]);
        out.push_str(replacement);
        start = pos + needle.len();
    }
    out.push_str(&input[start..]);
    out
}

fn is_z2_bat_preamble(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("::")
        || trimmed.starts_with('#')
        || trimmed.starts_with(':')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_at = lower.trim_start_matches('@');
    let first_word = without_at.split_whitespace().next().unwrap_or("");
    if first_word.starts_with("echo")
        && (first_word == "echo"
            || first_word.starts_with("echo:")
            || first_word.starts_with("echo.")
            || first_word.starts_with("echo/"))
    {
        return true;
    }
    matches!(
        first_word,
        "rem"
            | "chcp"
            | "set"
            | "cd"
            | "pushd"
            | "popd"
            | "title"
            | "call"
            | "if"
            | "goto"
            | "pause"
            | "exit"
            | "cls"
            | "setlocal"
            | "endlocal"
            | "net"
            | "sc"
            | "taskkill"
    )
}

fn find_first_flag_offset(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if b == q {
                    in_quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'-'
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'-'
                    && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn extract_z2_command_slice(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find("winws2.exe") {
        let mut rest = &trimmed[pos + "winws2.exe".len()..];
        if let Some(after) = rest.strip_prefix('"') {
            rest = after;
        }
        return Some(rest.trim());
    }
    if lower.starts_with("start ") || lower.starts_with("start\t") {
        return find_first_flag_offset(trimmed).map(|idx| trimmed[idx..].trim());
    }
    if let Some(pos) = lower.find("nfqws2") {
        let after_pos = pos + "nfqws2".len();
        let rest = &trimmed[after_pos..];
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            return Some(rest.trim());
        }
    }
    Some(trimmed)
}

fn tokenize_z2_args(input: &str) -> ZhubResult<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_double_quote = false;

    for ch in input.chars() {
        if in_double_quote {
            if ch == '"' {
                in_double_quote = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double_quote = true,
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            }
        }
    }
    if in_double_quote {
        return Err(ZhubError::validation(
            "preset",
            "unclosed double quote in zapret2 preset",
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn normalize_lexical_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn validate_path_inside_dir(raw_path: &str, allowed_dir: &Path, flag: &str) -> ZhubResult<()> {
    if raw_path.is_empty() {
        return Err(ZhubError::validation(
            flag,
            format!("empty file path in {flag}"),
        ));
    }
    if raw_path.contains("..") || raw_path.contains('\0') {
        return Err(ZhubError::validation(
            flag,
            format!("path traversal rejected in {flag}: {raw_path:?}"),
        ));
    }
    for comp in Path::new(raw_path).components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(ZhubError::validation(
                flag,
                format!("parent directory component rejected in {flag}: {raw_path:?}"),
            ));
        }
    }

    let norm_allowed = normalize_lexical_path(&allowed_dir.to_string_lossy());
    let norm_target = normalize_lexical_path(raw_path);

    let prefix_with_slash = if norm_allowed.ends_with('/') {
        norm_allowed.clone()
    } else {
        format!("{norm_allowed}/")
    };

    let within_lexically = if cfg!(windows) {
        norm_target
            .to_ascii_lowercase()
            .starts_with(&prefix_with_slash.to_ascii_lowercase())
    } else {
        norm_target.starts_with(&prefix_with_slash)
    };

    if !within_lexically || norm_target.len() <= prefix_with_slash.len() {
        return Err(ZhubError::validation(
            flag,
            format!(
                "path in {flag} must resolve inside {}: got {raw_path:?}",
                allowed_dir.display()
            ),
        ));
    }

    // Check canonical containment when both target (or its parent) and allowed_dir exist on disk
    if let Ok(canon_dir) = std::fs::canonicalize(allowed_dir) {
        let target_path = Path::new(raw_path);
        if let Ok(meta) = std::fs::symlink_metadata(target_path) {
            if meta.file_type().is_symlink() {
                return Err(ZhubError::Security(format!(
                    "symlink file rejected in {flag}: {raw_path:?}"
                )));
            }
            if !meta.file_type().is_file() {
                return Err(ZhubError::Security(format!(
                    "non-regular file rejected in {flag}: {raw_path:?}"
                )));
            }
            if let Ok(canon_target) = std::fs::canonicalize(target_path) {
                if !canon_target.starts_with(&canon_dir) {
                    return Err(ZhubError::Security(format!(
                        "resolved path escapes allowed directory in {flag}: {raw_path:?}"
                    )));
                }
            }
        } else if let Some(parent) = target_path.parent() {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                if !canon_parent.starts_with(&canon_dir) {
                    return Err(ZhubError::Security(format!(
                        "resolved parent escapes allowed directory in {flag}: {raw_path:?}"
                    )));
                }
            }
        }
    }

    Ok(())
}

fn is_windows_only_wf_flag(flag: &str) -> bool {
    flag.starts_with("--wf-")
}

#[derive(Debug, Clone)]
pub struct CompiledZapret2 {
    pub args: Vec<String>,
    pub tcp_out_ports: Vec<String>,
    pub udp_out_ports: Vec<String>,
    pub tcp_in_ports: Vec<String>,
    pub udp_in_ports: Vec<String>,
    pub queue_empty_tcp: bool,
}

fn collect_valid_port_items(csv: &str, out: &mut Vec<String>) {
    for raw in csv.split(',') {
        let part = raw.trim();
        let Some(caps) = PORT_ITEM_RE.captures(part) else {
            continue;
        };
        let Ok(start) = caps[1].parse::<u32>() else {
            continue;
        };
        let end = match caps.get(2) {
            Some(m) => match m.as_str().parse::<u32>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => start,
        };
        if (1..=65535).contains(&start) && (1..=65535).contains(&end) && start <= end {
            let normalized = if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            };
            push_unique(out, &normalized);
        }
    }
}

fn extract_nfqws2_opt(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        for quote in ['\'', '"'] {
            let prefix = format!("NFQWS2_OPT={quote}");
            if let Some(rest) = trimmed.strip_prefix(&prefix) {
                if let Some(pos) = rest.find(quote) {
                    return Some(rest[..pos].to_string());
                }
                let mut collected = Vec::new();
                if !rest.trim().is_empty() {
                    collected.push(rest);
                }
                for cur in lines.iter().skip(i + 1) {
                    if let Some(pos) = cur.find(quote) {
                        if pos > 0 {
                            collected.push(&cur[..pos]);
                        }
                        break;
                    }
                    collected.push(*cur);
                }
                return Some(collected.join("\n"));
            }
        }
    }
    None
}

pub fn compile_zapret2_args(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
) -> ZhubResult<Vec<String>> {
    compile_zapret2_args_with_options(
        raw_preset,
        lua_dir,
        lists_dir,
        fake_dir,
        for_windows,
        &crate::types::GameSettings::default(),
    )
}

pub fn compile_zapret2_args_with_options(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<Vec<String>> {
    compile_zapret2_plan(
        raw_preset,
        lua_dir,
        lists_dir,
        fake_dir,
        for_windows,
        game_settings,
    )
    .map(|plan| plan.args)
}

pub fn compile_zapret2_plan(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<CompiledZapret2> {
    let normalized = raw_preset.replace("\r\n", "\n").replace('\r', "\n");
    let source_body = extract_nfqws2_opt(&normalized).unwrap_or(normalized);

    let lua_prefix = dir_with_trailing_sep(lua_dir, for_windows);
    let lists_prefix = dir_with_trailing_sep(lists_dir, for_windows);
    let fake_prefix = dir_with_trailing_sep(fake_dir, for_windows);
    let (gf_tcp, gf_udp, gf_any) = crate::game_fixes::resolve_game_filter_ports(game_settings);
    let (yt_ws_opts, yt_ws_profile) =
        crate::game_fixes::resolve_youtube_ws_vars(&game_settings.youtube_ws_mode, &lua_prefix);

    let mut chunks: Vec<String> = Vec::new();
    let mut started_command = false;

    for raw_line in source_body.split('\n') {
        let trimmed_end = raw_line.trim_end_matches(|c| c == ' ' || c == '\t');
        let without_cont = if let Some(before) = trimmed_end.strip_suffix('^') {
            before.trim()
        } else if let Some(before) = trimmed_end.strip_suffix('\\') {
            if before.ends_with(' ') || before.ends_with('\t') {
                before.trim()
            } else {
                trimmed_end.trim()
            }
        } else {
            trimmed_end.trim()
        };

        if without_cont.is_empty() || without_cont == "^" {
            continue;
        }
        if !started_command && is_z2_bat_preamble(without_cont) {
            continue;
        }
        if started_command && (without_cont.starts_with("::") || without_cont.starts_with('#')) {
            continue;
        }

        let piece = if !started_command {
            let Some(extracted) = extract_z2_command_slice(without_cont) else {
                continue;
            };
            started_command = true;
            extracted
        } else {
            without_cont
        };

        if !piece.is_empty() {
            chunks.push(piece.to_string());
        }
    }

    if chunks.is_empty() {
        return Err(ZhubError::validation(
            "preset",
            "zapret2 preset produced no arguments",
        ));
    }

    let mut combined = chunks.join(" ");
    for (var, val) in [
        ("%GameFilterTCP%", gf_tcp.as_str()),
        ("%GameFilterUDP%", gf_udp.as_str()),
        ("%GameFilter%", gf_any.as_str()),
        ("%YoutubeWSOptions%", yt_ws_opts.as_str()),
        ("%YoutubeWSProfile%", yt_ws_profile.as_str()),
        ("%~dp0lua\\", lua_prefix.as_str()),
        ("%~dp0lua/", lua_prefix.as_str()),
        ("%~dp0lists\\", lists_prefix.as_str()),
        ("%~dp0lists/", lists_prefix.as_str()),
        ("%~dp0bin\\", fake_prefix.as_str()),
        ("%~dp0bin/", fake_prefix.as_str()),
        ("%LUA%", lua_prefix.as_str()),
        ("%LISTS%", lists_prefix.as_str()),
        ("%BIN%", fake_prefix.as_str()),
    ] {
        combined = replace_case_insensitive_var(&combined, var, val);
    }

    let raw_tokens = tokenize_z2_args(&combined)?;
    let mut compiled: Vec<String> = Vec::with_capacity(raw_tokens.len());
    let mut wf_tcp_out: Vec<String> = Vec::new();
    let mut wf_udp_out: Vec<String> = Vec::new();
    let mut wf_tcp_in: Vec<String> = Vec::new();
    let mut wf_udp_in: Vec<String> = Vec::new();
    let mut filter_tcp: Vec<String> = Vec::new();
    let mut filter_udp: Vec<String> = Vec::new();
    let mut queue_empty_tcp = false;

    for mut token in raw_tokens {
        if token.is_empty() || token == "^" {
            continue;
        }

        if token.chars().any(|ch| ZAPRET2_FORBIDDEN_CHARS.contains(&ch)) {
            return Err(ZhubError::validation(
                "preset",
                format!("zapret2 argument contains forbidden shell metacharacter: {token:?}"),
            ));
        }

        if !token.starts_with("--") {
            return Err(ZhubError::validation(
                "preset",
                format!("zapret2 argument must start with '--': {token:?}"),
            ));
        }

        let mut normalized_token: Option<String> = None;
        let strip_for_linux: bool;
        {
            let (flag_name, val_opt) = match token.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (token.as_str(), None),
            };

            if !ZAPRET2_ALLOWED_FLAGS.contains(&flag_name) {
                return Err(ZhubError::validation(
                    "preset",
                    format!("disallowed zapret2 flag: {flag_name:?}"),
                ));
            }

            // Capture WinDivert & filter port metadata before stripping `--wf-*` on Linux.
            match (flag_name, val_opt) {
                ("--wf-tcp-out" | "--wf-tcp", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_tcp_out);
                }
                ("--wf-udp-out" | "--wf-udp", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_udp_out);
                }
                ("--wf-tcp-in", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_tcp_in);
                }
                ("--wf-udp-in", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_udp_in);
                }
                ("--wf-tcp-empty", v_opt) => {
                    queue_empty_tcp = v_opt.map(|v| v != "0").unwrap_or(true);
                }
                ("--filter-tcp", Some(v)) => {
                    collect_valid_port_items(v, &mut filter_tcp);
                }
                ("--filter-udp", Some(v)) => {
                    collect_valid_port_items(v, &mut filter_udp);
                }
                _ => {}
            }

            // Strict file-path containment & complete ban on inline Lua code in `--lua-init`.
            match (flag_name, val_opt) {
                ("--lua-init", Some(v)) => {
                    let Some(raw_path_part) = v.strip_prefix('@') else {
                        return Err(ZhubError::Security(
                            "inline Lua code in --lua-init is forbidden; only --lua-init=@<file>.lua inside lua_dir is allowed".to_string(),
                        ));
                    };
                    let path_part = if !for_windows {
                        raw_path_part.replace('\\', "/")
                    } else {
                        raw_path_part.to_string()
                    };
                    validate_path_inside_dir(&path_part, lua_dir, "--lua-init")?;
                    if !path_part.to_ascii_lowercase().ends_with(".lua") {
                        return Err(ZhubError::Security(format!(
                            "--lua-init must reference a .lua file inside lua_dir: {path_part:?}"
                        )));
                    }
                    if !for_windows {
                        normalized_token = Some(format!("--lua-init=@{path_part}"));
                    }
                }
                ("--lua-init", None) => {
                    return Err(ZhubError::Security(
                        "inline or empty --lua-init is forbidden; only --lua-init=@<file>.lua inside lua_dir is allowed".to_string(),
                    ));
                }
                (
                    "--hostlist"
                    | "--hostlist-exclude"
                    | "--hostlist-auto"
                    | "--ipset"
                    | "--ipset-exclude",
                    Some(v),
                ) => {
                    let path_part = if !for_windows {
                        v.replace('\\', "/")
                    } else {
                        v.to_string()
                    };
                    validate_path_inside_dir(&path_part, lists_dir, flag_name)?;
                    if !for_windows {
                        normalized_token = Some(format!("{flag_name}={path_part}"));
                    }
                }
                ("--blob", Some(v)) => {
                    if let Some((blob_name, spec)) = v.split_once(':') {
                        if let Some(raw_path_part) = spec.strip_prefix('@') {
                            let path_part = if !for_windows {
                                raw_path_part.replace('\\', "/")
                            } else {
                                raw_path_part.to_string()
                            };
                            validate_path_inside_dir(&path_part, fake_dir, "--blob")?;
                            if !for_windows {
                                normalized_token = Some(format!("--blob={blob_name}:@{path_part}"));
                            }
                        }
                    }
                }
                _ => {}
            }

            strip_for_linux = !for_windows && is_windows_only_wf_flag(flag_name);
        }

        if strip_for_linux {
            continue;
        }

        if let Some(norm) = normalized_token {
            token = norm;
        }
        compiled.push(token);
    }

    if compiled.is_empty() {
        return Err(ZhubError::validation(
            "preset",
            "zapret2 preset produced no runnable arguments",
        ));
    }

    let tcp_out_ports = if !wf_tcp_out.is_empty() {
        wf_tcp_out
    } else if !filter_tcp.is_empty() {
        filter_tcp
    } else {
        vec!["80".to_string(), "443".to_string()]
    };

    let udp_out_ports = if !wf_udp_out.is_empty() {
        wf_udp_out
    } else if !filter_udp.is_empty() {
        filter_udp
    } else {
        vec!["443".to_string()]
    };

    let tcp_in_ports = if !wf_tcp_in.is_empty() {
        wf_tcp_in
    } else {
        tcp_out_ports.clone()
    };

    let udp_in_ports = wf_udp_in;

    Ok(CompiledZapret2 {
        args: compiled,
        tcp_out_ports,
        udp_out_ports,
        tcp_in_ports,
        udp_in_ports,
        queue_empty_tcp,
    })
}

pub fn encode_zapret2_strategy_link(name: &str, raw_preset: &str) -> ZhubResult<String> {
    let payload = serde_json::json!({
        "v": 2,
        "name": name.trim(),
        "preset": raw_preset,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(format!("zhub://strategy/{encoded}"))
}

const Z2_BLOB_MAP: &[(&str, &str)] = &[
    ("ACTIVE_DISCORD", "ACTIVE_DISCORD_UDP.bin"),
    ("ACTIVE_GAME", "ACTIVE_GAME_UDP.bin"),
    ("quic_4pda", "quic_initial_4pda_to.bin"),
    ("quic_5ka", "quic_initial_5ka_ru.bin"),
    ("quic_lemana", "quic_initial_lemana_pro.bin"),
    ("quic_rutube", "quic_initial_rutube_ru.bin"),
    ("quic_steam_chat", "quic_initial_steam_chat_com.bin"),
    ("quic_steamcomm", "quic_initial_steamcommunity_com.bin"),
    ("quic_steamstatic", "quic_initial_steamstatic_com.bin"),
    ("quic_tencent", "quic_initial_tencent_com.bin"),
    ("quic_google", "quic_initial_www_google_com.bin"),
    ("quic_google2", "quic_initial_www_google_com_2.bin"),
    ("quic_google3", "quic_initial_www_google_com_3.bin"),
    ("stun", "stun.bin"),
    ("stun2", "stun2.bin"),
    ("tls_4pda", "tls_clienthello_4pda_to.bin"),
    ("tls_5ka", "tls_clienthello_5ka_ru.bin"),
    ("tls_awswaf", "tls_clienthello_awswaf_com.bin"),
    ("tls_onetrust", "tls_clienthello_max_ru.bin"),
    ("tls_sochi_park", "tls_clienthello_sochi_park.bin"),
    ("tls_steam_chat", "tls_clienthello_steam_chat_com.bin"),
    ("tls_steamstatic", "tls_clienthello_steamstatic_com.bin"),
    ("tls_teamspeak", "tls_clienthello_teamspeak_com.bin"),
    ("tls_google", "tls_clienthello_www_google_com.bin"),
    ("tls_google2", "tls_clienthello_www_google_com_2.bin"),
    ("tls_google3", "tls_clienthello_www_google_com_3.bin"),
    ("tls_sferum", "tls_clienthello_www_sferum_ru.bin"),
];

fn z2_blob_to_bin(blob: &str) -> String {
    let trimmed = strip_quotes(blob).trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "!" || FAKE_HEX_RE.is_match(trimmed) {
        return trimmed.to_string();
    }
    for (name, bin) in Z2_BLOB_MAP {
        if name.eq_ignore_ascii_case(trimmed) {
            return (*bin).to_string();
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "fake_default_tls" => return "tls_clienthello_www_google_com.bin".to_string(),
        "fake_default_quic" => return "quic_initial_www_google_com.bin".to_string(),
        "zero4" => return "0x00000000".to_string(),
        _ => {}
    }
    let base = basename(trimmed);
    if base.is_empty() {
        return String::new();
    }
    if base.to_ascii_lowercase().ends_with(".bin") && SAFE_BASENAME_RE.is_match(&base) {
        return base;
    }
    if SAFE_BASENAME_RE.is_match(&base) {
        return format!("{base}.bin");
    }
    String::new()
}

fn clean_port_csv(raw: &str) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty() && PORT_ITEM_RE.is_match(part))
        .collect::<Vec<_>>()
        .join(",")
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

/// Parses a Zapret 2 `.bat` / `.z2` / `NFQWS2_OPT` preset into a structured
/// `ZapretConfig` with one `ZapretRule` per real profile (skipping `--template=`
/// definitions).
pub fn parse_zapret2_rules(raw: &str) -> ZapretConfig {
    let mut cfg = ZapretConfig::default();
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let source_body = extract_nfqws2_opt(&normalized).unwrap_or(normalized);

    let mut chunks: Vec<String> = Vec::new();
    let mut started_command = false;

    for raw_line in source_body.split('\n') {
        let trimmed_end = raw_line.trim_end_matches(|c| c == ' ' || c == '\t');
        let without_cont = if let Some(before) = trimmed_end.strip_suffix('^') {
            before.trim()
        } else if let Some(before) = trimmed_end.strip_suffix('\\') {
            if before.ends_with(' ') || before.ends_with('\t') {
                before.trim()
            } else {
                trimmed_end.trim()
            }
        } else {
            trimmed_end.trim()
        };

        if without_cont.is_empty() || without_cont == "^" {
            continue;
        }
        if !started_command && is_z2_bat_preamble(without_cont) {
            continue;
        }
        if started_command && (without_cont.starts_with("::") || without_cont.starts_with('#')) {
            continue;
        }

        let piece = if !started_command {
            let Some(extracted) = extract_z2_command_slice(without_cont) else {
                continue;
            };
            started_command = true;
            extracted
        } else {
            without_cont
        };

        if !piece.is_empty() {
            chunks.push(piece.to_string());
        }
    }

    if chunks.is_empty() {
        return cfg;
    }

    let mut combined = chunks.join(" ");
    for (var, val) in [
        ("%GameFilterTCP%", "1024-65535"),
        ("%GameFilterUDP%", "1024-65535"),
        ("%GameFilter%", "1024-65535"),
        ("%YoutubeWSOptions%", ""),
        ("%YoutubeWSProfile%", ""),
    ] {
        combined = replace_case_insensitive_var(&combined, var, val);
    }

    let tokens = tokenize_z2_args(&combined).unwrap_or_else(|_| tokenize_winws_args(&combined));

    // Extract global --wf-tcp-out / --wf-udp-out before splitting into profile groups
    for tok in &tokens {
        let (key, val_opt) = split_flag(tok);
        match (key, val_opt) {
            ("--wf-tcp-out" | "--wf-tcp", Some(v)) => {
                let cleaned = clean_port_csv(v);
                if !cleaned.is_empty() {
                    cfg.nfqws_ports_tcp = cleaned;
                }
            }
            ("--wf-udp-out" | "--wf-udp", Some(v)) => {
                let cleaned = clean_port_csv(v);
                if !cleaned.is_empty() {
                    cfg.nfqws_ports_udp = cleaned;
                }
            }
            _ => {}
        }
    }

    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for tok in tokens {
        if tok == "--new" {
            if !current.is_empty() {
                groups.push(std::mem::take(&mut current));
            }
        } else {
            current.push(tok);
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut templates: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut non_template_groups: Vec<Vec<String>> = Vec::new();

    for group in groups {
        let mut template_name: Option<String> = None;
        let mut body_tokens: Vec<String> = Vec::with_capacity(group.len());
        for tok in group {
            let (key, val_opt) = split_flag(&tok);
            if key == "--template" {
                template_name = Some(val_opt.unwrap_or("").to_string());
            } else if !matches!(
                key,
                "--wf-tcp-out"
                    | "--wf-udp-out"
                    | "--wf-tcp-in"
                    | "--wf-udp-in"
                    | "--wf-tcp"
                    | "--wf-udp"
                    | "--wf-tcp-empty"
                    | "--lua-init"
                    | "--blob"
            ) {
                body_tokens.push(tok);
            }
        }
        if let Some(tpl) = template_name {
            if !tpl.is_empty() {
                templates.insert(tpl, body_tokens);
            }
        } else {
            non_template_groups.push(body_tokens);
        }
    }

    fn expand_z2_imports(
        tokens: &[String],
        templates: &std::collections::HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        for tok in tokens {
            let (key, val_opt) = split_flag(tok);
            if key == "--import" {
                if let Some(tpl_name) = val_opt {
                    if !tpl_name.is_empty() && visited.insert(tpl_name.to_string()) {
                        if let Some(tpl_tokens) = templates.get(tpl_name) {
                            expand_z2_imports(tpl_tokens, templates, visited, out);
                        }
                    }
                }
            } else {
                out.push(tok.clone());
            }
        }
    }

    let mut parsed_rules: Vec<ZapretRule> = Vec::new();

    for group in non_template_groups {
        let mut expanded_group: Vec<String> = Vec::with_capacity(group.len());
        let mut visited: HashSet<String> = HashSet::new();
        expand_z2_imports(&group, &templates, &mut visited, &mut expanded_group);

        let mut rule = ZapretRule {
            enabled: true,
            protocol: "l7".to_string(),
            ports: String::new(),
            filter_l7: String::new(),
            hostlist_mode: "none".to_string(),
            hostlist_domains: String::new(),
            hostlist_file: String::new(),
            hostlist_exclude: String::new(),
            ipset_file: String::new(),
            dpi_desync: String::new(),
            split_pos: String::new(),
            split_seqovl: None,
            split_seqovl_pattern: String::new(),
            fooling: String::new(),
            repeats: None,
            ttl: None,
            autottl: String::new(),
            fake_tls: String::new(),
            fake_quic: String::new(),
            fake_unknown_udp: String::new(),
            fake_discord: String::new(),
            fake_stun: String::new(),
            ip_id: String::new(),
            any_protocol: false,
            cutoff: String::new(),
        };

        let mut has_rule_signal = false;
        let mut explicit_l7: Option<String> = None;
        let mut payload_tokens: Vec<String> = Vec::new();
        let mut desync_methods: Vec<String> = Vec::new();
        let mut raw_methods: Vec<String> = Vec::new();
        let mut fooling_list: Vec<String> = Vec::new();

        for tok in &expanded_group {
            let (key, val_opt) = split_flag(tok);
            match (key, val_opt) {
                ("--filter-tcp", Some(v)) => {
                    rule.protocol = "tcp".to_string();
                    rule.ports = clean_port_csv(v);
                    has_rule_signal = true;
                }
                ("--filter-udp", Some(v)) => {
                    rule.protocol = "udp".to_string();
                    rule.ports = clean_port_csv(v);
                    has_rule_signal = true;
                }
                ("--filter-l7", Some(v)) => {
                    let valid_csv = v
                        .split(',')
                        .map(str::trim)
                        .filter(|t| L7_TOKEN_RE.is_match(t))
                        .collect::<Vec<_>>()
                        .join(",");
                    if !valid_csv.is_empty() {
                        explicit_l7 = Some(valid_csv);
                    }
                    has_rule_signal = true;
                }
                ("--payload", Some(v)) => {
                    for part in v.split(',').map(str::trim) {
                        if part == "all" {
                            rule.any_protocol = true;
                        }
                        if L7_TOKEN_RE.is_match(part) {
                            push_unique(&mut payload_tokens, part);
                        }
                    }
                    has_rule_signal = true;
                }
                ("--hostlist-domains", Some(v)) => {
                    rule.hostlist_mode = "custom_domains".to_string();
                    rule.hostlist_domains = v.to_string();
                }
                ("--hostlist-auto", Some(v)) => {
                    rule.hostlist_mode = "auto_hostlist".to_string();
                    if rule.hostlist_file.is_empty() {
                        rule.hostlist_file = basename(v);
                    }
                }
                ("--hostlist", Some(v)) => {
                    rule.hostlist_mode = "user_hostlist".to_string();
                    if rule.hostlist_file.is_empty() {
                        rule.hostlist_file = basename(v);
                    }
                }
                ("--hostlist-exclude", Some(v)) => {
                    if rule.hostlist_exclude.is_empty() {
                        rule.hostlist_exclude = basename(v);
                    }
                }
                ("--ipset", Some(v)) => {
                    rule.hostlist_mode = "ipset".to_string();
                    if rule.ipset_file.is_empty() {
                        rule.ipset_file = basename(v);
                    }
                }
                ("--out-range", Some(v)) => {
                    let candidate = v.trim().trim_start_matches(['-', '<', '>']);
                    if CUTOFF_RE.is_match(candidate) {
                        rule.cutoff = candidate.to_string();
                    }
                }
                ("--dpi-desync", Some(v)) => {
                    has_rule_signal = true;
                    for m in v.split(',').map(str::trim) {
                        if VALID_DESYNC_METHODS.contains(&m) {
                            push_unique(&mut desync_methods, m);
                        } else if !m.is_empty() {
                            push_unique(&mut raw_methods, m);
                        }
                    }
                }
                ("--lua-desync", Some(spec)) => {
                    has_rule_signal = true;
                    let mut parts = spec.split(':');
                    if let Some(method) = parts.next().map(str::trim).filter(|m| !m.is_empty()) {
                        if VALID_DESYNC_METHODS.contains(&method) {
                            push_unique(&mut desync_methods, method);
                        } else {
                            push_unique(&mut raw_methods, method);
                        }
                    }
                    for kv in parts {
                        let (k, v_opt) = match kv.split_once('=') {
                            Some((k, v)) => (k.trim(), Some(v.trim())),
                            None => (kv.trim(), None),
                        };
                        match (k, v_opt) {
                            ("pos", Some(v)) if rule.split_pos.is_empty() => {
                                let valid_pos = v
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|t| SPLIT_POS_TERM_RE.is_match(t))
                                    .collect::<Vec<_>>()
                                    .join(",");
                                if !valid_pos.is_empty() {
                                    rule.split_pos = valid_pos;
                                }
                            }
                            ("seqovl", Some(v)) if rule.split_seqovl.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=65535).contains(&n) {
                                        rule.split_seqovl = Some(n);
                                    }
                                }
                            }
                            ("seqovl_pattern", Some(v)) if rule.split_seqovl_pattern.is_empty() => {
                                let bin = z2_blob_to_bin(v);
                                if bin.to_ascii_lowercase().ends_with(".bin") {
                                    rule.split_seqovl_pattern = bin;
                                }
                            }
                            ("repeats", Some(v)) if rule.repeats.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=20).contains(&n) {
                                        rule.repeats = Some(n);
                                    }
                                }
                            }
                            ("ip_id", Some(v)) if rule.ip_id.is_empty() => {
                                if VALID_IP_ID.contains(&v) {
                                    rule.ip_id = v.to_string();
                                }
                            }
                            ("ttl" | "ip_ttl", Some(v)) if rule.ttl.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=255).contains(&n) {
                                        rule.ttl = Some(n);
                                    }
                                }
                            }
                            ("autottl" | "ip_autottl", v_opt) if rule.autottl.is_empty() => {
                                let candidate = v_opt.filter(|s| !s.is_empty()).unwrap_or("auto");
                                if AUTOTTL_RE.is_match(candidate) {
                                    rule.autottl = candidate.to_string();
                                }
                            }
                            ("tcp_ts" | "tcp_ts_up", _) => {
                                push_unique(&mut fooling_list, "ts");
                            }
                            ("tcp_seq" | "tcp_ack", _) => {
                                push_unique(&mut fooling_list, "badseq");
                            }
                            ("tcp_md5", _) => {
                                push_unique(&mut fooling_list, "md5sig");
                            }
                            ("badsum", _) => {
                                push_unique(&mut fooling_list, "badsum");
                            }
                            ("datanoack", _) => {
                                push_unique(&mut fooling_list, "datanoack");
                            }
                            ("payload", Some("all")) => {
                                rule.any_protocol = true;
                            }
                            ("blob", Some(v)) => {
                                let bin = z2_blob_to_bin(v);
                                if !bin.is_empty() {
                                    let lower_b = v.to_ascii_lowercase();
                                    if lower_b.contains("quic") {
                                        if rule.fake_quic.is_empty() {
                                            rule.fake_quic = bin;
                                        }
                                    } else if lower_b.contains("discord") {
                                        if rule.fake_discord.is_empty() {
                                            rule.fake_discord = bin;
                                        }
                                    } else if lower_b.contains("stun") {
                                        if rule.fake_stun.is_empty() {
                                            rule.fake_stun = bin;
                                        }
                                    } else if lower_b.contains("game")
                                        || lower_b.contains("unknown")
                                    {
                                        if rule.fake_unknown_udp.is_empty() {
                                            rule.fake_unknown_udp = bin;
                                        }
                                    } else if lower_b.contains("tls") {
                                        if rule.fake_tls.is_empty() {
                                            rule.fake_tls = bin;
                                        }
                                    } else if rule.protocol == "udp" {
                                        if rule.fake_unknown_udp.is_empty() {
                                            rule.fake_unknown_udp = bin;
                                        }
                                    } else if rule.fake_tls.is_empty() {
                                        rule.fake_tls = bin;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        if !has_rule_signal {
            continue;
        }

        rule.filter_l7 = match explicit_l7 {
            Some(l7) => l7,
            None => payload_tokens.join(","),
        };
        rule.dpi_desync = if !desync_methods.is_empty() {
            desync_methods.join(",")
        } else {
            raw_methods.join(",")
        };
        rule.fooling = fooling_list.join(",");

        parsed_rules.push(rule);
    }

    cfg.rules = parsed_rules;
    cfg
}

fn map_l7_to_z2_payload(rule: &ZapretRule) -> String {
    if !rule.filter_l7.is_empty() {
        let mut mapped: Vec<String> = Vec::new();
        for tok in rule.filter_l7.split(',').map(str::trim) {
            let p = match tok {
                "tls" => "tls_client_hello",
                "http" => "http_req",
                "quic" => "quic_initial",
                "discord" => "discord_ip_discovery",
                other => other,
            };
            push_unique(&mut mapped, p);
        }
        if !mapped.is_empty() {
            return mapped.join(",");
        }
    }
    if rule.any_protocol {
        return "all".to_string();
    }
    match rule.protocol.as_str() {
        "udp" => "quic_initial".to_string(),
        "tcp" => {
            let ports: Vec<&str> = rule.ports.split(',').map(str::trim).collect();
            let has_80 = ports.contains(&"80");
            let has_443 = ports.contains(&"443");
            if has_80 && has_443 {
                "tls_client_hello,http_req".to_string()
            } else if has_80 && ports.len() == 1 {
                "http_req".to_string()
            } else {
                "tls_client_hello".to_string()
            }
        }
        _ => "all".to_string(),
    }
}

fn append_z2_fooling_params(params: &mut Vec<String>, fooling: &str) {
    for mode in fooling.split(',').map(str::trim) {
        match mode {
            "ts" => params.push("tcp_ts=-600000".to_string()),
            "badseq" => {
                params.push("tcp_seq=-10000".to_string());
                params.push("tcp_ack=-66000".to_string());
            }
            "md5sig" => params.push("tcp_md5".to_string()),
            "badsum" => params.push("badsum".to_string()),
            "datanoack" => params.push("datanoack".to_string()),
            _ => {}
        }
    }
}

fn resolve_or_register_z2_blob(
    value: &str,
    default_blob: &str,
    custom_blobs: &mut Vec<(String, String)>,
) -> String {
    let trimmed = strip_quotes(value).trim();
    if trimmed.is_empty() || trimmed == "!" {
        return default_blob.to_string();
    }
    if FAKE_HEX_RE.is_match(trimmed) {
        if let Some((alias, _)) = custom_blobs.iter().find(|(_, spec)| spec == trimmed) {
            return alias.clone();
        }
        let alias = format!("custom_blob_{}", custom_blobs.len() + 1);
        custom_blobs.push((alias.clone(), trimmed.to_string()));
        return alias;
    }
    let base = basename(trimmed);
    for (name, bin) in Z2_BLOB_MAP {
        if bin.eq_ignore_ascii_case(&base) || name.eq_ignore_ascii_case(&base) {
            return (*name).to_string();
        }
    }
    if base.to_ascii_lowercase().ends_with(".bin") && SAFE_BASENAME_RE.is_match(&base) {
        let spec = format!(r#"@"%BIN%{base}""#);
        if let Some((alias, _)) = custom_blobs.iter().find(|(_, existing)| existing == &spec) {
            return alias.clone();
        }
        let alias = format!("custom_blob_{}", custom_blobs.len() + 1);
        custom_blobs.push((alias.clone(), spec));
        return alias;
    }
    default_blob.to_string()
}

/// Renders a validated `ZapretConfig` into a native Zapret 2 `.z2` Lua preset string
/// that passes `is_zapret2_text` and `compile_zapret2_args_with_options`.
pub fn render_zapret2_custom(cfg: &ZapretConfig) -> ZhubResult<String> {
    validate_config(cfg)?;
    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    if enabled_rules.is_empty() {
        return Err(ZhubError::validation(
            "rules",
            "at least one enabled rule is required for Zapret 2 preset",
        ));
    }

    let tcp_ports = if cfg.nfqws_ports_tcp.is_empty() {
        "80,443"
    } else {
        cfg.nfqws_ports_tcp.as_str()
    };
    let udp_ports = if cfg.nfqws_ports_udp.is_empty() {
        "443"
    } else {
        cfg.nfqws_ports_udp.as_str()
    };

    let mut custom_blobs: Vec<(String, String)> = Vec::new();
    let mut profile_lines: Vec<String> = Vec::with_capacity(enabled_rules.len() * 2);

    for (idx, rule) in enabled_rules.iter().enumerate() {
        let mut prof: Vec<String> = Vec::new();
        let proto_label = rule.protocol.to_ascii_uppercase();
        let name = if rule.ports.is_empty() {
            format!("Rule {} {}", idx + 1, proto_label)
        } else {
            format!("Rule {} {} {}", idx + 1, proto_label, rule.ports)
        };
        prof.push(format!(r#"--name="{name}""#));

        match rule.protocol.as_str() {
            "tcp" => prof.push(format!("--filter-tcp={}", rule.ports)),
            "udp" => prof.push(format!("--filter-udp={}", rule.ports)),
            _ => {}
        }

        // Emit --filter-l7 if explicit L7 protocol names (e.g. discord, stun) are set
        if !rule.filter_l7.is_empty() {
            let l7_only: Vec<&str> = rule
                .filter_l7
                .split(',')
                .map(str::trim)
                .filter(|t| matches!(*t, "discord" | "stun" | "wireguard" | "dht" | "bt"))
                .collect();
            if !l7_only.is_empty() {
                prof.push(format!("--filter-l7={}", l7_only.join(",")));
            }
        }

        match rule.hostlist_mode.as_str() {
            "user_hostlist" | "hostlist_placeholder" | "hostlist_noauto_placeholder" => {
                let file = if rule.hostlist_file.is_empty()
                    || rule.hostlist_file.eq_ignore_ascii_case("zapret-hosts-user.txt")
                {
                    "list-general.txt"
                } else {
                    rule.hostlist_file.as_str()
                };
                prof.push(format!(r#"--hostlist="%LISTS%{file}""#));
            }
            "auto_hostlist" => {
                let file = if rule.hostlist_file.is_empty() {
                    "list-general-user.txt"
                } else {
                    rule.hostlist_file.as_str()
                };
                prof.push(format!(r#"--hostlist-auto="%LISTS%{file}""#));
            }
            "custom_domains" => {
                prof.push(format!("--hostlist-domains={}", rule.hostlist_domains));
            }
            "ipset" => {
                let file = if rule.ipset_file.is_empty() {
                    "ipset-all.txt"
                } else {
                    rule.ipset_file.as_str()
                };
                prof.push(format!(r#"--ipset="%LISTS%{file}""#));
            }
            _ => {}
        }

        if !rule.hostlist_exclude.is_empty()
            && !rule.hostlist_exclude.eq_ignore_ascii_case("list-exclude.txt")
            && !rule
                .hostlist_exclude
                .eq_ignore_ascii_case("zapret-hosts-user-exclude.txt")
        {
            prof.push(format!(
                r#"--hostlist-exclude="%LISTS%{}""#,
                rule.hostlist_exclude
            ));
            prof.push("--import=i".to_string());
        } else if rule.hostlist_mode == "ipset" {
            prof.push("--import=i".to_string());
        } else if rule.hostlist_mode != "none" {
            prof.push("--import=h".to_string());
        }

        if !rule.cutoff.is_empty() {
            prof.push(format!("--out-range=-{}", rule.cutoff));
        }

        let payload = map_l7_to_z2_payload(rule);
        prof.push(format!("--payload={payload}"));

        let methods: Vec<&str> = rule
            .dpi_desync
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        let has_fake = methods.contains(&"fake");

        for raw_method in &methods {
            let z2_method = match *raw_method {
                "split" | "split2" => "multisplit",
                "disorder" | "disorder2" => "multidisorder",
                "fakeddisorder" => "fakedsplit",
                other => other,
            };

            let mut params: Vec<String> = Vec::new();
            if z2_method == "fake" {
                let blob = if !rule.fake_quic.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_quic, "quic_google", &mut custom_blobs)
                } else if !rule.fake_discord.is_empty() {
                    resolve_or_register_z2_blob(
                        &rule.fake_discord,
                        "ACTIVE_DISCORD",
                        &mut custom_blobs,
                    )
                } else if !rule.fake_stun.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_stun, "stun", &mut custom_blobs)
                } else if !rule.fake_unknown_udp.is_empty() {
                    resolve_or_register_z2_blob(
                        &rule.fake_unknown_udp,
                        "ACTIVE_GAME",
                        &mut custom_blobs,
                    )
                } else if !rule.fake_tls.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_tls, "tls_google", &mut custom_blobs)
                } else if rule.protocol == "udp" {
                    "quic_google".to_string()
                } else {
                    "tls_google".to_string()
                };
                params.push(format!("blob={blob}"));
                append_z2_fooling_params(&mut params, &rule.fooling);
                if let Some(ttl) = rule.ttl {
                    params.push(format!("ip_ttl={ttl}"));
                }
                if !rule.autottl.is_empty() {
                    let autottl_val = if rule.autottl == "auto" {
                        "1,3-20"
                    } else {
                        rule.autottl.as_str()
                    };
                    params.push(format!("ip_autottl={autottl_val}"));
                }
                if !rule.ip_id.is_empty() {
                    params.push(format!("ip_id={}", rule.ip_id));
                }
                if let Some(repeats) = rule.repeats {
                    params.push(format!("repeats={repeats}"));
                }
                if rule.any_protocol {
                    params.push("payload=all".to_string());
                }
            } else {
                if !rule.split_pos.is_empty() {
                    params.push(format!("pos={}", rule.split_pos));
                }
                if let Some(seqovl) = rule.split_seqovl {
                    params.push(format!("seqovl={seqovl}"));
                }
                if !rule.split_seqovl_pattern.is_empty() {
                    let pat = resolve_or_register_z2_blob(
                        &rule.split_seqovl_pattern,
                        "tls_google",
                        &mut custom_blobs,
                    );
                    params.push(format!("seqovl_pattern={pat}"));
                }
                if matches!(z2_method, "fakedsplit" | "hostfakesplit") || !has_fake {
                    append_z2_fooling_params(&mut params, &rule.fooling);
                    if let Some(ttl) = rule.ttl {
                        params.push(format!("ip_ttl={ttl}"));
                    }
                    if let Some(repeats) = rule.repeats {
                        params.push(format!("repeats={repeats}"));
                    }
                }
                if !rule.ip_id.is_empty() {
                    params.push(format!("ip_id={}", rule.ip_id));
                }
                if rule.any_protocol {
                    params.push("payload=all".to_string());
                }
            }

            if params.is_empty() {
                prof.push(format!("--lua-desync={z2_method}"));
            } else {
                prof.push(format!("--lua-desync={z2_method}:{}", params.join(":")));
            }
        }

        profile_lines.push(prof.join(" "));
        if idx + 1 < enabled_rules.len() {
            profile_lines.push("--new".to_string());
        }
    }

    let mut lines: Vec<String> = vec![
        "# Generated by zhub (Zapret 2 Lua preset)".to_string(),
        format!("--wf-tcp-out={tcp_ports}"),
        format!("--wf-udp-out={udp_ports}"),
        r#"--lua-init=@"%LUA%blobs.lua""#.to_string(),
        r#"--lua-init=@"%LUA%zapret-lib.lua""#.to_string(),
        r#"--lua-init=@"%LUA%zapret-antidpi.lua""#.to_string(),
    ];
    for (alias, spec) in custom_blobs {
        lines.push(format!("--blob={alias}:{spec}"));
    }
    lines.extend([
        "--template=i".to_string(),
        r#"--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt""#.to_string(),
        "--new".to_string(),
        "--template=h".to_string(),
        r#"--hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt""#.to_string(),
        "--import=i".to_string(),
        "--new".to_string(),
    ]);
    lines.extend(profile_lines);
    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[derive(Debug, Clone)]
pub enum ImportedStrategy {
    Zapret1 { name: String, config: ZapretConfig },
    Zapret2 { name: String, raw_preset: String },
}

pub fn parse_import_strategy_any(
    content: &str,
    fallback_name: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<ImportedStrategy> {
    if content.len() > MAX_IMPORT_STRATEGY_BYTES {
        return Err(ZhubError::validation(
            "content",
            "strategy import exceeds 256 KiB size limit",
        ));
    }

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "strategy import content cannot be empty",
        ));
    }

    // Check zhub://strategy/ link first (supports both v1 ZapretConfig and v2 Zapret2 preset)
    const LINK_PREFIX: &str = "zhub://strategy/";
    if trimmed.len() >= LINK_PREFIX.len()
        && trimmed[..LINK_PREFIX.len()].eq_ignore_ascii_case(LINK_PREFIX)
    {
        let encoded = trimmed[LINK_PREFIX.len()..].trim();
        if encoded.is_empty() {
            return Err(ZhubError::validation(
                "content",
                "zhub://strategy/ link payload is empty",
            ));
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
            .map_err(|e| {
                ZhubError::validation(
                    "content",
                    format!("invalid base64url in zhub://strategy/ link: {e}"),
                )
            })?;
        let val: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
            ZhubError::validation(
                "content",
                format!("invalid JSON in zhub://strategy/ link: {e}"),
            )
        })?;
        let version = val.get("v").and_then(|v| v.as_u64()).unwrap_or(0);
        if version == 2 {
            let embedded_name = val.get("name").and_then(|v| v.as_str());
            let preset = val
                .get("preset")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ZhubError::validation("content", "v2 strategy link missing 'preset' field")
                })?;
            compile_zapret2_args(preset, lua_dir, lists_dir, fake_dir, cfg!(windows))?;
            return Ok(ImportedStrategy::Zapret2 {
                name: pick_strategy_name(fallback_name, embedded_name),
                raw_preset: preset.replace("\r\n", "\n").replace('\r', "\n"),
            });
        }
        let (name, config) = parse_import_strategy(content, fallback_name)?;
        return Ok(ImportedStrategy::Zapret1 { name, config });
    }

    if is_zapret2_text(trimmed) {
        let normalized = trimmed.replace("\r\n", "\n").replace('\r', "\n");
        compile_zapret2_args(&normalized, lua_dir, lists_dir, fake_dir, cfg!(windows))?;
        return Ok(ImportedStrategy::Zapret2 {
            name: pick_strategy_name(fallback_name, None),
            raw_preset: normalized,
        });
    }

    let (name, config) = parse_import_strategy(content, fallback_name)?;
    Ok(ImportedStrategy::Zapret1 { name, config })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{list_strategies, read_strategy_text};

    #[test]
    fn windows_preview_preserves_local_asset_paths() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("lua files");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("test.lua");
        std::fs::write(&file, b"-- test").unwrap();
        let prefix = dir_with_trailing_sep(&dir, true);
        let path = format!("{prefix}test.lua");
        assert_eq!(Path::new(&path), file);
        validate_path_inside_dir(&path, &dir, "--lua-init").unwrap();
        assert_eq!(dir_with_trailing_sep(Path::new(r"C:\ZHub\lua"), true), "C:\\ZHub\\lua\\");
    }

    #[test]
    fn parse_and_validate_all_54_embedded_presets() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret1")
            .collect();
        assert_eq!(strategies.len(), if cfg!(windows) { 24 } else { 18 });
        let mut clean_roundtrip_count = 0usize;

        for item in &strategies {
            let text = read_strategy_text(&item.id, None).expect("read preset");
            let (cfg, warning) = parse_config(&text)
                .unwrap_or_else(|e| panic!("parse failed for {}: {e}", item.name));
            validate_config(&cfg)
                .unwrap_or_else(|e| panic!("validate failed for {}: {e}", item.name));

            let rendered = render_linux_config(&cfg, "/opt/zapret")
                .unwrap_or_else(|e| panic!("render failed for {}: {e}", item.name));
            let (reparsed, reparse_warn) = parse_config(&rendered)
                .unwrap_or_else(|e| panic!("reparse failed for {}: {e}", item.name));
            assert!(
                reparse_warn.is_empty(),
                "unexpected warning after render for {}: {reparse_warn}",
                item.name
            );
            assert_eq!(
                reparsed, cfg,
                "round-trip mismatch for {} (orig warning: {warning})",
                item.name
            );
            if warning.is_empty() {
                clean_roundtrip_count += 1;
            }
        }
        assert!(clean_roundtrip_count > 0);
    }

    #[test]
    fn reject_shell_injection_and_path_traversal() {
        let payloads = [
            "$(id)",
            "`rm -rf`",
            "' ; sh",
            "../etc/passwd",
            "foo/bar.bin",
            "foo\\bar.bin",
            "ok\nFWTYPE=iptables",
        ];

        for payload in payloads {
            let mut cfg = ZapretConfig::default();
            let mut rule = ZapretRule::default();
            rule.fake_tls = payload.to_string();
            cfg.rules.push(rule);
            assert!(
                validate_config(&cfg).is_err(),
                "expected validate_config to reject fake_tls={payload:?}"
            );
            assert!(
                render_linux_config(&cfg, "/opt/zapret").is_err(),
                "expected render_linux_config to reject fake_tls={payload:?}"
            );

            let mut cfg2 = ZapretConfig::default();
            let mut rule2 = ZapretRule::default();
            rule2.hostlist_file = payload.to_string();
            cfg2.rules.push(rule2);
            assert!(
                validate_config(&cfg2).is_err(),
                "expected validate_config to reject hostlist_file={payload:?}"
            );

            if !payload.starts_with("foo/bar") {
                assert!(
                    render_linux_config(&ZapretConfig::default(), &format!("/opt/{payload}")).is_err(),
                    "expected render_linux_config to reject root=/opt/{payload}"
                );
            }
            assert!(
                render_linux_config(&ZapretConfig::default(), payload).is_err(),
                "expected render_linux_config to reject relative/unsafe root={payload:?}"
            );
        }

        // Also test forbidden characters in rendered token helper directly
        for bad in ["' ; sh", "$(id)", "`rm -rf`", "a*b", "a?b", "a[0]", "a\0b", "a\nb", "a\rb"] {
            assert!(validate_rendered_token(bad).is_err(), "expected reject for {bad:?}");
        }
    }

    #[test]
    fn validate_strategy_slug_enforces_strict_pattern() {
        assert_eq!(validate_strategy_slug("  My Strategy  ").unwrap(), "my-strategy");
        assert_eq!(validate_strategy_slug("alt_10-fast").unwrap(), "alt_10-fast");
        assert!(validate_strategy_slug("").is_err());
        assert!(validate_strategy_slug("../evil").is_err());
        assert!(validate_strategy_slug("a/b").is_err());
        assert!(validate_strategy_slug("кириллица").is_err());
        assert!(validate_strategy_slug(&"a".repeat(65)).is_err());
    }

    #[test]
    fn compile_winws_args_and_preview() {
        let cfg = ZapretConfig {
            rules: vec![
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "hostlist_placeholder".to_string(),
                    hostlist_exclude: "zapret-hosts-user-exclude.txt".to_string(),
                    dpi_desync: "multisplit".to_string(),
                    split_pos: "2,sniext+1".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "none".to_string(),
                    hostlist_exclude: String::new(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let zapret_dir = Path::new(r"C:\Program Files\zapret");
        let lists_dir = zapret_dir.join("lists");
        let fake_dir = zapret_dir.join("files").join("fake");
        let args = compile_winws_args(&cfg, zapret_dir, &lists_dir, &fake_dir).unwrap();

        assert_eq!(args[0], "--wf-tcp=80,443");
        assert_eq!(args[1], "--wf-udp=443");
        assert!(args.iter().any(|a| a.starts_with("--hostlist-auto=")));
        assert!(args.iter().any(|a| a == "--new"));
        assert!(args.iter().any(|a| a == "--dpi-desync-repeats=6"));

        let preview = preview_winws_command(&cfg, zapret_dir, &lists_dir, &fake_dir).unwrap();
        assert!(preview.starts_with("winws.exe "));
        assert!(preview.contains("--wf-tcp=80,443"));
        assert!(preview.contains("--new"));
        assert!(preview.contains('"'), "path with space should be quoted");
    }

    #[test]
    fn strategy_link_encode_and_import_roundtrip() {
        let cfg = ZapretConfig {
            nfqws_ports_tcp: "80,443".to_string(),
            nfqws_ports_udp: "443,50000-50100".to_string(),
            rules: vec![ZapretRule {
                protocol: "tcp".to_string(),
                ports: "443".to_string(),
                hostlist_mode: "user_hostlist".to_string(),
                hostlist_file: "list-general.txt".to_string(),
                hostlist_exclude: String::new(),
                dpi_desync: "fake,multisplit".to_string(),
                split_pos: "1,midsld".to_string(),
                fooling: "badseq".to_string(),
                repeats: Some(6),
                fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let link = encode_strategy_link("YouTube ALT 9", &cfg).expect("encode link");
        assert!(link.starts_with("zhub://strategy/"));

        let (name_from_link, decoded) =
            parse_import_strategy(&link, "").expect("decode link without fallback");
        assert_eq!(name_from_link, "YouTube ALT 9");
        assert_eq!(decoded, cfg);

        let (override_name, decoded2) =
            parse_import_strategy(&link, "My Custom Name").expect("decode link with fallback");
        assert_eq!(override_name, "My Custom Name");
        assert_eq!(decoded2, cfg);
    }

    #[test]
    fn import_windows_bat_winws_script() {
        let bat = r#"@echo off
chcp 65001 > nul
:: Russian zapret-discord-youtube preset
cd /d "%~dp0"
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret: general (ALT9)" /min "%BIN%winws.exe" --wf-tcp=80,443 --wf-udp=443,50000-50100 ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=443 --hostlist="%~dp0lists\list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 --dpi-desync-fooling=badseq --dpi-desync-fake-tls="%~dp0bin\tls_clienthello_www_google_com.bin"
"#;

        let (name, cfg) = parse_import_strategy(bat, "general-alt9").expect("import .bat");
        assert_eq!(name, "general-alt9");
        assert_eq!(cfg.nfqws_ports_tcp, "80,443");
        assert_eq!(cfg.nfqws_ports_udp, "443,50000-50100");
        assert_eq!(cfg.rules.len(), 2);

        assert_eq!(cfg.rules[0].protocol, "udp");
        assert_eq!(cfg.rules[0].ports, "443");
        assert_eq!(cfg.rules[0].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[0].fake_quic, "quic_initial_www_google_com.bin");
        assert_eq!(cfg.rules[0].repeats, Some(6));

        assert_eq!(cfg.rules[1].protocol, "tcp");
        assert_eq!(cfg.rules[1].ports, "443");
        assert_eq!(cfg.rules[1].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[1].dpi_desync, "fake,multisplit");
        assert_eq!(cfg.rules[1].split_pos, "1,midsld");
        assert_eq!(cfg.rules[1].fooling, "badseq");
        assert_eq!(cfg.rules[1].fake_tls, "tls_clienthello_www_google_com.bin");
    }

    #[test]
    fn import_standard_linux_nfqws_config() {
        let linux_cfg = r#"
FWTYPE=nftables
MODE_FILTER=autohostlist
DISABLE_IPV6=1
NFQWS_ENABLE=1
NFQWS_PORTS_TCP=80,443
NFQWS_PORTS_UDP=443
NFQWS_OPT='
--filter-tcp=443 --hostlist=/opt/zapret/ipset/zapret-hosts-user.txt --dpi-desync=multisplit --dpi-desync-split-pos=2,sniext+1
'
"#;
        let (name, cfg) = parse_import_strategy(linux_cfg, "Linux Preset").expect("import linux");
        assert_eq!(name, "Linux Preset");
        assert_eq!(cfg.nfqws_ports_tcp, "80,443");
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].dpi_desync, "multisplit");
        assert_eq!(cfg.rules[0].split_pos, "2,sniext+1");
    }

    #[test]
    fn import_rejects_shell_injection_and_path_traversal() {
        let malicious_bat = r#"
start "evil" winws.exe --wf-tcp=443 --filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls="$(id).bin"
"#;
        assert!(parse_import_strategy(malicious_bat, "evil").is_err());

        let traversal_bat = r#"
winws.exe --wf-tcp=443 --filter-tcp=443 --hostlist="..\..\etc\passwd" --dpi-desync=fake
"#;
        assert!(parse_import_strategy(traversal_bat, "evil").is_err());

        let injection_linux = r#"
NFQWS_OPT='
--filter-tcp=443 --dpi-desync=fake --dpi-desync-fake-tls=/opt/zapret/files/fake/../../etc/passwd.bin
'
"#;
        assert!(parse_import_strategy(injection_linux, "evil").is_err());

        let cmd_sub_linux = r#"
NFQWS_OPT='
--filter-tcp=443 --dpi-desync=fake; rm -rf /
'
"#;
        assert!(parse_import_strategy(cmd_sub_linux, "evil").is_err());

        // Malicious zhub://strategy link with path traversal in fake_tls
        let bad_cfg = ZapretConfig {
            rules: vec![ZapretRule {
                fake_tls: "../evil.bin".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let bad_payload = serde_json::json!({
            "v": 1,
            "name": "evil",
            "config": bad_cfg,
        });
        let bad_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&bad_payload).unwrap());
        let bad_link = format!("zhub://strategy/{bad_b64}");
        assert!(parse_import_strategy(&bad_link, "evil").is_err());
    }

    #[test]
    fn compile_all_24_flowseal_2_presets_windows_and_linux() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret2")
            .collect();
        assert_eq!(strategies.len(), 20, "expected 20 Flowseal 2.0 presets");

        let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
        let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
        let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");

        let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
        let lin_lists = Path::new("/var/lib/zhub/lists");
        let lin_fake = Path::new("/var/lib/zhub/fake");

        for item in &strategies {
            let text = read_strategy_text(&item.id, None)
                .unwrap_or_else(|e| panic!("read failed for {}: {e}", item.name));
            assert!(
                is_zapret2_text(&text),
                "is_zapret2_text should return true for {}",
                item.name
            );

            // Compile for Windows
            let win_args = compile_zapret2_args(&text, win_lua, win_lists, win_fake, true)
                .unwrap_or_else(|e| panic!("windows compile failed for {}: {e}", item.name));
            assert!(!win_args.is_empty(), "empty win args for {}", item.name);
            assert!(
                win_args.iter().any(|a| a.starts_with("--wf-tcp-out=")),
                "expected --wf-tcp-out on Windows for {}",
                item.name
            );
            assert!(
                win_args.iter().any(|a| a == "--name=Domain Quic"),
                "expected quote-unwrapped --name=Domain Quic for {}",
                item.name
            );
            assert!(
                win_args.iter().any(|a| a.starts_with("--lua-desync=")),
                "expected --lua-desync for {}",
                item.name
            );
            assert!(
                win_args.iter().all(|a| !a.contains("%LUA%") && !a.contains("%LISTS%") && !a.contains("%GameFilter")),
                "unexpanded batch variable remained for {}",
                item.name
            );

            // Compile for Linux
            let lin_args = compile_zapret2_args(&text, lin_lua, lin_lists, lin_fake, false)
                .unwrap_or_else(|e| panic!("linux compile failed for {}: {e}", item.name));
            assert!(!lin_args.is_empty(), "empty linux args for {}", item.name);
            assert!(
                lin_args.iter().all(|a| !a.starts_with("--wf-")),
                "Linux args must strip --wf-* flags for {}",
                item.name
            );
            assert!(
                lin_args.iter().any(|a| a.starts_with("--lua-init=@/var/lib/zhub/zapret2/lua/")),
                "Linux args must preserve --lua-init for {}",
                item.name
            );
            assert!(
                lin_args.iter().any(|a| a.starts_with("--lua-desync=")),
                "Linux args must preserve --lua-desync for {}",
                item.name
            );
        }
    }

    #[test]
    fn zapret2_rejects_shell_injection_unknown_flags_and_path_traversal() {
        let lua_dir = Path::new("/opt/zhub/zapret2/lua");
        let lists_dir = Path::new("/opt/zhub/lists");
        let fake_dir = Path::new("/opt/zhub/fake");

        let bad_cases = [
            // Shell metacharacters
            "--lua-desync=fake;rm -rf /",
            "--lua-desync=fake|cat /etc/passwd",
            "--lua-desync=fake&calc.exe",
            "--lua-desync=$(whoami)",
            "--lua-desync=`id`",
            "--name=foo>bar",
            "--name=foo<bar",
            // Unknown / disallowed flag
            "--evil-flag=1",
            "not-a-flag",
            // Path traversal in --lua-init / --hostlist / --ipset
            r#"--lua-init=@"%LUA%..\..\evil.lua""#,
            r#"--lua-init=@"/etc/passwd""#,
            r#"--hostlist="%LISTS%../secret.txt""#,
            r#"--ipset="/etc/hosts""#,
            // Dangerous inline Lua
            r#"--lua-init="os.execute('calc.exe')""#,
            r#"--lua-init="io.popen('id')""#,
            // Unclosed quote
            r#"--name="Domain Quic"#,
        ];

        for bad in bad_cases {
            assert!(
                compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, true).is_err(),
                "expected compile_zapret2_args(win) to reject: {bad:?}"
            );
            assert!(
                compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, false).is_err(),
                "expected compile_zapret2_args(linux) to reject: {bad:?}"
            );
        }
    }

    #[test]
    fn import_zapret2_flowseal_bat_and_link_roundtrip() {
        let strategies = list_strategies(None);
        let alt6 = strategies
            .iter()
            .find(|s| s.name == "Flowseal: general (ALT6)")
            .expect("ALT6 preset");
        let raw = read_strategy_text(&alt6.id, None).expect("read ALT6");

        let tmp = tempfile::tempdir().expect("tempdir");
        let lua_dir = tmp.path().join("lua");
        let lists_dir = tmp.path().join("lists");
        let fake_dir = tmp.path().join("fake");

        let imported = parse_import_strategy_any(&raw, "Flowseal ALT6", &lua_dir, &lists_dir, &fake_dir)
            .expect("import Flowseal 2.0 .bat");
        match imported {
            ImportedStrategy::Zapret2 { name, raw_preset } => {
                assert_eq!(name, "Flowseal ALT6");
                assert!(raw_preset.contains("--lua-desync"));
            }
            other => panic!("expected Zapret2 import, got {other:?}"),
        }

        let link = encode_zapret2_strategy_link("ALT6 Copy", &raw).expect("encode v2 link");
        assert!(link.starts_with("zhub://strategy/"));
        let reimported =
            parse_import_strategy_any(&link, "", &lua_dir, &lists_dir, &fake_dir)
                .expect("import v2 link");
        match reimported {
            ImportedStrategy::Zapret2 { name, .. } => assert_eq!(name, "ALT6 Copy"),
            other => panic!("expected Zapret2 link import, got {other:?}"),
        }
    }

    #[test]
    fn parse_zapret2_rules_extracts_all_alt6_profiles() {
        let strategies = list_strategies(None);
        let alt6 = strategies
            .iter()
            .find(|s| s.name == "Flowseal: general (ALT6)")
            .expect("ALT6 preset");
        let raw = read_strategy_text(&alt6.id, None).expect("read ALT6");

        let cfg = parse_zapret2_rules(&raw);
        validate_config(&cfg).expect("parsed ALT6 ZapretConfig should pass validate_config");

        assert!(
            cfg.rules.len() >= 8,
            "expected >= 8 structured rules from ALT6, got {}",
            cfg.rules.len()
        );
        assert_eq!(cfg.rules.len(), 9, "ALT6 has 9 non-template profiles");
        assert!(cfg.nfqws_ports_tcp.contains("80,443"));
        assert!(cfg.nfqws_ports_udp.contains("443,19294-19344,50000-50100"));

        // Domain Quic
        assert_eq!(cfg.rules[0].protocol, "udp");
        assert_eq!(cfg.rules[0].ports, "443");
        assert_eq!(cfg.rules[0].hostlist_mode, "user_hostlist");
        assert_eq!(cfg.rules[0].hostlist_file, "list-general.txt");
        assert_eq!(cfg.rules[0].dpi_desync, "fake");
        assert_eq!(cfg.rules[0].repeats, Some(6));
        assert_eq!(cfg.rules[0].fake_quic, "quic_initial_www_google_com.bin");

        // Discord Voice
        assert_eq!(cfg.rules[1].protocol, "udp");
        assert_eq!(cfg.rules[1].ports, "19294-19344,50000-50100");
        assert_eq!(cfg.rules[1].filter_l7, "discord,stun");
        assert_eq!(cfg.rules[1].dpi_desync, "fake");
        assert_eq!(cfg.rules[1].fake_discord, "ACTIVE_DISCORD_UDP.bin");
        assert_eq!(cfg.rules[1].repeats, Some(6));

        // Discord Media
        assert_eq!(cfg.rules[2].protocol, "tcp");
        assert_eq!(cfg.rules[2].ports, "2053,2083,2087,2096,8443");
        assert_eq!(cfg.rules[2].hostlist_mode, "custom_domains");
        assert_eq!(cfg.rules[2].hostlist_domains, "discord.media");
        assert_eq!(cfg.rules[2].dpi_desync, "multisplit");
        assert_eq!(cfg.rules[2].split_pos, "1");
        assert_eq!(cfg.rules[2].split_seqovl, Some(681));
        assert_eq!(
            cfg.rules[2].split_seqovl_pattern,
            "tls_clienthello_www_google_com.bin"
        );

        // Youtube
        assert_eq!(cfg.rules[3].protocol, "tcp");
        assert_eq!(cfg.rules[3].ports, "443");
        assert_eq!(cfg.rules[3].hostlist_file, "list-google.txt");
        assert_eq!(cfg.rules[3].ip_id, "zero");
        assert_eq!(cfg.rules[3].split_seqovl, Some(681));

        // GameFilter TCP (cutoff -n3 -> "n3")
        assert_eq!(cfg.rules[7].protocol, "tcp");
        assert_eq!(cfg.rules[7].cutoff, "n3");
        assert_eq!(cfg.rules[7].dpi_desync, "multisplit");

        // GameFilter UDP (cutoff -n2 -> "n2", repeats 12)
        assert_eq!(cfg.rules[8].protocol, "udp");
        assert_eq!(cfg.rules[8].cutoff, "n2");
        assert_eq!(cfg.rules[8].dpi_desync, "fake");
        assert_eq!(cfg.rules[8].repeats, Some(12));
        assert_eq!(cfg.rules[8].fake_unknown_udp, "ACTIVE_GAME_UDP.bin");
    }

    #[test]
    fn parse_zapret2_rules_succeeds_for_all_embedded_presets() {
        let strategies: Vec<_> = list_strategies(None)
            .into_iter()
            .filter(|s| s.engine == "zapret2")
            .collect();
        assert!(!strategies.is_empty());
        for item in &strategies {
            let raw = read_strategy_text(&item.id, None).expect("read z2 preset");
            let cfg = parse_zapret2_rules(&raw);
            assert!(
                cfg.rules.len() >= 8,
                "expected >= 8 rules for {}, got {}",
                item.name,
                cfg.rules.len()
            );
            validate_config(&cfg)
                .unwrap_or_else(|e| panic!("validate_config failed for parsed {}: {e}", item.name));
        }
    }

    #[test]
    fn render_zapret2_custom_compiles_for_windows_and_linux() {
        let cfg = ZapretConfig {
            nfqws_ports_tcp: "80,443,2053,2083,2087,2096,8443".to_string(),
            nfqws_ports_udp: "443,19294-19344,50000-50100".to_string(),
            rules: vec![
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    filter_l7: "quic_initial".to_string(),
                    hostlist_mode: "user_hostlist".to_string(),
                    hostlist_file: "list-general.txt".to_string(),
                    hostlist_exclude: "list-exclude.txt".to_string(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "80,443".to_string(),
                    filter_l7: "tls_client_hello,http_req".to_string(),
                    hostlist_mode: "user_hostlist".to_string(),
                    hostlist_file: "list-general.txt".to_string(),
                    hostlist_exclude: "list-exclude.txt".to_string(),
                    dpi_desync: "fake,multisplit".to_string(),
                    split_pos: "1,midsld".to_string(),
                    split_seqovl: Some(681),
                    split_seqovl_pattern: "tls_clienthello_www_google_com.bin".to_string(),
                    fooling: "ts,badseq".to_string(),
                    repeats: Some(6),
                    ip_id: "zero".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    cutoff: "n3".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let rendered = render_zapret2_custom(&cfg).expect("render custom z2");
        assert!(is_zapret2_text(&rendered), "rendered text must be detected as Zapret 2");
        assert!(rendered.contains("--wf-tcp-out=80,443,2053,2083,2087,2096,8443"));
        assert!(rendered.contains("--wf-udp-out=443,19294-19344,50000-50100"));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%blobs.lua""#));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%zapret-lib.lua""#));
        assert!(rendered.contains(r#"--lua-init=@"%LUA%zapret-antidpi.lua""#));
        assert!(rendered.contains("--template=i"));
        assert!(rendered.contains("--template=h"));
        assert!(rendered.contains("--out-range=-n3"));

        let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
        let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
        let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");
        let win_args = compile_zapret2_args_with_options(
            &rendered,
            win_lua,
            win_lists,
            win_fake,
            true,
            &crate::types::GameSettings::default(),
        )
        .expect("Windows compile_zapret2_args_with_options must succeed");
        assert!(win_args.iter().any(|a| a.starts_with("--wf-tcp-out=")));
        assert!(win_args.iter().any(|a| a.starts_with("--lua-desync=fake:")));
        assert!(win_args.iter().any(|a| a.starts_with("--lua-desync=multisplit:")));

        let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
        let lin_lists = Path::new("/var/lib/zhub/lists");
        let lin_fake = Path::new("/var/lib/zhub/fake");
        let lin_args = compile_zapret2_args_with_options(
            &rendered,
            lin_lua,
            lin_lists,
            lin_fake,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("Linux compile_zapret2_args_with_options must succeed");
        assert!(lin_args.iter().all(|a| !a.starts_with("--wf-")));
        assert!(lin_args.iter().any(|a| a.starts_with("--lua-desync=multisplit:")));

        // Round-trip back through parse_zapret2_rules
        let reparsed = parse_zapret2_rules(&rendered);
        assert_eq!(reparsed.rules.len(), 2);
        assert_eq!(reparsed.rules[0].protocol, "udp");
        assert_eq!(reparsed.rules[0].repeats, Some(6));
        assert_eq!(reparsed.rules[1].protocol, "tcp");
        assert_eq!(reparsed.rules[1].dpi_desync, "fake,multisplit");
        assert_eq!(reparsed.rules[1].split_pos, "1,midsld");
        assert_eq!(reparsed.rules[1].split_seqovl, Some(681));
        assert_eq!(reparsed.rules[1].fooling, "ts,badseq");
        assert_eq!(reparsed.rules[1].cutoff, "n3");
    }

    #[test]
    fn slugify_strategy_name_handles_cyrillic_and_unicode() {
        assert_eq!(slugify_strategy_name("  My Strategy  ").unwrap(), "my-strategy");
        assert_eq!(
            slugify_strategy_name("Мой YouTube + Discord").unwrap(),
            "moy-youtube-discord"
        );
        assert_eq!(slugify_strategy_name("Кириллица 2026").unwrap(), "kirillitsa-2026");
        let fallback = slugify_strategy_name("🚀🔥").unwrap();
        assert!(fallback.starts_with("my-strategy-"));
        assert!(validate_strategy_slug(&fallback).is_ok());
        assert!(slugify_strategy_name("").is_err());
        assert!(slugify_strategy_name("../evil").is_err());
    }

    #[test]
    fn zapret2_strictly_bans_all_inline_lua_init_and_non_lua_files() {
        let lua_dir = Path::new("/var/lib/zhub/zapret2/lua");
        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");

        let inline_cases = [
            r#"--lua-init="x=1""#,
            r#"--lua-init="zero256=string.rep(string.char(0),256)""#,
            r#"--lua-init="os.execute('id')""#,
            "--lua-init",
            r#"--lua-init=@"%LUA%evil.txt""#,
        ];
        for bad in inline_cases {
            let err_win = compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, true)
                .expect_err(&format!("expected Security error (win) for {bad:?}"));
            assert!(
                matches!(err_win, ZhubError::Security(_)),
                "expected ZhubError::Security for {bad:?}, got {err_win:?}"
            );
            let err_lin = compile_zapret2_args(bad, lua_dir, lists_dir, fake_dir, false)
                .expect_err(&format!("expected Security error (linux) for {bad:?}"));
            assert!(
                matches!(err_lin, ZhubError::Security(_)),
                "expected ZhubError::Security for {bad:?}, got {err_lin:?}"
            );
        }

        // Valid @<file>.lua inside lua_dir succeeds
        let ok = compile_zapret2_args(
            r#"--lua-init=@"%LUA%blobs.lua" --lua-desync=multisplit"#,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
        )
        .expect("valid @blobs.lua must compile");
        assert_eq!(ok[0], "--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua");
    }

    #[test]
    fn compile_zapret2_plan_extracts_ports_strips_wf_and_normalizes_backslashes_on_linux() {
        let lua_dir = Path::new("/var/lib/zhub/zapret2/lua");
        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");

        let preset = r#"
--wf-tcp-out=80,443,2053,8443
--wf-udp-out=443,19294-19344,50000-50100
--wf-tcp-in=80,443
--wf-udp-in=443
--wf-tcp-empty=1
--wf-raw-part=@test
--lua-init=@"%LUA%sub\custom.lua"
--hostlist="%LISTS%sub\list-general.txt"
--ipset="%LISTS%sub\ipset-all.txt"
--blob=myfake:@"%BIN%sub\tls_fake.bin"
--filter-tcp=443
--lua-desync=multisplit:pos=1
"#;

        let plan = compile_zapret2_plan(
            preset,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("compile_zapret2_plan(linux) must succeed");

        assert!(plan.args.iter().all(|a| !a.starts_with("--wf-")));
        assert_eq!(plan.tcp_out_ports, vec!["80", "443", "2053", "8443"]);
        assert_eq!(
            plan.udp_out_ports,
            vec!["443", "19294-19344", "50000-50100"]
        );
        assert_eq!(plan.tcp_in_ports, vec!["80", "443"]);
        assert_eq!(plan.udp_in_ports, vec!["443"]);
        assert!(plan.queue_empty_tcp);

        // Windows backslashes in all path flags normalized to `/` on Linux
        assert!(plan
            .args
            .contains(&"--lua-init=@/var/lib/zhub/zapret2/lua/sub/custom.lua".to_string()));
        assert!(plan
            .args
            .contains(&"--hostlist=/var/lib/zhub/lists/sub/list-general.txt".to_string()));
        assert!(plan
            .args
            .contains(&"--ipset=/var/lib/zhub/lists/sub/ipset-all.txt".to_string()));
        assert!(plan
            .args
            .contains(&"--blob=myfake:@/var/lib/zhub/fake/sub/tls_fake.bin".to_string()));

        // Verify extracted plan feeds directly into LinuxFirewallSpec cleanly
        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            fwmark: crate::linux_fw::DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: plan.tcp_out_ports,
            udp_out_ports: plan.udp_out_ports,
            tcp_in_ports: plan.tcp_in_ports,
            udp_in_ports: plan.udp_in_ports,
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in: 2,
            queue_empty_tcp: plan.queue_empty_tcp,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: false,
        };
        let nft = crate::linux_fw::render_nftables_script(&fw_spec).expect("valid nft from plan");
        assert!(nft.contains("tcp dport { 80, 443, 2053, 8443 }"));
        assert!(nft.contains("udp dport { 443, 19294-19344, 50000-50100 }"));
        assert!(nft.contains("tcp flags & (syn | ack) == syn queue num 200 bypass"));

        // Fallback to --filter-tcp / --filter-udp when --wf-* omitted
        let filter_only = "--qnum=200 --fwmark=0x40000000 --filter-tcp=443,8443 --lua-desync=multisplit --new --filter-udp=443,50000-50100 --lua-desync=fake";
        let plan2 = compile_zapret2_plan(
            filter_only,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("filter-only preset compiles");
        assert_eq!(plan2.tcp_out_ports, vec!["443", "8443"]);
        assert_eq!(plan2.udp_out_ports, vec!["443", "50000-50100"]);
        assert_eq!(plan2.tcp_in_ports, vec!["443", "8443"]);
        assert!(plan2.udp_in_ports.is_empty());
        assert!(!plan2.queue_empty_tcp);

        // Fallback to default 80,443 TCP and 443 UDP when neither --wf-* nor --filter-tcp/--filter-udp present
        let minimal = "--filter-l7=tls --lua-desync=multisplit";
        let plan3 = compile_zapret2_plan(
            minimal,
            lua_dir,
            lists_dir,
            fake_dir,
            false,
            &crate::types::GameSettings::default(),
        )
        .expect("minimal preset compiles");
        assert_eq!(plan3.tcp_out_ports, vec!["80", "443"]);
        assert_eq!(plan3.udp_out_ports, vec!["443"]);
        assert_eq!(plan3.tcp_in_ports, vec!["80", "443"]);
    }

    #[test]
    fn compile_nfqws_args_builds_linux_v1_flags() {
        let cfg = ZapretConfig {
            rules: vec![
                ZapretRule {
                    protocol: "tcp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "hostlist_placeholder".to_string(),
                    hostlist_exclude: "zapret-hosts-user-exclude.txt".to_string(),
                    dpi_desync: "multisplit".to_string(),
                    split_pos: "2,sniext+1".to_string(),
                    fake_tls: "tls_clienthello_www_google_com.bin".to_string(),
                    ..Default::default()
                },
                ZapretRule {
                    protocol: "udp".to_string(),
                    ports: "443".to_string(),
                    hostlist_mode: "none".to_string(),
                    hostlist_exclude: String::new(),
                    dpi_desync: "fake".to_string(),
                    repeats: Some(6),
                    fake_quic: "quic_initial_www_google_com.bin".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let lists_dir = Path::new("/var/lib/zhub/lists");
        let fake_dir = Path::new("/var/lib/zhub/fake");
        let args = compile_nfqws_args(
            &cfg,
            lists_dir,
            fake_dir,
            crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            crate::linux_fw::DEFAULT_DESYNC_FWMARK,
        )
        .expect("compile_nfqws_args must succeed");

        assert_eq!(args[0], "--qnum=200");
        assert_eq!(args[1], "--dpi-desync-fwmark=0x40000000");
        assert!(args.iter().all(|a| !a.starts_with("--wf-")));
        assert!(args
            .iter()
            .any(|a| a == "--hostlist=/var/lib/zhub/lists/zapret-hosts-user.txt"));
        assert!(args
            .iter()
            .any(|a| a == "--hostlist-auto=/var/lib/zhub/lists/zapret-hosts-auto.txt"));
        assert!(args
            .iter()
            .any(|a| a == "--dpi-desync-fake-tls=/var/lib/zhub/fake/tls_clienthello_www_google_com.bin"));
        assert!(args.iter().any(|a| a == "--new"));
        assert!(args.iter().all(|a| !a.contains('\\')));

        assert!(compile_nfqws_args(&cfg, lists_dir, fake_dir, 200, 0).is_err());
    }

    #[test]
    fn shell_quote_opt_arg_quotes_spaces_and_special_chars() {
        assert_eq!(shell_quote_opt_arg("--filter-tcp=443"), "--filter-tcp=443");
        assert_eq!(
            shell_quote_opt_arg("--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua"),
            "--lua-init=@/var/lib/zhub/zapret2/lua/blobs.lua"
        );
        assert_eq!(
            shell_quote_opt_arg("--name=Domain Quic"),
            "\"--name=Domain Quic\""
        );
        assert_eq!(
            shell_quote_opt_arg("--name=Foo \"Bar\" $X"),
            "\"--name=Foo \\\"Bar\\\" \\$X\""
        );
        assert_eq!(shell_quote_opt_arg(""), "\"\"");
    }
}
