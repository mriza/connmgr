//! Lossless OpenSSH config Concrete Syntax Tree (CST) parser and serializer.

use std::collections::{BTreeSet, HashMap};

use crate::{ConfigError, ValidationError, validate_host_draft};

/// A port-forwarding rule (`LocalForward`, `RemoteForward`, or `DynamicForward`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForwardRule {
    /// Target specification (`[bind_addr:]port host:hostport` or `[bind_addr:]port`).
    pub bind_and_target: String,
}

/// Editable projection of an OpenSSH `Host` block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostDraft {
    pub patterns: Vec<String>,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
    pub identities_only: Option<bool>,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    pub forward_agent: Option<bool>,
    pub server_alive_interval: Option<u32>,
    pub server_alive_count_max: Option<u32>,
    pub connect_timeout: Option<u32>,
    pub compression: Option<bool>,
    pub local_forwards: Vec<ForwardRule>,
    pub remote_forwards: Vec<ForwardRule>,
    pub dynamic_forwards: Vec<ForwardRule>,
    pub custom_directives: Vec<(String, String)>,
}

/// Read-only view of a `Host` block inside an [`SshConfigDoc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntryView {
    pub index: usize,
    pub primary_alias: String,
    pub is_wildcard: bool,
    pub draft: HostDraft,
    pub raw_block: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TriviaLine {
    raw_content: String,
    line_ending: String,
}

impl TriviaLine {
    fn push_serialized(&self, out: &mut String) {
        out.push_str(&self.raw_content);
        out.push_str(&self.line_ending);
    }

    fn is_unindented(&self) -> bool {
        !self.raw_content.starts_with([' ', '\t'])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectiveLine {
    indent: String,
    keyword: String,
    separator: String,
    value_raw: String,
    trailing_trivia: String,
    line_ending: String,
}

impl DirectiveLine {
    fn push_serialized(&self, out: &mut String) {
        out.push_str(&self.indent);
        out.push_str(&self.keyword);
        out.push_str(&self.separator);
        out.push_str(&self.value_raw);
        out.push_str(&self.trailing_trivia);
        out.push_str(&self.line_ending);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockLine {
    Comment(TriviaLine),
    BlankLine(TriviaLine),
    Directive(DirectiveLine),
}

impl BlockLine {
    fn push_serialized(&self, out: &mut String) {
        match self {
            Self::Comment(line) | Self::BlankLine(line) => line.push_serialized(out),
            Self::Directive(line) => line.push_serialized(out),
        }
    }

    fn line_ending(&self) -> &str {
        match self {
            Self::Comment(line) | Self::BlankLine(line) => &line.line_ending,
            Self::Directive(line) => &line.line_ending,
        }
    }

    fn ensure_line_ending(&mut self, default_eol: &str) {
        match self {
            Self::Comment(line) | Self::BlankLine(line) => {
                if line.line_ending.is_empty() {
                    line.line_ending = default_eol.to_owned();
                }
            }
            Self::Directive(line) => {
                if line.line_ending.is_empty() {
                    line.line_ending = default_eol.to_owned();
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostBlockData {
    header: DirectiveLine,
    lines: Vec<BlockLine>,
}

impl HostBlockData {
    fn serialize(&self) -> String {
        let mut out = String::new();
        self.push_serialized(&mut out);
        out
    }

    fn push_serialized(&self, out: &mut String) {
        self.header.push_serialized(out);
        for line in &self.lines {
            line.push_serialized(out);
        }
    }

    fn to_draft(&self) -> HostDraft {
        let mut draft = HostDraft {
            patterns: split_ssh_tokens(&self.header.value_raw),
            ..Default::default()
        };

        for line in &self.lines {
            let BlockLine::Directive(directive) = line else {
                continue;
            };
            let kw_lower = directive.keyword.to_ascii_lowercase();
            match kw_lower.as_str() {
                "hostname" => {
                    if draft.hostname.is_none() {
                        draft.hostname = Some(unquote_single(&directive.value_raw));
                    }
                }
                "user" => {
                    if draft.user.is_none() {
                        draft.user = Some(unquote_single(&directive.value_raw));
                    }
                }
                "port" => {
                    if draft.port.is_none()
                        && let Ok(port) = directive.value_raw.trim().parse::<u16>()
                        && port >= 1
                    {
                        draft.port = Some(port);
                    }
                }
                "identityfile" => {
                    draft
                        .identity_files
                        .push(unquote_single(&directive.value_raw));
                }
                "identitiesonly" => {
                    if draft.identities_only.is_none() {
                        draft.identities_only = parse_ssh_bool(&directive.value_raw);
                    }
                }
                "proxyjump" => {
                    if draft.proxy_jump.is_none() {
                        draft.proxy_jump = Some(directive.value_raw.clone());
                    }
                }
                "proxycommand" => {
                    if draft.proxy_command.is_none() {
                        draft.proxy_command = Some(directive.value_raw.clone());
                    }
                }
                "forwardagent" => {
                    if draft.forward_agent.is_none() {
                        draft.forward_agent = parse_ssh_bool(&directive.value_raw);
                    }
                }
                "serveraliveinterval" => {
                    if draft.server_alive_interval.is_none() {
                        draft.server_alive_interval =
                            directive.value_raw.trim().parse::<u32>().ok();
                    }
                }
                "serveralivecountmax" => {
                    if draft.server_alive_count_max.is_none() {
                        draft.server_alive_count_max =
                            directive.value_raw.trim().parse::<u32>().ok();
                    }
                }
                "connecttimeout" => {
                    if draft.connect_timeout.is_none() {
                        draft.connect_timeout = directive.value_raw.trim().parse::<u32>().ok();
                    }
                }
                "compression" => {
                    if draft.compression.is_none() {
                        draft.compression = parse_ssh_bool(&directive.value_raw);
                    }
                }
                "localforward" => {
                    draft.local_forwards.push(ForwardRule {
                        bind_and_target: directive.value_raw.clone(),
                    });
                }
                "remoteforward" => {
                    draft.remote_forwards.push(ForwardRule {
                        bind_and_target: directive.value_raw.clone(),
                    });
                }
                "dynamicforward" => {
                    draft.dynamic_forwards.push(ForwardRule {
                        bind_and_target: directive.value_raw.clone(),
                    });
                }
                "include" => {
                    // Preserved verbatim in CST without exposing as editable custom directive.
                }
                _ => {
                    draft
                        .custom_directives
                        .push((directive.keyword.clone(), directive.value_raw.clone()));
                }
            }
        }

        draft
    }

    fn apply_draft(&mut self, draft: &HostDraft, doc_eol: &str) {
        let block_eol = self.detect_eol(doc_eol);
        let default_indent = self.detect_indent();

        if split_ssh_tokens(&self.header.value_raw) != draft.patterns {
            self.header.value_raw = format_patterns(&draft.patterns);
        }

        self.sync_single_string(
            "HostName",
            draft.hostname.as_deref(),
            true,
            &default_indent,
            &block_eol,
        );
        self.sync_single_string(
            "User",
            draft.user.as_deref(),
            true,
            &default_indent,
            &block_eol,
        );
        self.sync_single_port(draft.port, &default_indent, &block_eol);

        let id_values: Vec<String> = draft
            .identity_files
            .iter()
            .map(|p| quote_if_whitespace(p))
            .collect();
        self.sync_multi_directive(
            "IdentityFile",
            &id_values,
            true,
            &default_indent,
            &block_eol,
        );

        self.sync_single_bool(
            "IdentitiesOnly",
            draft.identities_only,
            &default_indent,
            &block_eol,
        );
        self.sync_single_string(
            "ProxyJump",
            draft.proxy_jump.as_deref(),
            false,
            &default_indent,
            &block_eol,
        );
        self.sync_single_string(
            "ProxyCommand",
            draft.proxy_command.as_deref(),
            false,
            &default_indent,
            &block_eol,
        );
        self.sync_single_bool(
            "ForwardAgent",
            draft.forward_agent,
            &default_indent,
            &block_eol,
        );
        self.sync_single_u32(
            "ServerAliveInterval",
            draft.server_alive_interval,
            &default_indent,
            &block_eol,
        );
        self.sync_single_u32(
            "ServerAliveCountMax",
            draft.server_alive_count_max,
            &default_indent,
            &block_eol,
        );
        self.sync_single_u32(
            "ConnectTimeout",
            draft.connect_timeout,
            &default_indent,
            &block_eol,
        );
        self.sync_single_bool(
            "Compression",
            draft.compression,
            &default_indent,
            &block_eol,
        );

        let local_vals: Vec<String> = draft
            .local_forwards
            .iter()
            .map(|r| r.bind_and_target.clone())
            .collect();
        self.sync_multi_directive(
            "LocalForward",
            &local_vals,
            false,
            &default_indent,
            &block_eol,
        );

        let remote_vals: Vec<String> = draft
            .remote_forwards
            .iter()
            .map(|r| r.bind_and_target.clone())
            .collect();
        self.sync_multi_directive(
            "RemoteForward",
            &remote_vals,
            false,
            &default_indent,
            &block_eol,
        );

        let dyn_vals: Vec<String> = draft
            .dynamic_forwards
            .iter()
            .map(|r| r.bind_and_target.clone())
            .collect();
        self.sync_multi_directive(
            "DynamicForward",
            &dyn_vals,
            false,
            &default_indent,
            &block_eol,
        );

        self.sync_custom_directives(&draft.custom_directives, &default_indent, &block_eol);
    }

    fn from_draft(draft: &HostDraft, eol: &str) -> Self {
        let mut block = Self {
            header: DirectiveLine {
                indent: String::new(),
                keyword: "Host".to_owned(),
                separator: " ".to_owned(),
                value_raw: format_patterns(&draft.patterns),
                trailing_trivia: String::new(),
                line_ending: eol.to_owned(),
            },
            lines: Vec::new(),
        };
        block.apply_draft(draft, eol);
        block
    }

    fn detect_eol(&self, fallback: &str) -> String {
        if !self.header.line_ending.is_empty() {
            return self.header.line_ending.clone();
        }
        for line in &self.lines {
            let eol = line.line_ending();
            if !eol.is_empty() {
                return eol.to_owned();
            }
        }
        fallback.to_owned()
    }

    fn detect_indent(&self) -> String {
        for line in &self.lines {
            if let BlockLine::Directive(d) = line
                && !d.indent.is_empty()
            {
                return d.indent.clone();
            }
        }
        "  ".to_owned()
    }

    fn matching_directive_indices(&self, canonical_kw: &str) -> Vec<usize> {
        self.lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| match line {
                BlockLine::Directive(d) if d.keyword.eq_ignore_ascii_case(canonical_kw) => {
                    Some(idx)
                }
                _ => None,
            })
            .collect()
    }

    fn non_include_directive_insert_pos(&self) -> usize {
        let limit = self
            .lines
            .iter()
            .position(
                |l| matches!(l, BlockLine::Directive(d) if d.keyword.eq_ignore_ascii_case("include")),
            )
            .unwrap_or(self.lines.len());
        self.lines[..limit]
            .iter()
            .rposition(|l| matches!(l, BlockLine::Directive(_)))
            .map(|p| p + 1)
            .unwrap_or(limit)
    }

    fn insert_directive_after_last(&mut self, directive: DirectiveLine, eol: &str) {
        if self.lines.is_empty() && self.header.line_ending.is_empty() {
            self.header.line_ending = eol.to_owned();
        }
        let insert_pos = self.non_include_directive_insert_pos();

        if insert_pos > 0 {
            self.lines[insert_pos - 1].ensure_line_ending(eol);
        }
        self.lines
            .insert(insert_pos, BlockLine::Directive(directive));
    }

    fn insert_directive_at(&mut self, pos: usize, directive: DirectiveLine, eol: &str) {
        if pos > 0 && pos <= self.lines.len() {
            self.lines[pos - 1].ensure_line_ending(eol);
        } else if pos == 0 && self.header.line_ending.is_empty() {
            self.header.line_ending = eol.to_owned();
        }
        self.lines.insert(pos, BlockLine::Directive(directive));
    }

    fn remove_indices_descending(&mut self, indices: &[usize]) {
        for &idx in indices.iter().rev() {
            self.lines.remove(idx);
        }
    }

    fn sync_single_string(
        &mut self,
        canonical_kw: &str,
        value: Option<&str>,
        allow_unquote_compare: bool,
        default_indent: &str,
        eol: &str,
    ) {
        let formatted = value.map(|v| {
            if allow_unquote_compare {
                quote_if_whitespace(v)
            } else {
                v.to_owned()
            }
        });
        self.sync_single_directive(
            canonical_kw,
            formatted.as_deref(),
            |existing_raw| match value {
                Some(v) if allow_unquote_compare => unquote_single(existing_raw) == v,
                Some(_) => Some(existing_raw) == formatted.as_deref(),
                None => false,
            },
            default_indent,
            eol,
        );
    }

    fn sync_single_port(&mut self, port: Option<u16>, default_indent: &str, eol: &str) {
        let text = port.map(|p| p.to_string());
        self.sync_single_directive(
            "Port",
            text.as_deref(),
            |existing_raw| existing_raw.trim().parse::<u16>().ok() == port,
            default_indent,
            eol,
        );
    }

    fn sync_single_bool(
        &mut self,
        canonical_kw: &str,
        value: Option<bool>,
        default_indent: &str,
        eol: &str,
    ) {
        let text = value.map(|b| if b { "yes" } else { "no" });
        self.sync_single_directive(
            canonical_kw,
            text,
            |existing_raw| parse_ssh_bool(existing_raw) == value,
            default_indent,
            eol,
        );
    }

    fn sync_single_u32(
        &mut self,
        canonical_kw: &str,
        value: Option<u32>,
        default_indent: &str,
        eol: &str,
    ) {
        let text = value.map(|n| n.to_string());
        self.sync_single_directive(
            canonical_kw,
            text.as_deref(),
            |existing_raw| existing_raw.trim().parse::<u32>().ok() == value,
            default_indent,
            eol,
        );
    }

    fn sync_single_directive<F>(
        &mut self,
        canonical_kw: &str,
        formatted_value: Option<&str>,
        is_unchanged: F,
        default_indent: &str,
        eol: &str,
    ) where
        F: Fn(&str) -> bool,
    {
        let matches = self.matching_directive_indices(canonical_kw);
        match formatted_value {
            Some(new_val) => {
                if let Some(&first_idx) = matches.first() {
                    let unchanged = match &self.lines[first_idx] {
                        BlockLine::Directive(d) => is_unchanged(&d.value_raw),
                        _ => false,
                    };
                    if !unchanged {
                        if let BlockLine::Directive(d) = &mut self.lines[first_idx] {
                            d.value_raw = new_val.to_owned();
                        }
                        if matches.len() > 1 {
                            self.remove_indices_descending(&matches[1..]);
                        }
                    }
                } else {
                    self.insert_directive_after_last(
                        DirectiveLine {
                            indent: default_indent.to_owned(),
                            keyword: canonical_kw.to_owned(),
                            separator: " ".to_owned(),
                            value_raw: new_val.to_owned(),
                            trailing_trivia: String::new(),
                            line_ending: eol.to_owned(),
                        },
                        eol,
                    );
                }
            }
            None => {
                if !matches.is_empty() {
                    self.remove_indices_descending(&matches);
                }
            }
        }
    }

    fn sync_multi_directive(
        &mut self,
        canonical_kw: &str,
        values: &[String],
        allow_unquote_compare: bool,
        default_indent: &str,
        eol: &str,
    ) {
        let matches = self.matching_directive_indices(canonical_kw);
        let shared = matches.len().min(values.len());
        for i in 0..shared {
            let idx = matches[i];
            if let BlockLine::Directive(d) = &mut self.lines[idx] {
                let unchanged = if allow_unquote_compare {
                    quote_if_whitespace(&unquote_single(&d.value_raw)) == values[i]
                } else {
                    d.value_raw == values[i]
                };
                if !unchanged {
                    d.value_raw = values[i].clone();
                }
            }
        }
        if values.len() > matches.len() {
            let base_pos = matches
                .last()
                .map(|last| last + 1)
                .unwrap_or_else(|| self.non_include_directive_insert_pos());
            for (offset, val) in values[matches.len()..].iter().enumerate() {
                self.insert_directive_at(
                    base_pos + offset,
                    DirectiveLine {
                        indent: default_indent.to_owned(),
                        keyword: canonical_kw.to_owned(),
                        separator: " ".to_owned(),
                        value_raw: val.clone(),
                        trailing_trivia: String::new(),
                        line_ending: eol.to_owned(),
                    },
                    eol,
                );
            }
        } else if matches.len() > values.len() {
            self.remove_indices_descending(&matches[values.len()..]);
        }
    }

    fn sync_custom_directives(
        &mut self,
        custom: &[(String, String)],
        default_indent: &str,
        eol: &str,
    ) {
        let custom_indices: Vec<usize> = self
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| match line {
                BlockLine::Directive(d) if is_custom_directive_keyword(&d.keyword) => Some(idx),
                _ => None,
            })
            .collect();

        let mut matched_existing = vec![false; custom_indices.len()];
        let mut matched_new = vec![false; custom.len()];

        // Pass 1: exact (case-insensitive key, exact value) match so untouched directives stay byte-identical.
        for (new_idx, (new_key, new_val)) in custom.iter().enumerate() {
            for (pos, &line_idx) in custom_indices.iter().enumerate() {
                if matched_existing[pos] {
                    continue;
                }
                if let BlockLine::Directive(d) = &self.lines[line_idx]
                    && d.keyword.eq_ignore_ascii_case(new_key)
                    && d.value_raw == *new_val
                {
                    matched_existing[pos] = true;
                    matched_new[new_idx] = true;
                    break;
                }
            }
        }

        // Pass 2: same key with modified value -> update value in place preserving indent, separator, and trivia.
        for (new_idx, (new_key, new_val)) in custom.iter().enumerate() {
            if matched_new[new_idx] {
                continue;
            }
            for (pos, &line_idx) in custom_indices.iter().enumerate() {
                if matched_existing[pos] {
                    continue;
                }
                if let BlockLine::Directive(d) = &mut self.lines[line_idx]
                    && d.keyword.eq_ignore_ascii_case(new_key)
                {
                    d.value_raw = new_val.clone();
                    matched_existing[pos] = true;
                    matched_new[new_idx] = true;
                    break;
                }
            }
        }

        // Remove unmatched existing custom directives in descending index order.
        let to_remove: Vec<usize> = custom_indices
            .iter()
            .enumerate()
            .filter_map(|(pos, &line_idx)| (!matched_existing[pos]).then_some(line_idx))
            .collect();
        if !to_remove.is_empty() {
            self.remove_indices_descending(&to_remove);
        }

        // Insert newly added custom directives after the last directive in the block.
        for (new_idx, (new_key, new_val)) in custom.iter().enumerate() {
            if matched_new[new_idx] {
                continue;
            }
            self.insert_directive_after_last(
                DirectiveLine {
                    indent: default_indent.to_owned(),
                    keyword: new_key.clone(),
                    separator: " ".to_owned(),
                    value_raw: new_val.clone(),
                    trailing_trivia: String::new(),
                    line_ending: eol.to_owned(),
                },
                eol,
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DocNode {
    Comment(TriviaLine),
    BlankLine(TriviaLine),
    IncludeDirective(DirectiveLine),
    GlobalDirective(DirectiveLine),
    MatchBlock(Vec<BlockLine>),
    HostBlock(HostBlockData),
}

impl DocNode {
    fn push_serialized(&self, out: &mut String) {
        match self {
            Self::Comment(line) | Self::BlankLine(line) => line.push_serialized(out),
            Self::IncludeDirective(line) | Self::GlobalDirective(line) => line.push_serialized(out),
            Self::MatchBlock(lines) => {
                for line in lines {
                    line.push_serialized(out);
                }
            }
            Self::HostBlock(block) => block.push_serialized(out),
        }
    }

    fn ensure_trailing_eol(&mut self, default_eol: &str) {
        match self {
            Self::Comment(line) | Self::BlankLine(line) => {
                if line.line_ending.is_empty() {
                    line.line_ending = default_eol.to_owned();
                }
            }
            Self::IncludeDirective(line) | Self::GlobalDirective(line) => {
                if line.line_ending.is_empty() {
                    line.line_ending = default_eol.to_owned();
                }
            }
            Self::MatchBlock(lines) => {
                if let Some(last) = lines.last_mut() {
                    last.ensure_line_ending(default_eol);
                }
            }
            Self::HostBlock(block) => {
                if let Some(last) = block.lines.last_mut() {
                    last.ensure_line_ending(default_eol);
                } else if block.header.line_ending.is_empty() {
                    block.header.line_ending = default_eol.to_owned();
                }
            }
        }
    }
}

/// Lossless Concrete Syntax Tree representing an OpenSSH configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshConfigDoc {
    nodes: Vec<DocNode>,
}

enum ActiveBlock {
    Host(HostBlockData),
    Match(Vec<BlockLine>),
}

impl SshConfigDoc {
    /// Parses an OpenSSH config file into a lossless CST.
    pub fn parse(input: &str) -> Self {
        let mut nodes = Vec::new();
        let mut active: Option<ActiveBlock> = None;

        for (content, eol) in split_lines_preserving_endings(input) {
            let parsed = parse_block_line(content, eol);
            match parsed {
                BlockLine::Directive(directive)
                    if directive.keyword.eq_ignore_ascii_case("host") =>
                {
                    flush_active_block(active.take(), &mut nodes);
                    active = Some(ActiveBlock::Host(HostBlockData {
                        header: directive,
                        lines: Vec::new(),
                    }));
                }
                BlockLine::Directive(directive)
                    if directive.keyword.eq_ignore_ascii_case("match") =>
                {
                    flush_active_block(active.take(), &mut nodes);
                    active = Some(ActiveBlock::Match(vec![BlockLine::Directive(directive)]));
                }
                BlockLine::Directive(directive)
                    if directive.keyword.eq_ignore_ascii_case("include")
                        && directive.indent.is_empty() =>
                {
                    flush_active_block(active.take(), &mut nodes);
                    nodes.push(DocNode::IncludeDirective(directive));
                }
                line => match &mut active {
                    Some(ActiveBlock::Host(block)) => block.lines.push(line),
                    Some(ActiveBlock::Match(lines)) => lines.push(line),
                    None => match line {
                        BlockLine::Comment(c) => nodes.push(DocNode::Comment(c)),
                        BlockLine::BlankLine(b) => nodes.push(DocNode::BlankLine(b)),
                        BlockLine::Directive(d) => {
                            if d.keyword.eq_ignore_ascii_case("include") {
                                nodes.push(DocNode::IncludeDirective(d));
                            } else {
                                nodes.push(DocNode::GlobalDirective(d));
                            }
                        }
                    },
                },
            }
        }

        flush_active_block(active.take(), &mut nodes);
        Self { nodes }
    }

    /// Serializes the CST back into an OpenSSH config string.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for node in &self.nodes {
            node.push_serialized(&mut out);
        }
        out
    }

    /// Returns views of all `Host` blocks in document order.
    pub fn hosts(&self) -> Vec<HostEntryView> {
        let mut views = Vec::new();
        let mut host_idx = 0usize;
        for node in &self.nodes {
            if let DocNode::HostBlock(block) = node {
                let draft = block.to_draft();
                let primary_alias = draft.patterns.first().cloned().unwrap_or_default();
                let is_wildcard = draft
                    .patterns
                    .iter()
                    .any(|p| p.contains('*') || p.contains('?'));
                views.push(HostEntryView {
                    index: host_idx,
                    primary_alias,
                    is_wildcard,
                    draft,
                    raw_block: block.serialize(),
                });
                host_idx += 1;
            }
        }
        views
    }

    /// Returns sorted list of `Host` patterns that appear in more than one `Host` block.
    pub fn duplicate_aliases(&self) -> Vec<String> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for node in &self.nodes {
            if let DocNode::HostBlock(block) = node {
                let unique_in_block: BTreeSet<String> = split_ssh_tokens(&block.header.value_raw)
                    .into_iter()
                    .collect();
                for alias in unique_in_block {
                    *counts.entry(alias).or_insert(0) += 1;
                }
            }
        }

        let mut duplicates: Vec<String> = counts
            .into_iter()
            .filter_map(|(alias, count)| if count > 1 { Some(alias) } else { None })
            .collect();
        duplicates.sort();
        duplicates
    }

    /// Validates `draft` and inserts or updates a `Host` block, returning its host index.
    pub fn upsert_host(
        &mut self,
        original_index: Option<usize>,
        draft: &HostDraft,
    ) -> Result<usize, Vec<ValidationError>> {
        validate_host_draft(draft)?;
        let doc_eol = self.detect_doc_eol();

        if let Some(target_host_idx) = original_index
            && let Some(node_idx) = self.node_index_for_host(target_host_idx)
        {
            if let DocNode::HostBlock(block) = &mut self.nodes[node_idx] {
                block.apply_draft(draft, &doc_eol);
            }
            return Ok(target_host_idx);
        }

        let new_host_idx = self.host_count();
        if let Some(last) = self.nodes.last_mut() {
            last.ensure_trailing_eol(&doc_eol);
            if !matches!(last, DocNode::BlankLine(_)) {
                self.nodes.push(DocNode::BlankLine(TriviaLine {
                    raw_content: String::new(),
                    line_ending: doc_eol.clone(),
                }));
            }
        }
        self.nodes
            .push(DocNode::HostBlock(HostBlockData::from_draft(
                draft, &doc_eol,
            )));
        Ok(new_host_idx)
    }

    /// Deletes the `Host` block at `index`.
    pub fn delete_host(&mut self, index: usize) -> Result<(), ConfigError> {
        let Some(node_idx) = self.node_index_for_host(index) else {
            return Err(ConfigError::HostIndexOutOfBounds(index));
        };
        self.nodes.remove(node_idx);

        // Collapse an extra blank line only if deletion left consecutive blank lines.
        if node_idx < self.nodes.len()
            && matches!(self.nodes[node_idx], DocNode::BlankLine(_))
            && (node_idx == 0 || matches!(self.nodes[node_idx - 1], DocNode::BlankLine(_)))
        {
            self.nodes.remove(node_idx);
        } else if node_idx > 0
            && node_idx == self.nodes.len()
            && matches!(self.nodes[node_idx - 1], DocNode::BlankLine(_))
        {
            self.nodes.remove(node_idx - 1);
        }
        Ok(())
    }

    fn host_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n, DocNode::HostBlock(_)))
            .count()
    }

    fn node_index_for_host(&self, host_index: usize) -> Option<usize> {
        let mut seen = 0usize;
        for (idx, node) in self.nodes.iter().enumerate() {
            if matches!(node, DocNode::HostBlock(_)) {
                if seen == host_index {
                    return Some(idx);
                }
                seen += 1;
            }
        }
        None
    }

    fn detect_doc_eol(&self) -> String {
        for node in &self.nodes {
            let eol = match node {
                DocNode::Comment(l) | DocNode::BlankLine(l) => l.line_ending.as_str(),
                DocNode::IncludeDirective(d) | DocNode::GlobalDirective(d) => {
                    d.line_ending.as_str()
                }
                DocNode::MatchBlock(lines) => lines
                    .iter()
                    .map(|l| l.line_ending())
                    .find(|e| !e.is_empty())
                    .unwrap_or(""),
                DocNode::HostBlock(b) => {
                    if !b.header.line_ending.is_empty() {
                        b.header.line_ending.as_str()
                    } else {
                        b.lines
                            .iter()
                            .map(|l| l.line_ending())
                            .find(|e| !e.is_empty())
                            .unwrap_or("")
                    }
                }
            };
            if !eol.is_empty() {
                return eol.to_owned();
            }
        }
        "\n".to_owned()
    }
}

fn flush_active_block(active: Option<ActiveBlock>, nodes: &mut Vec<DocNode>) {
    let Some(block) = active else {
        return;
    };

    let mut trailing = Vec::new();
    match block {
        ActiveBlock::Host(mut host) => {
            pop_trailing_interblock_trivia(&mut host.lines, &mut trailing);
            nodes.push(DocNode::HostBlock(host));
        }
        ActiveBlock::Match(mut lines) => {
            pop_trailing_interblock_trivia(&mut lines, &mut trailing);
            nodes.push(DocNode::MatchBlock(lines));
        }
    }

    for item in trailing.into_iter().rev() {
        match item {
            BlockLine::Comment(c) => nodes.push(DocNode::Comment(c)),
            BlockLine::BlankLine(b) => nodes.push(DocNode::BlankLine(b)),
            BlockLine::Directive(_) => unreachable!("only trivia is popped"),
        }
    }
}

fn pop_trailing_interblock_trivia(lines: &mut Vec<BlockLine>, popped_rev: &mut Vec<BlockLine>) {
    while let Some(last) = lines.last() {
        let should_pop = match last {
            BlockLine::BlankLine(_) => true,
            BlockLine::Comment(c) => c.is_unindented(),
            BlockLine::Directive(_) => false,
        };
        if !should_pop {
            break;
        }
        if let Some(item) = lines.pop() {
            popped_rev.push(item);
        }
    }
}

fn split_lines_preserving_endings(input: &str) -> Vec<(&str, &str)> {
    if input.is_empty() {
        return Vec::new();
    }
    let bytes = input.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            let eol_start = end;
            let eol_end = i + 1;
            lines.push((&input[start..end], &input[eol_start..eol_end]));
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        lines.push((&input[start..], ""));
    }
    lines
}

fn parse_block_line(content: &str, eol: &str) -> BlockLine {
    let indent_len = content
        .char_indices()
        .take_while(|(_, c)| *c == ' ' || *c == '\t')
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    let indent = &content[..indent_len];
    let rest = &content[indent_len..];

    if rest.is_empty() {
        return BlockLine::BlankLine(TriviaLine {
            raw_content: content.to_owned(),
            line_ending: eol.to_owned(),
        });
    }
    if rest.starts_with('#') {
        return BlockLine::Comment(TriviaLine {
            raw_content: content.to_owned(),
            line_ending: eol.to_owned(),
        });
    }

    let kw_end = rest
        .char_indices()
        .take_while(|(_, c)| !c.is_whitespace() && *c != '=')
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    let keyword = &rest[..kw_end];
    let after_kw = &rest[kw_end..];

    let s1_len = after_kw
        .char_indices()
        .take_while(|(_, c)| *c == ' ' || *c == '\t')
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);

    let sep_end = if after_kw[s1_len..].starts_with('=') {
        let after_eq = &after_kw[s1_len + 1..];
        let s2_len = after_eq
            .char_indices()
            .take_while(|(_, c)| *c == ' ' || *c == '\t')
            .map(|(i, c)| i + c.len_utf8())
            .last()
            .unwrap_or(0);
        s1_len + 1 + s2_len
    } else {
        s1_len
    };

    let separator = &after_kw[..sep_end];
    let val_and_trivia = &after_kw[sep_end..];
    let (value_raw, trailing_trivia) = split_inline_comment(val_and_trivia);

    BlockLine::Directive(DirectiveLine {
        indent: indent.to_owned(),
        keyword: keyword.to_owned(),
        separator: separator.to_owned(),
        value_raw: value_raw.to_owned(),
        trailing_trivia: trailing_trivia.to_owned(),
        line_ending: eol.to_owned(),
    })
}

fn split_inline_comment(s: &str) -> (&str, &str) {
    let mut in_quotes = false;
    let mut prev_ws = true;
    for (idx, ch) in s.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes && prev_ws {
            let before = &s[..idx];
            let trimmed_len = before.trim_end_matches([' ', '\t']).len();
            return (&s[..trimmed_len], &s[trimmed_len..]);
        }
        prev_ws = ch == ' ' || ch == '\t';
    }
    let trimmed_len = s.trim_end_matches([' ', '\t']).len();
    (&s[..trimmed_len], &s[trimmed_len..])
}

fn split_ssh_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;

    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

fn format_patterns(patterns: &[String]) -> String {
    patterns
        .iter()
        .map(|p| quote_if_whitespace(p))
        .collect::<Vec<_>>()
        .join(" ")
}

fn unquote_single(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.contains('"') {
            return inner.to_owned();
        }
    }
    trimmed.to_owned()
}

fn quote_if_whitespace(val: &str) -> String {
    if val.chars().any(char::is_whitespace) {
        format!("\"{val}\"")
    } else {
        val.to_owned()
    }
}

fn parse_ssh_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

fn is_custom_directive_keyword(keyword: &str) -> bool {
    !crate::validate::is_reserved_custom_directive_key(keyword)
}
