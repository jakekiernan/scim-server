use crate::error::{AppError, AppResult, ScimType};

#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
    Present {
        path: AttrPath,
    },
    Compare {
        path: AttrPath,
        op: CompareOp,
        value: FilterValue,
    },
    ValuePath {
        path: AttrPath,
        filter: Box<Filter>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrPath {
    pub segments: Vec<String>,
}

impl AttrPath {
    pub fn as_dotted(&self) -> String {
        self.segments.join(".")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FilterValue {
    String(String),
    Bool(bool),
    Number(f64),
    Null,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Dot,
    Ident(String),
    String(String),
    Number(f64),
    Bool(bool),
    Null,
}

pub fn parse_filter(input: &str, max_len: usize) -> AppResult<Filter> {
    if input.len() > max_len {
        return Err(AppError::bad_request(
            ScimType::InvalidFilter,
            "Filter expression is too long",
        ));
    }
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let filter = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return Err(invalid("Unexpected trailing input in filter"));
    }
    Ok(filter)
}

fn tokenize(input: &str) -> AppResult<Vec<Token>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < chars.len() {
        match chars[i] {
            c if c.is_whitespace() => i += 1,
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            ']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            '.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            '"' => {
                i += 1;
                let mut value = String::new();
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        '\\' => {
                            i += 1;
                            if i >= chars.len() {
                                return Err(invalid("Unterminated escape in filter string"));
                            }
                            value.push(chars[i]);
                            i += 1;
                        }
                        c => {
                            value.push(c);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err(invalid("Unterminated string in filter"));
                }
                tokens.push(Token::String(value));
            }
            c if c.is_ascii_digit()
                || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) =>
            {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                let number = raw
                    .parse::<f64>()
                    .map_err(|_| invalid("Invalid number in filter"))?;
                tokens.push(Token::Number(number));
            }
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < chars.len() && is_ident_continue(chars[i]) {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                match ident.to_ascii_lowercase().as_str() {
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    "null" => tokens.push(Token::Null),
                    _ => tokens.push(Token::Ident(ident)),
                }
            }
            _ => return Err(invalid("Invalid character in filter")),
        }
    }
    Ok(tokens)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$' | ':')
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn parse_or(&mut self) -> AppResult<Filter> {
        let mut left = self.parse_and()?;
        while self.consume_keyword("or") {
            let right = self.parse_and()?;
            left = Filter::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> AppResult<Filter> {
        let mut left = self.parse_not()?;
        while self.consume_keyword("and") {
            let right = self.parse_not()?;
            left = Filter::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> AppResult<Filter> {
        if self.consume_keyword("not") {
            self.enter()?;
            let inner = if self.consume(&Token::LParen) {
                let filter = self.parse_or()?;
                self.expect(Token::RParen)?;
                filter
            } else {
                self.parse_not()?
            };
            self.depth -= 1;
            Ok(Filter::Not(Box::new(inner)))
        } else {
            self.parse_atom()
        }
    }

    fn parse_atom(&mut self) -> AppResult<Filter> {
        if self.consume(&Token::LParen) {
            self.enter()?;
            let filter = self.parse_or()?;
            self.expect(Token::RParen)?;
            self.depth -= 1;
            return Ok(filter);
        }

        let path = self.parse_path()?;
        if self.consume(&Token::LBracket) {
            self.enter()?;
            let inner = self.parse_or()?;
            self.expect(Token::RBracket)?;
            self.depth -= 1;
            return Ok(Filter::ValuePath {
                path,
                filter: Box::new(inner),
            });
        }

        if self.consume_keyword("pr") {
            return Ok(Filter::Present { path });
        }

        let op = self.parse_compare_op()?;
        let value = self.parse_value()?;
        Ok(Filter::Compare { path, op, value })
    }

    fn parse_path(&mut self) -> AppResult<AttrPath> {
        let mut segments = vec![self.expect_ident()?];
        while self.consume(&Token::Dot) {
            segments.push(self.expect_ident()?);
        }
        Ok(AttrPath { segments })
    }

    fn parse_compare_op(&mut self) -> AppResult<CompareOp> {
        let ident = self.expect_ident()?;
        match ident.to_ascii_lowercase().as_str() {
            "eq" => Ok(CompareOp::Eq),
            "ne" => Ok(CompareOp::Ne),
            "co" => Ok(CompareOp::Co),
            "sw" => Ok(CompareOp::Sw),
            "ew" => Ok(CompareOp::Ew),
            "gt" => Ok(CompareOp::Gt),
            "ge" => Ok(CompareOp::Ge),
            "lt" => Ok(CompareOp::Lt),
            "le" => Ok(CompareOp::Le),
            _ => Err(invalid("Unsupported filter operator")),
        }
    }

    fn parse_value(&mut self) -> AppResult<FilterValue> {
        match self.peek() {
            Some(Token::String(value)) => {
                let value = value.clone();
                self.pos += 1;
                Ok(FilterValue::String(value))
            }
            Some(Token::Bool(value)) => {
                let value = *value;
                self.pos += 1;
                Ok(FilterValue::Bool(value))
            }
            Some(Token::Number(value)) => {
                let value = *value;
                self.pos += 1;
                Ok(FilterValue::Number(value))
            }
            Some(Token::Null) => {
                self.pos += 1;
                Ok(FilterValue::Null)
            }
            Some(Token::Ident(value)) => {
                // Some IdPs send unquoted filter values.
                let value = value.clone();
                self.pos += 1;
                Ok(FilterValue::String(value))
            }
            _ => Err(invalid("Expected a filter comparison value")),
        }
    }

    fn consume_keyword(&mut self, keyword: &str) -> bool {
        match self.peek() {
            Some(Token::Ident(ident)) if ident.eq_ignore_ascii_case(keyword) => {
                self.pos += 1;
                true
            }
            _ => false,
        }
    }

    fn consume(&mut self, token: &Token) -> bool {
        if self.peek() == Some(token) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: Token) -> AppResult<()> {
        if self.consume(&token) {
            Ok(())
        } else {
            Err(invalid("Unexpected token in filter"))
        }
    }

    fn expect_ident(&mut self) -> AppResult<String> {
        match self.peek() {
            Some(Token::Ident(ident)) => {
                let ident = ident.clone();
                self.pos += 1;
                Ok(ident)
            }
            _ => Err(invalid("Expected an attribute name in filter")),
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn enter(&mut self) -> AppResult<()> {
        self.depth += 1;
        if self.depth > 16 {
            Err(invalid("Filter nesting is too deep"))
        } else {
            Ok(())
        }
    }
}

fn invalid(detail: &str) -> AppError {
    AppError::bad_request(ScimType::InvalidFilter, detail)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    User,
    Group,
}

#[derive(Debug, Clone)]
pub enum SqlValue {
    Text(String),
    Bool(bool),
    Uuid(uuid::Uuid),
}

#[derive(Debug, Clone)]
pub struct CompiledFilter {
    pub sql: String,
    pub binds: Vec<SqlValue>,
}

pub fn compile_filter(filter: &Filter, kind: ResourceKind) -> AppResult<CompiledFilter> {
    let mut compiler = Compiler {
        kind,
        binds: Vec::new(),
        alias: match kind {
            ResourceKind::User => "u",
            ResourceKind::Group => "g",
        },
    };
    let sql = compiler.compile(filter)?;
    Ok(CompiledFilter {
        sql,
        binds: compiler.binds,
    })
}

struct Compiler {
    kind: ResourceKind,
    binds: Vec<SqlValue>,
    alias: &'static str,
}

impl Compiler {
    fn compile(&mut self, filter: &Filter) -> AppResult<String> {
        match filter {
            Filter::And(left, right) => Ok(format!(
                "({} AND {})",
                self.compile(left)?,
                self.compile(right)?
            )),
            Filter::Or(left, right) => Ok(format!(
                "({} OR {})",
                self.compile(left)?,
                self.compile(right)?
            )),
            Filter::Not(inner) => Ok(format!("(NOT {})", self.compile(inner)?)),
            Filter::Present { path } => self.compile_present(path),
            Filter::Compare { path, op, value } => self.compile_compare(path, *op, value),
            Filter::ValuePath { path, filter } => self.compile_value_path(path, filter),
        }
    }

    fn compile_present(&mut self, path: &AttrPath) -> AppResult<String> {
        let attr = resolve_attr(self.kind, path)?;
        Ok(match attr {
            ResolvedAttr::Column { expr, kind } => match kind {
                AttrKind::Bool => format!("{expr} IS NOT NULL"),
                AttrKind::Uuid => format!("{expr} IS NOT NULL"),
                _ => format!("({expr} IS NOT NULL AND {expr} <> '')"),
            },
            ResolvedAttr::JsonText { expr } => {
                format!("({expr} IS NOT NULL AND {expr} <> '')")
            }
            ResolvedAttr::MultiValue { json_col, sub } => format!(
                "EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE({}.{json_col}, '[]'::jsonb)) mv WHERE mv ? '{sub}' AND COALESCE(mv->>'{sub}', '') <> '')",
                self.alias
            ),
            ResolvedAttr::GroupMembers => format!(
                "EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = {}.id)",
                self.alias
            ),
            ResolvedAttr::UserGroups => format!(
                "EXISTS (SELECT 1 FROM group_members gm WHERE gm.member_id = {}.id)",
                self.alias
            ),
        })
    }

    fn compile_compare(
        &mut self,
        path: &AttrPath,
        op: CompareOp,
        value: &FilterValue,
    ) -> AppResult<String> {
        let attr = resolve_attr(self.kind, path)?;
        match attr {
            ResolvedAttr::Column { expr, kind } => self.compare_scalar(&expr, kind, op, value),
            ResolvedAttr::JsonText { expr } => {
                self.compare_scalar(&expr, AttrKind::CaseInsensitive, op, value)
            }
            ResolvedAttr::MultiValue { json_col, sub } => {
                let predicate =
                    self.compare_scalar("mv_val", AttrKind::CaseInsensitive, op, value)?;
                Ok(format!(
                    "EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE({}.{json_col}, '[]'::jsonb)) mv, LATERAL (SELECT mv->>'{sub}' AS mv_val) s WHERE {predicate})",
                    self.alias
                ))
            }
            ResolvedAttr::GroupMembers => {
                let uuid = uuid_from_value(value)?;
                self.binds.push(SqlValue::Uuid(uuid));
                let idx = self.binds.len();
                match op {
                    CompareOp::Eq => Ok(format!(
                        "EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = {}.id AND gm.member_id = ${idx})",
                        self.alias
                    )),
                    CompareOp::Ne => Ok(format!(
                        "NOT EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = {}.id AND gm.member_id = ${idx})",
                        self.alias
                    )),
                    _ => Err(invalid("members.value only supports eq and ne")),
                }
            }
            ResolvedAttr::UserGroups => {
                let uuid = uuid_from_value(value)?;
                self.binds.push(SqlValue::Uuid(uuid));
                let idx = self.binds.len();
                match op {
                    CompareOp::Eq => Ok(format!(
                        "EXISTS (SELECT 1 FROM group_members gm WHERE gm.member_id = {}.id AND gm.group_id = ${idx})",
                        self.alias
                    )),
                    _ => Err(invalid("groups.value only supports eq")),
                }
            }
        }
    }

    fn compile_value_path(&mut self, path: &AttrPath, filter: &Filter) -> AppResult<String> {
        if path.segments.len() != 1 {
            return Err(invalid("Unsupported value path"));
        }
        let attr = path.segments[0].to_ascii_lowercase();
        match (self.kind, attr.as_str()) {
            (ResourceKind::User, "emails" | "phonenumbers" | "ims" | "photos" | "addresses") => {
                let json_col = match attr.as_str() {
                    "emails" => "emails",
                    "phonenumbers" => "phone_numbers",
                    "ims" => "ims",
                    "photos" => "photos",
                    _ => "addresses",
                };
                let inner = self.compile_multivalue_inner(filter)?;
                Ok(format!(
                    "EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE({}.{json_col}, '[]'::jsonb)) mv WHERE {inner})",
                    self.alias
                ))
            }
            (ResourceKind::Group, "members") => {
                let inner = self.compile_member_inner(filter)?;
                Ok(format!(
                    "EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = {}.id AND {inner})",
                    self.alias
                ))
            }
            _ => Err(invalid("Unsupported value path attribute")),
        }
    }

    fn compile_multivalue_inner(&mut self, filter: &Filter) -> AppResult<String> {
        match filter {
            Filter::And(left, right) => Ok(format!(
                "({} AND {})",
                self.compile_multivalue_inner(left)?,
                self.compile_multivalue_inner(right)?
            )),
            Filter::Or(left, right) => Ok(format!(
                "({} OR {})",
                self.compile_multivalue_inner(left)?,
                self.compile_multivalue_inner(right)?
            )),
            Filter::Compare { path, op, value } if path.segments.len() == 1 => {
                let sub = path.segments[0].to_ascii_lowercase();
                if !matches!(sub.as_str(), "value" | "type" | "display" | "primary") {
                    return Err(invalid("Unsupported multi-valued sub-attribute"));
                }
                if sub == "primary" {
                    let FilterValue::Bool(flag) = value else {
                        return Err(invalid("primary comparisons require a boolean"));
                    };
                    self.binds.push(SqlValue::Bool(*flag));
                    let idx = self.binds.len();
                    return match op {
                        CompareOp::Eq => Ok(format!(
                            "(mv->>'primary')::boolean IS NOT DISTINCT FROM ${idx}"
                        )),
                        CompareOp::Ne => {
                            Ok(format!("(mv->>'primary')::boolean IS DISTINCT FROM ${idx}"))
                        }
                        _ => Err(invalid("primary only supports eq and ne")),
                    };
                }
                let predicate =
                    self.compare_scalar("mv_val", AttrKind::CaseInsensitive, *op, value)?;
                Ok(format!(
                    "EXISTS (SELECT 1 FROM (SELECT mv->>'{}' AS mv_val) s WHERE {predicate})",
                    sub
                ))
            }
            Filter::Present { path } if path.segments.len() == 1 => {
                let sub = canonical_multi_sub(&path.segments[0].to_ascii_lowercase())?;
                Ok(format!("COALESCE(mv->>'{sub}', '') <> ''"))
            }
            _ => Err(invalid("Unsupported multi-valued filter")),
        }
    }

    fn compile_member_inner(&mut self, filter: &Filter) -> AppResult<String> {
        match filter {
            Filter::Compare { path, op, value }
                if path.segments.len() == 1 && path.segments[0].eq_ignore_ascii_case("value") =>
            {
                let uuid = uuid_from_value(value)?;
                self.binds.push(SqlValue::Uuid(uuid));
                let idx = self.binds.len();
                match op {
                    CompareOp::Eq => Ok(format!("gm.member_id = ${idx}")),
                    CompareOp::Ne => Ok(format!("gm.member_id <> ${idx}")),
                    _ => Err(invalid("members.value only supports eq and ne")),
                }
            }
            _ => Err(invalid("Unsupported members filter")),
        }
    }

    fn compare_scalar(
        &mut self,
        expr: &str,
        kind: AttrKind,
        op: CompareOp,
        value: &FilterValue,
    ) -> AppResult<String> {
        match kind {
            AttrKind::Bool => {
                let flag = bool_from_value(value)?;
                self.binds.push(SqlValue::Bool(flag));
                let idx = self.binds.len();
                match op {
                    CompareOp::Eq => Ok(format!("{expr} = ${idx}")),
                    CompareOp::Ne => Ok(format!("{expr} <> ${idx}")),
                    _ => Err(invalid("Boolean attributes only support eq and ne")),
                }
            }
            AttrKind::Uuid => {
                let uuid = uuid_from_value(value)?;
                self.binds.push(SqlValue::Uuid(uuid));
                let idx = self.binds.len();
                match op {
                    CompareOp::Eq => Ok(format!("{expr} = ${idx}")),
                    CompareOp::Ne => Ok(format!("{expr} <> ${idx}")),
                    _ => Err(invalid("id only supports eq and ne")),
                }
            }
            AttrKind::CaseInsensitive | AttrKind::CaseExact => {
                let raw = string_from_value(value)?;
                let needle = if kind == AttrKind::CaseInsensitive {
                    raw.to_lowercase()
                } else {
                    raw
                };
                let left = if kind == AttrKind::CaseInsensitive && !expr.contains("normalized") {
                    format!("lower({expr})")
                } else {
                    expr.to_string()
                };
                match op {
                    CompareOp::Eq => {
                        self.binds.push(SqlValue::Text(needle));
                        Ok(format!("{left} = ${}", self.binds.len()))
                    }
                    CompareOp::Ne => {
                        self.binds.push(SqlValue::Text(needle));
                        Ok(format!("{left} <> ${}", self.binds.len()))
                    }
                    CompareOp::Co => {
                        self.binds
                            .push(SqlValue::Text(format!("%{}%", escape_like(&needle))));
                        Ok(format!("{left} LIKE ${} ESCAPE '\\'", self.binds.len()))
                    }
                    CompareOp::Sw => {
                        self.binds
                            .push(SqlValue::Text(format!("{}%", escape_like(&needle))));
                        Ok(format!("{left} LIKE ${} ESCAPE '\\'", self.binds.len()))
                    }
                    CompareOp::Ew => {
                        self.binds
                            .push(SqlValue::Text(format!("%{}", escape_like(&needle))));
                        Ok(format!("{left} LIKE ${} ESCAPE '\\'", self.binds.len()))
                    }
                    CompareOp::Gt | CompareOp::Ge | CompareOp::Lt | CompareOp::Le => {
                        self.binds.push(SqlValue::Text(needle));
                        let sql_op = match op {
                            CompareOp::Gt => ">",
                            CompareOp::Ge => ">=",
                            CompareOp::Lt => "<",
                            _ => "<=",
                        };
                        Ok(format!("{left} {sql_op} ${}", self.binds.len()))
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    CaseInsensitive,
    CaseExact,
    Bool,
    Uuid,
}

enum ResolvedAttr {
    Column { expr: String, kind: AttrKind },
    JsonText { expr: String },
    MultiValue { json_col: &'static str, sub: String },
    GroupMembers,
    UserGroups,
}

fn resolve_attr(kind: ResourceKind, path: &AttrPath) -> AppResult<ResolvedAttr> {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|segment| segment.to_ascii_lowercase())
        .collect();
    match kind {
        ResourceKind::User => resolve_user_attr(&segs),
        ResourceKind::Group => resolve_group_attr(&segs),
    }
}

fn resolve_user_attr(segs: &[String]) -> AppResult<ResolvedAttr> {
    let alias = "u";
    match segs {
        [one] if one == "id" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.id"),
            kind: AttrKind::Uuid,
        }),
        [one] if one == "username" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.user_name_normalized"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "externalid" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.external_id"),
            kind: AttrKind::CaseExact,
        }),
        [one] if one == "displayname" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.display_name"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "nickname" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.nick_name"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "title" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.title"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "usertype" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.user_type"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "locale" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.locale"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "timezone" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.timezone"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "preferredlanguage" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.preferred_language"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "active" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.active"),
            kind: AttrKind::Bool,
        }),
        [one, sub] if one == "name" => Ok(ResolvedAttr::JsonText {
            expr: format!("{alias}.name->>'{}'", canonical_name_sub(sub)?),
        }),
        [one, sub]
            if matches!(
                one.as_str(),
                "emails" | "phonenumbers" | "ims" | "photos" | "addresses"
            ) =>
        {
            let json_col = match one.as_str() {
                "emails" => "emails",
                "phonenumbers" => "phone_numbers",
                "ims" => "ims",
                "photos" => "photos",
                _ => "addresses",
            };
            Ok(ResolvedAttr::MultiValue {
                json_col,
                sub: canonical_multi_sub(sub)?,
            })
        }
        [one] if one == "groups" => Ok(ResolvedAttr::UserGroups),
        [one, sub] if one == "groups" && sub == "value" => Ok(ResolvedAttr::UserGroups),
        _ => Err(invalid("Unsupported filter attribute")),
    }
}

fn resolve_group_attr(segs: &[String]) -> AppResult<ResolvedAttr> {
    let alias = "g";
    match segs {
        [one] if one == "id" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.id"),
            kind: AttrKind::Uuid,
        }),
        [one] if one == "displayname" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.display_name"),
            kind: AttrKind::CaseInsensitive,
        }),
        [one] if one == "externalid" => Ok(ResolvedAttr::Column {
            expr: format!("{alias}.external_id"),
            kind: AttrKind::CaseExact,
        }),
        [one] if one == "members" => Ok(ResolvedAttr::GroupMembers),
        [one, sub] if one == "members" && sub == "value" => Ok(ResolvedAttr::GroupMembers),
        _ => Err(invalid("Unsupported filter attribute")),
    }
}

fn canonical_name_sub(sub: &str) -> AppResult<&'static str> {
    match sub {
        "formatted" => Ok("formatted"),
        "familyname" => Ok("familyName"),
        "givenname" => Ok("givenName"),
        "middlename" => Ok("middleName"),
        "honorificprefix" => Ok("honorificPrefix"),
        "honorificsuffix" => Ok("honorificSuffix"),
        _ => Err(invalid("Unsupported name sub-attribute")),
    }
}

fn canonical_multi_sub(sub: &str) -> AppResult<String> {
    match sub {
        "value" | "type" | "display" | "primary" => Ok(sub.to_string()),
        _ => Err(invalid("Unsupported multi-valued sub-attribute")),
    }
}

fn string_from_value(value: &FilterValue) -> AppResult<String> {
    match value {
        FilterValue::String(value) => Ok(value.clone()),
        FilterValue::Number(value) => Ok(value.to_string()),
        FilterValue::Bool(value) => Ok(value.to_string()),
        FilterValue::Null => Err(invalid("Null is not valid for this comparison")),
    }
}

fn bool_from_value(value: &FilterValue) -> AppResult<bool> {
    match value {
        FilterValue::Bool(value) => Ok(*value),
        FilterValue::String(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        FilterValue::String(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(invalid("Expected a boolean filter value")),
    }
}

fn uuid_from_value(value: &FilterValue) -> AppResult<uuid::Uuid> {
    let raw = string_from_value(value)?;
    uuid::Uuid::parse_str(&raw).map_err(|_| invalid("Expected a UUID filter value"))
}

pub fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortValueKind {
    Text,
    Uuid,
    Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    UserName,
    DisplayName,
    Id,
    Created,
    LastModified,
}

#[derive(Debug, Clone)]
pub struct SortSpec {
    pub column_sql: String,
    pub tie_sql: &'static str,
    pub descending: bool,
    pub nullable: bool,
    pub value_kind: SortValueKind,
    pub field: SortField,
}

impl SortSpec {
    pub fn order_sql(&self, reverse: bool) -> String {
        let descending = self.descending ^ reverse;
        let direction = if descending { "DESC" } else { "ASC" };
        let tie_direction = if reverse { "DESC" } else { "ASC" };
        format!(
            "{} {direction}, {} {tie_direction}",
            self.column_sql, self.tie_sql
        )
    }
}

pub fn sort_sql(
    kind: ResourceKind,
    sort_by: Option<&str>,
    sort_order: Option<&str>,
) -> AppResult<SortSpec> {
    let descending = match sort_order.map(|value| value.to_ascii_lowercase()) {
        None => false,
        Some(value) if value == "ascending" => false,
        Some(value) if value == "descending" => true,
        Some(_) => {
            return Err(AppError::invalid_value(
                "sortOrder must be ascending or descending",
            ))
        }
    };
    let (column_sql, nullable, value_kind, field) =
        match (kind, sort_by.map(|value| value.to_ascii_lowercase())) {
            (_, None) => match kind {
                ResourceKind::User => (
                    "u.user_name_normalized".to_string(),
                    false,
                    SortValueKind::Text,
                    SortField::UserName,
                ),
                ResourceKind::Group => (
                    "g.display_name_normalized".to_string(),
                    false,
                    SortValueKind::Text,
                    SortField::DisplayName,
                ),
            },
            (ResourceKind::User, Some(value)) if value == "username" => (
                "u.user_name_normalized".to_string(),
                false,
                SortValueKind::Text,
                SortField::UserName,
            ),
            (ResourceKind::User, Some(value)) if value == "displayname" => (
                "lower(u.display_name)".to_string(),
                true,
                SortValueKind::Text,
                SortField::DisplayName,
            ),
            (ResourceKind::User, Some(value)) if value == "id" => (
                "u.id".to_string(),
                false,
                SortValueKind::Uuid,
                SortField::Id,
            ),
            (ResourceKind::User, Some(value)) if value == "meta.created" || value == "created" => (
                "u.created_at".to_string(),
                false,
                SortValueKind::Timestamp,
                SortField::Created,
            ),
            (ResourceKind::User, Some(value))
                if value == "meta.lastmodified" || value == "lastmodified" =>
            {
                (
                    "u.updated_at".to_string(),
                    false,
                    SortValueKind::Timestamp,
                    SortField::LastModified,
                )
            }
            (ResourceKind::Group, Some(value)) if value == "displayname" => (
                "g.display_name_normalized".to_string(),
                false,
                SortValueKind::Text,
                SortField::DisplayName,
            ),
            (ResourceKind::Group, Some(value)) if value == "id" => (
                "g.id".to_string(),
                false,
                SortValueKind::Uuid,
                SortField::Id,
            ),
            _ => return Err(AppError::invalid_value("sortBy is not supported")),
        };
    let tie_sql = match kind {
        ResourceKind::User => "u.id",
        ResourceKind::Group => "g.id",
    };
    Ok(SortSpec {
        column_sql,
        tie_sql,
        descending,
        nullable,
        value_kind,
        field,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_okta_username_eq() {
        let filter = parse_filter(r#"userName eq "test.user@example.test""#, 8192).unwrap();
        match filter {
            Filter::Compare { path, op, value } => {
                assert_eq!(path.as_dotted(), "userName");
                assert_eq!(op, CompareOp::Eq);
                assert_eq!(
                    value,
                    FilterValue::String("test.user@example.test".to_string())
                );
            }
            other => panic!("unexpected filter: {other:?}"),
        }
    }

    #[test]
    fn parses_and_or_precedence_and_pr() {
        let filter =
            parse_filter(r#"userName sw "a" and active eq true or title pr"#, 8192).unwrap();
        match filter {
            Filter::Or(left, right) => {
                assert!(matches!(*left, Filter::And(_, _)));
                assert!(matches!(*right, Filter::Present { .. }));
            }
            other => panic!("unexpected filter: {other:?}"),
        }
    }

    #[test]
    fn compiles_eq_with_bound_parameter() {
        let filter = parse_filter(r#"userName eq "Alice.Example""#, 8192).unwrap();
        let compiled = compile_filter(&filter, ResourceKind::User).unwrap();
        assert!(compiled.sql.contains("$1"));
        assert!(!compiled.sql.to_lowercase().contains("alice"));
        assert_eq!(compiled.binds.len(), 1);
        match &compiled.binds[0] {
            SqlValue::Text(value) => assert_eq!(value, "alice.example"),
            other => panic!("unexpected bind: {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_attribute() {
        let filter = parse_filter(r#"password eq "secret""#, 8192).unwrap();
        let err = compile_filter(&filter, ResourceKind::User).unwrap_err();
        match err {
            AppError::Scim {
                scim_type: Some(ScimType::InvalidFilter),
                ..
            } => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rejects_unterminated_string() {
        assert!(parse_filter(r#"userName eq "oops"#, 8192).is_err());
    }

    #[test]
    fn compiles_email_value_path() {
        let filter =
            parse_filter(r#"emails[type eq "work" and value co "example"]"#, 8192).unwrap();
        let compiled = compile_filter(&filter, ResourceKind::User).unwrap();
        assert!(compiled.sql.contains("EXISTS"));
        assert!(!compiled.sql.contains("example"));
    }

    #[test]
    fn compiles_group_member_filter_and_sort() {
        let filter = parse_filter(
            r#"members.value eq "11111111-1111-1111-1111-111111111111""#,
            8192,
        )
        .unwrap();
        let compiled = compile_filter(&filter, ResourceKind::Group).unwrap();
        assert!(compiled.sql.contains("group_members"));
        let sort = sort_sql(ResourceKind::User, Some("userName"), Some("descending")).unwrap();
        assert!(sort.order_sql(false).contains("DESC"));
    }

    #[test]
    fn like_wildcards_are_escaped() {
        assert_eq!(escape_like(r#"a%b_c\d"#), r#"a\%b\_c\\d"#);
    }
}
