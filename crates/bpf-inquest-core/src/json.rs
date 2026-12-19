//! Tiny dependency-free JSON model and serializer.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn str(s: impl Into<String>) -> Json {
        Json::Str(s.into())
    }

    pub fn int(n: impl Into<i64>) -> Json {
        Json::Int(n.into())
    }

    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn arr(items: Vec<Json>) -> Json {
        Json::Arr(items)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Float(f) => out.push_str(&format!("{f:?}")),
            Json::Str(s) => write_escaped(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl From<&str> for Json {
    fn from(v: &str) -> Self {
        Json::Str(v.to_string())
    }
}

impl From<String> for Json {
    fn from(v: String) -> Self {
        Json::Str(v)
    }
}

impl From<bool> for Json {
    fn from(v: bool) -> Self {
        Json::Bool(v)
    }
}

impl From<u32> for Json {
    fn from(v: u32) -> Self {
        Json::Int(v as i64)
    }
}

impl From<i32> for Json {
    fn from(v: i32) -> Self {
        Json::Int(v as i64)
    }
}

impl From<usize> for Json {
    fn from(v: usize) -> Self {
        Json::Int(v as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_nested_and_escapes() {
        let j = Json::obj(vec![
            ("name", Json::str("a\"b\\c\n")),
            ("n", Json::from(7u32)),
            ("ok", Json::from(true)),
            ("items", Json::arr(vec![Json::Null, Json::Int(-2)])),
        ]);
        assert_eq!(
            j.render(),
            r#"{"name":"a\"b\\c\n","n":7,"ok":true,"items":[null,-2]}"#
        );
    }

    #[test]
    fn escapes_control_bytes_and_unicode() {
        let rendered = Json::str("a\u{1}b\r\tc\u{7f}é").render();
        assert_eq!(rendered, "\"a\\u0001b\\r\\tc\u{7f}é\"");
        assert!(!rendered.contains('\u{1}'));
    }

    #[test]
    fn escapes_every_ascii_control_byte() {
        for b in 0u8..=0x1f {
            let rendered = Json::str((b as char).to_string()).render();
            assert!(
                !rendered.chars().any(|c| (c as u32) < 0x20),
                "raw control byte leaked for {b:#04x}"
            );
            let expected = match b {
                0x09 => "\"\\t\"".to_string(),
                0x0a => "\"\\n\"".to_string(),
                0x0d => "\"\\r\"".to_string(),
                _ => format!("\"\\u{b:04x}\""),
            };
            assert_eq!(rendered, expected, "byte {b:#04x}");
        }
    }
}
