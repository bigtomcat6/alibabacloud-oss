use quick_xml::events::Event;
use quick_xml::Reader;

const MAX_DEPTH: usize = 32;
/// Chosen so the worst-case tree fits comfortably inside the 4 MiB success
/// body bound (a node is at least a few bytes of XML, so this cap is only a
/// backstop against pathological nesting).
const MAX_NODES: usize = 100_000;

#[derive(Debug)]
pub(crate) struct XmlError(&'static str);

impl XmlError {
    pub(crate) fn message(self) -> &'static str {
        self.0
    }
}

#[derive(Debug, Default)]
pub(crate) struct Node {
    pub name: String,
    pub text: String,
    pub children: Vec<Node>,
}

impl Node {
    pub(crate) fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name == name)
    }

    pub(crate) fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name)
            .map(|child| child.text.trim())
            .filter(|text| !text.is_empty())
    }

    /// Element text exactly as it appeared after XML unescaping.
    ///
    /// Object keys and pagination cursors use this instead of [`Self::child_text`]
    /// because leading/trailing whitespace can be part of the value. Numeric,
    /// boolean, date, and enum scalars are still trimmed.
    pub(crate) fn child_text_raw(&self, name: &str) -> Option<&str> {
        self.child(name)
            .map(|child| child.text.as_str())
            .filter(|text| !text.is_empty())
    }

    pub(crate) fn children_named<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |child| child.name == name)
    }
}

fn local_name(name: quick_xml::name::QName<'_>) -> Result<String, XmlError> {
    String::from_utf8(name.local_name().as_ref().to_vec())
        .map_err(|_| XmlError("XML element name is not valid UTF-8"))
}

fn attach(node: Node, stack: &mut [Node], root: &mut Option<Node>) -> Result<(), XmlError> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else if root.is_some() {
        return Err(XmlError("XML document has more than one root element"));
    } else {
        *root = Some(node);
    }
    Ok(())
}

/// Parse a bounded OSS XML body into a tiny tree.
///
/// The input is already size-limited by the transport. This parser additionally
/// bounds nesting depth and node count and rejects DTDs. OSS itself does not
/// use DTDs; rejecting them avoids entity-expansion surprises.
pub(crate) fn parse(bytes: &[u8]) -> Result<Node, XmlError> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut buf = Vec::new();
    let mut nodes = 0usize;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(start)) => {
                nodes += 1;
                if nodes > MAX_NODES {
                    return Err(XmlError("XML document has too many elements"));
                }
                if stack.len() >= MAX_DEPTH {
                    return Err(XmlError("XML document is nested too deeply"));
                }
                stack.push(Node {
                    name: local_name(start.name())?,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(start)) => {
                nodes += 1;
                if nodes > MAX_NODES {
                    return Err(XmlError("XML document has too many elements"));
                }
                let node = Node {
                    name: local_name(start.name())?,
                    text: String::new(),
                    children: Vec::new(),
                };
                attach(node, &mut stack, &mut root)?;
            }
            Ok(Event::End(_)) => {
                let node = stack
                    .pop()
                    .ok_or(XmlError("XML document has an unmatched closing tag"))?;
                attach(node, &mut stack, &mut root)?;
            }
            Ok(Event::Text(text)) => {
                if let Some(node) = stack.last_mut() {
                    let unescaped = text
                        .unescape()
                        .map_err(|_| XmlError("XML text could not be unescaped"))?;
                    node.text.push_str(&unescaped);
                } else if !text.iter().copied().all(quick_xml::utils::is_whitespace) {
                    // A reference that decodes to whitespace is not literal XML whitespace.
                    return Err(XmlError("XML document has text outside the root element"));
                }
            }
            Ok(Event::CData(cdata)) => {
                let Some(node) = stack.last_mut() else {
                    return Err(XmlError("XML document has CDATA outside the root element"));
                };
                let cdata = cdata.into_inner();
                let text = std::str::from_utf8(cdata.as_ref())
                    .map_err(|_| XmlError("XML CDATA is not valid UTF-8"))?;
                node.text.push_str(text);
            }
            Ok(Event::Decl(_)) | Ok(Event::Comment(_)) | Ok(Event::PI(_)) => {}
            Ok(Event::DocType(_)) => {
                return Err(XmlError("XML DTDs are not supported"));
            }
            Ok(Event::Eof) => break,
            Err(_) => return Err(XmlError("XML document could not be parsed")),
        }
        buf.clear();
    }

    if !stack.is_empty() {
        return Err(XmlError("XML document has unclosed elements"));
    }
    root.ok_or(XmlError("XML document is empty"))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ErrorDocument {
    pub code: Option<String>,
    pub message: Option<String>,
    pub request_id: Option<String>,
    pub host_id: Option<String>,
    pub ec: Option<String>,
    pub endpoint: Option<String>,
    pub recommend_doc: Option<String>,
}

/// Parse an OSS `<Error>` document, returning `None` for any other root.
pub(crate) fn parse_error(bytes: &[u8]) -> Option<ErrorDocument> {
    let root = parse(bytes).ok()?;
    if root.name != "Error" {
        return None;
    }
    Some(ErrorDocument {
        code: root.child_text("Code").map(ToOwned::to_owned),
        message: root.child_text("Message").map(ToOwned::to_owned),
        request_id: root.child_text("RequestId").map(ToOwned::to_owned),
        host_id: root.child_text("HostId").map(ToOwned::to_owned),
        ec: root.child_text("EC").map(ToOwned::to_owned),
        endpoint: root
            .child_text("Endpoint")
            .or_else(|| root.child_text("EndPoint"))
            .map(ToOwned::to_owned),
        recommend_doc: root.child_text("RecommendDoc").map(ToOwned::to_owned),
    })
}

/// Parse an OSS `<Error>` document, tolerating a body that was truncated by the
/// transport bound.
///
/// OSS error bodies are small in practice, but a proxy or a pathological
/// message can exceed the diagnostic read bound. In that case the XML is not
/// well-formed and a strict parse returns nothing. This fallback scans for the
/// individual elements so that a truncated body still classifies the error
/// rather than becoming an unknown transport outcome.
pub(crate) fn parse_error_tolerant(bytes: &[u8]) -> Option<ErrorDocument> {
    if let Some(document) = parse_error(bytes) {
        return Some(document);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !starts_with_error_root(text) {
        // A success document may legitimately contain an `<Error>` child
        // (DeleteMultipleObjects reports per-key failures this way). Only a
        // document whose own root is `<Error>` is an error document.
        return None;
    }
    Some(ErrorDocument {
        code: extract_element(text, "Code"),
        message: extract_element(text, "Message"),
        request_id: extract_element(text, "RequestId"),
        host_id: extract_element(text, "HostId"),
        ec: extract_element(text, "EC"),
        endpoint: extract_element(text, "Endpoint").or_else(|| extract_element(text, "EndPoint")),
        recommend_doc: extract_element(text, "RecommendDoc"),
    })
}

fn starts_with_error_root(text: &str) -> bool {
    let mut rest = text.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("<?xml") {
            if let Some(end) = after.find("?>") {
                rest = after[end + 2..].trim_start();
                continue;
            }
            return false;
        }
        if let Some(after) = rest.strip_prefix("<!--") {
            if let Some(end) = after.find("-->") {
                rest = after[end + 3..].trim_start();
                continue;
            }
            return false;
        }
        return rest.starts_with("<Error")
            && rest[6..]
                .chars()
                .next()
                .is_some_and(|next| next == '>' || next.is_whitespace());
    }
}

fn extract_element(text: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = text.find(&open)? + open.len();
    let rest = &text[start..];
    let end = rest.find(&close).unwrap_or(rest.len());
    // Keep the raw text bounded; the caller further sanitizes and truncates.
    let value = rest[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.chars().take(4096).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_namespaced_document() {
        let node = parse(
            br#"<?xml version="1.0" encoding="UTF-8"?>
            <VersioningConfiguration xmlns="http://examplebucket.oss-cn-hangzhou.aliyuncs.com">
              <Status>Enabled</Status>
            </VersioningConfiguration>"#,
        )
        .unwrap();
        assert_eq!(node.name, "VersioningConfiguration");
        assert_eq!(node.child_text("Status"), Some("Enabled"));
    }

    #[test]
    fn rejects_dtd() {
        assert!(parse(br#"<!DOCTYPE foo><foo/>"#).is_err());
    }

    #[test]
    fn rejects_non_whitespace_text_or_cdata_outside_the_root() {
        assert!(parse(b"<R/>junk").is_err());
        assert!(parse(b"junk<R/>").is_err());
        assert!(parse(b"<![CDATA[junk]]><R/>").is_err());
        assert!(parse(b"<R/><![CDATA[junk]]>").is_err());
    }

    #[test]
    fn rejects_even_empty_or_whitespace_cdata_outside_the_root() {
        assert!(parse(b"<R/><![CDATA[ ]]>").is_err());
        assert!(parse(b"<![CDATA[ ]]><R/>").is_err());
        assert!(parse(b"<R/><![CDATA[]]>").is_err());
    }

    #[test]
    fn rejects_whitespace_character_references_outside_the_root() {
        assert!(parse(b"<R/>&#x20;").is_err());
        assert!(parse(b"&#32;<R/>").is_err());
    }

    #[test]
    fn rejects_non_xml_whitespace_outside_the_root() {
        assert!(parse("<R/>\u{a0}".as_bytes()).is_err());
        assert!(parse(b"\x0C<R/>").is_err());
    }

    #[test]
    fn allows_literal_xml_whitespace_outside_the_root() {
        assert!(parse(b" \t\r\n<R/> \t\r\n").is_ok());
        let root = parse(b" \t\r\n<R>&#x20;<![CDATA[value]]></R> \t\r\n").unwrap();
        assert_eq!(root.text, " value");
    }

    #[test]
    fn raw_text_keeps_key_bytes_that_child_text_trims() {
        let node = parse(b"<R><Key>draft </Key><Trimmed> draft </Trimmed><Empty/></R>").unwrap();
        assert_eq!(node.child_text_raw("Key"), Some("draft "));
        assert_eq!(node.child_text("Key"), Some("draft"));
        assert_eq!(node.child_text_raw("Trimmed"), Some(" draft "));
        assert_eq!(node.child_text_raw("Empty"), None);
    }

    #[test]
    fn parses_error_document() {
        let error = parse_error(
            br#"<Error><Code>NoSuchKey</Code><Message>missing</Message><RequestId>r</RequestId><HostId>h</HostId><EC>0016</EC><RecommendDoc>https://example</RecommendDoc></Error>"#,
        )
        .unwrap();
        assert_eq!(error.code.as_deref(), Some("NoSuchKey"));
        assert_eq!(error.message.as_deref(), Some("missing"));
        assert_eq!(error.request_id.as_deref(), Some("r"));
        assert_eq!(error.host_id.as_deref(), Some("h"));
        assert_eq!(error.ec.as_deref(), Some("0016"));
        assert_eq!(error.recommend_doc.as_deref(), Some("https://example"));
    }
}
