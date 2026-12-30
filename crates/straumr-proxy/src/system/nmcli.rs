/// nmcli terse fields escape only colons and backslashes. Decode once.
pub(crate) fn unescape(value: &str) -> crate::SecretText {
    let mut text = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some(':' | '\\')) {
            text.extend(chars.next());
        } else {
            text.push(c);
        }
    }
    text.into()
}
