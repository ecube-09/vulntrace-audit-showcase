import pytest

from vulntrace import languages


@pytest.mark.parametrize(("path", "source", "flagged"), [
    ("archive/public/access.js", 'const EDITOR_PASSWORD = "fixture";', True),
    ("static/access.ts", 'function accept(password: string) { return password === "fixture"; }', True),
    ("src/access.tsx", '"use client"; const ok = "fixture" !== form.enteredPassword;', True),
    ("server/access.js", 'const expectedPassword = "fixture";', False),
    ("public/access.js", 'const password = form.value; const ok = password !== "";', False),
    ("client/access.mjs", 'const passwordLabel = "Password"; const type = "password";', False),
    ("public/access.js", '// password === "fixture"\nconst password = config.password;', False),
])
def test_client_password(path, source, flagged):
    lang = languages.language(path)
    rows = list(languages.diagnostics(lang, languages.syntax(lang, source.encode()), path))
    assert [r["rule"] for r in rows] == ([languages.CLIENT_PASSWORD] if flagged else [])
    assert "fixture" not in str(rows)
