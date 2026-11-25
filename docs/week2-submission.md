# Week 2: Input-Handling Kit -- Group 6

CSSS 441 Software Security I

## What we built

We wrote a validation and data-access layer in Python for the Juice Shop pipeline project. It has three parts that work together to block bad input at every stage:

1. **schemas.py** -- Pydantic models that reject anything that doesn't match our expected types, lengths, and formats before it goes anywhere near the database.
2. **db.py** -- A data-access module where every single query uses parameterised placeholders (`?`). There is no string concatenation or f-string formatting in any SQL statement.
3. **templates.py** -- Jinja2 with `autoescape=True` so every variable that hits the HTML gets escaped automatically. No raw user data ever renders without escaping.

## How the layers interact

```
User input --> [Pydantic schema] --> [parameterised DB query] --> [autoescaped template] --> HTML
                 rejects bad            treats input as            escapes < > " &
                 types/lengths          literal data, not SQL      so XSS is neutralised
```

The idea is defence in depth. Even if one layer somehow lets something through, the next one catches it.

## The module

### src/schemas.py

We defined four request models that cover the main inputs for Juice Shop:

- **UserRegistration** -- username (3-32 chars, alphanumeric plus dots/hyphens/underscores only), email (validated by Pydantic's EmailStr), password (8-128 chars, must have uppercase + digit).
- **ProductSearch** -- query string (1-200 chars, stripped, can't be blank), category, page number (1-1000), results per page (1-100).
- **ReviewSubmission** -- product_id (positive int), rating (1-5), comment (1-2000 chars).
- **FeedbackForm** -- name, email, subject, message with length limits.

Every string field checks for null bytes. The username regex (`^[a-zA-Z0-9_.-]+$`) blocks SQL injection characters at the boundary -- single quotes, semicolons, dashes etc. just don't pass validation.

```python
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")

class UserRegistration(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def username_chars(cls, v: str) -> str:
        v = _no_null_bytes(v, "username")
        if not _USERNAME_RE.match(v):
            raise ValueError("username may only contain letters, digits, ...")
        return v
```

### src/db.py

SQLite with parameterised queries throughout. Example:

```python
def create_user(conn, username, email, pw_hash):
    cur = conn.execute(
        "INSERT INTO users (username, email, pw_hash) VALUES (?, ?, ?)",
        (username, email, pw_hash),
    )
    conn.commit()
    return cur.lastrowid
```

The `?` placeholder means sqlite3 treats the value as data, never as part of the SQL statement. Even `Robert'); DROP TABLE users;--` just gets inserted as a literal string.

We also enforce foreign keys and use CHECK constraints in the schema (rating BETWEEN 1 AND 5, price >= 0) as a last line of defence.

### src/templates.py

```python
_env = Environment(
    loader=BaseLoader(),
    autoescape=select_autoescape(default_for_string=True, default=True),
)
```

With `default_for_string=True` and `default=True`, every `{{ variable }}` gets HTML-escaped. So if someone puts `<script>alert(1)</script>` in their username, it renders as `&lt;script&gt;alert(1)&lt;/script&gt;` -- visible text, not executable code.

## The tests

We wrote 28 negative unit tests (the requirement was 20). They are grouped by which OWASP cheat sheet they come from:

### Schema validation tests (1-20)

| # | Test | OWASP source | What it checks |
|---|------|-------------|----------------|
| 1 | SQL injection in username | SQLi Prevention | `admin' OR '1'='1` rejected by regex |
| 2 | UNION injection in search | SQLi Prevention | Parameterised query returns nothing |
| 3 | Null byte in username | Input Validation | `\x00` rejected by validator |
| 4 | Username too long (500 chars) | Input Validation | max_length enforced |
| 5 | Empty username | Input Validation | min_length enforced |
| 6 | Bad email format | Input Validation | EmailStr rejects `not-an-email` |
| 7 | No uppercase in password | Authentication | Strength validator rejects |
| 8 | No digit in password | Authentication | Strength validator rejects |
| 9 | Password too short | Authentication | min_length enforced |
| 10a | Rating = 0 | Input Validation | ge=1 boundary enforced |
| 10b | Rating = 6 | Input Validation | le=5 boundary enforced |
| 11 | Negative product_id | Input Validation | ge=1 boundary enforced |
| 12 | Comment 2001 chars | Input Validation | max_length enforced |
| 13 | String "five" as rating | Input Validation | Type coercion fails |
| 14 | Unicode RTL override | Input Validation | Direction chars rejected by regex |
| 15 | Whitespace-only search | Input Validation | Stripped then blank check |
| 16 | Page = 0 | Input Validation | ge=1 boundary |
| 17 | per_page = 999 | Input Validation | le=100 boundary |
| 18 | Null byte in feedback | Input Validation | Null byte validator |
| 19 | Subject 201 chars | Input Validation | max_length enforced |
| 20 | SQL injection in name | SQLi Prevention | Passes schema, but safe in DB layer |

### DB layer tests (21-23)

| # | Test | What it checks |
|---|------|----------------|
| 21 | `' OR 1=1--` in search | Returns 0 rows, doesn't dump table |
| 22 | Bobby Tables in create_user | Table still exists after insert |
| 23 | Stacked query in review comment | `DROP TABLE` stored as text, not executed |

### Template layer tests (24-27)

| # | Test | What it checks |
|---|------|----------------|
| 24 | `<script>alert(1)</script>` in profile | Rendered as `&lt;script&gt;` |
| 25 | `" onerror="alert(1)` in search | Quotes escaped as `&#34;` |
| 26 | `<img src=x onerror=...>` in review | Rendered as `&lt;img` |
| 27 | `<svg onload=...>` in feedback | Rendered as `&lt;svg` |

## Test output

```
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0

tests/test_input_validation.py::test_sqli_in_username PASSED             [  3%]
tests/test_input_validation.py::test_sqli_union_in_search PASSED         [  7%]
tests/test_input_validation.py::test_null_byte_in_username PASSED        [ 10%]
tests/test_input_validation.py::test_username_too_long PASSED            [ 14%]
tests/test_input_validation.py::test_username_too_short PASSED           [ 17%]
tests/test_input_validation.py::test_invalid_email_format PASSED         [ 21%]
tests/test_input_validation.py::test_password_no_uppercase PASSED        [ 25%]
tests/test_input_validation.py::test_password_no_digit PASSED            [ 28%]
tests/test_input_validation.py::test_password_too_short PASSED           [ 32%]
tests/test_input_validation.py::test_rating_zero PASSED                  [ 35%]
tests/test_input_validation.py::test_rating_six PASSED                   [ 39%]
tests/test_input_validation.py::test_negative_product_id PASSED          [ 42%]
tests/test_input_validation.py::test_comment_too_long PASSED             [ 46%]
tests/test_input_validation.py::test_wrong_type_rating PASSED            [ 50%]
tests/test_input_validation.py::test_unicode_rtl_override_in_name PASSED [ 53%]
tests/test_input_validation.py::test_whitespace_only_search PASSED       [ 57%]
tests/test_input_validation.py::test_page_zero PASSED                    [ 60%]
tests/test_input_validation.py::test_per_page_overflow PASSED            [ 64%]
tests/test_input_validation.py::test_null_in_feedback PASSED             [ 67%]
tests/test_input_validation.py::test_feedback_subject_too_long PASSED    [ 71%]
tests/test_input_validation.py::test_sqli_in_feedback_name PASSED        [ 75%]
tests/test_input_validation.py::test_sqli_search_does_not_leak PASSED    [ 78%]
tests/test_input_validation.py::test_sqli_bobby_tables PASSED            [ 82%]
tests/test_input_validation.py::test_stacked_query_in_review PASSED      [ 85%]
tests/test_input_validation.py::test_xss_script_in_profile PASSED        [ 89%]
tests/test_input_validation.py::test_xss_onerror_in_search PASSED        [ 92%]
tests/test_input_validation.py::test_xss_img_tag_in_review PASSED        [ 96%]
tests/test_input_validation.py::test_xss_in_feedback_confirm PASSED      [100%]

============================= 28 passed in 0.42s ==============================
```

## Semgrep output

```
Scan Summary
  Findings: 0 (0 blocking)
  Rules run: 290
  Targets scanned: 4
  Parsed lines: ~100.0%
Ran 290 rules on 4 files: 0 findings.
```

One finding was flagged during development: Semgrep rule `python.flask.security.xss.audit.direct-use-of-jinja2` flagged our direct use of Jinja2's `Environment`. This is a false positive because we are not using Flask and we have `autoescape` explicitly enabled for all strings. We suppressed it with an inline `nosemgrep` comment and a reason:

```python
# Not using Flask -- autoescape is ON for all strings.
_env = Environment(  # nosemgrep: ...direct-use-of-jinja2
    autoescape=select_autoescape(default_for_string=True, default=True),
)
```

## How to reproduce

```bash
pip install pydantic[email] jinja2 pytest semgrep
python -m pytest tests/test_input_validation.py -v
semgrep scan --config auto src/ tests/
```

Both should show all green -- 28 passed, 0 findings.
