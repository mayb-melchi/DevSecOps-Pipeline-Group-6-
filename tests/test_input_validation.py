"""
Negative unit tests for the input-handling kit.
Every test here should FAIL validation or be safely escaped —
that's the whole point. Drawn from OWASP cheat sheets:
  - SQL Injection Prevention
  - XSS Prevention
  - Input Validation
  - Authentication
"""
import sqlite3
import pytest
from pydantic import ValidationError

from src.schemas import (
    UserRegistration, ProductSearch, ReviewSubmission, FeedbackForm,
)
from src import db
from src.templates import (
    render_profile, render_search, render_reviews, render_feedback_confirm,
)


# ============================================================
# fixtures
# ============================================================

@pytest.fixture
def conn():
    """In-memory database so tests don't touch disk."""
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    db.init_tables(c)
    # seed one user and one product for review tests
    db.create_user(c, "alice", "alice@example.com", "hashed_pw")
    db.add_product(c, "Apple Juice", "juice", 3.99)
    return c


# ============================================================
# SCHEMA VALIDATION — negative cases
# ============================================================

# ---- 1. classic SQL injection in username (OWASP SQLi cheat sheet) ----
def test_sqli_in_username():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="admin' OR '1'='1",
            email="a@b.com",
            password="GoodPass1",
        )


# ---- 2. SQL injection via UNION — schema lets it through (it's just text),
#         but the DB layer uses parameterised queries so it's harmless.
#         We verify it doesn't actually leak data at the DB level. ----
def test_sqli_union_in_search(conn):
    results = db.search_products(conn, "' UNION SELECT * FROM users--")
    assert len(results) == 0  # parameterised query returns nothing, no leak


# ---- 3. null byte injection (OWASP Input Validation) ----
def test_null_byte_in_username():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="admin\x00",
            email="x@y.com",
            password="GoodPass1",
        )


# ---- 4. extremely long username (OWASP Input Validation) ----
def test_username_too_long():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="A" * 500,
            email="x@y.com",
            password="GoodPass1",
        )


# ---- 5. empty username ----
def test_username_too_short():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="",
            email="x@y.com",
            password="GoodPass1",
        )


# ---- 6. bad email format (OWASP Input Validation) ----
def test_invalid_email_format():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="bob",
            email="not-an-email",
            password="GoodPass1",
        )


# ---- 7. weak password — no uppercase (OWASP Authentication) ----
def test_password_no_uppercase():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="charlie",
            email="c@d.com",
            password="alllowercase1",
        )


# ---- 8. weak password — no digit (OWASP Authentication) ----
def test_password_no_digit():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="charlie",
            email="c@d.com",
            password="NoDigitsHere",
        )


# ---- 9. password too short ----
def test_password_too_short():
    with pytest.raises(ValidationError):
        UserRegistration(
            username="charlie",
            email="c@d.com",
            password="Ab1",
        )


# ---- 10. rating out of range (boundary) ----
def test_rating_zero():
    with pytest.raises(ValidationError):
        ReviewSubmission(product_id=1, rating=0, comment="meh")


def test_rating_six():
    with pytest.raises(ValidationError):
        ReviewSubmission(product_id=1, rating=6, comment="wow")


# ---- 11. negative product_id ----
def test_negative_product_id():
    with pytest.raises(ValidationError):
        ReviewSubmission(product_id=-1, rating=3, comment="test")


# ---- 12. very long comment (2001 chars) ----
def test_comment_too_long():
    with pytest.raises(ValidationError):
        ReviewSubmission(product_id=1, rating=3, comment="X" * 2001)


# ---- 13. wrong type — string where int expected ----
def test_wrong_type_rating():
    with pytest.raises(ValidationError):
        ReviewSubmission(product_id=1, rating="five", comment="ok")


# ---- 14. unicode direction override (OWASP Input Validation) ----
def test_unicode_rtl_override_in_name():
    # right-to-left override can trick display
    evil = "‮admin"
    with pytest.raises(ValidationError):
        UserRegistration(
            username=evil,
            email="x@y.com",
            password="GoodPass1",
        )


# ---- 15. search query with only whitespace ----
def test_whitespace_only_search():
    with pytest.raises(ValidationError):
        ProductSearch(query="   ")


# ---- 16. page number zero ----
def test_page_zero():
    with pytest.raises(ValidationError):
        ProductSearch(query="juice", page=0)


# ---- 17. per_page way too high ----
def test_per_page_overflow():
    with pytest.raises(ValidationError):
        ProductSearch(query="juice", per_page=999)


# ---- 18. null byte in feedback message ----
def test_null_in_feedback():
    with pytest.raises(ValidationError):
        FeedbackForm(
            name="joe",
            email="joe@example.com",
            subject="hi",
            message="normal\x00sneaky",
        )


# ---- 19. feedback subject too long ----
def test_feedback_subject_too_long():
    with pytest.raises(ValidationError):
        FeedbackForm(
            name="joe",
            email="joe@example.com",
            subject="A" * 201,
            message="ok",
        )


# ---- 20. SQL injection in feedback name ----
def test_sqli_in_feedback_name():
    # should NOT raise — the schema allows it because the DB layer
    # uses parameterised queries. but it must not break anything.
    fb = FeedbackForm(
        name="Robert'); DROP TABLE feedback;--",
        email="bob@tables.com",
        subject="hi",
        message="just testing",
    )
    assert "DROP" in fb.name  # passes through safely


# ============================================================
# DATA-ACCESS LAYER — SQL injection resistance
# ============================================================

# ---- 21. SQL injection through search_products ----
def test_sqli_search_does_not_leak(conn):
    db.add_product(conn, "Secret Item", "hidden", 0.01)
    results = db.search_products(conn, "' OR 1=1--")
    # should return nothing, not dump the whole table
    assert len(results) == 0


# ---- 22. Bobby Tables in create_user ----
def test_sqli_bobby_tables(conn):
    db.create_user(
        conn,
        "Robert'); DROP TABLE users;--",
        "bobby@tables.com",
        "hashed",
    )
    # users table should still exist
    row = conn.execute("SELECT count(*) as c FROM users").fetchone()
    assert row["c"] >= 1


# ---- 23. parameterised insert won't execute stacked queries ----
def test_stacked_query_in_review(conn):
    db.add_review(conn, 1, 1, 3, "good'; DROP TABLE reviews;--")
    rows = db.get_reviews_for_product(conn, 1)
    assert len(rows) == 1
    assert "DROP" in rows[0]["comment"]


# ============================================================
# TEMPLATE LAYER — XSS prevention
# ============================================================

# ---- 24. script tag in username (OWASP XSS cheat sheet) ----
def test_xss_script_in_profile():
    html = render_profile("<script>alert(1)</script>", "x@y.com")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


# ---- 25. event handler injection in search query ----
def test_xss_onerror_in_search():
    html = render_search('" onerror="alert(1)', [])
    # Jinja2 escapes quotes as &#34; — the payload is neutralised
    assert "<script>" not in html
    assert "&#34;" in html


# ---- 26. XSS in review comment ----
def test_xss_img_tag_in_review():
    reviews = [{"username": "hacker", "rating": 5,
                "comment": '<img src=x onerror="alert(1)">'}]
    html = render_reviews(reviews)
    assert "<img" not in html
    assert "&lt;img" in html


# ---- 27. XSS in feedback confirmation ----
def test_xss_in_feedback_confirm():
    html = render_feedback_confirm(
        '<svg onload="alert(1)">', "subject"
    )
    assert "<svg" not in html
    assert "&lt;svg" in html
