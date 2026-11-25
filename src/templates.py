"""
Template rendering with Jinja2 autoescape ON.
Every piece of user data goes through here — never build HTML by hand.
"""
from jinja2 import Environment, BaseLoader, select_autoescape

# Not using Flask — autoescape is ON for all strings.
_env = Environment(  # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
    loader=BaseLoader(),
    autoescape=select_autoescape(default_for_string=True, default=True),
)

# ---- pre-defined templates ----

USER_PROFILE_TPL = _env.from_string("""
<div class="profile">
  <h2>{{ username }}</h2>
  <p>{{ email }}</p>
</div>
""".strip())

SEARCH_RESULTS_TPL = _env.from_string("""
<div class="results">
  <h3>Results for "{{ query }}"</h3>
  <ul>
  {% for p in products %}
    <li>{{ p.name }} ({{ p.category }}) — ${{ p.price }}</li>
  {% endfor %}
  </ul>
</div>
""".strip())

REVIEW_LIST_TPL = _env.from_string("""
<div class="reviews">
  {% for r in reviews %}
  <div class="review">
    <strong>{{ r.username }}</strong> rated {{ r.rating }}/5
    <p>{{ r.comment }}</p>
  </div>
  {% endfor %}
</div>
""".strip())

FEEDBACK_CONFIRM_TPL = _env.from_string("""
<div class="confirmation">
  <p>Thanks {{ name }}, we received your feedback on "{{ subject }}".</p>
</div>
""".strip())


# ---- render functions ----

def render_profile(username: str, email: str) -> str:
    return USER_PROFILE_TPL.render(username=username, email=email)


def render_search(query: str, products: list[dict]) -> str:
    return SEARCH_RESULTS_TPL.render(query=query, products=products)


def render_reviews(reviews: list[dict]) -> str:
    return REVIEW_LIST_TPL.render(reviews=reviews)


def render_feedback_confirm(name: str, subject: str) -> str:
    return FEEDBACK_CONFIRM_TPL.render(name=name, subject=subject)
